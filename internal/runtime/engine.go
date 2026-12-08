package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/store"
)

// WorkspaceFileLock tracks exclusive write locks & conflict branches across parallel agents (TEAM-05).
type WorkspaceFileLock struct {
	HolderRunID string
	AcquiredAt  time.Time
	Version     int
}

type Engine struct {
	store     *store.Engine
	policy    PolicyGate
	budget    BudgetGate
	tools     ToolDispatcher
	artifacts ArtifactCommitter
	model     ModelCaller

	workerID string
	queueCh  chan runJob

	mu            sync.Mutex
	runningCancel map[string]context.CancelFunc
	fileLocks     map[string]*WorkspaceFileLock // key = wsID+":"+relPath
	started       bool
	stopCancel    context.CancelFunc
	wg            sync.WaitGroup
}

type runJob struct {
	workspaceID string
	runID       string
}

func NewEngine(st *store.Engine, workspaceDir string) *Engine {
	defTools := NewDefaultToolDispatcher()
	e := &Engine{
		store:         st,
		policy:        NewDefaultPolicyGate(st.DataDir()),
		budget:        NewDefaultBudgetGate(500.0),
		tools:         defTools,
		artifacts:     NewDefaultArtifactCommitter(workspaceDir),
		workerID:      genRuntimeID("wrk"),
		queueCh:       make(chan runJob, 256),
		runningCancel: make(map[string]context.CancelFunc),
		fileLocks:     make(map[string]*WorkspaceFileLock),
	}
	defTools.SetRevokeHook(func(wsID, connID string) {
		e.OnConnectorRevoked(wsID, connID)
	})
	return e
}

func (e *Engine) BindPolicyGate(p PolicyGate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p != nil {
		e.policy = p
	}
}

func (e *Engine) BindBudgetGate(b BudgetGate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b != nil {
		e.budget = b
	}
}

func (e *Engine) BindToolDispatcher(t ToolDispatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t != nil {
		e.tools = t
	}
}

func (e *Engine) BindArtifactCommitter(a ArtifactCommitter) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if a != nil {
		e.artifacts = a
	}
}

func (e *Engine) BindModelCaller(m ModelCaller) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m != nil {
		e.model = m
	}
}

func (e *Engine) Policy() PolicyGate           { return e.policy }
func (e *Engine) Budget() BudgetGate           { return e.budget }
func (e *Engine) Tools() ToolDispatcher        { return e.tools }
func (e *Engine) Artifacts() ArtifactCommitter { return e.artifacts }
func (e *Engine) Store() *store.Engine         { return e.store }

func (e *Engine) ActiveRunCount() int {
	return e.store.ActiveRunCount()
}

// Start launches background Run workers, recovers interrupted runs, and starts the server-side Automation scheduler.
func (e *Engine) Start(parentCtx context.Context) {
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	e.stopCancel = cancel
	e.started = true
	e.mu.Unlock()

	e.RecoverInterruptedRuns(ctx)

	for w := 0; w < 4; w++ {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-e.queueCh:
					e.executeRun(ctx, job.workspaceID, job.runID)
				}
			}
		}()
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.schedulerLoop(ctx)
	}()
}

func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.started {
		e.mu.Unlock()
		return
	}
	cancel := e.stopCancel
	e.started = false
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
}

func (e *Engine) enqueueJob(wsID, runID string) {
	select {
	case e.queueCh <- runJob{workspaceID: wsID, runID: runID}:
	default:
		go func() {
			e.queueCh <- runJob{workspaceID: wsID, runID: runID}
		}()
	}
}

// AcquireWorkspaceLock enforces TEAM-05 conflict protection when multiple agents edit workspace files.
func (e *Engine) AcquireWorkspaceLock(workspaceID, relPath, holderRunID string) (conflictBranchPath string, locked bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := nonEmptyStrRT(workspaceID, "personal") + ":" + strings.TrimSpace(relPath)
	now := time.Now()
	if existing, ok := e.fileLocks[key]; ok && existing.HolderRunID != holderRunID && now.Sub(existing.AcquiredAt) < 5*time.Minute {
		ext := ""
		base := relPath
		if dot := strings.LastIndex(relPath, "."); dot > 0 {
			base = relPath[:dot]
			ext = relPath[dot:]
		}
		return fmt.Sprintf("%s.branch_%s%s", base, holderRunID, ext), false
	}
	ver := 1
	if ex, ok := e.fileLocks[key]; ok {
		ver = ex.Version + 1
	}
	e.fileLocks[key] = &WorkspaceFileLock{HolderRunID: holderRunID, AcquiredAt: now, Version: ver}
	return relPath, true
}

func (e *Engine) ReleaseWorkspaceLock(workspaceID, relPath, holderRunID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := nonEmptyStrRT(workspaceID, "personal") + ":" + strings.TrimSpace(relPath)
	if ex, ok := e.fileLocks[key]; ok && ex.HolderRunID == holderRunID {
		delete(e.fileLocks, key)
	}
}

// ---------------------------------------------------------------------------
// Chat Turn Submission & Run Creation (CHAT-01..05, AGT-01..05, NFR-01)
// ---------------------------------------------------------------------------

type SubmitMessageRequest struct {
	WorkspaceID string                `json:"workspace_id"`
	ThreadID    string                `json:"thread_id"`
	ProjectID   string                `json:"project_id,omitempty"`
	ClientUUID  string                `json:"client_uuid"`
	Text        string                `json:"text"`
	Attachments []store.AttachmentRef `json:"attachments,omitempty"`
	MaxBudget   float64               `json:"max_budget,omitempty"`
	SyncWait    bool                  `json:"sync_wait,omitempty"` // optional for synchronous tests
}

type SubmitMessageResponse struct {
	Message        store.SideChatMessage     `json:"message"`
	ReplyMessage   *store.SideChatMessage    `json:"reply_message,omitempty"`
	Deduplicated   bool                      `json:"deduplicated"`
	Run            *store.RunRecord          `json:"run,omitempty"`
	RuleProposal   *store.MemoryProposal     `json:"rule_proposal,omitempty"`
	UsedMemories   []store.UsedMemorySummary `json:"used_memories,omitempty"`
}

func (e *Engine) SubmitMessage(ctx context.Context, req SubmitMessageRequest) (*SubmitMessageResponse, error) {
	wsID, err := e.store.ResolveWorkspace(req.WorkspaceID)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(req.Text)
	if text == "" && len(req.Attachments) == 0 {
		return nil, store.ErrInvalidInput
	}

	userMsg, th, dedup, err := e.store.PostMessageIdempotent(store.PostMessageInput{
		WorkspaceID: wsID,
		ThreadID:    req.ThreadID,
		ProjectID:   req.ProjectID,
		ClientUUID:  req.ClientUUID,
		Role:        "user",
		Content:     text,
		Attachments: req.Attachments,
	})
	if err != nil {
		return nil, err
	}
	if dedup {
		var linkedRun *store.RunRecord
		if userMsg.LinkedRunID != "" {
			linkedRun, _ = e.store.GetRun(wsID, userMsg.LinkedRunID)
		}
		return &SubmitMessageResponse{Message: userMsg, Deduplicated: true, Run: linkedRun}, nil
	}

	projectID := req.ProjectID
	if projectID == "" && th != nil {
		projectID = th.ProjectID
	}
	_, usedMems, _ := e.store.RetrieveScopedContext(wsID, projectID, "", text, 600)

	// Classify turn: Q&A vs Rule Correction vs Delegated Run
	planDec := PlanUserTurn(text, req.Attachments, req.MaxBudget)
	var ruleProp *store.MemoryProposal
	if planDec.IsRuleCorrection {
		if planDec.RuleScope == "task" {
			_, _, _ = e.store.UpsertSovereignMemory(store.SovereignMemoryInput{
				WorkspaceID:     wsID,
				Kind:            "rule",
				Category:        "task_rule",
				Title:           "单次任务规则",
				Content:         planDec.RuleText,
				Scope:           "project",
				ProjectID:       nonEmptyStrRT(projectID, th.ID),
				SourceType:      "behavior_correction",
				SourceMessageID: userMsg.ID,
				Confidence:      "confirmed",
			})
		} else {
			// Global behavioral rule: create explicit confirmed rule & preserve conflict history (AGT-05)
			_, prop, _ := e.store.UpsertSovereignMemory(store.SovereignMemoryInput{
				WorkspaceID:     wsID,
				Kind:            "rule",
				Category:        "behavior_rule",
				Title:           truncateForStep(planDec.RuleText, 20),
				Content:         planDec.RuleText,
				Scope:           "global",
				SourceType:      "behavior_correction",
				SourceMessageID: userMsg.ID,
				Confidence:      "confirmed",
			})
			ruleProp = prop
		}
	}

	if !planDec.NeedsAsyncRun {
		replyText := e.composeQuickQAReply(ctx, wsID, text, planDec, usedMems)
		replyMsg, _, _, _ := e.store.PostMessageIdempotent(store.PostMessageInput{
			WorkspaceID:   wsID,
			ThreadID:      th.ID,
			Role:          "assistant",
			SenderAgentID: nonEmptyStrRT(planDec.DirectAssignedAgent, "master_agent"),
			Content:       replyText,
		})
		return &SubmitMessageResponse{
			Message:      userMsg,
			ReplyMessage: &replyMsg,
			RuleProposal: ruleProp,
			UsedMemories: usedMems,
		}, nil
	}

	// Actionable request -> Create independent RunRecord (CHAT-04, AGT-02, RUN-01)
	planDec.Contract.ProjectID = projectID
	createdRun, err := e.CreateRun(ctx, CreateRunInput{
		WorkspaceID:     wsID,
		ThreadID:        th.ID,
		TriggerSource:   "chat",
		AssignedAgentID: nonEmptyStrRT(planDec.DirectAssignedAgent, "master_agent"),
		IdempotencyKey:  nonEmptyStrRT(req.ClientUUID, userMsg.ID),
		Title:           truncateForStep(text, 28),
		Contract:        planDec.Contract,
		Plan:            &planDec.InitialPlan,
		UsedMemories:    usedMems,
		SyncWait:        req.SyncWait,
	})
	if err != nil {
		return nil, err
	}

	cardMeta, _ := json.Marshal(map[string]any{
		"run_id":        createdRun.ID,
		"state":         createdRun.State,
		"contract":      createdRun.Contract,
		"used_memories": usedMems,
	})
	cardText := fmt.Sprintf("已创建独立托管任务 **%s**（`%s` · 当前状态：`%s`）。您可随时继续发送消息或在「事务」中心查看里程碑、暂停或取消。", createdRun.Title, createdRun.ID, createdRun.State)
	if createdRun.State == store.RunStateWaitInput && len(createdRun.Contract.ClarificationQuestions) > 0 {
		cardText = fmt.Sprintf("任务 **%s**（`%s`）需要补充关键约束后方可执行：\n- %s",
			createdRun.Title, createdRun.ID, strings.Join(createdRun.Contract.ClarificationQuestions, "\n- "))
	}
	replyMsg, _, _, _ := e.store.PostMessageIdempotent(store.PostMessageInput{
		WorkspaceID:   wsID,
		ThreadID:      th.ID,
		Role:          "assistant",
		SenderAgentID: createdRun.AssignedAgentID,
		Content:       cardText,
		LinkedRunID:   createdRun.ID,
		CardKind:      "task_contract",
		Meta:          cardMeta,
	})

	return &SubmitMessageResponse{
		Message:      userMsg,
		ReplyMessage: &replyMsg,
		Run:          createdRun,
		RuleProposal: ruleProp,
		UsedMemories: usedMems,
	}, nil
}

func (e *Engine) composeQuickQAReply(ctx context.Context, wsID, text string, dec TurnClassification, used []store.UsedMemorySummary) string {
	if dec.IsRuleCorrection {
		scopeName := "全局长期规则"
		if dec.RuleScope == "task" {
			scopeName = "当前项目/任务范围"
		}
		return fmt.Sprintf("已记录您的偏好与执行准则（生效范围：**%s**）：\n> %s\n\n后续相关任务将自动遵循该准则，您也可在「我的 → 记忆」中随时审阅或撤销。", scopeName, dec.RuleText)
	}
	// If user is asking about email/task delivery status ("邮件发送了吗", "为什么没发出去"), answer grounded in actual Run & Approval state!
	if containsAnyKw(text, "发送了吗", "发了吗", "发出去", "发成功", "没发送成功", "没发成功", "没发出去", "收到没", "发了没", "怎么没发", "为什么没发") {
		pendingAprs := e.policy.ListApprovals(wsID, "PENDING")
		for _, ap := range pendingAprs {
			if ap.ToolName == "email.send" {
				if ap.RunID != "" {
					if rCheck, rErr := e.store.GetRun(wsID, ap.RunID); rErr != nil || rCheck == nil || rCheck.State != store.RunStateWaitApproval {
						continue
					}
				}
				return fmt.Sprintf("邮件草稿已为您准备好（收件人：**%s**），目前处于 **🛡️ 待机主确认 (`WAIT_APPROVAL`)** 状态，尚未对外发出。\n\n> 为保护您的邮箱安全，外发邮件属于 L3 敏感操作，请点击上方卡片中的 **「✓ 批准并立即发送」** 按钮，确认后将立即通过真实 SMTP 发出。", nonEmptyStrRT(ap.Target, "目标邮箱"))
			}
		}
		var latestRcpt *store.ActionReceipt
		for _, rn := range e.store.AllRunsRawSnapshot() {
			if rn.WorkspaceID != wsID {
				continue
			}
			for i := range rn.Receipts {
				rc := rn.Receipts[i]
				if rc.Tool == "email.send" && rc.ProviderRefID != "" {
					if latestRcpt == nil || rc.VerifiedAt.After(latestRcpt.VerifiedAt) {
						cp := rc
						latestRcpt = &cp
					}
				}
			}
		}
		if latestRcpt != nil {
			return fmt.Sprintf("✅ 最近一封邮件已通过 SMTP 正式发出（收件人：**%s** · 服务商投递回执：`%s`）。", nonEmptyStrRT(latestRcpt.Target, "目标邮箱"), latestRcpt.ProviderRefID)
		}
		return "目前尚未有已正式发出的外部邮件记录。您可以直接对我说：**“发个邮件给 xxx@domain.com，告诉他……”**，我会立即为您拟定邮件草稿并弹出 **「✓ 批准并立即发送」** 确认卡片。"
	}
	if e.model != nil {
		ans, _, _, err := e.model.Generate(ctx, ModelCallRequest{
			WorkspaceID:  wsID,
			Role:         "master_agent",
			Mode:         "fast",
			SystemPrompt: "你是小灵助理主 Agent。请简明准确回答用户的知识问题；仅回答无需创建后台异步任务。",
			UserPrompt:   text,
		})
		if err == nil && strings.TrimSpace(ans) != "" {
			return ans
		}
	}
	return fmt.Sprintf("关于「%s」：这是直接知识问答，未创建后台异步任务。如需让我替您整理邮件、排日程、生成可核验的 DOCX/XLSX 报告或持续监控，请直接交代具体目标。", truncateForStep(text, 36))
}

type CreateRunInput struct {
	WorkspaceID     string
	ThreadID        string
	TriggerSource   string
	AutomationID    string
	OccurrenceID    string
	GoalID          string
	SkillID         string
	SkillVersion    string
	ParentRunID     string
	AssignedAgentID string
	IdempotencyKey  string
	Title           string
	Contract        store.GoalSpec
	Plan            *store.RunPlan
	UsedMemories    []store.UsedMemorySummary
	TaintedContext  bool
	SyncWait        bool
}

func (e *Engine) CreateRun(ctx context.Context, in CreateRunInput) (*store.RunRecord, error) {
	if e.policy.IsEmergencyStopped() {
		return nil, ErrEmergencyStopped
	}
	wsID, err := e.store.ResolveWorkspace(in.WorkspaceID)
	if err != nil {
		return nil, err
	}

	// Verify assigned agent is enabled (AGT-06, TEAM-03)
	agentID := nonEmptyStrRT(in.AssignedAgentID, "master_agent")
	if agentID != "master_agent" {
		role, err := e.store.GetAgentRole(wsID, agentID)
		if err != nil {
			return nil, err
		}
		if !role.Enabled {
			return nil, fmt.Errorf("POLICY_DENIED: specialist agent %q is currently paused", agentID)
		}
		if in.Contract.MaxCostBudget <= 0 || in.Contract.MaxCostBudget > role.MaxSubBudget {
			in.Contract.MaxCostBudget = role.MaxSubBudget
		}
	}

	if in.Contract.MaxCostBudget <= 0 {
		in.Contract.MaxCostBudget = 10.0
	}
	if in.Contract.MaxSteps <= 0 {
		in.Contract.MaxSteps = 100
	}
	if in.Contract.MaxDurationSec <= 0 {
		in.Contract.MaxDurationSec = 1800
	}

	var plan store.RunPlan
	if in.Plan != nil {
		plan = *in.Plan
	} else {
		classified := PlanUserTurn(in.Contract.Objective, nil, in.Contract.MaxCostBudget)
		plan = classified.InitialPlan
		if len(in.Contract.Deliverables) == 0 {
			in.Contract.Deliverables = classified.Contract.Deliverables
		}
		if len(plan.Steps) == 0 && (!classified.Contract.RequiresClarification && !in.Contract.RequiresClarification) {
			plan.Revision = 1
			plan.Steps = []store.PlanStep{{
				StepID: "step_research_base", Index: 1,
				Title: "多源公开资料检索与事实核验", AssignedRole: "researcher",
				ToolName: "web.search", ConnectorID: "web_search", RiskLevel: "L0", Idempotent: true, EstCost: 0.8, State: "pending",
			}}
		}
		plan.Steps = EnsureDeliverableSteps(plan.Steps, in.Contract.Deliverables)
		if len(in.Contract.ClarificationQuestions) == 0 && classified.Contract.RequiresClarification {
			in.Contract.RequiresClarification = true
			in.Contract.ClarificationQuestions = classified.Contract.ClarificationQuestions
		}
	}
	if in.TaintedContext {
		for i := range plan.Steps {
			if plan.Steps[i].Params == nil {
				plan.Steps[i].Params = map[string]any{}
			}
			plan.Steps[i].Params["__tainted"] = true
		}
	}

	if len(in.UsedMemories) == 0 {
		_, in.UsedMemories, _ = e.store.RetrieveScopedContext(wsID, in.Contract.ProjectID, "", in.Contract.Objective, 600)
	}

	// Step 1: Persist CREATED
	initial := store.RunRecord{
		WorkspaceID:     wsID,
		ThreadID:        in.ThreadID,
		TriggerSource:   nonEmptyStrRT(in.TriggerSource, "chat"),
		AutomationID:    in.AutomationID,
		OccurrenceID:    in.OccurrenceID,
		GoalID:          in.GoalID,
		SkillID:         in.SkillID,
		SkillVersion:    in.SkillVersion,
		ParentRunID:     in.ParentRunID,
		AssignedAgentID: agentID,
		IdempotencyKey:  in.IdempotencyKey,
		Title:           nonEmptyStrRT(in.Title, truncateForStep(in.Contract.Objective, 28)),
		State:           store.RunStateCreated,
		Contract:        in.Contract,
		Plan:            plan,
		UsedMemories:    in.UsedMemories,
	}
	saved, err := e.store.SaveNewRun(initial)
	if err != nil {
		return nil, err
	}
	// Idempotent replay already past CREATED
	if saved.State != store.RunStateCreated {
		return &saved, nil
	}

	if in.ParentRunID == "" {
		e.budget.ConfigureParentLimit(saved.ID, saved.Contract.MaxCostBudget)
	}

	// Step 2: Transition CREATED -> PLANNING
	planned, err := e.store.MutateRunCAS(wsID, saved.ID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStatePlanning
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Step 3: Clarification Gate -> WAIT_INPUT (AGT-02, TC-09)
	if planned.Contract.RequiresClarification && len(planned.Contract.ClarificationQuestions) > 0 {
		waiting, err := e.store.MutateRunCAS(wsID, planned.ID, 0, func(r *store.RunRecord) error {
			r.State = store.RunStateWaitInput
			r.ResultSummary = "等待补充关键约束：" + strings.Join(r.Contract.ClarificationQuestions, "；")
			return nil
		})
		return waiting, err
	}

	// Step 4: Reserve Budget -> QUEUED (or PAUSED on BUDGET_EXHAUSTED per AT-07!)
	// Parent runs reserve only their own direct step costs so remaining MaxCostBudget is available to child SubRuns!
	estTotal := 0.0
	for _, st := range planned.Plan.Steps {
		estTotal += st.EstCost
	}
	if in.ParentRunID != "" && estTotal < planned.Contract.MaxCostBudget {
		estTotal = planned.Contract.MaxCostBudget
	}
	if estTotal > planned.Contract.MaxCostBudget {
		estTotal = planned.Contract.MaxCostBudget
	}

	ledgerID, resErr := e.budget.Reserve(wsID, planned.ID, in.ParentRunID, estTotal)
	if resErr != nil {
		// AT-07: Do NOT exceed parent/workspace budget; pause cleanly awaiting budget approval or sibling release!
		paused, _ := e.store.MutateRunCAS(wsID, planned.ID, 0, func(r *store.RunRecord) error {
			r.State = store.RunStateQueued
			return nil
		})
		if paused != nil {
			paused, _ = e.store.MutateRunCAS(wsID, planned.ID, 0, func(r *store.RunRecord) error {
				r.State = store.RunStatePaused
				r.FailureCategory = "budget"
				r.ErrorCode = "BUDGET_EXHAUSTED"
				r.ResultSummary = "预算额度不足（已触发硬上限保护），等待增加预算或切换低成本模式"
				r.RemediationHint = "请在任务详情批准提升预算上限或等待其他并行任务释放额度后恢复"
				return nil
			})
			return paused, nil
		}
		return nil, resErr
	}

	queued, err := e.store.MutateRunCAS(wsID, planned.ID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateQueued
		r.LedgerID = ledgerID
		r.ReservedBudget = estTotal
		return nil
	})
	if err != nil {
		_ = e.budget.Release(ledgerID)
		return nil, err
	}

	if in.SyncWait {
		e.executeRun(ctx, wsID, queued.ID)
		return e.store.GetRun(wsID, queued.ID)
	}
	e.enqueueJob(wsID, queued.ID)
	return queued, nil
}

// DelegateParallelSubRuns spawns real child SubRuns under a parent Run respecting shared parent budget cap (TEAM-01, AT-07).
func (e *Engine) DelegateParallelSubRuns(ctx context.Context, workspaceID, parentRunID string, packets []store.HandoffPacket, waitDone bool) ([]*store.RunRecord, error) {
	parent, err := e.store.GetRun(workspaceID, parentRunID)
	if err != nil {
		return nil, err
	}
	e.budget.ConfigureParentLimit(parent.ID, parent.Contract.MaxCostBudget)

	results := make([]*store.RunRecord, len(packets))
	var wg sync.WaitGroup
	var mu sync.Mutex

	for idx, pkt := range packets {
		wg.Add(1)
		go func(slot int, p store.HandoffPacket) {
			defer wg.Done()
			subSpec := store.GoalSpec{
				Objective:           p.Objective,
				InputRefs:           p.InputRefs,
				MaxCostBudget:       p.BudgetLimit,
				MaxSteps:            20,
				MaxDurationSec:      600,
				AcceptancePredicate: nonEmptyStrRT(p.AcceptancePredicate, "输出带可追溯来源的结构化子成果"),
				AllowedScopes:       p.GrantedScopes,
			}
			if p.ExpectedFormat != "" && p.ExpectedFormat != "text" {
				subSpec.Deliverables = []store.DeliverableSpec{{
					Kind: p.ExpectedFormat, Format: p.ExpectedFormat, Title: truncateForStep(p.Objective, 18), MustVerify: true,
				}}
			}
			roleID := nonEmptyStrRT(p.ToAgentID, "researcher")
			subTool, subConn, subRisk := defaultToolForSpecialist(roleID, p.ExpectedFormat)
			subPlan := store.RunPlan{
				Revision: 1,
				Summary:  fmt.Sprintf("子智能体 %s 专项执行", roleID),
				Steps: []store.PlanStep{{
					StepID:       "sub_step_1",
					Index:        1,
					Title:        p.Objective,
					AssignedRole: roleID,
					ToolName:     subTool,
					ConnectorID:  subConn,
					RiskLevel:    subRisk,
					Idempotent:   subRisk != "L3",
					EstCost:      p.BudgetLimit,
					State:        "pending",
				}},
				UpdatedAt: time.Now(),
			}
			subRun, cErr := e.CreateRun(ctx, CreateRunInput{
				WorkspaceID:     parent.WorkspaceID,
				ThreadID:        parent.ThreadID,
				TriggerSource:   "subagent",
				ParentRunID:     parent.ID,
				AssignedAgentID: roleID,
				IdempotencyKey:  p.PacketID,
				Title:           fmt.Sprintf("[%s] %s", roleID, truncateForStep(p.Objective, 22)),
				Contract:        subSpec,
				Plan:            &subPlan,
				SyncWait:        waitDone,
			})
			mu.Lock()
			results[slot] = subRun
			mu.Unlock()
			if cErr == nil && subRun != nil {
				_, _ = e.store.MutateRunCAS(parent.WorkspaceID, parent.ID, 0, func(r *store.RunRecord) error {
					for _, id := range r.SubRunIDs {
						if id == subRun.ID {
							return nil
						}
					}
					r.SubRunIDs = append(r.SubRunIDs, subRun.ID)
					return nil
				})
			}
		}(idx, pkt)
	}
	wg.Wait()
	return results, nil
}

// ---------------------------------------------------------------------------
// Core Deterministic Step Execution & Verification Loop
// ---------------------------------------------------------------------------

func (e *Engine) executeRun(parentCtx context.Context, wsID, runID string) {
	cur, err := e.store.GetRun(wsID, runID)
	if err != nil || cur.State != store.RunStateQueued {
		return
	}
	if e.policy.IsEmergencyStopped() {
		_, _ = e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
			r.State = store.RunStatePaused
			r.ErrorCode = "POLICY_DENIED"
			r.FailureCategory = "policy_denied"
			r.ResultSummary = "全局紧急停止中，任务已安全挂起"
			return nil
		})
		return
	}

	timeout := time.Duration(cur.Contract.MaxDurationSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	runCtx, runCancel := context.WithTimeout(parentCtx, timeout)
	e.mu.Lock()
	e.runningCancel[runID] = runCancel
	e.mu.Unlock()
	defer func() {
		runCancel()
		e.mu.Lock()
		delete(e.runningCancel, runID)
		e.mu.Unlock()
	}()

	leaseExp := time.Now().Add(2 * time.Minute)
	running, err := e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateRunning
		r.LeaseOwner = e.workerID
		r.LeaseExpiresAt = &leaseExp
		return nil
	})
	if err != nil {
		return
	}

	// Execute DAG waves until all steps succeed or a gate pauses/halts execution
	for {
		select {
		case <-runCtx.Done():
			latest, _ := e.store.GetRun(wsID, runID)
			if latest != nil && !latest.State.IsTerminal() && latest.State == store.RunStateRunning {
				_, _ = e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
					r.State = store.RunStatePaused
					r.ResultSummary = "已达到单次运行时间上限或收到停止信号，任务已在安全检查点暂停"
					return nil
				})
			}
			return
		default:
		}

		if e.policy.IsEmergencyStopped() {
			return
		}

		running, err = e.store.GetRun(wsID, runID)
		if err != nil || running.State != store.RunStateRunning {
			return
		}

		if running.StepsExecuted >= running.Contract.MaxSteps {
			_, _ = e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
				r.State = store.RunStatePaused
				r.FailureCategory = "budget"
				r.ResultSummary = fmt.Sprintf("已达步数上限 (%d 步)，已暂停等待用户批准续跑 (AGT-04)", r.Contract.MaxSteps)
				return nil
			})
			return
		}

		readyIndices := findReadyStepIndices(running.Plan.Steps)
		if len(readyIndices) == 0 {
			break
		}

		// Execute ready independent steps in parallel!
		type stepOutcome struct {
			idx            int
			newState       string
			summary        string
			output         string
			evidence       []store.EvidenceRef
			actionID       string
			approval       *ApprovalTicketView
			takeover       *TakeoverTicketView
			receipt        *store.ActionReceipt
			artID          string
			cost           float64
			errCode        string
			errMsg         string
			ambiguous      bool
			composedParams map[string]any
		}
		outcomes := make([]stepOutcome, len(readyIndices))
		var swg sync.WaitGroup

		for k, stepIdx := range readyIndices {
			stCopy := running.Plan.Steps[stepIdx]
			swg.Add(1)
			go func(slot, sIdx int, step store.PlanStep) {
				defer swg.Done()
				outcomes[slot] = e.runSingleStep(runCtx, running, sIdx, step)
			}(k, stepIdx, stCopy)
		}
		swg.Wait()

		// Re-check if Run was cancelled/paused/emergency-stopped while step was in-flight!
		checkNow, _ := e.store.GetRun(wsID, runID)
		if checkNow == nil || checkNow.State == store.RunStateCancelled || checkNow.State == store.RunStatePaused {
			// Record any already-committed receipts truthfully (RUN-04 / AT-10)
			for _, oc := range outcomes {
				if oc.receipt != nil {
					_, _ = e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
						r.Receipts = append(r.Receipts, *oc.receipt)
						return nil
					})
				}
			}
			return
		}

		var haltState store.RunState
		var haltSummary, haltErrCode, haltCategory, haltRemediation string
		var pendingAprID, pendingTkoID string

		_, _ = e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
			now := time.Now()
			exp := now.Add(2 * time.Minute)
			r.LeaseExpiresAt = &exp
			for _, oc := range outcomes {
				if oc.idx < 0 || oc.idx >= len(r.Plan.Steps) {
					continue
				}
				ps := &r.Plan.Steps[oc.idx]
				ps.State = oc.newState
				ps.Summary = oc.summary
				ps.OutputText = oc.output
				ps.ActionID = nonEmptyStrRT(oc.actionID, ps.ActionID)
				ps.ErrorCode = oc.errCode
				ps.ErrorMessage = oc.errMsg
				ps.CompletedAt = &now
				if len(oc.evidence) > 0 {
					ps.Evidence = oc.evidence
					r.Evidence = append(r.Evidence, oc.evidence...)
				}
				if oc.receipt != nil {
					ps.ReceiptID = oc.receipt.ProviderRefID
					r.Receipts = append(r.Receipts, *oc.receipt)
				}
				if oc.artID != "" {
					ps.ArtifactID = oc.artID
					r.ArtifactIDs = append(r.ArtifactIDs, oc.artID)
				}
				r.ActualCost += oc.cost
				if oc.newState == "succeeded" {
					r.StepsExecuted++
					if oc.idx+1 > r.CheckpointStepIdx {
						r.CheckpointStepIdx = oc.idx + 1
					}
					// Propagate composed draft parameters (subject, body, to, draft_id) from email.draft (L2) into dependent email.send (L3) BEFORE L3 approval ticket creation!
					if ps.ToolName == "email.draft" && len(oc.composedParams) > 0 {
						for j := range r.Plan.Steps {
							if r.Plan.Steps[j].ToolName == "email.send" && r.Plan.Steps[j].State == "pending" {
								if r.Plan.Steps[j].Params == nil {
									r.Plan.Steps[j].Params = make(map[string]any)
								}
								for k, v := range oc.composedParams {
									r.Plan.Steps[j].Params[k] = v
								}
							}
						}
					}
				}
				switch {
				case oc.ambiguous:
					haltState = store.RunStateUnknown
					haltErrCode = "EXTERNAL_UNKNOWN"
					haltSummary = oc.summary
					haltRemediation = "外部动作已提交但响应超时，请点击「对账核验回执」，切勿重复执行"
				case oc.approval != nil && haltState == "":
					ps.ApprovalID = oc.approval.ID
					pendingAprID = oc.approval.ID
					haltState = store.RunStateWaitApproval
					haltSummary = "等待您确认敏感操作：" + oc.approval.Summary
				case oc.takeover != nil && haltState == "":
					ps.TakeoverID = oc.takeover.ID
					pendingTkoID = oc.takeover.ID
					haltState = store.RunStateWaitExternal
					haltSummary = "等待人工接管验证：" + oc.takeover.Instructions
				case oc.errCode == "SCOPE_REQUIRED" && haltState == "":
					haltState = store.RunStatePaused
					haltErrCode = "SCOPE_REQUIRED"
					haltCategory = "auth"
					haltSummary = oc.errMsg
					haltRemediation = "请在「我的 → 连接器与权限」重新授权后恢复任务"
				case oc.errCode == "BUDGET_EXHAUSTED" && haltState == "":
					haltState = store.RunStatePaused
					haltErrCode = "BUDGET_EXHAUSTED"
					haltCategory = "budget"
					haltSummary = oc.errMsg
				case oc.newState == "failed" && haltState == "":
					haltState = store.RunStateFailed
					haltErrCode = nonEmptyStrRT(oc.errCode, "STEP_FAILED")
					haltCategory = categorizeError(oc.errCode)
					haltSummary = oc.errMsg
					haltRemediation = "可检查失败原因后从安全检查点重试未完成步骤"
				}
			}
			if haltState != "" {
				r.State = haltState
				r.PendingApprovalID = pendingAprID
				r.PendingTakeoverID = pendingTkoID
				r.ResultSummary = haltSummary
				r.ErrorCode = haltErrCode
				if haltCategory != "" {
					r.FailureCategory = haltCategory
				}
				if haltRemediation != "" {
					r.RemediationHint = haltRemediation
				}
			}
			return nil
		})

		if pendingAprID != "" {
			e.store.AddNotification(store.NotificationItem{
				WorkspaceID: wsID, Category: "approval",
				Title: "待审批确认 · " + running.Title,
				Body:  haltSummary, RunID: runID, ApprovalID: pendingAprID, ThreadID: running.ThreadID,
			})
		}
		if pendingTkoID != "" {
			e.store.AddNotification(store.NotificationItem{
				WorkspaceID: wsID, Category: "takeover",
				Title: "需本人验证接管 · " + running.Title,
				Body:  haltSummary, RunID: runID, TakeoverID: pendingTkoID, ThreadID: running.ThreadID,
			})
		}
		if haltState != "" {
			if haltState.IsTerminal() && running.LedgerID != "" {
				_ = e.budget.Settle(running.LedgerID, running.ActualCost)
			}
			return
		}
	}

	// Step 5: Transition RUNNING -> VERIFYING and run Cross-Review + Deliverable Quality Gates (TEAM-06, RUN-06, AT-09)
	verifying, err := e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateVerifying
		return nil
	})
	if err != nil {
		return
	}

	finalState, summaryMD, reviews, unfinished := e.verifyRunDeliverablesAndEvidence(verifying)
	doneRun, err := e.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
		r.State = finalState
		r.CrossReviews = reviews
		r.UnfinishedItems = unfinished
		r.ResultMarkdown = summaryMD
		if finalState == store.RunStateSucceeded {
			r.ResultSummary = fmt.Sprintf("已完成全部 %d 步并通过回执与产物校验", len(r.Plan.Steps))
		} else if finalState == store.RunStatePartial {
			r.ResultSummary = fmt.Sprintf("部分完成（尚有 %d 项未完成，已保留已完成成果）", len(unfinished))
		} else {
			r.ResultSummary = "产物或验收条件未通过校验"
			r.FailureCategory = "validation"
		}
		return nil
	})
	if err == nil && doneRun != nil {
		if doneRun.LedgerID != "" {
			_ = e.budget.Settle(doneRun.LedgerID, doneRun.ActualCost)
		}
		// Update linked Goal milestone if associated (GOAL-02)
		if doneRun.GoalID != "" && finalState == store.RunStateSucceeded {
			artID := ""
			if len(doneRun.ArtifactIDs) > 0 {
				artID = doneRun.ArtifactIDs[0]
			}
			_, _ = e.store.UpdateGoalMilestone(wsID, doneRun.GoalID, "", "verified", doneRun.ID, artID, "system_receipt")
		}
		cat := "task_done"
		if finalState == store.RunStateFailed {
			cat = "task_failed"
		}
		e.store.AddNotification(store.NotificationItem{
			WorkspaceID: wsID, Category: cat,
			Title: fmt.Sprintf("任务%s · %s", stateLabelCN(finalState), doneRun.Title),
			Body:  doneRun.ResultSummary, RunID: doneRun.ID, ThreadID: doneRun.ThreadID,
		})
	}
}

func (e *Engine) runSingleStep(ctx context.Context, run *store.RunRecord, stepIdx int, step store.PlanStep) struct {
	idx            int
	newState       string
	summary        string
	output         string
	evidence       []store.EvidenceRef
	actionID       string
	approval       *ApprovalTicketView
	takeover       *TakeoverTicketView
	receipt        *store.ActionReceipt
	artID          string
	cost           float64
	errCode        string
	errMsg         string
	ambiguous      bool
	composedParams map[string]any
} {
	res := struct {
		idx            int
		newState       string
		summary        string
		output         string
		evidence       []store.EvidenceRef
		actionID       string
		approval       *ApprovalTicketView
		takeover       *TakeoverTicketView
		receipt        *store.ActionReceipt
		artID          string
		cost           float64
		errCode        string
		errMsg         string
		ambiguous      bool
		composedParams map[string]any
	}{idx: stepIdx, actionID: nonEmptyStrRT(step.ActionID, fmt.Sprintf("act_%s_%s", run.ID, step.StepID))}

	// Enforce specialist Agent role allowlist & enabled status (AGT-06, TEAM-03)
	if step.AssignedRole != "" && step.AssignedRole != "master_agent" {
		if role, err := e.store.GetAgentRole(run.WorkspaceID, step.AssignedRole); err == nil {
			if !role.Enabled {
				res.newState = "failed"
				res.errCode = "POLICY_DENIED"
				res.errMsg = fmt.Sprintf("执行角色 %s 已暂停，拒绝执行步骤", role.Name)
				return res
			}
			if len(role.ToolAllowlist) > 0 && !sliceContains(role.ToolAllowlist, step.ToolName) {
				res.newState = "failed"
				res.errCode = "POLICY_DENIED"
				res.errMsg = fmt.Sprintf("工具 %s 超出角色 %s 的允许范围 (TEAM-03)", step.ToolName, role.Name)
				return res
			}
		}
	}

	// Pre-check connector scope BEFORE policy/execution so revoked connectors stop immediately (AT-04)!
	if step.ConnectorID != "" {
		if err := e.tools.CheckConnectorScope(run.WorkspaceID, step.ConnectorID, requiredScopeForTool(step.ToolName)); err != nil {
			res.newState = "pending"
			res.errCode = "SCOPE_REQUIRED"
			res.errMsg = fmt.Sprintf("连接器 [%s] 未授权或已被撤销，已在动作前安全停住 (AT-04)", step.ConnectorID)
			return res
		}
	}

	tainted := false
	if step.Params != nil {
		if tv, ok := step.Params["__tainted"].(bool); ok && tv {
			tainted = true
		}
	}
	target := run.Title
	switch {
	case strings.HasPrefix(step.ToolName, "artifact."):
		target = "workspace/artifacts/" + strings.TrimPrefix(step.ToolName, "artifact.")
	case step.ToolName == "web.search":
		target = "public_web_search"
	case step.ToolName == "calendar.freebusy":
		target = "calendar://primary/freebusy"
	case step.ToolName == "data.analyze" || step.ToolName == "evidence.verify":
		target = "workspace/sandbox"
	}
	if step.Params != nil {
		if to, ok := step.Params["to"].(string); ok && to != "" {
			target = to
		} else if toArr, ok := step.Params["to"].([]string); ok && len(toArr) > 0 && toArr[0] != "" {
			target = strings.Join(toArr, ", ")
		} else if toAny, ok := step.Params["to"].([]any); ok && len(toAny) > 0 {
			var ts []string
			for _, item := range toAny {
				if s, okS := item.(string); okS && strings.TrimSpace(s) != "" {
					ts = append(ts, strings.TrimSpace(s))
				}
			}
			if len(ts) > 0 {
				target = strings.Join(ts, ", ")
			}
		} else if u, ok := step.Params["url"].(string); ok && u != "" {
			target = u
		}
	}

	// Evaluate Deterministic Policy Gate (PERM-01..05, SEC-01, AT-02, AT-06, AT-10)
	proposalIn := ActionProposalInput{
		ActionID:     res.actionID,
		WorkspaceID:  run.WorkspaceID,
		RunID:        run.ID,
		StepID:       step.StepID,
		AgentID:      step.AssignedRole,
		ConnectorID:  step.ConnectorID,
		ToolName:     step.ToolName,
		Target:       target,
		Summary:      step.Title,
		Params:       step.Params,
		EstCost:      step.EstCost,
		TaintedInput: tainted,
	}

	// If step already holds an approved ApprovalID, consume it atomically (one-time nonce/hash check!)
	if step.ApprovalID != "" {
		pHash := canonicalProposalHash(proposalIn)
		if _, cErr := e.policy.ConsumeApprovedTicket(ctx, step.ApprovalID, pHash); cErr != nil {
			res.newState = "failed"
			if errors.Is(cErr, ErrApprovalMismatch) {
				res.errCode = "APPROVAL_MISMATCH"
			} else {
				res.errCode = "APPROVAL_EXPIRED"
			}
			res.errMsg = cErr.Error()
			return res
		}
	} else {
		polDec, pErr := e.policy.EvaluateAction(ctx, proposalIn)
		if pErr != nil || polDec.Effect == "DENY" {
			res.newState = "failed"
			res.errCode = nonEmptyStrRT(polDec.ErrorCode, "POLICY_DENIED")
			res.errMsg = nonEmptyStrRT(polDec.Reason, "安全策略拒绝执行")
			return res
		}
		if polDec.Effect == "REQUIRE_APPROVAL" && polDec.Approval != nil {
			res.newState = "waiting_approval"
			res.summary = polDec.Reason
			res.approval = polDec.Approval
			return res
		}
	}

	// Outbound DLP check on external writes (SEC-01, SEC-04)
	if strings.HasSuffix(step.ToolName, ".send") {
		payloadStr, _ := json.Marshal(step.Params)
		if okDLP, dlpReason := e.policy.CheckOutboundDLP(target, string(payloadStr)); !okDLP {
			res.newState = "failed"
			res.errCode = "POLICY_DENIED"
			res.errMsg = dlpReason
			return res
		}
	}

	// Deliverable generation step (ART-04, AT-09)
	if strings.HasPrefix(step.ToolName, "artifact.") {
		fmtExt := strings.TrimPrefix(step.ToolName, "artifact.")
		lockPath := fmt.Sprintf("artifacts/%s/latest.%s", run.WorkspaceID, fmtExt)
		_, _ = e.AcquireWorkspaceLock(run.WorkspaceID, lockPath, run.ID)
		defer e.ReleaseWorkspaceLock(run.WorkspaceID, lockPath, run.ID)

		var bodyBuf strings.Builder
		var allEv []store.EvidenceRef
		for _, prev := range run.Plan.Steps {
			if prev.OutputText != "" {
				bodyBuf.WriteString("### " + prev.Title + "\n" + prev.OutputText + "\n\n")
			}
			allEv = append(allEv, prev.Evidence...)
		}
		forceCorrupt := false
		if step.Params != nil {
			if fc, ok := step.Params["force_corrupt"].(bool); ok && fc {
				forceCorrupt = true
			}
		}
		artMeta, aErr := e.artifacts.BuildAndVerifyDeliverable(ctx, ArtifactBuildRequest{
			WorkspaceID:  run.WorkspaceID,
			RunID:        run.ID,
			Format:       fmtExt,
			Title:        run.Title,
			BodyMD:       bodyBuf.String(),
			Evidence:     allEv,
			ForceCorrupt: forceCorrupt,
		})
		if aErr != nil {
			res.newState = "failed"
			res.errCode = "ARTIFACT_INVALID"
			res.errMsg = fmt.Sprintf("产物格式或完整性校验失败，已拦截无效下载链接: %v", aErr)
			return res
		}
		res.newState = "succeeded"
		res.artID = artMeta.ArtifactID
		res.summary = fmt.Sprintf("已生成并校验 %s（%d 字节 · SHA256:%s…）", artMeta.Filename, artMeta.SizeBytes, artMeta.SHA256[:12])
		res.output = "Artifact ID: " + artMeta.ArtifactID + " | Path: " + artMeta.RelPath
		res.cost = 0.4
		return res
	}

	// Execute Connector / Sandbox Tool
	toolOut, tErr := e.tools.ExecuteTool(ctx, ToolCallRequest{
		WorkspaceID: run.WorkspaceID,
		RunID:       run.ID,
		StepID:      step.StepID,
		ActionID:    res.actionID,
		AgentID:     step.AssignedRole,
		ConnectorID: step.ConnectorID,
		ToolName:    step.ToolName,
		Target:      target,
		Objective:   run.Contract.Objective,
		Params:      step.Params,
	})
	if tErr != nil {
		if errors.Is(tErr, ErrScopeRequired) {
			res.newState = "pending"
			res.errCode = "SCOPE_REQUIRED"
			res.errMsg = tErr.Error()
			return res
		}
		res.newState = "failed"
		res.errCode = "TOOL_ERROR"
		res.errMsg = tErr.Error()
		return res
	}
	if toolOut.NeedsTakeover != nil {
		res.newState = "waiting_external"
		res.takeover = toolOut.NeedsTakeover
		res.summary = toolOut.NeedsTakeover.Instructions
		return res
	}
	if toolOut.AmbiguousSend {
		res.newState = "unknown"
		res.ambiguous = true
		res.summary = toolOut.Summary
		res.cost = toolOut.ActualCost
		return res
	}

	// Wrap untrusted external web/email text through PromptGuard (SEC-01, AT-06)
	outText := toolOut.OutputText
	if step.ToolName == "web.search" || step.ToolName == "web.extract" || step.ToolName == "web.browse" || step.ToolName == "email.list" {
		wrapped, injected := e.policy.WrapUntrustedContent(run.ID, step.ToolName, outText)
		if injected {
			outText = "[安全提示：已隔离外部内容中的疑似越权指令]\n" + wrapped
		}
	}

	res.newState = "succeeded"
	res.summary = toolOut.Summary
	res.output = outText
	res.evidence = toolOut.Evidence
	res.cost = toolOut.ActualCost
	res.composedParams = toolOut.ComposedParams
	if toolOut.ProviderRefID != "" {
		res.receipt = &store.ActionReceipt{
			ActionID:      res.actionID,
			StepID:        step.StepID,
			ConnectorID:   step.ConnectorID,
			Tool:          step.ToolName,
			Target:        target,
			ProviderRefID: toolOut.ProviderRefID,
			Status:        "verified",
			Summary:       toolOut.Summary,
			VerifiedAt:    time.Now(),
		}
	}
	return res
}

func findReadyStepIndices(steps []store.PlanStep) []int {
	doneSet := make(map[string]bool, len(steps))
	for _, s := range steps {
		if s.State == "succeeded" {
			doneSet[s.StepID] = true
		}
	}
	var ready []int
	for i, s := range steps {
		if s.State != "pending" {
			continue
		}
		allMet := true
		for _, dep := range s.DependsOn {
			if !doneSet[dep] {
				allMet = false
				break
			}
		}
		if allMet {
			ready = append(ready, i)
		}
	}
	return ready
}

// verifyRunDeliverablesAndEvidence implements TEAM-06 Cross-Review & RUN-06 / AT-09 Deliverable Gates.
func (e *Engine) verifyRunDeliverablesAndEvidence(run *store.RunRecord) (store.RunState, string, []store.CrossReviewNote, []string) {
	var reviews []store.CrossReviewNote
	var unfinished []string
	var md strings.Builder

	md.WriteString("## 任务交付摘要 · " + run.Title + "\n\n")
	for _, st := range run.Plan.Steps {
		if st.State != "succeeded" {
			unfinished = append(unfinished, st.Title)
			continue
		}
		md.WriteString(fmt.Sprintf("- **%s** (`%s`)：%s\n", st.Title, st.AssignedRole, st.Summary))
		// TEAM-06: Flag research/data claims that carry zero verifiable evidence refs!
		if (st.AssignedRole == "researcher" || st.ToolName == "web.search") && len(st.Evidence) == 0 {
			reviews = append(reviews, store.CrossReviewNote{
				ReviewerRole: "safety_reviewer",
				StepID:       st.StepID,
				Severity:     "unverified_claim",
				Summary:      fmt.Sprintf("步骤「%s」缺少可核验来源链接，相关内容仅作为待证实参考，不计入已证实事实 (TEAM-06)", st.Title),
			})
		}
	}

	// Verify promised deliverables actually exist & passed validation (RUN-06, AT-09)
	for _, deliv := range run.Contract.Deliverables {
		if !deliv.MustVerify {
			continue
		}
		matched := false
		for _, artID := range run.ArtifactIDs {
			if meta, err := e.artifacts.GetArtifact(run.WorkspaceID, artID); err == nil && meta != nil && meta.Verified {
				if strings.EqualFold(meta.Format, deliv.Format) {
					matched = true
					break
				}
			}
		}
		if !matched {
			unfinished = append(unfinished, fmt.Sprintf("交付物《%s》(.%s) 未生成或未通过校验", deliv.Title, deliv.Format))
		}
	}

	if len(run.Receipts) > 0 {
		md.WriteString("\n### 外部执行回执核验\n")
		for _, rc := range run.Receipts {
			md.WriteString(fmt.Sprintf("- `%s` -> 回执号 **`%s`**（状态：%s）\n", rc.Tool, rc.ProviderRefID, rc.Status))
		}
	}
	if len(run.UsedMemories) > 0 {
		var memNames []string
		for _, um := range run.UsedMemories {
			memNames = append(memNames, fmt.Sprintf("%s(%s)", um.Title, um.Scope))
		}
		md.WriteString("\n> 本次任务引用的个人记忆：" + strings.Join(memNames, "、") + "\n")
	}

	if len(unfinished) > 0 {
		if len(unfinished) == len(run.Plan.Steps) || (len(run.Contract.Deliverables) > 0 && len(run.ArtifactIDs) == 0 && len(run.Receipts) == 0) {
			return store.RunStateFailed, md.String(), reviews, unfinished
		}
		return store.RunStatePartial, md.String(), reviews, unfinished
	}
	return store.RunStateSucceeded, md.String(), reviews, nil
}

// ---------------------------------------------------------------------------
// Control Plane, Approvals, Takeovers, Unknown Reconciliation & Emergency Stop
// ---------------------------------------------------------------------------

// ControlRun handles pause / resume / cancel / retry / reconcile with CAS version checking (Sec 26, Sec 29).
func (e *Engine) ControlRun(ctx context.Context, workspaceID, runID, action string, expectedVersion int64) (*store.RunRecord, error) {
	cur, err := e.store.GetRun(workspaceID, runID)
	if err != nil {
		return nil, err
	}
	if expectedVersion > 0 && cur.Version != expectedVersion {
		return nil, store.ErrVersionConflict
	}
	if cur.State.IsTerminal() && action != "retry" {
		// Terminal states are idempotent for cancel/pause
		return cur, nil
	}

	switch strings.ToLower(action) {
	case "pause":
		e.cancelInFlightContext(runID)
		return e.store.MutateRunCAS(workspaceID, runID, expectedVersion, func(r *store.RunRecord) error {
			r.State = store.RunStatePaused
			r.ResultSummary = "已由用户暂停，后续步骤已停止派发"
			return nil
		})

	case "resume":
		if e.policy.IsEmergencyStopped() {
			return nil, ErrEmergencyStopped
		}
		// If paused due to budget, re-attempt reservation if needed
		if cur.LedgerID == "" {
			ldg, bErr := e.budget.Reserve(cur.WorkspaceID, cur.ID, cur.ParentRunID, cur.Contract.MaxCostBudget)
			if bErr != nil {
				return nil, bErr
			}
			_, _ = e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
				r.LedgerID = ldg
				r.ReservedBudget = cur.Contract.MaxCostBudget
				return nil
			})
		}
		resumed, err := e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
			r.State = store.RunStateQueued
			r.ErrorCode = ""
			r.FailureCategory = ""
			r.ResultSummary = "已恢复排队执行"
			return nil
		})
		if err == nil && resumed != nil {
			e.enqueueJob(resumed.WorkspaceID, resumed.ID)
		}
		return resumed, err

	case "cancel":
		e.cancelInFlightContext(runID)
		if cur.PendingApprovalID != "" {
			if ap, gErr := e.policy.GetApproval(workspaceID, cur.PendingApprovalID); gErr == nil && ap != nil && strings.EqualFold(ap.Status, "pending") {
				_, _ = e.policy.DecideApproval(ctx, workspaceID, ap.ID, "reject", ap.ProposalHash, ap.Nonce, ap.Revision)
			}
		}
		cancelled, err := e.store.MutateRunCAS(workspaceID, runID, expectedVersion, func(r *store.RunRecord) error {
			r.State = store.RunStateCancelled
			r.PendingApprovalID = ""
			r.PendingTakeoverID = ""
			r.ResultSummary = "已由用户取消，所有未执行步骤及子任务已终止"
			return nil
		})
		if err == nil && cancelled != nil {
			if cancelled.LedgerID != "" {
				_ = e.budget.Settle(cancelled.LedgerID, cancelled.ActualCost)
			}
			// TEAM-01: Cascade cancel to all child SubRuns!
			for _, subID := range cancelled.SubRunIDs {
				_, _ = e.ControlRun(ctx, workspaceID, subID, "cancel", 0)
			}
		}
		return cancelled, err

	case "retry":
		if cur.State == store.RunStateUnknown {
			return nil, fmt.Errorf("EXTERNAL_UNKNOWN: run is in UNKNOWN state; call reconcile instead of blind retry (AT-03)")
		}
		// Create a fresh checkpointed or reset retry run if terminal, or reset failed idempotent steps
		if cur.State.IsTerminal() {
			var cleanSteps []store.PlanStep
			for _, st := range cur.Plan.Steps {
				if st.State == "succeeded" && st.Idempotent {
					cleanSteps = append(cleanSteps, st)
				} else {
					st.State = "pending"
					st.ErrorCode = ""
					st.ErrorMessage = ""
					st.ApprovalID = ""
					cleanSteps = append(cleanSteps, st)
				}
			}
			newPlan := cur.Plan
			newPlan.Revision++
			newPlan.Steps = cleanSteps
			return e.CreateRun(ctx, CreateRunInput{
				WorkspaceID:     cur.WorkspaceID,
				ThreadID:        cur.ThreadID,
				TriggerSource:   cur.TriggerSource,
				GoalID:          cur.GoalID,
				AssignedAgentID: cur.AssignedAgentID,
				Title:           cur.Title + " (重试)",
				Contract:        cur.Contract,
				Plan:            &newPlan,
			})
		}
		return cur, nil

	case "reconcile":
		return e.ReconcileUnknownRun(ctx, workspaceID, runID)

	default:
		return nil, store.ErrInvalidInput
	}
}

func (e *Engine) cancelInFlightContext(runID string) {
	e.mu.Lock()
	cancel := e.runningCancel[runID]
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// SupplyRunInput resolves WAIT_INPUT clarification and advances the Run into QUEUED (AGT-02, TC-09).
func (e *Engine) SupplyRunInput(ctx context.Context, workspaceID, runID, supplement string, syncWait bool) (*store.RunRecord, error) {
	cur, err := e.store.GetRun(workspaceID, runID)
	if err != nil {
		return nil, err
	}
	if cur.State != store.RunStateWaitInput {
		return nil, fmt.Errorf("%w: run is in %s, not WAIT_INPUT", store.ErrVersionConflict, cur.State)
	}
	// Transition WAIT_INPUT -> PLANNING -> QUEUED
	_, err = e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStatePlanning
		r.Contract.Objective = strings.TrimSpace(r.Contract.Objective + "；补充约束：" + supplement)
		r.Contract.RequiresClarification = false
		r.Contract.ClarificationQuestions = nil
		r.Plan.Revision++
		return nil
	})
	if err != nil {
		return nil, err
	}
	ldg, bErr := e.budget.Reserve(cur.WorkspaceID, cur.ID, cur.ParentRunID, cur.Contract.MaxCostBudget)
	if bErr != nil {
		return nil, bErr
	}
	queued, err := e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateQueued
		r.LedgerID = ldg
		r.ReservedBudget = r.Contract.MaxCostBudget
		r.ResultSummary = "已收到补充约束，进入执行队列"
		return nil
	})
	if err != nil {
		return nil, err
	}
	if syncWait {
		e.executeRun(ctx, cur.WorkspaceID, queued.ID)
		return e.store.GetRun(workspaceID, queued.ID)
	}
	e.enqueueJob(cur.WorkspaceID, queued.ID)
	return queued, nil
}

// UpdateRunContract updates GoalSpec (budget, constraints, deadline) and invalidates stale L3 approvals if target changed (AGT-02, CHAT-05).
func (e *Engine) UpdateRunContract(ctx context.Context, workspaceID, runID string, patch store.GoalSpec, expectedVersion int64) (*store.RunRecord, error) {
	updated, err := e.store.MutateRunCAS(workspaceID, runID, expectedVersion, func(r *store.RunRecord) error {
		if patch.Objective != "" {
			r.Contract.Objective = patch.Objective
		}
		if patch.MaxCostBudget > 0 {
			r.Contract.MaxCostBudget = patch.MaxCostBudget
			e.budget.ConfigureParentLimit(r.ID, patch.MaxCostBudget)
		}
		if len(patch.Constraints) > 0 {
			r.Contract.Constraints = append([]string(nil), patch.Constraints...)
		}
		if patch.Deadline != nil {
			r.Contract.Deadline = patch.Deadline
		}
		r.Plan.Revision++
		return nil
	})
	return updated, err
}

// DecideApprovalAndResume validates proposal_hash + revision + single-use nonce (AT-02) and resumes the waiting Run.
func (e *Engine) DecideApprovalAndResume(ctx context.Context, workspaceID, approvalID, decision, proposalHash, nonce string, revision int, syncWait bool) (*ApprovalTicketView, *store.RunRecord, error) {
	ticket, err := e.policy.DecideApproval(ctx, workspaceID, approvalID, decision, proposalHash, nonce, revision)
	if err != nil {
		return nil, nil, err
	}
	e.store.UpdateNotificationActionStateByApproval(approvalID, "handled")

	if ticket.RunID == "" {
		return ticket, nil, nil
	}
	run, rErr := e.store.GetRun(ticket.WorkspaceID, ticket.RunID)
	if rErr != nil {
		return ticket, nil, nil
	}
	if run.State != store.RunStateWaitApproval {
		return ticket, run, nil
	}

	if ticket.Status == "approved" {
		queued, err := e.store.MutateRunCAS(ticket.WorkspaceID, run.ID, 0, func(r *store.RunRecord) error {
			r.State = store.RunStateQueued
			r.PendingApprovalID = ""
			for i := range r.Plan.Steps {
				if r.Plan.Steps[i].StepID == ticket.StepID || r.Plan.Steps[i].ApprovalID == ticket.ID {
					r.Plan.Steps[i].State = "pending"
					r.Plan.Steps[i].ApprovalID = ticket.ID
				}
			}
			r.ResultSummary = "审批已通过，继续执行后续步骤"
			return nil
		})
		if err == nil && queued != nil {
			if syncWait {
				e.executeRun(ctx, queued.WorkspaceID, queued.ID)
				latest, _ := e.store.GetRun(queued.WorkspaceID, queued.ID)
				return ticket, latest, nil
			}
			e.enqueueJob(queued.WorkspaceID, queued.ID)
		}
		return ticket, queued, err
	}

	// Rejected -> Cancel run cleanly without executing the sensitive write!
	cancelled, err := e.store.MutateRunCAS(ticket.WorkspaceID, run.ID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateCancelled
		r.PendingApprovalID = ""
		r.ResultSummary = "用户拒绝了敏感动作审批，任务已终止（零外部写入）"
		return nil
	})
	if cancelled != nil && cancelled.LedgerID != "" {
		_ = e.budget.Settle(cancelled.LedgerID, cancelled.ActualCost)
	}
	return ticket, cancelled, err
}

// CompleteTakeoverAndResume resumes a WAIT_EXTERNAL Run after the user finishes CAPTCHA/MFA/login verification (VM-03).
func (e *Engine) CompleteTakeoverAndResume(ctx context.Context, workspaceID, takeoverID, userNote string, syncWait bool) (*TakeoverTicketView, *store.RunRecord, error) {
	tk, err := e.tools.CompleteTakeover(workspaceID, takeoverID, userNote)
	if err != nil {
		return nil, nil, err
	}
	run, err := e.store.GetRun(tk.WorkspaceID, tk.RunID)
	if err != nil || run.State != store.RunStateWaitExternal {
		return tk, run, err
	}
	queued, err := e.store.MutateRunCAS(tk.WorkspaceID, run.ID, 0, func(r *store.RunRecord) error {
		r.State = store.RunStateQueued
		r.PendingTakeoverID = ""
		for i := range r.Plan.Steps {
			if r.Plan.Steps[i].StepID == tk.StepID {
				r.Plan.Steps[i].State = "pending"
			}
		}
		r.ResultSummary = "用户已完成人工接管验证，恢复读取最新页面状态"
		return nil
	})
	if err == nil && queued != nil {
		if syncWait {
			e.executeRun(ctx, queued.WorkspaceID, queued.ID)
			latest, _ := e.store.GetRun(queued.WorkspaceID, queued.ID)
			return tk, latest, nil
		}
		e.enqueueJob(queued.WorkspaceID, queued.ID)
	}
	return tk, queued, err
}

// ReconcileUnknownRun queries provider receipts for UNKNOWN state runs without ever re-executing external writes (AT-03).
func (e *Engine) ReconcileUnknownRun(ctx context.Context, workspaceID, runID string) (*store.RunRecord, error) {
	run, err := e.store.GetRun(workspaceID, runID)
	if err != nil {
		return nil, err
	}
	if run.State != store.RunStateUnknown {
		return run, nil
	}

	allReconciled := true
	var foundReceipts []store.ActionReceipt
	for _, st := range run.Plan.Steps {
		if st.State == "unknown" || (!st.Idempotent && st.ReceiptID == "" && st.ActionID != "") {
			refID, ok, _ := e.tools.ReconcileActionReceipt(ctx, run.WorkspaceID, st.ConnectorID, st.ActionID)
			if ok && refID != "" {
				foundReceipts = append(foundReceipts, store.ActionReceipt{
					ActionID:      st.ActionID,
					StepID:        st.StepID,
					ConnectorID:   st.ConnectorID,
					Tool:          st.ToolName,
					Target:        run.Contract.Objective,
					ProviderRefID: refID,
					Status:        "verified",
					Summary:       "经回执对账确认外部动作已成功提交（未重复发送）",
					VerifiedAt:    time.Now(),
				})
			} else {
				allReconciled = false
			}
		}
	}

	return e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
		for _, rc := range foundReceipts {
			r.Receipts = append(r.Receipts, rc)
			for i := range r.Plan.Steps {
				if r.Plan.Steps[i].StepID == rc.StepID {
					r.Plan.Steps[i].State = "succeeded"
					r.Plan.Steps[i].ReceiptID = rc.ProviderRefID
					r.Plan.Steps[i].Summary = rc.Summary
				}
			}
		}
		if allReconciled && len(foundReceipts) > 0 {
			r.State = store.RunStateSucceeded
			r.ErrorCode = ""
			r.ResultSummary = fmt.Sprintf("对账核验完成：确认唯一外部回执 %s（零重复写入）", foundReceipts[0].ProviderRefID)
		} else {
			r.State = store.RunStateFailed
			r.FailureCategory = "network"
			r.ResultSummary = "经查询服务商未发现已提交回执，已标记失败供您安全审阅"
		}
		return nil
	})
}

// TriggerEmergencyStop atomically halts all runs, schedules, child tasks, and new external writes (PERM-05, AT-10).
func (e *Engine) TriggerEmergencyStop(reason, actor string) (int, error) {
	e.policy.SetEmergencyStop(true, nonEmptyStrRT(reason, "用户触发全局紧急停止"), nonEmptyStrRT(actor, "user"))

	// Cancel all in-flight contexts immediately
	e.mu.Lock()
	for _, cancel := range e.runningCancel {
		cancel()
	}
	e.mu.Unlock()

	affected := 0
	allRuns := e.store.AllRunsRawSnapshot()
	for _, r := range allRuns {
		if r.State.IsTerminal() {
			continue
		}
		// Check if an unverified L3 external write was mid-flight -> move to UNKNOWN/VERIFYING ("核验中"), NEVER lie that it was undone! (AT-10)
		hasInFlightExternal := false
		for _, st := range r.Plan.Steps {
			if st.RiskLevel == "L3" && (st.State == "running" || st.State == "unknown") && st.ReceiptID == "" {
				hasInFlightExternal = true
				break
			}
		}
		_, err := e.store.MutateRunCAS(r.WorkspaceID, r.ID, 0, func(rec *store.RunRecord) error {
			if hasInFlightExternal && rec.State == store.RunStateRunning {
				rec.State = store.RunStateUnknown
				rec.ResultSummary = "紧急停止已生效（零新写入）；1 项在途外部动作正在核验真实回执，绝不伪造撤回状态"
			} else if rec.State != store.RunStateUnknown {
				rec.State = store.RunStateCancelled
				rec.ResultSummary = "全局紧急停止：已终止任务与后续工具写入"
			}
			return nil
		})
		if err == nil {
			affected++
		}
	}

	// Pause all enabled automations across workspaces
	for _, a := range e.store.AllAutomationsSnapshot() {
		if a.Enabled {
			a.Enabled = false
			a.PausedReason = "全局紧急停止"
			_, _ = e.store.UpsertAutomation(a, false)
		}
	}
	e.store.RecordEvent("", "emergency.stopped", "", "", "", "全局紧急停止已触发", 1, map[string]any{
		"reason": reason, "actor": actor, "affected_runs": affected,
	})
	return affected, nil
}

func (e *Engine) ResumeAfterEmergencyStop(actor string) {
	e.policy.SetEmergencyStop(false, "", nonEmptyStrRT(actor, "user"))
	e.store.RecordEvent("", "emergency.resumed", "", "", "", "已解除全局紧急停止", 1, nil)
}

// OnConnectorRevoked halts queued/running runs & automations using a revoked connector before tool invocation (CON-04, AT-04).
func (e *Engine) OnConnectorRevoked(workspaceID, connectorID string) {
	_ = e.store.PauseAutomationsUsingConnector(workspaceID, connectorID, "连接器授权已撤销")
	for _, r := range e.store.AllRunsRawSnapshot() {
		if r.State.IsTerminal() || (workspaceID != "" && r.WorkspaceID != workspaceID) {
			continue
		}
		usesConn := false
		for _, st := range r.Plan.Steps {
			if strings.EqualFold(st.ConnectorID, connectorID) && st.State == "pending" {
				usesConn = true
				break
			}
		}
		if usesConn && (r.State == store.RunStateQueued || r.State == store.RunStateRunning || r.State == store.RunStateWaitApproval) {
			e.cancelInFlightContext(r.ID)
			_, _ = e.store.MutateRunCAS(r.WorkspaceID, r.ID, 0, func(rec *store.RunRecord) error {
				rec.State = store.RunStatePaused
				rec.ErrorCode = "SCOPE_REQUIRED"
				rec.FailureCategory = "auth"
				rec.ResultSummary = fmt.Sprintf("连接器 [%s] 权限已撤回，排队动作已在执行前安全停住 (AT-04)", connectorID)
				rec.RemediationHint = "重新连接授权后可从当前安全检查点恢复执行"
				return nil
			})
		}
	}
	e.store.RecordEvent(workspaceID, "connector.revoked", "", "", "", "连接器已断开："+connectorID, 1, map[string]any{
		"connector_id": connectorID,
	})
}

// RecoverInterruptedRuns restores persistent Runs safely on daemon boot (RUN-03, AT-01, AT-03).
func (e *Engine) RecoverInterruptedRuns(ctx context.Context) int {
	if e.policy.IsEmergencyStopped() {
		return 0
	}
	recovered := 0
	for _, r := range e.store.AllRunsRawSnapshot() {
		switch r.State {
		case store.RunStateQueued:
			e.enqueueJob(r.WorkspaceID, r.ID)
			recovered++
		case store.RunStateRunning, store.RunStateVerifying:
			// Check if interrupted mid-external non-idempotent write
			ambiguous := false
			for _, st := range r.Plan.Steps {
				if !st.Idempotent && st.State == "running" && st.ReceiptID == "" {
					ambiguous = true
					break
				}
			}
			if ambiguous {
				_, _ = e.store.MutateRunCAS(r.WorkspaceID, r.ID, 0, func(rec *store.RunRecord) error {
					rec.State = store.RunStateUnknown
					rec.ErrorCode = "EXTERNAL_UNKNOWN"
					rec.ResultSummary = "服务重启时检测到在途外部写入，已转入 UNKNOWN 安全核验态（禁止自动重发）"
					return nil
				})
			} else {
				// Safe idempotent recovery: transition RUNNING -> PAUSED -> QUEUED from checkpoint
				_, _ = e.store.MutateRunCAS(r.WorkspaceID, r.ID, 0, func(rec *store.RunRecord) error {
					rec.State = store.RunStatePaused
					return nil
				})
				queued, err := e.store.MutateRunCAS(r.WorkspaceID, r.ID, 0, func(rec *store.RunRecord) error {
					rec.State = store.RunStateQueued
					rec.ResultSummary = "服务重启后已从持久化检查点自动恢复执行"
					return nil
				})
				if err == nil && queued != nil {
					e.enqueueJob(queued.WorkspaceID, queued.ID)
					recovered++
				}
			}
		}
	}
	return recovered
}

func (e *Engine) RateRun(workspaceID, runID string, rating int, feedback string) (*store.RunRecord, error) {
	if rating < 1 || rating > 5 {
		return nil, store.ErrInvalidInput
	}
	return e.store.MutateRunCAS(workspaceID, runID, 0, func(r *store.RunRecord) error {
		r.UserRating = rating
		r.UserFeedback = strings.TrimSpace(feedback)
		return nil
	})
}

func sliceContains(list []string, target string) bool {
	for _, it := range list {
		if strings.EqualFold(it, target) || it == "*" {
			return true
		}
	}
	return false
}

func categorizeError(code string) string {
	switch code {
	case "SCOPE_REQUIRED", "AUTH_REQUIRED":
		return "auth"
	case "BUDGET_EXHAUSTED":
		return "budget"
	case "POLICY_DENIED", "APPROVAL_MISMATCH", "APPROVAL_EXPIRED":
		return "policy_denied"
	case "ARTIFACT_INVALID":
		return "validation"
	default:
		return "network"
	}
}

func stateLabelCN(s store.RunState) string {
	switch s {
	case store.RunStateSucceeded:
		return "已完成"
	case store.RunStatePartial:
		return "部分完成"
	case store.RunStateFailed:
		return "执行失败"
	default:
		return string(s)
	}
}

func defaultToolForSpecialist(roleID, expectedFmt string) (toolName, connID, risk string) {
	switch roleID {
	case "data_analyst":
		if expectedFmt == "xlsx" || expectedFmt == "csv" {
			return "artifact." + expectedFmt, "workspace_files", "L2"
		}
		return "data.analyze", "workspace_files", "L0"
	case "doc_writer":
		f := nonEmptyStrRT(expectedFmt, "md")
		if f == "text" {
			f = "md"
		}
		return "artifact." + f, "workspace_files", "L2"
	case "inbox_steward":
		return "email.list", "email", "L1"
	case "calendar_coord":
		return "calendar.freebusy", "calendar", "L1"
	case "web_executor":
		return "web.search", "web_search", "L0"
	case "safety_reviewer":
		return "evidence.verify", "", "L0"
	default:
		return "web.search", "web_search", "L0"
	}
}
