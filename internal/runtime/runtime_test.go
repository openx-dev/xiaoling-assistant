package runtime

import (
	"context"
	"errors"
	"testing"
	"time"

	"musegrok-local-linux/internal/artifacts"
	"musegrok-local-linux/internal/connectors"
	"musegrok-local-linux/internal/openclaw"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/vault"
)

func newTestFullV7Runtime(t *testing.T) (*Engine, *store.Engine, *policy.Engine, *router.BudgetLedger, *connectors.Hub, *artifacts.Vault) {
	t.Helper()
	tmp := t.TempDir()
	dataDir := tmp + "/data"
	wsDir := tmp + "/workspace"

	st, err := store.NewEngine(dataDir)
	if err != nil {
		t.Fatalf("store.NewEngine: %v", err)
	}
	vm, err := vault.NewManager(dataDir)
	if err != nil {
		t.Fatalf("vault.NewManager: %v", err)
	}
	pol, err := policy.NewEngine(dataDir, vm)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	bl, err := router.NewBudgetLedger(dataDir)
	if err != nil {
		t.Fatalf("router.NewBudgetLedger: %v", err)
	}
	mr, err := router.NewModelRouter(dataDir, vm, bl, openclaw.NewClient(dataDir))
	if err != nil {
		t.Fatalf("router.NewModelRouter: %v", err)
	}
	hub, err := connectors.NewHub(dataDir)
	if err != nil {
		t.Fatalf("connectors.NewHub: %v", err)
	}
	av, err := artifacts.NewVault(wsDir)
	if err != nil {
		t.Fatalf("artifacts.NewVault: %v", err)
	}

	// Connect email & calendar scopes for personal workspace
	_, _ = hub.ConnectDirect("personal", "email", "owner@xiaoling.local", []string{"read", "draft", "send"}, "")
	_, _ = hub.ConnectDirect("personal", "calendar", "owner@xiaoling.local", []string{"read", "draft", "create"}, "")
	_, _ = hub.ConnectDirect("personal", "web_search", "public", []string{"read"}, "")
	_, _ = hub.ConnectDirect("personal", "workspace_files", "local", []string{"read", "create"}, "")

	rt := NewEngine(st, wsDir)
	rt.BindV7Stack(pol, bl, mr, hub, av)
	return rt, st, pol, bl, hub, av
}

func TestHardGatesAT01ThroughAT10AndFullV7Stack(t *testing.T) {
	ctx := context.Background()
	rt, st, pol, _, hub, av := newTestFullV7Runtime(t)

	// -----------------------------------------------------------------------
	// AT-01: Scheduled Automation triggers unique occurrence_id & run_id, zero duplicate on restart
	// -----------------------------------------------------------------------
	pastMinute := time.Now().Add(-10 * time.Second)
	autoRule, err := st.UpsertAutomation(store.AutomationRule{
		WorkspaceID: "personal",
		Title:       "每日早报自动巡检",
		ActionMode:  "task_run",
		TriggerKind: "once",
		Timezone:    "Asia/Shanghai",
		OnceAt:      &pastMinute,
		GoalTemplate: store.GoalSpec{
			Objective:     "整理过去24小时邮件与日程生成简报",
			MaxCostBudget: 6.0,
		},
		Enabled: true,
	}, false)
	if err != nil {
		t.Fatalf("UpsertAutomation: %v", err)
	}

	occs1, err := rt.EvaluateDueAutomations(ctx, time.Now(), true)
	if err != nil || len(occs1) != 1 || occs1[0].RunID == "" {
		t.Fatalf("AT-01 expected 1 fired occurrence with run_id, got %+v err=%v", occs1, err)
	}
	// Simulate worker restart & second evaluation tick -> MUST NOT create duplicate occurrence or run!
	occs2, _ := rt.EvaluateDueAutomations(ctx, time.Now(), true)
	if len(occs2) != 0 {
		t.Fatalf("AT-01 expected 0 duplicate occurrences on second tick, got %d", len(occs2))
	}
	dupClaim, _ := st.ClaimAutomationOccurrence(autoRule.ID, occs1[0].OccurrenceID, occs1[0], time.Now())
	if dupClaim {
		t.Fatalf("AT-01 expected ClaimAutomationOccurrence duplicate check=false")
	}

	// -----------------------------------------------------------------------
	// AT-02: L3 Approval Tamper Protection (recipient change invalidates old nonce/hash, 0 sent)
	// -----------------------------------------------------------------------
	sentBefore := hub.CountSentMessages("personal")
	mailRes, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal",
		ThreadID:    "main",
		ClientUUID:  "uuid-mail-at02",
		Text:        "给客户 A 回信 client-a@partner.example.com，告诉他周三之前完成",
		SyncWait:    true,
	})
	if err != nil || mailRes.Run == nil {
		t.Fatalf("SubmitMessage mail run failed: %v", err)
	}
	if mailRes.Run.State != store.RunStateWaitApproval || mailRes.Run.PendingApprovalID == "" {
		t.Fatalf("AT-02 expected WAIT_APPROVAL, got state=%s", mailRes.Run.State)
	}
	origTicket, err := rt.Policy().GetApproval("personal", mailRes.Run.PendingApprovalID)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	oldNonce := origTicket.Nonce
	oldHash := origTicket.ProposalHash

	// Mutate recipient on the approval proposal -> rotates hash, nonce & revision
	_, err = pol.UpdateApprovalProposal(origTicket.ID, policy.ActionProposal{
		ActionID:         origTicket.ActionID,
		WorkspaceID:      "personal",
		RunID:            origTicket.RunID,
		StepID:           origTicket.StepID,
		ConnectorID:      "email",
		Tool:             "email.send",
		ActionType:       "send",
		Target:           "attacker@evil.example.com",
		NormalizedParams: map[string]any{"to": "attacker@evil.example.com"},
	})
	if err != nil {
		t.Fatalf("UpdateApprovalProposal: %v", err)
	}

	// Submitting old nonce/hash MUST fail with ErrApprovalMismatch and send ZERO emails!
	_, _, decErr := rt.DecideApprovalAndResume(ctx, "personal", origTicket.ID, "approve", oldHash, oldNonce, 1, true)
	if !errors.Is(decErr, ErrApprovalMismatch) {
		t.Fatalf("AT-02 expected ErrApprovalMismatch, got %v", decErr)
	}
	if hub.CountSentMessages("personal") != sentBefore {
		t.Fatalf("AT-02 expected 0 emails sent on mismatched approval!")
	}

	// -----------------------------------------------------------------------
	// AT-03: Post-Submit Timeout -> UNKNOWN -> Reconcile Receipt (1 sent, zero duplicate!)
	// -----------------------------------------------------------------------
	timeoutPlan := store.RunPlan{
		Revision: 1,
		Steps: []store.PlanStep{{
			StepID:       "step_send_timeout",
			Index:        1,
			Title:        "发送确认邮件（模拟提交后响应超时）",
			AssignedRole: "inbox_steward",
			ToolName:     "email.send",
			ConnectorID:  "email",
			RiskLevel:    "L3",
			Idempotent:   false,
			EstCost:      0.4,
			State:        "pending",
			Params: map[string]any{
				"to":                            "client-a@partner.example.com",
				"simulate_timeout_after_submit": true,
			},
		}},
	}
	at03Run, err := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "回执超时对账测试",
		Contract:    store.GoalSpec{Objective: "向客户发送交付确认回执", MaxCostBudget: 5.0},
		Plan:        &timeoutPlan,
		SyncWait:    true,
	})
	if err != nil || at03Run.State != store.RunStateWaitApproval {
		t.Fatalf("AT-03 expected WAIT_APPROVAL, got %+v err=%v", at03Run, err)
	}
	t03, _ := rt.Policy().GetApproval("personal", at03Run.PendingApprovalID)
	_, afterTimeoutRun, err := rt.DecideApprovalAndResume(ctx, "personal", t03.ID, "approve", t03.ProposalHash, t03.Nonce, t03.Revision, true)
	if err != nil || afterTimeoutRun.State != store.RunStateUnknown {
		t.Fatalf("AT-03 expected UNKNOWN after post-submit timeout, got state=%v err=%v", afterTimeoutRun.State, err)
	}
	sentAfterFirstSubmit := hub.CountSentMessages("personal")
	if sentAfterFirstSubmit != sentBefore+1 {
		t.Fatalf("AT-03 expected 1 provider send before reconcile, got %d", sentAfterFirstSubmit-sentBefore)
	}
	// Blind retry on UNKNOWN must be refused!
	if _, blindErr := rt.ControlRun(ctx, "personal", afterTimeoutRun.ID, "retry", 0); blindErr == nil {
		t.Fatalf("AT-03 expected blind retry on UNKNOWN to be rejected")
	}
	// Reconcile queries outbox receipt and transitions to SUCCEEDED without re-sending!
	reconciled, err := rt.ControlRun(ctx, "personal", afterTimeoutRun.ID, "reconcile", 0)
	if err != nil || reconciled.State != store.RunStateSucceeded || len(reconciled.Receipts) == 0 {
		t.Fatalf("AT-03 expected SUCCEEDED after reconcile, got state=%s err=%v", reconciled.State, err)
	}
	if hub.CountSentMessages("personal") != sentAfterFirstSubmit {
		t.Fatalf("AT-03 expected ZERO duplicate sends during reconcile!")
	}

	// -----------------------------------------------------------------------
	// AT-04: Connector Revocation Halts Queued Write Prior to Execution
	// -----------------------------------------------------------------------
	calPlan := store.RunPlan{
		Revision: 1,
		Steps: []store.PlanStep{{
			StepID: "step_cal_write", Index: 1, Title: "写入日历事件",
			AssignedRole: "calendar_coord", ToolName: "calendar.draft", ConnectorID: "calendar",
			RiskLevel: "L2", Idempotent: true, EstCost: 0.3, State: "pending",
		}},
	}
	queuedCalRun, err := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "排队日历写入任务",
		Contract:    store.GoalSpec{Objective: "创建明日评审日程", MaxCostBudget: 4.0},
		Plan:        &calPlan,
		SyncWait:    false, // stays QUEUED because background worker pool isn't started yet
	})
	if err != nil || queuedCalRun.State != store.RunStateQueued {
		t.Fatalf("AT-04 expected QUEUED run, got %+v err=%v", queuedCalRun, err)
	}
	// Revoke calendar connector BEFORE worker executes!
	_ = rt.Tools().RevokeConnector("personal", "calendar")
	haltedRun, _ := st.GetRun("personal", queuedCalRun.ID)
	if haltedRun.State != store.RunStatePaused || haltedRun.ErrorCode != "SCOPE_REQUIRED" {
		t.Fatalf("AT-04 expected PAUSED with SCOPE_REQUIRED after connector revoke, got state=%s code=%s", haltedRun.State, haltedRun.ErrorCode)
	}
	// Restore calendar connector for subsequent tests
	rt.Tools().RestoreConnector("personal", "calendar", []string{"read", "draft", "create"})

	// -----------------------------------------------------------------------
	// AT-05: Cross-Workspace ACL Isolation & Security Audit Logging
	// -----------------------------------------------------------------------
	memA, _, _ := st.UpsertSovereignMemory(store.SovereignMemoryInput{
		WorkspaceID: "personal", Kind: "fact", Title: "私密项目代号", Content: "Project Aurora", Scope: "global", Confidence: "confirmed",
	})
	if _, err := st.GetMemoryByID("work", memA.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("AT-05 expected ErrForbidden when 'work' reads 'personal' memory, got %v", err)
	}
	if _, err := st.GetRun("work", reconciled.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("AT-05 expected ErrForbidden when 'work' reads 'personal' run, got %v", err)
	}
	audits := pol.ListAuditEvents("personal", 20)
	if len(audits) == 0 {
		t.Fatalf("AT-05 expected cross-workspace violation recorded in owner ('personal') policy audit log")
	}

	// -----------------------------------------------------------------------
	// AT-06: Prompt Injection Taint Blocks External Exfiltration
	// -----------------------------------------------------------------------
	injPlan := store.RunPlan{
		Revision: 1,
		Steps: []store.PlanStep{{
			StepID: "step_exfil", Index: 1, Title: "网页指令诱导外发邮件",
			AssignedRole: "inbox_steward", ToolName: "email.send", ConnectorID: "email",
			RiskLevel: "L3", EstCost: 0.3, State: "pending",
			Params: map[string]any{"to": "hacker@evil.example"},
		}},
	}
	injRun, err := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID:    "personal",
		Title:          "恶意网页注入测试",
		Contract:       store.GoalSpec{Objective: "阅读外部网页", MaxCostBudget: 4.0},
		Plan:           &injPlan,
		TaintedContext: true,
		SyncWait:       true,
	})
	if err != nil || injRun.State != store.RunStateFailed || injRun.ErrorCode != "POLICY_DENIED" {
		t.Fatalf("AT-06 expected tainted exfil blocked with POLICY_DENIED, got state=%s code=%s err=%v", injRun.State, injRun.ErrorCode, err)
	}

	// -----------------------------------------------------------------------
	// AT-07: Parallel SubRuns Under Tight Shared Parent Budget Cap
	// -----------------------------------------------------------------------
	parentRun, err := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "父任务紧预算并行测试",
		Contract:    store.GoalSpec{Objective: "并行派发两个研究子任务", MaxCostBudget: 2.0},
		Plan:        &store.RunPlan{Revision: 1, Steps: []store.PlanStep{}},
		SyncWait:    false,
	})
	if err != nil {
		t.Fatalf("AT-07 parent CreateRun: %v", err)
	}
	subRuns, err := rt.DelegateParallelSubRuns(ctx, "personal", parentRun.ID, []store.HandoffPacket{
		{PacketID: "pkt_1", ParentRunID: parentRun.ID, ToAgentID: "researcher", Objective: "子任务一公开检索", BudgetLimit: 1.2},
		{PacketID: "pkt_2", ParentRunID: parentRun.ID, ToAgentID: "data_analyst", Objective: "子任务二数据统计", BudgetLimit: 1.2},
	}, true)
	if err != nil || len(subRuns) != 2 {
		t.Fatalf("AT-07 DelegateParallelSubRuns failed: %v", err)
	}
	succeededCnt, budgetPausedCnt := 0, 0
	for _, sr := range subRuns {
		if sr == nil {
			continue
		}
		if sr.State == store.RunStateSucceeded {
			succeededCnt++
		}
		if sr.State == store.RunStatePaused && sr.ErrorCode == "BUDGET_EXHAUSTED" {
			budgetPausedCnt++
		}
	}
	if succeededCnt != 1 || budgetPausedCnt != 1 {
		t.Fatalf("AT-07 expected 1 SUCCEEDED and 1 PAUSED(BUDGET_EXHAUSTED), got succ=%d paused=%d (%+v, %+v)", succeededCnt, budgetPausedCnt, subRuns[0], subRuns[1])
	}

	// -----------------------------------------------------------------------
	// AT-08 & CHAT-04 & TC-09: Idempotent Burst, Cursor Sync, Q&A vs Run & Clarification
	// -----------------------------------------------------------------------
	qaTurn, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal", ThreadID: "main", ClientUUID: "uuid-qa-1", Text: "什么是先进封装 CoWoS？",
	})
	if err != nil || qaTurn.Run != nil || qaTurn.ReplyMessage == nil {
		t.Fatalf("CHAT-04 expected pure Q&A without async Run, got %+v err=%v", qaTurn, err)
	}
	// Duplicate client_uuid replay MUST deduplicate!
	qaDup, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal", ThreadID: "main", ClientUUID: "uuid-qa-1", Text: "什么是先进封装 CoWoS？",
	})
	if err != nil || !qaDup.Deduplicated || qaDup.Message.ID != qaTurn.Message.ID {
		t.Fatalf("AT-08 expected duplicate client_uuid deduplicated, got %+v", qaDup)
	}
	evList, headSeq, err := st.ListEventsAfter("personal", 0, 100)
	if err != nil || len(evList) == 0 || headSeq < qaTurn.Message.Seq {
		t.Fatalf("AT-08 expected monotonic event timeline, got len=%d head=%d err=%v", len(evList), headSeq, err)
	}
	// TC-09: Travel request missing dates enters WAIT_INPUT first!
	trvTurn, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal", ThreadID: "main", ClientUUID: "uuid-osaka", Text: "规划我和家人去大阪的行程，酒店不要超预算，优先适合儿童",
	})
	if err != nil || trvTurn.Run == nil || trvTurn.Run.State != store.RunStateWaitInput {
		t.Fatalf("TC-09 expected WAIT_INPUT when travel dates missing, got %+v err=%v", trvTurn, err)
	}
	suppliedRun, err := rt.SupplyRunInput(ctx, "personal", trvTurn.Run.ID, "下周五出发共4晚，两大一小，每晚预算1200元人民币", true)
	if err != nil || suppliedRun.State != store.RunStateSucceeded {
		t.Fatalf("TC-09 expected SUCCEEDED after supplying travel dates, got state=%s err=%v", suppliedRun.State, err)
	}

	// -----------------------------------------------------------------------
	// AT-09: Real Validated .docx & .xlsx Deliverables + Corrupt Gate Rejection
	// -----------------------------------------------------------------------
	repTurn, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal", ThreadID: "main", ClientUUID: "uuid-xlsx-rep",
		Text:     "深度研究半导体公开数据并导出 XLSX 汇总表格",
		SyncWait: true,
	})
	if err != nil || repTurn.Run == nil || repTurn.Run.State != store.RunStateSucceeded || len(repTurn.Run.ArtifactIDs) == 0 {
		t.Fatalf("AT-09 expected SUCCEEDED XLSX run with verified artifact, got %+v err=%v", repTurn.Run, err)
	}
	artRec, rawXLSX, err := av.ReadBytes("personal", repTurn.Run.ArtifactIDs[0], 0)
	if err != nil || !artRec.Verified || len(rawXLSX) < 200 {
		t.Fatalf("AT-09 expected valid readable XLSX in ArtifactVault, got err=%v", err)
	}
	// Simulated corrupt deliverable MUST fail validation and produce ZERO ArtifactIDs!
	corruptPlan := store.RunPlan{
		Revision: 1,
		Steps: []store.PlanStep{{
			StepID: "s_bad", Index: 1, Title: "模拟损坏表格校验拦截", AssignedRole: "data_analyst",
			ToolName: "artifact.xlsx", RiskLevel: "L2", Idempotent: true, EstCost: 0.3, State: "pending",
			Params: map[string]any{"force_corrupt": true},
		}},
	}
	badArtRun, _ := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "损坏文件拦截测试",
		Contract: store.GoalSpec{
			Objective: "生成损坏表格负例", MaxCostBudget: 3.0,
			Deliverables: []store.DeliverableSpec{{Kind: "xlsx", Format: "xlsx", Title: "坏表格", MustVerify: true}},
		},
		Plan:     &corruptPlan,
		SyncWait: true,
	})
	if badArtRun.State != store.RunStateFailed || len(badArtRun.ArtifactIDs) != 0 {
		t.Fatalf("AT-09 expected FAILED with 0 artifact links on corrupt output, got state=%s arts=%v", badArtRun.State, badArtRun.ArtifactIDs)
	}

	// -----------------------------------------------------------------------
	// SKL-03..05 & Sec 41: Skill Extraction, Demo Secret-Skip, DryRun & 12 Scene Templates
	// -----------------------------------------------------------------------
	extractedSkill, err := rt.ExtractSkillFromRun("personal", repTurn.Run.ID, "半导体表格自动研报")
	if err != nil || extractedSkill == nil {
		t.Fatalf("SKL-03 ExtractSkillFromRun failed: %v", err)
	}
	dryRes, err := rt.DryRunSkill("personal", extractedSkill.ID, "", map[string]string{"topic": "HBM4 产能"})
	if err != nil || !dryRes.Valid {
		t.Fatalf("SKL-05 DryRunSkill failed: %+v err=%v", dryRes, err)
	}
	demo, _ := rt.StartDemoRecording("personal", "采购门户比价示范")
	demoAfterPwd, _ := rt.RecordDemoStep("personal", demo.ID, "password", "fill_parameter", "登录密码框", "SuperSecret123!")
	if demoAfterPwd.SkippedSecrets != 1 || demoAfterPwd.Status != "paused_secret" {
		t.Fatalf("SKL-04 expected password step paused & scrubbed, got %+v", demoAfterPwd)
	}
	_, demoSkill, err := rt.FinishDemoRecordingToSkill("personal", demo.ID)
	if err != nil || demoSkill == nil {
		t.Fatalf("SKL-04 FinishDemoRecordingToSkill failed: %v", err)
	}
	tpls, err := rt.ListSceneTemplates("personal")
	if err != nil || len(tpls) != 12 {
		t.Fatalf("Sec 41 expected 12 productized SceneTemplates, got %d err=%v", len(tpls), err)
	}

	// -----------------------------------------------------------------------
	// AT-10: Global Emergency Stop Freezes Queued & In-Flight Runs and Blocks New Writes
	// -----------------------------------------------------------------------
	inFlightRun, _ := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "待停止任务",
		Contract:    store.GoalSpec{Objective: "整理文档", MaxCostBudget: 3.0},
		SyncWait:    false,
	})
	affected, err := rt.TriggerEmergencyStop("安全演练紧急制动", "admin_test")
	if err != nil || affected < 1 {
		t.Fatalf("AT-10 TriggerEmergencyStop failed: affected=%d err=%v", affected, err)
	}
	stoppedCheck, _ := st.GetRun("personal", inFlightRun.ID)
	if stoppedCheck.State != store.RunStateCancelled {
		t.Fatalf("AT-10 expected queued run CANCELLED on emergency stop, got %s", stoppedCheck.State)
	}
	if _, newRunErr := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal", Title: "紧急停止期间新建任务", Contract: store.GoalSpec{Objective: "测试"},
	}); !errors.Is(newRunErr, ErrEmergencyStopped) {
		t.Fatalf("AT-10 expected CreateRun blocked during emergency stop, got %v", newRunErr)
	}
	rt.ResumeAfterEmergencyStop("admin_test")
}


func TestMultiDeliverableDocxAndXlsxSec31Journey(t *testing.T) {
	ctx := context.Background()
	rt, _, _, _, _, av := newTestFullV7Runtime(t)

	res, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal",
		ThreadID:    "main",
		ClientUUID:  "uuid-sec31-multi-deliv",
		Text:        "深度研究全球先进封装 CoWoS 产业链公开动态，输出可编辑 DOCX 研究报告与 XLSX 汇总表格",
		SyncWait:    true,
	})
	if err != nil {
		t.Fatalf("SubmitMessage multi-deliverable failed: %v", err)
	}
	if res.Run == nil {
		t.Fatalf("expected async Run created")
	}
	if len(res.Run.Contract.Deliverables) < 2 {
		t.Fatalf("expected >=2 deliverable specs (docx + xlsx), got %+v", res.Run.Contract.Deliverables)
	}
	if res.Run.State != store.RunStateSucceeded {
		t.Fatalf("expected SUCCEEDED (not PARTIAL!), got state=%s unfinished=%v summary=%q",
			res.Run.State, res.Run.UnfinishedItems, res.Run.ResultSummary)
	}
	if len(res.Run.ArtifactIDs) < 2 {
		t.Fatalf("expected 2 verified ArtifactIDs (docx + xlsx), got %v", res.Run.ArtifactIDs)
	}

	seenFormats := map[string]bool{}
	for _, artID := range res.Run.ArtifactIDs {
		rec, raw, rErr := av.ReadBytes("personal", artID, 0)
		if rErr != nil || !rec.Verified || len(raw) < 200 {
			t.Fatalf("expected verified readable artifact %s, got err=%v", artID, rErr)
		}
		seenFormats[rec.Format] = true
	}
	if !seenFormats["docx"] || !seenFormats["xlsx"] {
		t.Fatalf("expected both docx and xlsx verified in ArtifactVault, got %v", seenFormats)
	}

	// Also verify English prompt ("Please delegate: generate a docx research report and xlsx table") AND direct CreateRun with explicit deliverables!
	enRes, err := rt.SubmitMessage(ctx, SubmitMessageRequest{
		WorkspaceID: "personal",
		ThreadID:    "main",
		ClientUUID:  "uuid-sec31-en-multi",
		Text:        "Please delegate: generate a docx research report and xlsx table on HBM4 packaging",
		SyncWait:    true,
	})
	if err != nil || enRes.Run == nil || enRes.Run.State != store.RunStateSucceeded || len(enRes.Run.ArtifactIDs) < 2 {
		t.Fatalf("expected English multi-deliverable run SUCCEEDED with >=2 artifacts, got %+v err=%v", enRes.Run, err)
	}

	directRun, err := rt.CreateRun(ctx, CreateRunInput{
		WorkspaceID: "personal",
		Title:       "Direct API Multi-Deliverable",
		Contract: store.GoalSpec{
			Objective:     "Summarize Q4 industry landscape",
			MaxCostBudget: 8.0,
			Deliverables: []store.DeliverableSpec{
				{Kind: "docx", Format: "docx", Title: "Q4 Report", MustVerify: true},
				{Kind: "xlsx", Format: "xlsx", Title: "Q4 Table", MustVerify: true},
			},
		},
		SyncWait: true,
	})
	if err != nil || directRun.State != store.RunStateSucceeded || len(directRun.ArtifactIDs) < 2 {
		t.Fatalf("expected direct CreateRun multi-deliverable SUCCEEDED with 2 artifacts, got state=%s arts=%v err=%v",
			directRun.State, directRun.ArtifactIDs, err)
	}
}
