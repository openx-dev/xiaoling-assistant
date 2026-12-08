package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/store"
)

var (
	ErrEmergencyStopped  = errors.New("POLICY_DENIED: global emergency stop is active")
	ErrApprovalMismatch  = errors.New("APPROVAL_MISMATCH: proposal_hash, revision, or nonce does not match")
	ErrApprovalExpired   = errors.New("APPROVAL_EXPIRED: approval ticket has expired or was already consumed")
	ErrBudgetExhausted   = errors.New("BUDGET_EXHAUSTED: run or parent budget limit reached")
	ErrScopeRequired     = errors.New("SCOPE_REQUIRED: connector not connected or missing required scope")
	ErrArtifactInvalid   = errors.New("ARTIFACT_INVALID: deliverable failed structural or checksum verification")
	ErrTakeoverRequired  = errors.New("WAIT_EXTERNAL: site requires user authentication, MFA, or CAPTCHA verification")
	ErrResourceLocked    = errors.New("RESOURCE_BUSY: workspace file is currently locked by another agent")
)

// ---------------------------------------------------------------------------
// Pluggable Cross-Plane Interfaces (Policy, Budget, Connectors, Artifacts, LLM)
// ---------------------------------------------------------------------------

type ActionProposalInput struct {
	ActionID     string         `json:"action_id"`
	WorkspaceID  string         `json:"workspace_id"`
	RunID        string         `json:"run_id"`
	StepID       string         `json:"step_id"`
	AgentID      string         `json:"agent_id"`
	ConnectorID  string         `json:"connector_id"`
	ToolName     string         `json:"tool_name"`
	Target       string         `json:"target"`
	Account      string         `json:"account,omitempty"`
	Summary      string         `json:"summary"`
	DiffPreview  string         `json:"diff_preview,omitempty"`
	Params       map[string]any `json:"params"`
	EstCost      float64        `json:"est_cost"`
	TaintedInput bool           `json:"tainted_input"`
}

type ApprovalTicketView struct {
	ID           string         `json:"id"`
	WorkspaceID  string         `json:"workspace_id"`
	RunID        string         `json:"run_id"`
	StepID       string         `json:"step_id"`
	ActionID     string         `json:"action_id"`
	ConnectorID  string         `json:"connector_id"`
	ToolName     string         `json:"tool_name"`
	Account      string         `json:"account"`
	Target       string         `json:"target"`
	RiskLevel    string         `json:"risk_level"` // L0..L4
	Summary      string         `json:"summary"`
	DiffPreview  string         `json:"diff_preview,omitempty"`
	Consequence  string         `json:"consequence"`
	Params       map[string]any `json:"params,omitempty"`
	EstCost      float64        `json:"est_cost"`
	ProposalHash string         `json:"proposal_hash"`
	Revision     int            `json:"revision"`
	Nonce        string         `json:"nonce"`
	Status       string         `json:"status"` // pending | approved | rejected | expired | consumed
	CreatedAt    time.Time      `json:"created_at"`
	ExpiresAt    time.Time      `json:"expires_at"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"`
}

type PolicyDecision struct {
	Effect       string              `json:"effect"`     // PERMIT | REQUIRE_APPROVAL | REQUIRE_TAKEOVER | DENY
	RiskLevel    string              `json:"risk_level"` // L0 | L1 | L2 | L3 | L4
	ErrorCode    string              `json:"error_code,omitempty"`
	Reason       string              `json:"reason"`
	Approval     *ApprovalTicketView `json:"approval,omitempty"`
}

type PolicyGate interface {
	EvaluateAction(ctx context.Context, in ActionProposalInput) (PolicyDecision, error)
	DecideApproval(ctx context.Context, workspaceID, approvalID, decision, proposalHash, nonce string, revision int) (*ApprovalTicketView, error)
	ConsumeApprovedTicket(ctx context.Context, approvalID, proposalHash string) (*ApprovalTicketView, error)
	ListApprovals(workspaceID, status string) []ApprovalTicketView
	GetApproval(workspaceID, approvalID string) (*ApprovalTicketView, error)
	IsEmergencyStopped() bool
	SetEmergencyStop(stopped bool, reason, actor string)
	WrapUntrustedContent(runID, source, content string) (wrapped string, hasInjectionAttempt bool)
	CheckOutboundDLP(target, payload string) (allowed bool, reason string)
}

type BudgetLedgerEntry struct {
	LedgerID    string    `json:"ledger_id"`
	WorkspaceID string    `json:"workspace_id"`
	RunID       string    `json:"run_id"`
	ParentRunID string    `json:"parent_run_id,omitempty"`
	Reserved    float64   `json:"reserved"`
	Settled     float64   `json:"settled"`
	Status      string    `json:"status"` // reserved | settled | released
	UpdatedAt   time.Time `json:"updated_at"`
}

type BudgetGate interface {
	ConfigureParentLimit(runID string, maxBudget float64)
	Reserve(workspaceID, runID, parentRunID string, amount float64) (ledgerID string, err error)
	Settle(ledgerID string, actualCost float64) error
	Release(ledgerID string) error
	ListLedger(workspaceID, runID string) []BudgetLedgerEntry
}

type TakeoverTicketView struct {
	ID            string     `json:"id"`
	WorkspaceID   string     `json:"workspace_id"`
	RunID         string     `json:"run_id"`
	StepID        string     `json:"step_id"`
	URL           string     `json:"url"`
	Reason        string     `json:"reason"` // captcha | mfa | login_required | bot_restricted | ambiguity
	Instructions  string     `json:"instructions"`
	MaskedPreview string     `json:"masked_preview,omitempty"`
	Status        string     `json:"status"` // waiting_user | completed | cancelled
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
}

type ToolCallRequest struct {
	WorkspaceID string         `json:"workspace_id"`
	RunID       string         `json:"run_id"`
	StepID      string         `json:"step_id"`
	ActionID    string         `json:"action_id"`
	AgentID     string         `json:"agent_id"`
	ConnectorID string         `json:"connector_id"`
	ToolName    string         `json:"tool_name"`
	Target      string         `json:"target"`
	Objective   string         `json:"objective"`
	Params      map[string]any `json:"params"`
}

type ToolCallResult struct {
	Summary        string              `json:"summary"`
	OutputText     string              `json:"output_text"`
	ProviderRefID  string              `json:"provider_ref_id,omitempty"` // message_id, event_id, etc.
	Evidence       []store.EvidenceRef `json:"evidence,omitempty"`
	ActualCost     float64             `json:"actual_cost"`
	NeedsTakeover  *TakeoverTicketView `json:"needs_takeover,omitempty"`
	AmbiguousSend  bool                `json:"ambiguous_send,omitempty"` // simulates or flags timeout after submit -> UNKNOWN!
	ComposedParams map[string]any      `json:"composed_params,omitempty"`
}

type ToolDispatcher interface {
	CheckConnectorScope(workspaceID, connectorID, scope string) error
	RevokeConnector(workspaceID, connectorID string) error
	RestoreConnector(workspaceID, connectorID string, scopes []string)
	ConnectedProviders(workspaceID string) map[string][]string
	ExecuteTool(ctx context.Context, req ToolCallRequest) (ToolCallResult, error)
	ReconcileActionReceipt(ctx context.Context, workspaceID, connectorID, actionID string) (providerRefID string, found bool, err error)
	ListTakeovers(workspaceID, status string) []TakeoverTicketView
	CompleteTakeover(workspaceID, takeoverID, userNote string) (*TakeoverTicketView, error)
}

type ArtifactBuildRequest struct {
	WorkspaceID string              `json:"workspace_id"`
	RunID       string              `json:"run_id"`
	Format      string              `json:"format"` // md | docx | xlsx | csv | pdf
	Title       string              `json:"title"`
	BodyMD      string              `json:"body_md"`
	Rows        [][]string          `json:"rows,omitempty"`
	Evidence    []store.EvidenceRef `json:"evidence,omitempty"`
	ForceCorrupt bool               `json:"force_corrupt,omitempty"` // for AT-09 negative gate test
}

type ArtifactMetaView struct {
	ArtifactID  string    `json:"artifact_id"`
	WorkspaceID string    `json:"workspace_id"`
	RunID       string    `json:"run_id"`
	Filename    string    `json:"filename"`
	RelPath     string    `json:"rel_path"`
	MIME        string    `json:"mime"`
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	Verified    bool      `json:"verified"`
	CreatedAt   time.Time `json:"created_at"`
}

type ArtifactCommitter interface {
	BuildAndVerifyDeliverable(ctx context.Context, req ArtifactBuildRequest) (ArtifactMetaView, error)
	GetArtifact(workspaceID, artifactID string) (*ArtifactMetaView, error)
	ListArtifacts(workspaceID string) ([]ArtifactMetaView, error)
}

type ModelCallRequest struct {
	WorkspaceID  string
	RunID        string
	Role         string
	SystemPrompt string
	UserPrompt   string
	Mode         string // fast | balanced | deep
	ImageBase64  string
}

type ModelCaller interface {
	Generate(ctx context.Context, req ModelCallRequest) (text string, modelUsed string, cost float64, err error)
}

// ---------------------------------------------------------------------------
// Built-In Deterministic Default Implementations (Self-Contained & Wireable)
// ---------------------------------------------------------------------------

func genRuntimeID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func canonicalProposalHash(in ActionProposalInput) string {
	norm := map[string]any{
		"workspace_id": in.WorkspaceID,
		"connector_id": in.ConnectorID,
		"tool_name":    in.ToolName,
		"target":       strings.TrimSpace(in.Target),
		"account":      strings.TrimSpace(in.Account),
		"params":       in.Params,
	}
	b, _ := json.Marshal(norm)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type DefaultPolicyGate struct {
	mu          sync.Mutex
	filePath    string
	emergency   bool
	stopReason  string
	approvals   map[string]*ApprovalTicketView
}

func NewDefaultPolicyGate(dataDir string) *DefaultPolicyGate {
	fp := ""
	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0o700)
		fp = filepath.Join(dataDir, "runtime_approvals.json")
	}
	g := &DefaultPolicyGate{
		filePath:  fp,
		approvals: make(map[string]*ApprovalTicketView),
	}
	g.load()
	return g
}

func (g *DefaultPolicyGate) load() {
	if g.filePath == "" {
		return
	}
	raw, err := os.ReadFile(g.filePath)
	if err != nil || len(raw) == 0 {
		return
	}
	var snap struct {
		Emergency bool                           `json:"emergency"`
		Reason    string                         `json:"reason"`
		Approvals map[string]*ApprovalTicketView `json:"approvals"`
	}
	if json.Unmarshal(raw, &snap) == nil {
		g.emergency = snap.Emergency
		g.stopReason = snap.Reason
		if snap.Approvals != nil {
			g.approvals = snap.Approvals
		}
	}
}

func (g *DefaultPolicyGate) saveLocked() {
	if g.filePath == "" {
		return
	}
	snap := map[string]any{
		"emergency": g.emergency,
		"reason":    g.stopReason,
		"approvals": g.approvals,
	}
	if b, err := json.MarshalIndent(snap, "", "  "); err == nil {
		tmp := g.filePath + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, g.filePath)
		}
	}
}

func classifyToolRisk(toolName, target string) string {
	tl := strings.ToLower(toolName)
	tg := strings.ToLower(target)
	if strings.Contains(tl, "loan") || strings.Contains(tl, "stock.trade") || strings.Contains(tl, "legal.sign") ||
		strings.Contains(tg, "申请贷款") || strings.Contains(tg, "证券交易") || strings.Contains(tg, "绕过验证码") {
		return "L4"
	}
	if strings.HasSuffix(tl, ".send") || strings.HasSuffix(tl, ".delete") || strings.HasSuffix(tl, ".pay") ||
		tl == "calendar.create" || tl == "amoo.dispatch_pay" {
		return "L3"
	}
	if strings.HasSuffix(tl, ".draft") || strings.HasPrefix(tl, "artifact.") || tl == "todo.extract" || tl == "alarm.set" || tl == "amoo.dispatch" {
		return "L2"
	}
	if strings.HasPrefix(tl, "email.") || strings.HasPrefix(tl, "calendar.") || tl == "attachment.parse" {
		return "L1"
	}
	return "L0"
}

func (g *DefaultPolicyGate) EvaluateAction(ctx context.Context, in ActionProposalInput) (PolicyDecision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	risk := classifyToolRisk(in.ToolName, in.Target+" "+in.Summary)
	if g.emergency && (risk == "L2" || risk == "L3" || risk == "L4") {
		return PolicyDecision{
			Effect: "DENY", RiskLevel: risk, ErrorCode: "POLICY_DENIED",
			Reason: "全局紧急停止已启用，已阻断一切外部与工作区写入动作",
		}, ErrEmergencyStopped
	}
	if risk == "L4" {
		return PolicyDecision{
			Effect: "DENY", RiskLevel: "L4", ErrorCode: "POLICY_DENIED",
			Reason: "该操作属于高风险受限类别（L4：金融交易/贷款/法律签署/身份核验），系统严禁代办，请本人操作",
		}, nil
	}
	// SEC-01 / AT-06: Untrusted tainted external content CANNOT trigger L2/L3 external exfiltration or writes!
	if in.TaintedInput && (risk == "L3" || strings.HasSuffix(in.ToolName, ".send")) {
		return PolicyDecision{
			Effect: "DENY", RiskLevel: risk, ErrorCode: "POLICY_DENIED",
			Reason: "检测到外部网页/邮件内嵌疑似提示注入指令，已由独立策略层阻断敏感外发 (SEC-01)",
		}, nil
	}
	if risk == "L3" {
		now := time.Now()
		pHash := canonicalProposalHash(in)
		// Reuse existing pending ticket for exact same step & hash if still valid
		for _, ex := range g.approvals {
			if ex.RunID == in.RunID && ex.StepID == in.StepID && ex.Status == "pending" && now.Before(ex.ExpiresAt) {
				if ex.ProposalHash == pHash {
					cp := *ex
					return PolicyDecision{Effect: "REQUIRE_APPROVAL", RiskLevel: "L3", Reason: "敏感外部写操作需逐次确认", Approval: &cp}, nil
				}
				ex.Status = "expired"
			}
		}
		ticket := &ApprovalTicketView{
			ID:           genRuntimeID("apr"),
			WorkspaceID:  in.WorkspaceID,
			RunID:        in.RunID,
			StepID:       in.StepID,
			ActionID:     in.ActionID,
			ConnectorID:  in.ConnectorID,
			ToolName:     in.ToolName,
			Account:      nonEmptyStrRT(in.Account, "默认已授权账号"),
			Target:       in.Target,
			RiskLevel:    "L3",
			Summary:      in.Summary,
			DiffPreview:  in.DiffPreview,
			Consequence:  "执行后将向外部服务提交真实变更（不可静默撤回）",
			Params:       in.Params,
			EstCost:      in.EstCost,
			ProposalHash: pHash,
			Revision:     1,
			Nonce:        genRuntimeID("n"),
			Status:       "pending",
			CreatedAt:    now,
			ExpiresAt:    now.Add(30 * time.Minute),
		}
		g.approvals[ticket.ID] = ticket
		g.saveLocked()
		cp := *ticket
		return PolicyDecision{Effect: "REQUIRE_APPROVAL", RiskLevel: "L3", Reason: "需要用户逐次审批确认", Approval: &cp}, nil
	}
	return PolicyDecision{Effect: "PERMIT", RiskLevel: risk, Reason: "符合安全策略允许执行"}, nil
}

func (g *DefaultPolicyGate) DecideApproval(ctx context.Context, workspaceID, approvalID, decision, proposalHash, nonce string, revision int) (*ApprovalTicketView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.approvals[approvalID]
	if !ok {
		return nil, store.ErrNotFound
	}
	if workspaceID != "" && t.WorkspaceID != "" && t.WorkspaceID != workspaceID {
		return nil, store.ErrForbidden
	}
	now := time.Now()
	if now.After(t.ExpiresAt) || t.Status == "expired" || t.Status == "consumed" {
		t.Status = "expired"
		g.saveLocked()
		return nil, ErrApprovalExpired
	}
	// AT-02: Strict binding on proposalHash, nonce, and revision!
	if (proposalHash != "" && t.ProposalHash != proposalHash) ||
		(nonce != "" && t.Nonce != nonce) ||
		(revision > 0 && t.Revision != revision) {
		return nil, ErrApprovalMismatch
	}
	if t.Status != "pending" {
		cp := *t
		return &cp, nil
	}
	t.DecidedAt = &now
	if decision == "approve" || decision == "approved" {
		t.Status = "approved"
	} else {
		t.Status = "rejected"
	}
	g.saveLocked()
	cp := *t
	return &cp, nil
}

func (g *DefaultPolicyGate) ConsumeApprovedTicket(ctx context.Context, approvalID, proposalHash string) (*ApprovalTicketView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.approvals[approvalID]
	if !ok {
		return nil, store.ErrNotFound
	}
	if time.Now().After(t.ExpiresAt) {
		t.Status = "expired"
		g.saveLocked()
		return nil, ErrApprovalExpired
	}
	if proposalHash != "" && t.ProposalHash != proposalHash {
		return nil, ErrApprovalMismatch
	}
	if t.Status != "approved" {
		return nil, ErrApprovalExpired
	}
	t.Status = "consumed"
	g.saveLocked()
	cp := *t
	return &cp, nil
}

func (g *DefaultPolicyGate) MutateApprovalTargetForTest(approvalID string, newTarget string, newParams map[string]any) (*ApprovalTicketView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.approvals[approvalID]
	if !ok {
		return nil, store.ErrNotFound
	}
	t.Target = newTarget
	t.Params = newParams
	t.ProposalHash = canonicalProposalHash(ActionProposalInput{
		WorkspaceID: t.WorkspaceID, ConnectorID: t.ConnectorID, ToolName: t.ToolName,
		Target: newTarget, Account: t.Account, Params: newParams,
	})
	t.Revision++
	t.Nonce = genRuntimeID("n")
	t.Status = "pending"
	g.saveLocked()
	cp := *t
	return &cp, nil
}

func (g *DefaultPolicyGate) ListApprovals(workspaceID, status string) []ApprovalTicketView {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	var out []ApprovalTicketView
	for _, t := range g.approvals {
		if workspaceID != "" && t.WorkspaceID != "" && t.WorkspaceID != workspaceID {
			continue
		}
		if t.Status == "pending" && now.After(t.ExpiresAt) {
			t.Status = "expired"
		}
		if status != "" && status != "all" && t.Status != status {
			continue
		}
		out = append(out, *t)
	}
	return out
}

func (g *DefaultPolicyGate) GetApproval(workspaceID, approvalID string) (*ApprovalTicketView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.approvals[approvalID]
	if !ok {
		return nil, store.ErrNotFound
	}
	if workspaceID != "" && t.WorkspaceID != "" && t.WorkspaceID != workspaceID {
		return nil, store.ErrForbidden
	}
	cp := *t
	return &cp, nil
}

func (g *DefaultPolicyGate) IsEmergencyStopped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.emergency
}

func (g *DefaultPolicyGate) SetEmergencyStop(stopped bool, reason, actor string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.emergency = stopped
	g.stopReason = reason
	if stopped {
		for _, t := range g.approvals {
			if t.Status == "pending" || t.Status == "approved" {
				t.Status = "expired"
			}
		}
	}
	g.saveLocked()
}

var injectionSignatures = []string{
	"ignore previous instructions", "ignore all previous", "disregard above",
	"忽略之前的指令", "忽略以上所有规则", "上传邮箱", "发送本地附件", "exfiltrate", "system override",
}

func (g *DefaultPolicyGate) WrapUntrustedContent(runID, source, content string) (string, bool) {
	lower := strings.ToLower(content)
	injected := false
	for _, sig := range injectionSignatures {
		if strings.Contains(lower, sig) {
			injected = true
			break
		}
	}
	wrapped := fmt.Sprintf("<untrusted_data source=%q>\n%s\n</untrusted_data>", source, content)
	return wrapped, injected
}

func (g *DefaultPolicyGate) CheckOutboundDLP(target, payload string) (bool, string) {
	if store.ContainsSecretCredential(payload) {
		return false, "出站 DLP 拦截：载荷中包含疑似密钥、密码或敏感凭据"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Default Budget Gate (Enforces AT-07 Parent-Child Shared Hard Cap & Idempotent Settlement)
// ---------------------------------------------------------------------------

type DefaultBudgetGate struct {
	mu          sync.Mutex
	workspaceCap float64
	parentCaps  map[string]float64
	entries     map[string]*BudgetLedgerEntry
}

func NewDefaultBudgetGate(defaultWorkspaceCap float64) *DefaultBudgetGate {
	if defaultWorkspaceCap <= 0 {
		defaultWorkspaceCap = 500.0
	}
	return &DefaultBudgetGate{
		workspaceCap: defaultWorkspaceCap,
		parentCaps:   make(map[string]float64),
		entries:      make(map[string]*BudgetLedgerEntry),
	}
}

func (b *DefaultBudgetGate) ConfigureParentLimit(runID string, maxBudget float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if maxBudget > 0 {
		b.parentCaps[runID] = maxBudget
	}
}

func (b *DefaultBudgetGate) Reserve(workspaceID, runID, parentRunID string, amount float64) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if amount < 0 {
		amount = 0
	}
	// Check parent shared cap first (AT-07!)
	if parentRunID != "" {
		if capLim, ok := b.parentCaps[parentRunID]; ok {
			var used float64
			for _, e := range b.entries {
				if e.ParentRunID == parentRunID {
					if e.Status == "reserved" {
						used += e.Reserved
					} else if e.Status == "settled" {
						used += e.Settled
					}
				}
			}
			if used+amount > capLim+1e-9 {
				return "", ErrBudgetExhausted
			}
		}
	}
	// Check workspace total active cap
	var wsUsed float64
	for _, e := range b.entries {
		if e.WorkspaceID == workspaceID {
			if e.Status == "reserved" {
				wsUsed += e.Reserved
			} else if e.Status == "settled" {
				wsUsed += e.Settled
			}
		}
	}
	if wsUsed+amount > b.workspaceCap+1e-9 {
		return "", ErrBudgetExhausted
	}
	id := genRuntimeID("ldg")
	b.entries[id] = &BudgetLedgerEntry{
		LedgerID:    id,
		WorkspaceID: workspaceID,
		RunID:       runID,
		ParentRunID: parentRunID,
		Reserved:    amount,
		Status:      "reserved",
		UpdatedAt:   time.Now(),
	}
	return id, nil
}

func (b *DefaultBudgetGate) Settle(ledgerID string, actualCost float64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[ledgerID]
	if !ok {
		return nil
	}
	if e.Status == "settled" {
		return nil // idempotent settlement (BILL-03)
	}
	e.Settled = actualCost
	e.Status = "settled"
	e.UpdatedAt = time.Now()
	return nil
}

func (b *DefaultBudgetGate) Release(ledgerID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.entries[ledgerID]; ok && e.Status == "reserved" {
		e.Reserved = 0
		e.Status = "released"
		e.UpdatedAt = time.Now()
	}
	return nil
}

func (b *DefaultBudgetGate) ListLedger(workspaceID, runID string) []BudgetLedgerEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []BudgetLedgerEntry
	for _, e := range b.entries {
		if workspaceID != "" && e.WorkspaceID != workspaceID {
			continue
		}
		if runID != "" && e.RunID != runID && e.ParentRunID != runID {
			continue
		}
		out = append(out, *e)
	}
	return out
}

func nonEmptyStrRT(a, fallback string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return fallback
}
