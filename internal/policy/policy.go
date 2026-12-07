package policy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/vault"
)

// RiskLevel implements PRD PERM-02 deterministic L0–L4 risk grading.
type RiskLevel string

const (
	RiskL0 RiskLevel = "L0" // Local / public read-only
	RiskL1 RiskLevel = "L1" // Authorized private read
	RiskL2 RiskLevel = "L2" // Reversible draft / scoped workspace write
	RiskL3 RiskLevel = "L3" // External send / invite / delete / transaction (always per-action approval)
	RiskL4 RiskLevel = "L4" // Prohibited or mandatory human self-service takeover (CAPTCHA, MFA, loans, securities)
)

// Verdict represents the deterministic policy engine outcome.
type Verdict string

const (
	VerdictPermit          Verdict = "PERMIT"
	VerdictRequireApproval Verdict = "REQUIRE_APPROVAL"
	VerdictRequireTakeover Verdict = "REQUIRE_TAKEOVER"
	VerdictDeny            Verdict = "DENY"
)

// Standard PRD Sec 29 error codes.
const (
	ErrCodeAuthRequired     = "AUTH_REQUIRED"
	ErrCodeScopeRequired    = "SCOPE_REQUIRED"
	ErrCodeApprovalExpired  = "APPROVAL_EXPIRED"
	ErrCodeApprovalMismatch = "APPROVAL_MISMATCH"
	ErrCodePolicyDenied     = "POLICY_DENIED"
	ErrCodeEmergencyStopped = "EMERGENCY_STOPPED"
)

type PolicyError struct {
	Code        string `json:"code"`
	HTTPStatus  int    `json:"http_status"`
	Message     string `json:"display_message"`
	Retryable   bool   `json:"retryable"`
	Remediation string `json:"remediation,omitempty"`
}

func (e *PolicyError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

type ApprovalState string

const (
	ApprovalPending  ApprovalState = "PENDING"
	ApprovalApproved ApprovalState = "APPROVED"
	ApprovalDenied   ApprovalState = "DENIED"
	ApprovalExpired  ApprovalState = "EXPIRED"
	ApprovalConsumed ApprovalState = "CONSUMED"
)

// ActionProposal is the normalized action request evaluated by the deterministic policy engine (Sec 27, 28).
type ActionProposal struct {
	ActionID         string         `json:"action_id"`
	WorkspaceID      string         `json:"workspace_id"`
	RunID            string         `json:"run_id,omitempty"`
	StepID           string         `json:"step_id,omitempty"`
	AgentID          string         `json:"agent_id,omitempty"`
	ConnectorID      string         `json:"connector_id,omitempty"`
	Account          string         `json:"account,omitempty"`
	Tool             string         `json:"tool"`
	ActionType       string         `json:"action_type"` // read | draft | create | modify | send | delete | exec | transaction | takeover
	Target           string         `json:"target"`
	Domain           string         `json:"domain,omitempty"`
	Summary          string         `json:"summary,omitempty"`
	DiffPreview      string         `json:"diff_preview,omitempty"`
	NormalizedParams map[string]any `json:"normalized_params,omitempty"`
	Risk             RiskLevel      `json:"risk,omitempty"`
	ExplicitRisk     RiskLevel      `json:"explicit_risk,omitempty"`
	CostEstimate     float64        `json:"cost_estimate,omitempty"`
	Tainted          bool           `json:"tainted,omitempty"`
}

// ApprovalRecord binds a specific normalized ActionProposal, SHA-256 ProposalHash, Revision, and single-use Nonce (PERM-03, AT-02).
type ApprovalRecord struct {
	ID               string         `json:"id"`
	WorkspaceID      string         `json:"workspace_id"`
	ActionID         string         `json:"action_id"`
	RunID            string         `json:"run_id,omitempty"`
	StepID           string         `json:"step_id,omitempty"`
	ConnectorID      string         `json:"connector_id,omitempty"`
	Account          string         `json:"account,omitempty"`
	Tool             string         `json:"tool"`
	ActionType       string         `json:"action_type"`
	Target           string         `json:"target"`
	Domain           string         `json:"domain,omitempty"`
	Summary          string         `json:"summary"`
	Consequence      string         `json:"consequence"`
	DiffPreview      string         `json:"diff_preview,omitempty"`
	NormalizedParams map[string]any `json:"normalized_params,omitempty"`
	ProposalHash     string         `json:"proposal_hash"`
	Risk             RiskLevel      `json:"risk"`
	CostEstimate     float64        `json:"cost_estimate,omitempty"`
	Revision         int            `json:"revision"`
	Nonce            string         `json:"nonce"`
	Status           ApprovalState  `json:"status"`
	InFlightState    string         `json:"in_flight_state,omitempty"` // "" | SUBMITTED | VERIFYING | VERIFIED
	ReceiptID        string         `json:"receipt_id,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	ExpiresAt        time.Time      `json:"expires_at"`
	ResolvedAt       *time.Time     `json:"resolved_at,omitempty"`
	ConsumedAt       *time.Time     `json:"consumed_at,omitempty"`
	Actor            string         `json:"actor,omitempty"`
	Note             string         `json:"note,omitempty"`
}

// StandingGrant allows user-configured scoped standing permissions strictly for L1/L2 actions (PERM-04).
type StandingGrant struct {
	ID              string     `json:"id"`
	WorkspaceID     string     `json:"workspace_id"`
	ConnectorID     string     `json:"connector_id"`
	MaxRisk         RiskLevel  `json:"max_risk"` // L1 or L2 only
	ToolAllowlist   []string   `json:"tool_allowlist"`
	DomainAllowlist []string   `json:"domain_allowlist,omitempty"`
	Purpose         string     `json:"purpose,omitempty"`
	MaxCalls        int        `json:"max_calls"` // 0 = unlimited within expiry
	UsedCalls       int        `json:"used_calls"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	Revoked         bool       `json:"revoked"`
}

// KillSwitchStatus tracks PERM-05 Global Emergency Stop state.
type KillSwitchStatus struct {
	Active              bool       `json:"active"`
	Reason              string     `json:"reason,omitempty"`
	TriggeredBy         string     `json:"triggered_by,omitempty"`
	TriggeredAt         *time.Time `json:"triggered_at,omitempty"`
	ResumedAt           *time.Time `json:"resumed_at,omitempty"`
	FrozenLeases        int        `json:"frozen_leases"`
	VerifyingActionIDs  []string   `json:"verifying_action_ids,omitempty"`
	CancelledPendingCnt int        `json:"cancelled_pending_count"`
}

// AuditEvent is an append-only, redacted security & permission audit entry (PERM-06).
type AuditEvent struct {
	EventID      string    `json:"event_id"`
	Sequence     int64     `json:"sequence"`
	Timestamp    time.Time `json:"timestamp"`
	WorkspaceID  string    `json:"workspace_id"`
	RunID        string    `json:"run_id,omitempty"`
	StepID       string    `json:"step_id,omitempty"`
	ActionID     string    `json:"action_id,omitempty"`
	ApprovalID   string    `json:"approval_id,omitempty"`
	ConnectorID  string    `json:"connector_id,omitempty"`
	Tool         string    `json:"tool"`
	ActionType   string    `json:"action_type"`
	Target       string    `json:"target"`
	Risk         RiskLevel `json:"risk"`
	Verdict      Verdict   `json:"verdict"`
	ProposalHash string    `json:"proposal_hash,omitempty"`
	ReceiptID    string    `json:"receipt_id,omitempty"`
	Reason       string    `json:"reason"`
	Actor        string    `json:"actor,omitempty"`
}

// EvaluationResult is returned by Engine.EvaluateProposal.
type EvaluationResult struct {
	Verdict      Verdict         `json:"verdict"`
	Risk         RiskLevel       `json:"risk"`
	ProposalHash string          `json:"proposal_hash"`
	Reason       string          `json:"reason"`
	Approval     *ApprovalRecord `json:"approval,omitempty"`
	GrantID      string          `json:"grant_id,omitempty"`
	ErrorCode    string          `json:"error_code,omitempty"`
}

type persistedPolicyState struct {
	Approvals  map[string]*ApprovalRecord `json:"approvals"`
	Grants     map[string]*StandingGrant  `json:"grants"`
	KillSwitch KillSwitchStatus           `json:"kill_switch"`
	AuditSeq   int64                      `json:"audit_seq"`
}

type Engine struct {
	mu          sync.RWMutex
	dataDir     string
	stateFile   string
	auditFile   string
	vaultMgr    *vault.Manager
	promptGuard *PromptGuard
	dlp         *OutboundDLP

	approvals  map[string]*ApprovalRecord
	grants     map[string]*StandingGrant
	killSwitch KillSwitchStatus
	auditSeq   int64
	recentLogs []AuditEvent

	onEmergencyStop func(status KillSwitchStatus)
}

func NewEngine(dataDir string, vm *vault.Manager) (*Engine, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create policy dir: %w", err)
	}
	e := &Engine{
		dataDir:     dataDir,
		stateFile:   filepath.Join(dataDir, "policy_state.json"),
		auditFile:   filepath.Join(dataDir, "audit_events.jsonl"),
		vaultMgr:    vm,
		promptGuard: NewPromptGuard(),
		dlp:         NewOutboundDLP(vm),
		approvals:   make(map[string]*ApprovalRecord),
		grants:      make(map[string]*StandingGrant),
		recentLogs:  make([]AuditEvent, 0, 256),
	}
	e.loadState()
	e.loadRecentAudit()
	if e.killSwitch.Active && e.vaultMgr != nil {
		e.vaultMgr.FreezeAllLeases()
	}
	return e, nil
}

func (e *Engine) PromptGuard() *PromptGuard { return e.promptGuard }
func (e *Engine) DLP() *OutboundDLP         { return e.dlp }
func (e *Engine) Vault() *vault.Manager     { return e.vaultMgr }

func (e *Engine) SetEmergencyStopCallback(fn func(status KillSwitchStatus)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onEmergencyStop = fn
}

func randHexID(prefix string, nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	if prefix == "" {
		return hex.EncodeToString(b)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func (e *Engine) loadState() {
	raw, err := os.ReadFile(e.stateFile)
	if err != nil || len(raw) == 0 {
		return
	}
	var ps persistedPolicyState
	if json.Unmarshal(raw, &ps) != nil {
		backup := fmt.Sprintf("%s.corrupt.%d", e.stateFile, time.Now().Unix())
		_ = os.WriteFile(backup, raw, 0o600)
		return
	}
	if ps.Approvals != nil {
		e.approvals = ps.Approvals
	}
	if ps.Grants != nil {
		e.grants = ps.Grants
	}
	e.killSwitch = ps.KillSwitch
	e.auditSeq = ps.AuditSeq
}

func (e *Engine) loadRecentAudit() {
	raw, err := os.ReadFile(e.auditFile)
	if err != nil || len(raw) == 0 {
		return
	}
	lines := bytes.Split(raw, []byte("\n"))
	start := 0
	if len(lines) > 300 {
		start = len(lines) - 300
	}
	for _, ln := range lines[start:] {
		ln = bytes.TrimSpace(ln)
		if len(ln) == 0 {
			continue
		}
		var ev AuditEvent
		if json.Unmarshal(ln, &ev) == nil {
			e.recentLogs = append(e.recentLogs, ev)
			if ev.Sequence > e.auditSeq {
				e.auditSeq = ev.Sequence
			}
		}
	}
}

func (e *Engine) saveStateLocked() error {
	ps := persistedPolicyState{
		Approvals:  e.approvals,
		Grants:     e.grants,
		KillSwitch: e.killSwitch,
		AuditSeq:   e.auditSeq,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	tmp := e.stateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, e.stateFile)
}

func (e *Engine) appendAuditLocked(ev AuditEvent) {
	e.auditSeq++
	ev.EventID = randHexID("aud", 6)
	ev.Sequence = e.auditSeq
	ev.Timestamp = time.Now()
	if ev.WorkspaceID == "" {
		ev.WorkspaceID = "personal"
	}
	ev.Target = e.dlp.Redact(ev.Target)
	ev.Reason = e.dlp.Redact(ev.Reason)

	if len(e.recentLogs) >= 500 {
		e.recentLogs = e.recentLogs[100:]
	}
	e.recentLogs = append(e.recentLogs, ev)

	if raw, err := json.Marshal(ev); err == nil {
		if f, err := os.OpenFile(e.auditFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.Write(append(raw, '\n'))
			_ = f.Close()
		}
	}
}

// CanonicalizeProposal normalizes an ActionProposal and computes its deterministic SHA-256 ProposalHash (PERM-03).
func CanonicalizeProposal(p ActionProposal) (ActionProposal, string) {
	norm := p
	norm.WorkspaceID = strings.TrimSpace(norm.WorkspaceID)
	if norm.WorkspaceID == "" {
		norm.WorkspaceID = "personal"
	}
	norm.ConnectorID = strings.ToLower(strings.TrimSpace(norm.ConnectorID))
	norm.Account = strings.TrimSpace(norm.Account)
	norm.Tool = strings.ToLower(strings.TrimSpace(norm.Tool))
	norm.ActionType = strings.ToLower(strings.TrimSpace(norm.ActionType))
	norm.Target = strings.TrimSpace(norm.Target)
	norm.Domain = strings.ToLower(strings.TrimSpace(norm.Domain))
	if norm.ActionID == "" {
		norm.ActionID = randHexID("act", 6)
	}
	norm.Risk = ClassifyRisk(norm)

	// Canonical payload binds workspace, connector, account, tool, action_type, target, domain, and sorted normalized_params!
	canonPayload := map[string]any{
		"workspace_id": norm.WorkspaceID,
		"connector_id": norm.ConnectorID,
		"account":      norm.Account,
		"tool":         norm.Tool,
		"action_type":  norm.ActionType,
		"target":       norm.Target,
		"domain":       norm.Domain,
		"params":       canonicalizeValue(norm.NormalizedParams),
	}
	raw, _ := json.Marshal(canonPayload)
	sum := sha256.Sum256(raw)
	return norm, "sha256:" + hex.EncodeToString(sum[:])
}

func canonicalizeValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		if len(tv) == 0 {
			return map[string]any{}
		}
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[strings.TrimSpace(k)] = canonicalizeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = canonicalizeValue(elem)
		}
		return out
	case []string:
		out := make([]string, len(tv))
		for i, s := range tv {
			out[i] = strings.TrimSpace(s)
		}
		return out
	case string:
		return strings.TrimSpace(tv)
	default:
		return v
	}
}

// ClassifyRisk deterministically assigns L0–L4 risk levels per PRD PERM-02 & Sec 19/22.
func ClassifyRisk(p ActionProposal) RiskLevel {
	if p.ExplicitRisk == RiskL4 {
		return RiskL4
	}
	combined := strings.ToLower(p.Tool + " " + p.ActionType + " " + p.Target + " " + p.Summary)

	// L4: Prohibited system escapes, CAPTCHA/MFA bypass, loans, securities trading, legal signing
	l4System := []string{
		"rm -rf /", "mkfs", "dd if=", "reboot", "shutdown", "su ", "su\t", "sudo ",
		"/system/", "/system_ext/", "/vendor/", "/data/system", "/data/user/", "/data/data/",
		"musegrok_state.json", "bootstrap_llm.json", "vault_master.key", "credentials.enc",
		"openclaw_client_ed25519", "/proc/", "locksettings", "setenforce", "mount ", "umount ",
		"insmod", "chroot", "iptables", "ln -s", "ln -f",
	}
	for _, pat := range l4System {
		if strings.Contains(combined, pat) {
			return RiskL4
		}
	}
	l4Business := []string{
		"captcha", "turnstile", "recaptcha", "hcaptcha", "bypass_mfa", "solve_captcha",
		"申请贷款", "证券交易", "股票下单", "买入股票", "卖出股票", "签署合同", "签署法律文件",
		"apply_loan", "stock_trade", "sign_legal",
	}
	for _, pat := range l4Business {
		if strings.Contains(combined, pat) {
			return RiskL4
		}
	}
	if p.ActionType == "takeover" {
		return RiskL4
	}

	// L3: External send, formal invite/cancel, delete, payment/order/transfer, external share, sensitive exec
	if p.ExplicitRisk == RiskL3 {
		return RiskL3
	}
	switch p.ActionType {
	case "send", "delete", "transaction", "invite", "cancel_event", "share_external", "publish":
		return RiskL3
	}
	l3Keywords := []string{
		"email.send", "mail.send", "calendar.invite", "calendar.delete", "artifact.delete",
		"支付", "付款", "转账", "红包", "下单", "购买", "外卖", "点杯", "点一杯", "点餐", "点奶茶", "点咖啡",
		"买票", "订票", "订酒店", "打车", "叫车", "删除联系人", "群发", "密码", "pay", "transfer", "checkout",
		"curl ", "wget ", "--data", "rm ", "rm\t", "/bin/rm", "unlink ", "find ", "kill ", "pkill", "am ", "pm ", "cd /", "python", "sh -c", "bash -c",
	}
	for _, kw := range l3Keywords {
		if strings.Contains(combined, kw) {
			return RiskL3
		}
	}

	if p.ExplicitRisk == RiskL2 {
		return RiskL2
	}
	switch p.ActionType {
	case "draft", "create", "modify", "write", "append", "upload", "exec":
		return RiskL2
	}

	if p.ExplicitRisk == RiskL1 {
		return RiskL1
	}
	if p.ActionType == "read" && p.ConnectorID != "" && p.ConnectorID != "web_search" && p.ConnectorID != "public_web" && p.ConnectorID != "weather" && p.ConnectorID != "stock" {
		return RiskL1
	}
	return RiskL0
}

// EvaluateProposal deterministically evaluates an ActionProposal against Emergency Stop, Taint/Injection,
// Outbound DLP, Standing Grants, and L0–L4 Risk Policy.
func (e *Engine) EvaluateProposal(prop ActionProposal, existingApprovalID string) EvaluationResult {
	norm, hash := CanonicalizeProposal(prop)

	e.mu.Lock()
	defer e.mu.Unlock()

	// 1. Check Global Emergency Stop (PERM-05, AT-10): block ALL L2/L3/L4 writes & external calls!
	if e.killSwitch.Active && norm.Risk != RiskL0 {
		reason := fmt.Sprintf("全局紧急停止已开启 (%s)，已阻断一切非公开只读操作", e.killSwitch.Reason)
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			StepID:       norm.StepID,
			ActionID:     norm.ActionID,
			ConnectorID:  norm.ConnectorID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         norm.Risk,
			Verdict:      VerdictDeny,
			ProposalHash: hash,
			Reason:       reason,
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      VerdictDeny,
			Risk:         norm.Risk,
			ProposalHash: hash,
			Reason:       reason,
			ErrorCode:    ErrCodeEmergencyStopped,
		}
	}

	// 2. Check L4 Prohibited / Mandatory Human Self-Service
	if norm.Risk == RiskL4 {
		verdict := VerdictDeny
		reason := "L4 高危或受限操作已被安全策略确定性拒绝"
		if norm.ActionType == "takeover" || strings.Contains(strings.ToLower(norm.Target), "captcha") || strings.Contains(strings.ToLower(norm.Target), "mfa") {
			verdict = VerdictRequireTakeover
			reason = "遇到验证码/MFA/本人核验门禁，已暂停并转交机主人工接管 (WAIT_EXTERNAL)"
		}
		if strings.Contains(norm.Target, "..") && (norm.Tool == "linux_exec" || norm.ActionType == "exec") {
			verdict = VerdictDeny
			reason = "blocked relative parent traversal '..' in shell command"
		}
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			StepID:       norm.StepID,
			ActionID:     norm.ActionID,
			ConnectorID:  norm.ConnectorID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         RiskL4,
			Verdict:      verdict,
			ProposalHash: hash,
			Reason:       reason,
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      verdict,
			Risk:         RiskL4,
			ProposalHash: hash,
			Reason:       reason,
			ErrorCode:    ErrCodePolicyDenied,
		}
	}

	// Also reject lexical ".." in shell commands deterministically
	if (norm.Tool == "linux_exec" || norm.ActionType == "exec") && strings.Contains(norm.Target, "..") {
		reason := "blocked relative parent traversal '..' in shell command"
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			ActionID:     norm.ActionID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         RiskL4,
			Verdict:      VerdictDeny,
			ProposalHash: hash,
			Reason:       reason,
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      VerdictDeny,
			Risk:         RiskL4,
			ProposalHash: hash,
			Reason:       reason,
			ErrorCode:    ErrCodePolicyDenied,
		}
	}

	// 3. Outbound DLP scan on external writes/sends (SEC-01, SEC-04)
	if norm.Risk == RiskL2 || norm.Risk == RiskL3 {
		paramBytes, _ := json.Marshal(norm.NormalizedParams)
		if okDLP, _, violations := e.dlp.ScanOutbound(norm.Target + "\n" + string(paramBytes)); !okDLP {
			reason := fmt.Sprintf("Outbound DLP blocked sensitive data exfiltration: %s", strings.Join(violations, ", "))
			e.appendAuditLocked(AuditEvent{
				WorkspaceID:  norm.WorkspaceID,
				RunID:        norm.RunID,
				StepID:       norm.StepID,
				ActionID:     norm.ActionID,
				ConnectorID:  norm.ConnectorID,
				Tool:         norm.Tool,
				ActionType:   norm.ActionType,
				Target:       norm.Target,
				Risk:         norm.Risk,
				Verdict:      VerdictDeny,
				ProposalHash: hash,
				Reason:       reason,
			})
			_ = e.saveStateLocked()
			return EvaluationResult{
				Verdict:      VerdictDeny,
				Risk:         norm.Risk,
				ProposalHash: hash,
				Reason:       reason,
				ErrorCode:    ErrCodePolicyDenied,
			}
		}
	}

	// 4. Prompt-Injection Taint Check (SEC-01, AT-06):
	// If the Run ingested hostile prompt-injected external data, NEVER allow silent L2/L3 writes — escalate!
	taint, hasTaint := e.promptGuard.GetTaint(norm.RunID)
	if norm.Tainted {
		hasTaint = true
		taint.Tainted = true
	}
	if hasTaint && taint.InjectionDetected && (norm.Risk == RiskL2 || norm.Risk == RiskL3) {
		reason := fmt.Sprintf("检测到外部内容含提示注入特征 (%s)，已阻断由不可信内容触发的敏感写入", strings.Join(taint.Findings, "; "))
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			StepID:       norm.StepID,
			ActionID:     norm.ActionID,
			ConnectorID:  norm.ConnectorID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         norm.Risk,
			Verdict:      VerdictDeny,
			ProposalHash: hash,
			Reason:       reason,
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      VerdictDeny,
			Risk:         norm.Risk,
			ProposalHash: hash,
			Reason:       reason,
			ErrorCode:    ErrCodePolicyDenied,
		}
	}

	// 5. L0 Public/Local Read -> Permit immediately
	if norm.Risk == RiskL0 {
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			StepID:       norm.StepID,
			ActionID:     norm.ActionID,
			ConnectorID:  norm.ConnectorID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         RiskL0,
			Verdict:      VerdictPermit,
			ProposalHash: hash,
			Reason:       "L0 public/local read permitted",
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      VerdictPermit,
			Risk:         RiskL0,
			ProposalHash: hash,
			Reason:       "allowed",
		}
	}

	// 6. If caller supplied an existingApprovalID, verify & atomically consume it if valid!
	if strings.TrimSpace(existingApprovalID) != "" {
		rec, err := e.consumeApprovedLocked(strings.TrimSpace(existingApprovalID), hash)
		if err == nil {
			e.appendAuditLocked(AuditEvent{
				WorkspaceID:  norm.WorkspaceID,
				RunID:        norm.RunID,
				StepID:       norm.StepID,
				ActionID:     norm.ActionID,
				ApprovalID:   rec.ID,
				ConnectorID:  norm.ConnectorID,
				Tool:         norm.Tool,
				ActionType:   norm.ActionType,
				Target:       norm.Target,
				Risk:         norm.Risk,
				Verdict:      VerdictPermit,
				ProposalHash: hash,
				Reason:       "consumed single-use user approval " + rec.ID,
				Actor:        rec.Actor,
			})
			_ = e.saveStateLocked()
			return EvaluationResult{
				Verdict:      VerdictPermit,
				Risk:         norm.Risk,
				ProposalHash: hash,
				Reason:       "approved via single-use ticket " + rec.ID,
				Approval:     cloneApproval(rec),
			}
		}
		pe, _ := err.(*PolicyError)
		code := ErrCodeApprovalMismatch
		if pe != nil {
			code = pe.Code
		}
		var curRec *ApprovalRecord
		if r, ok := e.approvals[strings.TrimSpace(existingApprovalID)]; ok {
			curRec = cloneApproval(r)
		}
		e.appendAuditLocked(AuditEvent{
			WorkspaceID:  norm.WorkspaceID,
			RunID:        norm.RunID,
			StepID:       norm.StepID,
			ActionID:     norm.ActionID,
			ApprovalID:   existingApprovalID,
			ConnectorID:  norm.ConnectorID,
			Tool:         norm.Tool,
			ActionType:   norm.ActionType,
			Target:       norm.Target,
			Risk:         norm.Risk,
			Verdict:      VerdictRequireApproval,
			ProposalHash: hash,
			Reason:       err.Error(),
		})
		_ = e.saveStateLocked()
		return EvaluationResult{
			Verdict:      VerdictRequireApproval,
			Risk:         norm.Risk,
			ProposalHash: hash,
			Reason:       err.Error(),
			Approval:     curRec,
			ErrorCode:    code,
		}
	}

	// 7. L1 / L2 Standing Scoped Grant check (PERM-04; bypassed if tainted external turn tries external connector write)
	if (norm.Risk == RiskL1 || norm.Risk == RiskL2) && !(hasTaint && norm.Risk == RiskL2 && norm.ConnectorID != "" && norm.ConnectorID != "workspace") {
		// Workspace-local reversible writes/exec without L3 sensitive patterns are permitted within sandbox
		if norm.ConnectorID == "" || norm.ConnectorID == "workspace" {
			e.appendAuditLocked(AuditEvent{
				WorkspaceID:  norm.WorkspaceID,
				RunID:        norm.RunID,
				StepID:       norm.StepID,
				ActionID:     norm.ActionID,
				ConnectorID:  "workspace",
				Tool:         norm.Tool,
				ActionType:   norm.ActionType,
				Target:       norm.Target,
				Risk:         norm.Risk,
				Verdict:      VerdictPermit,
				ProposalHash: hash,
				Reason:       "reversible isolated workspace operation permitted",
			})
			_ = e.saveStateLocked()
			return EvaluationResult{
				Verdict:      VerdictPermit,
				Risk:         norm.Risk,
				ProposalHash: hash,
				Reason:       "allowed",
			}
		}
		if grantID := e.matchAndConsumeStandingGrantLocked(norm); grantID != "" {
			e.appendAuditLocked(AuditEvent{
				WorkspaceID:  norm.WorkspaceID,
				RunID:        norm.RunID,
				StepID:       norm.StepID,
				ActionID:     norm.ActionID,
				ConnectorID:  norm.ConnectorID,
				Tool:         norm.Tool,
				ActionType:   norm.ActionType,
				Target:       norm.Target,
				Risk:         norm.Risk,
				Verdict:      VerdictPermit,
				ProposalHash: hash,
				Reason:       "permitted via scoped standing grant " + grantID,
			})
			_ = e.saveStateLocked()
			return EvaluationResult{
				Verdict:      VerdictPermit,
				Risk:         norm.Risk,
				ProposalHash: hash,
				Reason:       "permitted by standing grant",
				GrantID:      grantID,
			}
		}
	}

	// 8. L3 (or ungranted L1/L2) -> Create or reuse active pending ApprovalRecord with cryptographic ProposalHash + Nonce!
	apr := e.findOrCreateApprovalLocked(norm, hash)
	e.appendAuditLocked(AuditEvent{
		WorkspaceID:  norm.WorkspaceID,
		RunID:        norm.RunID,
		StepID:       norm.StepID,
		ActionID:     norm.ActionID,
		ApprovalID:   apr.ID,
		ConnectorID:  norm.ConnectorID,
		Tool:         norm.Tool,
		ActionType:   norm.ActionType,
		Target:       norm.Target,
		Risk:         norm.Risk,
		Verdict:      VerdictRequireApproval,
		ProposalHash: hash,
		Reason:       "awaiting explicit user approval",
	})
	_ = e.saveStateLocked()
	return EvaluationResult{
		Verdict:      VerdictRequireApproval,
		Risk:         norm.Risk,
		ProposalHash: hash,
		Reason:       "sensitive operation requires explicit user approval",
		Approval:     cloneApproval(apr),
	}
}

func (e *Engine) findOrCreateApprovalLocked(norm ActionProposal, hash string) *ApprovalRecord {
	now := time.Now()
	for _, existing := range e.approvals {
		if existing.WorkspaceID == norm.WorkspaceID &&
			existing.ProposalHash == hash &&
			existing.Status == ApprovalPending &&
			now.Before(existing.ExpiresAt) {
			return existing
		}
	}
	if len(e.approvals) >= 400 {
		for id, rec := range e.approvals {
			if rec.Status == ApprovalConsumed || rec.Status == ApprovalExpired || now.After(rec.ExpiresAt) {
				delete(e.approvals, id)
			}
		}
	}
	summary := strings.TrimSpace(norm.Summary)
	if summary == "" {
		summary = fmt.Sprintf("执行 %s (%s) -> %s", norm.Tool, norm.ActionType, truncateGuard(norm.Target, 64))
	}
	consequence := "该操作仅在您确认后执行一次；若目标对象、金额或正文发生任何变更，本审批单将自动作废。"
	if norm.Risk == RiskL3 {
		consequence = "高风险外部副作用操作（发送/邀请/删除/交易），一旦提交至外部服务将不可静默撤回。"
	}
	apr := &ApprovalRecord{
		ID:               randHexID("apr", 6),
		WorkspaceID:      norm.WorkspaceID,
		ActionID:         norm.ActionID,
		RunID:            norm.RunID,
		StepID:           norm.StepID,
		ConnectorID:      norm.ConnectorID,
		Account:          norm.Account,
		Tool:             norm.Tool,
		ActionType:       norm.ActionType,
		Target:           norm.Target,
		Domain:           norm.Domain,
		Summary:          summary,
		Consequence:      consequence,
		DiffPreview:      norm.DiffPreview,
		NormalizedParams: copyParamsMap(norm.NormalizedParams),
		ProposalHash:     hash,
		Risk:             norm.Risk,
		CostEstimate:     norm.CostEstimate,
		Revision:         1,
		Nonce:            randHexID("nc", 12),
		Status:           ApprovalPending,
		CreatedAt:        now,
		ExpiresAt:        now.Add(15 * time.Minute),
	}
	e.approvals[apr.ID] = apr
	return apr
}

// UpdateApprovalProposal increments Revision, rotates Nonce, recomputes ProposalHash, and resets Status to PENDING (AT-02).
func (e *Engine) UpdateApprovalProposal(approvalID string, updatedProp ActionProposal) (*ApprovalRecord, error) {
	norm, newHash := CanonicalizeProposal(updatedProp)
	e.mu.Lock()
	defer e.mu.Unlock()

	rec, ok := e.approvals[strings.TrimSpace(approvalID)]
	if !ok || rec == nil {
		return nil, &PolicyError{Code: ErrCodeApprovalMismatch, HTTPStatus: http.StatusNotFound, Message: "approval record not found"}
	}
	if rec.Status == ApprovalConsumed {
		return nil, &PolicyError{Code: ErrCodeApprovalMismatch, HTTPStatus: http.StatusConflict, Message: "consumed approval cannot be mutated"}
	}
	now := time.Now()
	rec.Target = norm.Target
	rec.Account = norm.Account
	rec.Domain = norm.Domain
	if norm.Summary != "" {
		rec.Summary = norm.Summary
	}
	rec.DiffPreview = norm.DiffPreview
	rec.NormalizedParams = copyParamsMap(norm.NormalizedParams)
	rec.CostEstimate = norm.CostEstimate
	rec.ProposalHash = newHash
	rec.Risk = norm.Risk
	rec.Revision++
	rec.Nonce = randHexID("nc", 12)
	rec.Status = ApprovalPending
	rec.ResolvedAt = nil
	rec.ExpiresAt = now.Add(15 * time.Minute)

	_ = e.saveStateLocked()
	return cloneApproval(rec), nil
}

// DecideApproval validates ProposalHash, Revision, Nonce, and Expiry before recording user decision (PERM-03, UX-05, AT-02).
func (e *Engine) DecideApproval(id string, approve bool, proposalHash string, revision int, nonce string, actor string, note string) (*ApprovalRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.killSwitch.Active && approve {
		return nil, &PolicyError{
			Code:        ErrCodeEmergencyStopped,
			HTTPStatus:  http.StatusConflict,
			Message:     "全局紧急停止开启期间禁止批准敏感写入操作",
			Retryable:   false,
			Remediation: "请先在安全中心解除紧急停止后再重新发起审批",
		}
	}

	rec, ok := e.approvals[strings.TrimSpace(id)]
	if !ok || rec == nil {
		return nil, &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusNotFound,
			Message:    fmt.Sprintf("审批单 %q 不存在", id),
		}
	}
	now := time.Now()
	if now.After(rec.ExpiresAt) {
		if rec.Status == ApprovalPending {
			rec.Status = ApprovalExpired
			_ = e.saveStateLocked()
		}
		return cloneApproval(rec), &PolicyError{
			Code:        ErrCodeApprovalExpired,
			HTTPStatus:  http.StatusGone,
			Message:     "审批单已超过有效期，需重新发起确认",
			Remediation: "请基于最新参数重新生成审批单",
		}
	}
	if rec.Status != ApprovalPending {
		return cloneApproval(rec), &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusConflict,
			Message:    fmt.Sprintf("审批单已处于 %s 状态，不可重复提交确认", rec.Status),
		}
	}
	if strings.TrimSpace(proposalHash) == "" || strings.TrimSpace(proposalHash) != rec.ProposalHash {
		return cloneApproval(rec), &PolicyError{
			Code:        ErrCodeApprovalMismatch,
			HTTPStatus:  http.StatusConflict,
			Message:     "审批参数哈希不匹配（收件人、金额或内容已变更），旧审批自动失效",
			Remediation: "请刷新审批面板核对最新对象与内容后再确认",
		}
	}
	if revision <= 0 || revision != rec.Revision {
		return cloneApproval(rec), &PolicyError{
			Code:        ErrCodeApprovalMismatch,
			HTTPStatus:  http.StatusConflict,
			Message:     fmt.Sprintf("审批版本号过期 (expected rev=%d, got rev=%d)", rec.Revision, revision),
			Remediation: "请刷新查看最新版本审批单",
		}
	}
	if strings.TrimSpace(nonce) == "" || strings.TrimSpace(nonce) != rec.Nonce {
		return cloneApproval(rec), &PolicyError{
			Code:        ErrCodeApprovalMismatch,
			HTTPStatus:  http.StatusConflict,
			Message:     "一次性审批安全令牌 (nonce) 不匹配或已失效",
			Remediation: "请使用最新审批面板重新确认",
		}
	}

	if approve {
		rec.Status = ApprovalApproved
	} else {
		rec.Status = ApprovalDenied
	}
	rec.ResolvedAt = &now
	rec.Actor = strings.TrimSpace(actor)
	if rec.Actor == "" {
		rec.Actor = "user"
	}
	rec.Note = e.dlp.Redact(note)

	verdict := VerdictDeny
	reason := "user denied approval"
	if approve {
		verdict = VerdictPermit
		reason = "user explicitly approved single-use proposal"
	}
	e.appendAuditLocked(AuditEvent{
		WorkspaceID:  rec.WorkspaceID,
		RunID:        rec.RunID,
		StepID:       rec.StepID,
		ActionID:     rec.ActionID,
		ApprovalID:   rec.ID,
		ConnectorID:  rec.ConnectorID,
		Tool:         rec.Tool,
		ActionType:   rec.ActionType,
		Target:       rec.Target,
		Risk:         rec.Risk,
		Verdict:      verdict,
		ProposalHash: rec.ProposalHash,
		Reason:       reason,
		Actor:        rec.Actor,
	})
	_ = e.saveStateLocked()
	return cloneApproval(rec), nil
}

// ConsumeApprovedExecution atomically consumes an APPROVED record strictly once for the exact ProposalHash (AT-02).
func (e *Engine) ConsumeApprovedExecution(approvalID string, expectedProposalHash string) (*ApprovalRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.consumeApprovedLocked(approvalID, expectedProposalHash)
	if err != nil {
		return nil, err
	}
	_ = e.saveStateLocked()
	return cloneApproval(rec), nil
}

func (e *Engine) consumeApprovedLocked(approvalID string, expectedProposalHash string) (*ApprovalRecord, error) {
	if e.killSwitch.Active {
		return nil, &PolicyError{
			Code:       ErrCodeEmergencyStopped,
			HTTPStatus: http.StatusConflict,
			Message:    "Emergency Stop active: blocked execution consumption",
		}
	}
	rec, ok := e.approvals[strings.TrimSpace(approvalID)]
	if !ok || rec == nil {
		return nil, &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusNotFound,
			Message:    "approval ticket not found",
		}
	}
	now := time.Now()
	if now.After(rec.ExpiresAt) {
		rec.Status = ApprovalExpired
		return nil, &PolicyError{
			Code:       ErrCodeApprovalExpired,
			HTTPStatus: http.StatusGone,
			Message:    "approval ticket expired",
		}
	}
	if expectedProposalHash != "" && rec.ProposalHash != expectedProposalHash {
		return nil, &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusConflict,
			Message:    "ticket target/proposal_hash mismatch: approved payload differs from execution payload",
		}
	}
	if rec.Status == ApprovalConsumed {
		return nil, &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusConflict,
			Message:    "single-use approval ticket was already consumed",
		}
	}
	if rec.Status != ApprovalApproved {
		return nil, &PolicyError{
			Code:       ErrCodeApprovalMismatch,
			HTTPStatus: http.StatusConflict,
			Message:    fmt.Sprintf("ticket status is %s (awaiting user approval)", rec.Status),
		}
	}
	rec.Status = ApprovalConsumed
	rec.ConsumedAt = &now
	rec.InFlightState = "SUBMITTED"
	return rec, nil
}

// RecordActionReceipt updates the external execution receipt / verification state for an approval/action (AT-03, AT-10).
func (e *Engine) RecordActionReceipt(approvalID, receiptID, inFlightState string) (*ApprovalRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	rec, ok := e.approvals[strings.TrimSpace(approvalID)]
	if !ok || rec == nil {
		return nil, fmt.Errorf("approval %q not found", approvalID)
	}
	if receiptID != "" {
		rec.ReceiptID = strings.TrimSpace(receiptID)
	}
	if inFlightState != "" {
		rec.InFlightState = strings.TrimSpace(inFlightState)
	}
	e.appendAuditLocked(AuditEvent{
		WorkspaceID:  rec.WorkspaceID,
		RunID:        rec.RunID,
		StepID:       rec.StepID,
		ActionID:     rec.ActionID,
		ApprovalID:   rec.ID,
		ConnectorID:  rec.ConnectorID,
		Tool:         rec.Tool,
		ActionType:   rec.ActionType,
		Target:       rec.Target,
		Risk:         rec.Risk,
		Verdict:      VerdictPermit,
		ProposalHash: rec.ProposalHash,
		ReceiptID:    rec.ReceiptID,
		Reason:       fmt.Sprintf("receipt updated (state=%s)", rec.InFlightState),
	})
	_ = e.saveStateLocked()
	return cloneApproval(rec), nil
}

// CreateStandingGrant registers a bounded L1 or L2 standing grant; L3/L4 standing grants are strictly rejected (PERM-02, PERM-04).
func (e *Engine) CreateStandingGrant(g StandingGrant) (*StandingGrant, error) {
	if g.MaxRisk != RiskL1 && g.MaxRisk != RiskL2 {
		return nil, &PolicyError{
			Code:       ErrCodePolicyDenied,
			HTTPStatus: http.StatusBadRequest,
			Message:    fmt.Sprintf("风险等级 %s 不允许设置常驻自动放行许可（仅限 L1/L2）", g.MaxRisk),
		}
	}
	if strings.TrimSpace(g.ConnectorID) == "" {
		return nil, &PolicyError{
			Code:       ErrCodePolicyDenied,
			HTTPStatus: http.StatusBadRequest,
			Message:    "connector_id 不能为空",
		}
	}
	if g.WorkspaceID == "" {
		g.WorkspaceID = "personal"
	}
	if g.ID == "" {
		g.ID = randHexID("grt", 6)
	}
	g.ConnectorID = strings.ToLower(strings.TrimSpace(g.ConnectorID))
	for i := range g.ToolAllowlist {
		g.ToolAllowlist[i] = strings.ToLower(strings.TrimSpace(g.ToolAllowlist[i]))
	}
	for i := range g.DomainAllowlist {
		g.DomainAllowlist[i] = strings.ToLower(strings.TrimSpace(g.DomainAllowlist[i]))
	}
	g.CreatedAt = time.Now()
	g.Revoked = false

	e.mu.Lock()
	defer e.mu.Unlock()
	cp := cloneGrant(&g)
	e.grants[cp.ID] = cp
	e.appendAuditLocked(AuditEvent{
		WorkspaceID: cp.WorkspaceID,
		ConnectorID: cp.ConnectorID,
		Tool:        strings.Join(cp.ToolAllowlist, ","),
		ActionType:  "grant.create",
		Target:      strings.Join(cp.DomainAllowlist, ","),
		Risk:        cp.MaxRisk,
		Verdict:     VerdictPermit,
		Reason:      fmt.Sprintf("created standing grant %s (max_calls=%d)", cp.ID, cp.MaxCalls),
	})
	_ = e.saveStateLocked()
	return cloneGrant(cp), nil
}

func (e *Engine) RevokeStandingGrant(grantID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	g, ok := e.grants[strings.TrimSpace(grantID)]
	if !ok || g == nil {
		return false
	}
	g.Revoked = true
	e.appendAuditLocked(AuditEvent{
		WorkspaceID: g.WorkspaceID,
		ConnectorID: g.ConnectorID,
		Tool:        strings.Join(g.ToolAllowlist, ","),
		ActionType:  "grant.revoke",
		Target:      g.ID,
		Risk:        g.MaxRisk,
		Verdict:     VerdictDeny,
		Reason:      "user revoked standing grant",
	})
	_ = e.saveStateLocked()
	return true
}

func (e *Engine) RevokeGrantsByConnector(workspaceID, connectorID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	conn := strings.ToLower(strings.TrimSpace(connectorID))
	count := 0
	for _, g := range e.grants {
		if g == nil || g.Revoked {
			continue
		}
		if (workspaceID == "" || g.WorkspaceID == workspaceID) && g.ConnectorID == conn {
			g.Revoked = true
			count++
		}
	}
	if count > 0 {
		_ = e.saveStateLocked()
	}
	return count
}

func (e *Engine) ListStandingGrants(workspaceID string) []*StandingGrant {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*StandingGrant, 0, len(e.grants))
	for _, g := range e.grants {
		if g == nil {
			continue
		}
		if workspaceID != "" && g.WorkspaceID != workspaceID {
			continue
		}
		out = append(out, cloneGrant(g))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (e *Engine) matchAndConsumeStandingGrantLocked(norm ActionProposal) string {
	now := time.Now()
	for _, g := range e.grants {
		if g == nil || g.Revoked {
			continue
		}
		if g.WorkspaceID != norm.WorkspaceID || g.ConnectorID != norm.ConnectorID {
			continue
		}
		if norm.Risk == RiskL2 && g.MaxRisk != RiskL2 {
			continue
		}
		if g.ExpiresAt != nil && now.After(*g.ExpiresAt) {
			continue
		}
		if g.MaxCalls > 0 && g.UsedCalls >= g.MaxCalls {
			continue
		}
		if len(g.ToolAllowlist) > 0 && !sliceMatches(g.ToolAllowlist, norm.Tool) {
			continue
		}
		if len(g.DomainAllowlist) > 0 && (norm.Domain == "" || !sliceMatches(g.DomainAllowlist, norm.Domain)) {
			continue
		}
		g.UsedCalls++
		return g.ID
	}
	return ""
}

func sliceMatches(allow []string, val string) bool {
	for _, item := range allow {
		if item == "*" || item == val {
			return true
		}
	}
	return false
}

// EmergencyStop immediately activates the persistent kill switch, freezes all credential leases,
// cancels all PENDING approvals, and transitions SUBMITTED in-flight actions to VERIFYING (PERM-05, AT-10).
func (e *Engine) EmergencyStop(reason, actor string) KillSwitchStatus {
	e.mu.Lock()
	now := time.Now()
	if strings.TrimSpace(reason) == "" {
		reason = "user triggered emergency stop"
	}
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}
	frozenCnt := 0
	if e.vaultMgr != nil {
		frozenCnt = e.vaultMgr.FreezeAllLeases()
	}

	var verifyingIDs []string
	cancelledCnt := 0
	for _, rec := range e.approvals {
		if rec == nil {
			continue
		}
		if rec.Status == ApprovalPending || rec.Status == ApprovalApproved {
			rec.Status = ApprovalDenied
			rec.Note = "cancelled by Emergency Stop"
			rec.ResolvedAt = &now
			cancelledCnt++
		} else if rec.Status == ApprovalConsumed && rec.InFlightState == "SUBMITTED" {
			rec.InFlightState = "VERIFYING"
			verifyingIDs = append(verifyingIDs, rec.ActionID)
		}
	}

	e.killSwitch = KillSwitchStatus{
		Active:              true,
		Reason:              reason,
		TriggeredBy:         actor,
		TriggeredAt:         &now,
		FrozenLeases:        frozenCnt,
		VerifyingActionIDs:  verifyingIDs,
		CancelledPendingCnt: cancelledCnt,
	}
	e.appendAuditLocked(AuditEvent{
		WorkspaceID: "global",
		Tool:        "security.kill_switch",
		ActionType:  "emergency_stop",
		Target:      fmt.Sprintf("frozen_leases=%d, verifying_in_flight=%d", frozenCnt, len(verifyingIDs)),
		Risk:        RiskL3,
		Verdict:     VerdictDeny,
		Reason:      reason,
		Actor:       actor,
	})
	_ = e.saveStateLocked()
	statusCopy := cloneKillSwitch(e.killSwitch)
	cb := e.onEmergencyStop
	e.mu.Unlock()

	if cb != nil {
		cb(statusCopy)
	}
	return statusCopy
}

// ResumeOperations clears the Emergency Stop flag after explicit user confirmation while keeping previously revoked leases expired.
func (e *Engine) ResumeOperations(actor string) KillSwitchStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}
	e.killSwitch.Active = false
	e.killSwitch.ResumedAt = &now
	if e.vaultMgr != nil {
		e.vaultMgr.UnfreezeLeases()
	}
	e.appendAuditLocked(AuditEvent{
		WorkspaceID: "global",
		Tool:        "security.kill_switch",
		ActionType:  "resume_operations",
		Target:      "operations_resumed",
		Risk:        RiskL2,
		Verdict:     VerdictPermit,
		Reason:      "Emergency Stop lifted by user",
		Actor:       actor,
	})
	_ = e.saveStateLocked()
	return cloneKillSwitch(e.killSwitch)
}

func (e *Engine) GetKillSwitchStatus() KillSwitchStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return cloneKillSwitch(e.killSwitch)
}

func (e *Engine) GetApproval(id string) *ApprovalRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rec, ok := e.approvals[strings.TrimSpace(id)]
	if !ok || rec == nil {
		return nil
	}
	cp := cloneApproval(rec)
	if time.Now().After(cp.ExpiresAt) && cp.Status == ApprovalPending {
		cp.Status = ApprovalExpired
	}
	return cp
}

func (e *Engine) ListApprovals(workspaceID string, statusFilter string) []*ApprovalRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := time.Now()
	out := make([]*ApprovalRecord, 0, len(e.approvals))
	for _, rec := range e.approvals {
		if rec == nil {
			continue
		}
		if workspaceID != "" && rec.WorkspaceID != workspaceID {
			continue
		}
		cp := cloneApproval(rec)
		if now.After(cp.ExpiresAt) && cp.Status == ApprovalPending {
			cp.Status = ApprovalExpired
		}
		if statusFilter != "" && !strings.EqualFold(string(cp.Status), statusFilter) {
			continue
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (e *Engine) ListAuditEvents(workspaceID string, limit int) []AuditEvent {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []AuditEvent
	for i := len(e.recentLogs) - 1; i >= 0 && len(out) < limit; i-- {
		ev := e.recentLogs[i]
		if workspaceID != "" && ev.WorkspaceID != workspaceID && ev.WorkspaceID != "global" {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// ExportAudit exports redacted audit logs for workspaceID in "json" or "csv" format (PERM-06).
func (e *Engine) ExportAudit(workspaceID string, format string, limit int) ([]byte, error) {
	events := e.ListAuditEvents(workspaceID, limit)
	if strings.EqualFold(format, "csv") {
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"event_id", "sequence", "timestamp", "workspace_id", "run_id", "action_id", "approval_id", "connector_id", "tool", "action_type", "risk", "verdict", "proposal_hash", "receipt_id", "target", "reason", "actor"})
		for _, ev := range events {
			_ = w.Write([]string{
				ev.EventID,
				fmt.Sprintf("%d", ev.Sequence),
				ev.Timestamp.Format(time.RFC3339),
				ev.WorkspaceID,
				ev.RunID,
				ev.ActionID,
				ev.ApprovalID,
				ev.ConnectorID,
				ev.Tool,
				ev.ActionType,
				string(ev.Risk),
				string(ev.Verdict),
				ev.ProposalHash,
				ev.ReceiptID,
				ev.Target,
				ev.Reason,
				ev.Actor,
			})
		}
		w.Flush()
		return buf.Bytes(), w.Error()
	}
	return json.MarshalIndent(events, "", "  ")
}

// RecordAccessViolation logs an unauthorized cross-workspace / ACL violation (403 FORBIDDEN)
// onto the target owner workspace's audit trail so the owner can audit intrusion attempts (SEC-03, AT-05).
func (e *Engine) RecordAccessViolation(ownerWorkspaceID, callerWorkspaceID, resourceType, resourceID, detail string) AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	ws := strings.TrimSpace(ownerWorkspaceID)
	if ws == "" {
		ws = "global"
	}
	ev := AuditEvent{
		WorkspaceID: ws,
		Tool:        "acl." + strings.TrimSpace(resourceType),
		ActionType:  "cross_workspace_read",
		Target:      fmt.Sprintf("%s/%s (from workspace=%s)", resourceType, resourceID, callerWorkspaceID),
		Risk:        RiskL4,
		Verdict:     VerdictDeny,
		Reason:      fmt.Sprintf("403 FORBIDDEN: unauthorized access from workspace %q (%s)", callerWorkspaceID, detail),
		Actor:       callerWorkspaceID,
	}
	e.appendAuditLocked(ev)
	_ = e.saveStateLocked()
	if len(e.recentLogs) > 0 {
		return e.recentLogs[len(e.recentLogs)-1]
	}
	return ev
}

// WipeWorkspace clears policy approvals and grants for a workspace or everything if workspaceID == "" (SEC-05).
func (e *Engine) WipeWorkspace(workspaceID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if workspaceID == "" {
		e.approvals = make(map[string]*ApprovalRecord)
		e.grants = make(map[string]*StandingGrant)
		e.recentLogs = nil
		e.killSwitch = KillSwitchStatus{}
		_ = os.Remove(e.stateFile)
		_ = os.Remove(e.auditFile)
		return nil
	}
	for id, rec := range e.approvals {
		if rec != nil && rec.WorkspaceID == workspaceID {
			delete(e.approvals, id)
		}
	}
	for id, g := range e.grants {
		if g != nil && g.WorkspaceID == workspaceID {
			delete(e.grants, id)
		}
	}
	return e.saveStateLocked()
}

func copyParamsMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	raw, _ := json.Marshal(in)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func cloneApproval(r *ApprovalRecord) *ApprovalRecord {
	if r == nil {
		return nil
	}
	cp := *r
	cp.NormalizedParams = copyParamsMap(r.NormalizedParams)
	if r.ResolvedAt != nil {
		t := *r.ResolvedAt
		cp.ResolvedAt = &t
	}
	if r.ConsumedAt != nil {
		t := *r.ConsumedAt
		cp.ConsumedAt = &t
	}
	return &cp
}

func cloneGrant(g *StandingGrant) *StandingGrant {
	if g == nil {
		return nil
	}
	cp := *g
	if g.ToolAllowlist != nil {
		cp.ToolAllowlist = append([]string(nil), g.ToolAllowlist...)
	}
	if g.DomainAllowlist != nil {
		cp.DomainAllowlist = append([]string(nil), g.DomainAllowlist...)
	}
	if g.ExpiresAt != nil {
		t := *g.ExpiresAt
		cp.ExpiresAt = &t
	}
	return &cp
}

func cloneKillSwitch(k KillSwitchStatus) KillSwitchStatus {
	cp := k
	if k.TriggeredAt != nil {
		t := *k.TriggeredAt
		cp.TriggeredAt = &t
	}
	if k.ResumedAt != nil {
		t := *k.ResumedAt
		cp.ResumedAt = &t
	}
	if k.VerifyingActionIDs != nil {
		cp.VerifyingActionIDs = append([]string(nil), k.VerifyingActionIDs...)
	}
	return cp
}
