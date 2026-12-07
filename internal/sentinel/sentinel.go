package sentinel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/vault"
)

type Decision string

const (
	DecisionAllow           Decision = "ALLOW"
	DecisionRequireApproval Decision = "REQUIRE_APPROVAL"
	DecisionBlock           Decision = "BLOCK"
)

type ApprovalStatus string

const (
	StatusPending  ApprovalStatus = "PENDING"
	StatusApproved ApprovalStatus = "APPROVED"
	StatusDenied   ApprovalStatus = "DENIED"
	StatusExpired  ApprovalStatus = "EXPIRED"
)

// ApprovalTicket preserves full backward compatibility for V6 callers while exposing V7 ProposalHash, Revision & Nonce!
type ApprovalTicket struct {
	ID           string         `json:"id"`
	ActionType   string         `json:"action_type"`
	Target       string         `json:"target"`
	Summary      string         `json:"summary"`
	RiskLevel    string         `json:"risk_level"`
	ProposalHash string         `json:"proposal_hash,omitempty"`
	Revision     int            `json:"revision,omitempty"`
	Nonce        string         `json:"nonce,omitempty"`
	Status       ApprovalStatus `json:"status"`
	CreatedAt    time.Time      `json:"created_at"`
	ExpiresAt    time.Time      `json:"expires_at"`
	ResolvedAt   *time.Time     `json:"resolved_at,omitempty"`
	Note         string         `json:"note,omitempty"`
	Consumed     bool           `json:"consumed"`
}

type AuditRecord struct {
	Timestamp    time.Time `json:"timestamp"`
	ActionType   string    `json:"action_type"`
	Target       string    `json:"target"`
	Decision     Decision  `json:"decision"`
	Reason       string    `json:"reason"`
	TicketID     string    `json:"ticket_id,omitempty"`
	RiskLevel    string    `json:"risk_level,omitempty"`
	ProposalHash string    `json:"proposal_hash,omitempty"`
}

// Gatekeeper bridges legacy V6 Sentinel calls onto the persistent V7 deterministic policy.Engine & vault.Manager.
type Gatekeeper struct {
	workspaceDir string
	realWsDir    string
	policyEng    *policy.Engine
	vaultMgr     *vault.Manager
}

func NewGatekeeper(workspaceDir string) *Gatekeeper {
	absWs, err := filepath.Abs(workspaceDir)
	if err != nil {
		absWs = workspaceDir
	}
	_ = os.MkdirAll(absWs, 0o755)
	realWs := absWs
	if eval, err := filepath.EvalSymlinks(absWs); err == nil {
		realWs = eval
	}
	policyDir := filepath.Join(filepath.Dir(realWs), "policy_data")
	vm, _ := vault.NewManager(policyDir)
	pe, _ := policy.NewEngine(policyDir, vm)
	return &Gatekeeper{
		workspaceDir: absWs,
		realWsDir:    realWs,
		policyEng:    pe,
		vaultMgr:     vm,
	}
}

func NewGatekeeperWithPolicy(workspaceDir string, pe *policy.Engine, vm *vault.Manager) *Gatekeeper {
	absWs, err := filepath.Abs(workspaceDir)
	if err != nil {
		absWs = workspaceDir
	}
	_ = os.MkdirAll(absWs, 0o755)
	realWs := absWs
	if eval, err := filepath.EvalSymlinks(absWs); err == nil {
		realWs = eval
	}
	if vm == nil && pe != nil {
		vm = pe.Vault()
	}
	if pe == nil {
		policyDir := filepath.Join(filepath.Dir(realWs), "policy_data")
		vm, _ = vault.NewManager(policyDir)
		pe, _ = policy.NewEngine(policyDir, vm)
	}
	return &Gatekeeper{
		workspaceDir: absWs,
		realWsDir:    realWs,
		policyEng:    pe,
		vaultMgr:     vm,
	}
}

func (g *Gatekeeper) PolicyEngine() *policy.Engine { return g.policyEng }
func (g *Gatekeeper) VaultManager() *vault.Manager { return g.vaultMgr }

// ValidateWorkspacePath ensures relPath strictly stays inside workspaceDir, preventing both
// "../" lexical traversal AND symlink escape attacks (via filepath.EvalSymlinks).
func (g *Gatekeeper) ValidateWorkspacePath(relPath string) (string, error) {
	cleaned := strings.TrimSpace(relPath)
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return g.realWsDir, nil
	}
	cleaned = strings.TrimPrefix(cleaned, "/")
	target := filepath.Clean(filepath.Join(g.realWsDir, cleaned))
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("sentinel blocked invalid path: %w", err)
	}
	wsPrefix := g.realWsDir + string(filepath.Separator)
	if absTarget != g.realWsDir && !strings.HasPrefix(absTarget, wsPrefix) {
		return "", fmt.Errorf("sentinel policy violation: path %q escapes isolated workspace", relPath)
	}

	probe := absTarget
	for {
		if resolved, err := filepath.EvalSymlinks(probe); err == nil {
			if resolved != g.realWsDir && !strings.HasPrefix(resolved, wsPrefix) {
				return "", fmt.Errorf("sentinel policy violation: symlink in %q escapes isolated workspace", relPath)
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return absTarget, nil
}

// EvaluateCommand inspects a local Linux shell command before execution inside the workspace via policy.Engine.
func (g *Gatekeeper) EvaluateCommand(command string, approvalTicketID string) (Decision, string, *ApprovalTicket) {
	cmdTrim := strings.TrimSpace(command)
	res := g.policyEng.EvaluateProposal(policy.ActionProposal{
		WorkspaceID: "personal",
		ConnectorID: "workspace",
		Tool:        "linux_exec",
		ActionType:  "exec",
		Target:      cmdTrim,
		Summary:     fmt.Sprintf("执行本地受控工作站命令: %s", cmdTrim),
	}, approvalTicketID)

	switch res.Verdict {
	case policy.VerdictPermit:
		return DecisionAllow, res.Reason, nil
	case policy.VerdictRequireApproval:
		return DecisionRequireApproval, res.Reason, fromApprovalRecord(res.Approval)
	default:
		return DecisionBlock, res.Reason, nil
	}
}

// EvaluateAmooDelegation checks if an Amoo local phone action touches payment/orders/transfers via policy.Engine.
func (g *Gatekeeper) EvaluateAmooDelegation(taskPrompt string, approvalTicketID string) (Decision, string, *ApprovalTicket) {
	promptTrim := strings.TrimSpace(taskPrompt)
	prop := policy.ActionProposal{
		WorkspaceID: "personal",
		ConnectorID: "amoo_bridge",
		Tool:        "amoo_delegate",
		ActionType:  "exec",
		Target:      promptTrim,
		Summary:     fmt.Sprintf("委托本机助理执行动作: %s", promptTrim),
	}
	// Standard low-sensitivity Amoo jump (non-L3/L4) is L2 allowed locally unless KillSwitch is active
	if policy.ClassifyRisk(prop) == policy.RiskL2 {
		prop.ConnectorID = "workspace"
		prop.Tool = "amoo_delegate"
	}
	res := g.policyEng.EvaluateProposal(prop, approvalTicketID)
	switch res.Verdict {
	case policy.VerdictPermit:
		return DecisionAllow, res.Reason, nil
	case policy.VerdictRequireApproval:
		return DecisionRequireApproval, res.Reason, fromApprovalRecord(res.Approval)
	default:
		return DecisionBlock, res.Reason, nil
	}
}

func (g *Gatekeeper) FindOrCreateTicket(actionType, target, summary, riskLevel string) *ApprovalTicket {
	return g.CreateTicket(actionType, target, summary, riskLevel)
}

func (g *Gatekeeper) CreateTicket(actionType, target, summary, riskLevel string) *ApprovalTicket {
	risk := policy.RiskL3
	if strings.EqualFold(riskLevel, "L2") || strings.EqualFold(riskLevel, "MEDIUM") {
		risk = policy.RiskL2
	}
	res := g.policyEng.EvaluateProposal(policy.ActionProposal{
		WorkspaceID:  "personal",
		ConnectorID:  actionType,
		Tool:         actionType,
		ActionType:   "send",
		Target:       strings.TrimSpace(target),
		Summary:      summary,
		ExplicitRisk: risk,
	}, "")
	return fromApprovalRecord(res.Approval)
}

func (g *Gatekeeper) ResolveTicket(id string, approve bool, note string) (*ApprovalTicket, error) {
	rec := g.policyEng.GetApproval(id)
	if rec == nil {
		return nil, fmt.Errorf("ticket %q not found", id)
	}
	decided, err := g.policyEng.DecideApproval(id, approve, rec.ProposalHash, rec.Revision, rec.Nonce, "user", note)
	if err != nil {
		return fromApprovalRecord(decided), err
	}
	return fromApprovalRecord(decided), nil
}

// ConsumeApproval enforces single-use, non-expired, action-matched AND target/hash-bound verification!
func (g *Gatekeeper) ConsumeApproval(id string, expectedAction string, expectedTarget string) (bool, string) {
	rec := g.policyEng.GetApproval(id)
	if rec == nil {
		return false, "approval ticket not found"
	}
	if expectedAction != "" && rec.Tool != expectedAction && rec.ActionType != expectedAction {
		return false, fmt.Sprintf("ticket action mismatch: expected %s, got %s", expectedAction, rec.Tool)
	}
	if expectedTarget != "" && strings.TrimSpace(rec.Target) != strings.TrimSpace(expectedTarget) {
		return false, "ticket target mismatch: approved payload differs from requested execution target"
	}
	_, err := g.policyEng.ConsumeApprovedExecution(id, rec.ProposalHash)
	if err != nil {
		return false, err.Error()
	}
	return true, "ok"
}

func (g *Gatekeeper) GetTicket(id string) *ApprovalTicket {
	return fromApprovalRecord(g.policyEng.GetApproval(id))
}

func (g *Gatekeeper) ListTickets() []*ApprovalTicket {
	recs := g.policyEng.ListApprovals("", "")
	out := make([]*ApprovalTicket, 0, len(recs))
	for _, r := range recs {
		if tk := fromApprovalRecord(r); tk != nil {
			out = append(out, tk)
		}
	}
	return out
}

func (g *Gatekeeper) ListAudit(limit int) []AuditRecord {
	evs := g.policyEng.ListAuditEvents("", limit)
	out := make([]AuditRecord, 0, len(evs))
	for _, ev := range evs {
		dec := DecisionBlock
		switch ev.Verdict {
		case policy.VerdictPermit:
			dec = DecisionAllow
		case policy.VerdictRequireApproval, policy.VerdictRequireTakeover:
			dec = DecisionRequireApproval
		}
		out = append(out, AuditRecord{
			Timestamp:    ev.Timestamp,
			ActionType:   ev.Tool,
			Target:       ev.Target,
			Decision:     dec,
			Reason:       ev.Reason,
			TicketID:     ev.ApprovalID,
			RiskLevel:    string(ev.Risk),
			ProposalHash: ev.ProposalHash,
		})
	}
	return out
}

func fromApprovalRecord(r *policy.ApprovalRecord) *ApprovalTicket {
	if r == nil {
		return nil
	}
	st := StatusPending
	consumed := false
	switch r.Status {
	case policy.ApprovalApproved:
		st = StatusApproved
	case policy.ApprovalConsumed:
		st = StatusApproved
		consumed = true
	case policy.ApprovalDenied:
		st = StatusDenied
	case policy.ApprovalExpired:
		st = StatusExpired
	}
	riskStr := string(r.Risk)
	if r.Risk == policy.RiskL3 || r.Risk == policy.RiskL4 {
		riskStr = "HIGH"
	}
	return &ApprovalTicket{
		ID:           r.ID,
		ActionType:   r.Tool,
		Target:       r.Target,
		Summary:      r.Summary,
		RiskLevel:    riskStr,
		ProposalHash: r.ProposalHash,
		Revision:     r.Revision,
		Nonce:        r.Nonce,
		Status:       st,
		CreatedAt:    r.CreatedAt,
		ExpiresAt:    r.ExpiresAt,
		ResolvedAt:   r.ResolvedAt,
		Note:         r.Note,
		Consumed:     consumed,
	}
}
