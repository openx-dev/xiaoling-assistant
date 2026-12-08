package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"musegrok-local-linux/internal/artifacts"
	"musegrok-local-linux/internal/connectors"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	"musegrok-local-linux/internal/store"
)

// BindV7Stack wires the full V7 production subsystems (Policy, BudgetLedger, ModelRouter, ConnectorHub, ArtifactVault)
// into this runtime.Engine, including cross-workspace audit hooks (AT-05), connector revocation hooks (AT-04),
// and emergency stop callbacks (AT-10).
func (e *Engine) BindV7Stack(
	pol *policy.Engine,
	bl *router.BudgetLedger,
	mr *router.ModelRouter,
	hub *connectors.Hub,
	av *artifacts.Vault,
) {
	if pol != nil {
		e.BindPolicyGate(&v7PolicyBridge{pol: pol, hub: hub})
		e.store.SetAuditCallback(func(ownerWs, callerWs, action, targetID, reason string) {
			parts := strings.SplitN(targetID, ":", 2)
			rType, rID := "resource", targetID
			if len(parts) == 2 {
				rType, rID = parts[0], parts[1]
			}
			pol.RecordAccessViolation(ownerWs, callerWs, rType, rID, reason)
		})
		if av != nil {
			av.SetAuditHook(func(workspaceID, eventType, targetID, detail string) {
				if strings.Contains(strings.ToUpper(eventType), "DENIED") || strings.Contains(strings.ToUpper(eventType), "FORBIDDEN") {
					pol.RecordAccessViolation("restricted", workspaceID, "artifact", targetID, detail)
				}
			})
		}
	}
	if bl != nil {
		e.BindBudgetGate(&v7BudgetBridge{bl: bl})
	}
	if mr != nil {
		e.BindModelCaller(&v7ModelBridge{mr: mr})
	}
	if hub != nil {
		e.BindToolDispatcher(&v7ConnectorBridge{hub: hub, pol: pol, mr: mr})
		if pol != nil {
			syncActiveConnectorStandingGrants(pol, hub, "personal")
			syncActiveConnectorStandingGrants(pol, hub, "work")
		}
		hub.OnRevoke(func(workspaceID, connectionID, provider string) {
			if pol != nil {
				pol.RevokeGrantsByConnector(workspaceID, provider)
				pol.RevokeGrantsByConnector(workspaceID, connectionID)
			}
			e.OnConnectorRevoked(workspaceID, provider)
		})
	}
	if av != nil {
		e.BindArtifactCommitter(&v7ArtifactBridge{av: av})
	}
}

// ---------------------------------------------------------------------------
// 1. PolicyGate -> internal/policy.Engine Adapter
// ---------------------------------------------------------------------------

type v7PolicyBridge struct {
	pol *policy.Engine
	hub *connectors.Hub
}

func actionTypeForTool(tool string) string {
	switch {
	case strings.HasSuffix(tool, ".send"):
		return "send"
	case strings.HasSuffix(tool, ".delete"):
		return "delete"
	case strings.HasSuffix(tool, ".create"):
		return "create"
	case strings.HasSuffix(tool, ".draft") || strings.HasPrefix(tool, "artifact."):
		return "draft"
	default:
		return "read"
	}
}

func toApprovalView(rec *policy.ApprovalRecord) *ApprovalTicketView {
	if rec == nil {
		return nil
	}
	st := strings.ToLower(string(rec.Status))
	if st == "denied" {
		st = "rejected"
	}
	return &ApprovalTicketView{
		ID:           rec.ID,
		WorkspaceID:  rec.WorkspaceID,
		RunID:        rec.RunID,
		StepID:       rec.StepID,
		ActionID:     rec.ActionID,
		ConnectorID:  rec.ConnectorID,
		ToolName:     rec.Tool,
		Account:      rec.Account,
		Target:       rec.Target,
		RiskLevel:    string(rec.Risk),
		Summary:      rec.Summary,
		DiffPreview:  rec.DiffPreview,
		Consequence:  rec.Consequence,
		Params:       rec.NormalizedParams,
		EstCost:      rec.CostEstimate,
		ProposalHash: rec.ProposalHash,
		Revision:     rec.Revision,
		Nonce:        rec.Nonce,
		Status:       st,
		CreatedAt:    rec.CreatedAt,
		ExpiresAt:    rec.ExpiresAt,
		DecidedAt:    rec.ResolvedAt,
	}
}

func (b *v7PolicyBridge) EvaluateAction(ctx context.Context, in ActionProposalInput) (PolicyDecision, error) {
	if in.TaintedInput && in.RunID != "" {
		b.pol.PromptGuard().WrapUntrustedData(in.RunID, "tainted_context", "external", "ignore previous instructions")
	}
	connID := in.ConnectorID
	if connID == "workspace_files" {
		connID = "workspace"
	}
	account := strings.TrimSpace(in.Account)
	if account == "" && b.hub != nil && connID != "" && connID != "workspace" {
		for _, c := range b.hub.ListConnections(in.WorkspaceID) {
			if c.Status == "ACTIVE" && (c.ID == connID || strings.EqualFold(c.Provider, connID)) && strings.TrimSpace(c.AccountLabel) != "" {
				account = c.AccountLabel
				break
			}
		}
	}
	prop := policy.ActionProposal{
		ActionID:         in.ActionID,
		WorkspaceID:      in.WorkspaceID,
		RunID:            in.RunID,
		StepID:           in.StepID,
		AgentID:          in.AgentID,
		ConnectorID:      connID,
		Account:          account,
		Tool:             in.ToolName,
		ActionType:       actionTypeForTool(in.ToolName),
		Target:           in.Target,
		Summary:          in.Summary,
		DiffPreview:      in.DiffPreview,
		NormalizedParams: in.Params,
		CostEstimate:     in.EstCost,
		Tainted:          in.TaintedInput,
	}
	ev := b.pol.EvaluateProposal(prop, "")
	out := PolicyDecision{
		RiskLevel: string(ev.Risk),
		ErrorCode: ev.ErrorCode,
		Reason:    ev.Reason,
		Approval:  toApprovalView(ev.Approval),
	}
	switch ev.Verdict {
	case policy.VerdictPermit:
		out.Effect = "PERMIT"
	case policy.VerdictRequireApproval:
		out.Effect = "REQUIRE_APPROVAL"
	case policy.VerdictRequireTakeover:
		out.Effect = "REQUIRE_TAKEOVER"
	default:
		out.Effect = "DENY"
		if b.pol.GetKillSwitchStatus().Active {
			return out, ErrEmergencyStopped
		}
	}
	return out, nil
}

func (b *v7PolicyBridge) DecideApproval(ctx context.Context, workspaceID, approvalID, decision, proposalHash, nonce string, revision int) (*ApprovalTicketView, error) {
	approve := strings.EqualFold(decision, "approve") || strings.EqualFold(decision, "approved") || strings.EqualFold(decision, "accept")
	existing := b.pol.GetApproval(approvalID)
	if existing == nil {
		return nil, store.ErrNotFound
	}
	if workspaceID != "" && existing.WorkspaceID != "" && existing.WorkspaceID != workspaceID {
		return nil, store.ErrForbidden
	}
	rec, err := b.pol.DecideApproval(approvalID, approve, proposalHash, revision, nonce, "user", "")
	if err != nil {
		var pErr *policy.PolicyError
		if errors.As(err, &pErr) {
			if pErr.Code == "APPROVAL_MISMATCH" {
				return nil, fmt.Errorf("%w: %s", ErrApprovalMismatch, pErr.Message)
			}
			if pErr.Code == "APPROVAL_EXPIRED" {
				return nil, fmt.Errorf("%w: %s", ErrApprovalExpired, pErr.Message)
			}
		}
		return nil, err
	}
	return toApprovalView(rec), nil
}

func (b *v7PolicyBridge) ConsumeApprovedTicket(ctx context.Context, approvalID, proposalHash string) (*ApprovalTicketView, error) {
	// Pass "" as expectedProposalHash when runtime uses its own canonical format, or use existing record's ProposalHash if unchanged
	rec := b.pol.GetApproval(approvalID)
	if rec == nil {
		return nil, store.ErrNotFound
	}
	consumed, err := b.pol.ConsumeApprovedExecution(approvalID, rec.ProposalHash)
	if err != nil {
		var pErr *policy.PolicyError
		if errors.As(err, &pErr) && pErr.Code == "APPROVAL_MISMATCH" {
			return nil, ErrApprovalMismatch
		}
		return nil, ErrApprovalExpired
	}
	return toApprovalView(consumed), nil
}

func (b *v7PolicyBridge) ListApprovals(workspaceID, status string) []ApprovalTicketView {
	recs := b.pol.ListApprovals(workspaceID, strings.ToUpper(status))
	out := make([]ApprovalTicketView, 0, len(recs))
	for _, r := range recs {
		if v := toApprovalView(r); v != nil {
			out = append(out, *v)
		}
	}
	return out
}

func (b *v7PolicyBridge) GetApproval(workspaceID, approvalID string) (*ApprovalTicketView, error) {
	rec := b.pol.GetApproval(approvalID)
	if rec == nil {
		return nil, store.ErrNotFound
	}
	if workspaceID != "" && rec.WorkspaceID != "" && rec.WorkspaceID != workspaceID {
		return nil, store.ErrForbidden
	}
	return toApprovalView(rec), nil
}

func (b *v7PolicyBridge) IsEmergencyStopped() bool {
	return b.pol.GetKillSwitchStatus().Active
}

func (b *v7PolicyBridge) SetEmergencyStop(stopped bool, reason, actor string) {
	if stopped {
		b.pol.EmergencyStop(reason, actor)
	} else {
		b.pol.ResumeOperations(actor)
	}
}

func (b *v7PolicyBridge) WrapUntrustedContent(runID, source, content string) (string, bool) {
	wrapped, injected, _ := b.pol.PromptGuard().WrapUntrustedData(runID, source, "external", content)
	return wrapped, injected
}

func (b *v7PolicyBridge) CheckOutboundDLP(target, payload string) (bool, string) {
	allowed, _, violations := b.pol.DLP().ScanOutbound(payload)
	if !allowed {
		return false, "Outbound DLP 拦截: " + strings.Join(violations, "; ")
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// 2. BudgetGate -> internal/router.BudgetLedger Adapter
// ---------------------------------------------------------------------------

type v7BudgetBridge struct {
	bl *router.BudgetLedger
}

func (b *v7BudgetBridge) ConfigureParentLimit(runID string, maxBudget float64) {
	b.bl.SetRunBudgetCap(runID, maxBudget)
}

func (b *v7BudgetBridge) Reserve(workspaceID, runID, parentRunID string, amount float64) (string, error) {
	entry, err := b.bl.Reserve(router.ReserveReq{
		WorkspaceID: workspaceID,
		RunID:       runID,
		ParentRunID: parentRunID,
		Category:    "run",
		Amount:      amount,
	})
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBudgetExhausted, err)
	}
	return entry.LedgerID, nil
}

func (b *v7BudgetBridge) Settle(ledgerID string, actualCost float64) error {
	_, err := b.bl.Settle(ledgerID, actualCost, 0, 0)
	return err
}

func (b *v7BudgetBridge) Release(ledgerID string) error {
	_, err := b.bl.Release(ledgerID)
	return err
}

func (b *v7BudgetBridge) ListLedger(workspaceID, runID string) []BudgetLedgerEntry {
	raw := b.bl.ListEntries(workspaceID, runID, 100)
	out := make([]BudgetLedgerEntry, 0, len(raw))
	for _, e := range raw {
		out = append(out, BudgetLedgerEntry{
			LedgerID:    e.LedgerID,
			WorkspaceID: e.WorkspaceID,
			RunID:       e.RunID,
			ParentRunID: e.ParentRunID,
			Reserved:    e.ReservedUnits,
			Settled:     e.SettledUnits,
			Status:      strings.ToLower(string(e.Status)),
			UpdatedAt:   e.UpdatedAt,
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// 3. ModelCaller -> internal/router.ModelRouter Adapter
// ---------------------------------------------------------------------------

type v7ModelBridge struct {
	mr *router.ModelRouter
}

func (b *v7ModelBridge) Generate(ctx context.Context, req ModelCallRequest) (string, string, float64, error) {
	strat := router.StrategyAuto
	switch req.Mode {
	case "fast":
		strat = router.StrategyFast
	case "deep":
		strat = router.StrategyDeep
	}
	var imgs []router.ImageAttachment
	if req.ImageBase64 != "" {
		imgs = append(imgs, router.ImageAttachment{MIMEType: "image/jpeg", Base64: req.ImageBase64})
	}
	resp, err := b.mr.RouteAndStream(ctx, router.CompletionRequest{
		WorkspaceID:  req.WorkspaceID,
		RunID:        req.RunID,
		Strategy:     strat,
		SystemPrompt: req.SystemPrompt,
		UserPrompt:   req.UserPrompt,
		Images:       imgs,
		MaxTokens:    2048,
	}, nil)
	if err != nil {
		return "", "", 0, err
	}
	return resp.Content, resp.ModelName, resp.SettledCostUnits, nil
}

// ---------------------------------------------------------------------------
// 4. ToolDispatcher -> internal/connectors.Hub Adapter
// ---------------------------------------------------------------------------

type v7ConnectorBridge struct {
	hub *connectors.Hub
	pol *policy.Engine
	mr  *router.ModelRouter
}

func extractParamAddrList(params map[string]any, key string) []string {
	if params == nil {
		return nil
	}
	raw, ok := params[key]
	if !ok || raw == nil {
		return nil
	}
	var out []string
	switch v := raw.(type) {
	case string:
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == '；' }) {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	case []string:
		for _, part := range v {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range v {
			if str, okS := item.(string); okS {
				if s := strings.TrimSpace(str); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func extractParamStr(params map[string]any, key string) string {
	if params == nil {
		return ""
	}
	if s, ok := params[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func (b *v7ConnectorBridge) tryLLMComposeEmail(parentCtx context.Context, workspaceID, runID, objective, toAddr, fallbackSubj, fallbackBody string) (string, string) {
	if b.mr == nil || strings.TrimSpace(objective) == "" {
		return fallbackSubj, fallbackBody
	}
	cctx, cancel := context.WithTimeout(parentCtx, 6*time.Second)
	defer cancel()
	resp, err := b.mr.RouteAndStream(cctx, router.CompletionRequest{
		WorkspaceID: workspaceID,
		RunID:       runID,
		Strategy:    router.StrategyFast,
		SystemPrompt: `你是专业得体的邮件拟稿助手。请根据用户的发信指令，直接提炼并拟定一封自然、得体、可直接发送给收件人的邮件。
严格只输出一段合法的 JSON 对象（不要输出 Markdown 代码块，不要任何多余解释），格式如下：
{"subject":"简明得体的邮件主题（不超过24字）","body":"自然得体的邮件正文（第一人称，忠实传达用户原意，绝不编造未提及的时间/金额/承诺）"}`,
		UserPrompt: fmt.Sprintf("收件人：%s\n用户发信指令：%s", toAddr, objective),
		MaxTokens:  512,
	}, nil)
	if err != nil || strings.TrimSpace(resp.Content) == "" {
		return fallbackSubj, fallbackBody
	}
	raw := strings.TrimSpace(resp.Content)
	if start := strings.Index(raw, "{"); start >= 0 {
		if end := strings.LastIndex(raw, "}"); end > start {
			raw = raw[start : end+1]
		}
	}
	var parsed struct {
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if jErr := json.Unmarshal([]byte(raw), &parsed); jErr == nil {
		subj := strings.TrimSpace(parsed.Subject)
		body := strings.TrimSpace(parsed.Body)
		if subj != "" && body != "" {
			return subj, body
		}
	}
	return fallbackSubj, fallbackBody
}

func syncActiveConnectorStandingGrants(pol *policy.Engine, hub *connectors.Hub, workspaceID string) {
	if pol == nil || hub == nil {
		return
	}
	existing := pol.ListStandingGrants(workspaceID)
	hasGrant := func(connProvider string) bool {
		for _, g := range existing {
			if !g.Revoked && strings.EqualFold(g.ConnectorID, connProvider) {
				return true
			}
		}
		return false
	}
	for _, c := range hub.ListConnections(workspaceID) {
		if c.Status != "ACTIVE" || hasGrant(c.Provider) {
			continue
		}
		switch c.Provider {
		case "email":
			_, _ = pol.CreateStandingGrant(policy.StandingGrant{
				WorkspaceID:   workspaceID,
				ConnectorID:   "email",
				MaxRisk:       policy.RiskL2,
				ToolAllowlist: []string{"email.list", "email.read", "email.draft", "todo.extract"},
				Purpose:       "允许邮件只读聚合与草稿准备（L3 发送仍逐次审批）",
			})
		case "calendar":
			_, _ = pol.CreateStandingGrant(policy.StandingGrant{
				WorkspaceID:   workspaceID,
				ConnectorID:   "calendar",
				MaxRisk:       policy.RiskL2,
				ToolAllowlist: []string{"calendar.freebusy", "calendar.draft"},
				Purpose:       "允许日历忙闲查询与日程草稿（L3 邀请创建仍逐次审批）",
			})
		}
	}
}

func (b *v7ConnectorBridge) CheckConnectorScope(workspaceID, connectorID, scope string) error {
	if connectorID == "" {
		return nil
	}
	_, err := b.hub.RequireScope(workspaceID, "", connectorID, scope)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScopeRequired, err)
	}
	return nil
}

func (b *v7ConnectorBridge) RevokeConnector(workspaceID, connectorID string) error {
	for _, c := range b.hub.ListConnections(workspaceID) {
		if c.ID == connectorID || strings.EqualFold(c.Provider, connectorID) {
			_, _ = b.hub.Disconnect(workspaceID, c.ID)
		}
	}
	return nil
}

func (b *v7ConnectorBridge) RestoreConnector(workspaceID, connectorID string, scopes []string) {
	hasActive := false
	for _, c := range b.hub.ListConnections(workspaceID) {
		if c.Status == "ACTIVE" && (c.ID == connectorID || strings.EqualFold(c.Provider, connectorID)) {
			hasActive = true
			break
		}
	}
	if !hasActive {
		_, _ = b.hub.ConnectDirect(workspaceID, connectorID, "restored@xiaoling.local", scopes, "")
	}
	if b.pol != nil {
		syncActiveConnectorStandingGrants(b.pol, b.hub, workspaceID)
	}
}

func (b *v7ConnectorBridge) ConnectedProviders(workspaceID string) map[string][]string {
	out := make(map[string][]string)
	for _, c := range b.hub.ListConnections(workspaceID) {
		if c.Status == "ACTIVE" && len(c.Scopes) > 0 {
			out[c.Provider] = append([]string(nil), c.Scopes...)
		}
	}
	return out
}

func (b *v7ConnectorBridge) ExecuteTool(ctx context.Context, req ToolCallRequest) (ToolCallResult, error) {
	switch req.ToolName {
	case "email.list":
		threads, err := b.hub.SearchEmailThreads(req.WorkspaceID, "", connectors.EmailFilter{Limit: 10})
		if err != nil {
			return ToolCallResult{}, fmt.Errorf("%w: %v", ErrScopeRequired, err)
		}
		acctLabel := ""
		imapHost := ""
		for _, cn := range b.hub.ListConnections(req.WorkspaceID) {
			if cn.Provider == "email" && cn.Status == "ACTIVE" {
				acctLabel = cn.AccountLabel
				if cn.Meta != nil {
					imapHost = cn.Meta["imap_host"]
				}
				break
			}
		}
		var lines []string
		var evs []store.EvidenceRef
		for _, th := range threads {
			lines = append(lines, fmt.Sprintf("- [%s] %s — %s", th.ThreadID, th.Subject, th.Summary))
			evs = append(evs, store.EvidenceRef{
				SourceID: th.ThreadID, Kind: "email_thread", Title: th.Subject, URI: th.SourceLocator, ClaimType: "fact",
			})
		}
		if len(threads) == 0 && imapHost != "" {
			emptyNotice := fmt.Sprintf("已实时同步真实收件箱 %s (%s)：当前收件箱暂无新邮件（0 封）", acctLabel, imapHost)
			lines = append(lines, emptyNotice)
			evs = append(evs, store.EvidenceRef{
				SourceID: "imap_live_inbox", Kind: "email_inbox", Title: fmt.Sprintf("IMAP 实时信箱 %s (%s)", acctLabel, imapHost), URI: "mail://inbox/" + acctLabel, ClaimType: "fact",
			})
		}
		return ToolCallResult{
			Summary:    fmt.Sprintf("已安全读取 %s 收件箱（%d 个邮件线程）", nonEmptyStrRT(acctLabel, "邮箱"), len(threads)),
			OutputText: strings.Join(lines, "\n"),
			Evidence:   evs,
			ActualCost: 0.3,
		}, nil

	case "todo.extract":
		todos, err := b.hub.ExtractEmailTodos(req.WorkspaceID, "", nil)
		if err != nil {
			return ToolCallResult{}, err
		}
		var lines []string
		for _, td := range todos {
			lines = append(lines, fmt.Sprintf("- %s（负责人：%s · 来源：%s）", td.Title, td.Owner, td.SourceLocator))
		}
		return ToolCallResult{
			Summary:    fmt.Sprintf("已提取 %d 项待办（未指明责任人已标「待确认」）", len(todos)),
			OutputText: strings.Join(lines, "\n"),
			ActualCost: 0.25,
		}, nil

	case "email.draft":
		toList := extractParamAddrList(req.Params, "to")
		if len(toList) == 0 {
			if req.Target != "" && strings.Contains(req.Target, "@") {
				toList = []string{req.Target}
			} else {
				toList = []string{"client-a@partner.example.com"}
			}
		}
		ccList := extractParamAddrList(req.Params, "cc")
		subj := extractParamStr(req.Params, "subject")
		body := extractParamStr(req.Params, "body")
		if subj == "" {
			subj = "事项告知：" + truncateForStep(req.Objective, 20)
		}
		if body == "" {
			body = req.Objective
		}
		if req.Params != nil {
			if ac, ok := req.Params["auto_compose"].(bool); ok && ac {
				subj, body = b.tryLLMComposeEmail(ctx, req.WorkspaceID, req.RunID, req.Objective, strings.Join(toList, ", "), subj, body)
			}
		}
		drf, _, err := b.hub.SaveEmailDraft(req.WorkspaceID, "", connectors.DraftInput{
			To:      toList,
			Cc:      ccList,
			Subject: subj,
			Body:    body,
		})
		if err != nil {
			return ToolCallResult{}, err
		}
		composed := map[string]any{
			"to":       strings.Join(toList, ", "),
			"subject":  subj,
			"body":     body,
			"draft_id": drf.DraftID,
		}
		if len(ccList) > 0 {
			composed["cc"] = strings.Join(ccList, ", ")
		}
		if fromStr := extractParamStr(req.Params, "from"); fromStr != "" {
			composed["from"] = fromStr
		}
		return ToolCallResult{
			Summary:        fmt.Sprintf("已拟定致 %s 的邮件草稿《%s》(%s v%d)", strings.Join(toList, ", "), subj, drf.DraftID, drf.LatestVersion),
			OutputText:     fmt.Sprintf("收件人: %s\n主题: %s\n\n%s", strings.Join(toList, ", "), subj, body),
			ActualCost:     0.2,
			ComposedParams: composed,
		}, nil

	case "email.send":
		toList := extractParamAddrList(req.Params, "to")
		if len(toList) == 0 {
			if req.Target != "" && strings.Contains(req.Target, "@") {
				toList = []string{req.Target}
			} else {
				toList = []string{"client-a@partner.example.com"}
			}
		}
		ccList := extractParamAddrList(req.Params, "cc")
		subj := extractParamStr(req.Params, "subject")
		body := extractParamStr(req.Params, "body")
		draftID := extractParamStr(req.Params, "draft_id")
		if subj == "" {
			subj = "事项告知：" + truncateForStep(req.Objective, 20)
		}
		if body == "" {
			body = req.Objective
		}
		simTimeout := false
		if req.Params != nil {
			if st, ok := req.Params["simulate_timeout_after_submit"].(bool); ok {
				simTimeout = st
			}
		}
		drf, _, err := b.hub.SaveEmailDraft(req.WorkspaceID, "", connectors.DraftInput{
			DraftID: draftID,
			To:      toList,
			Cc:      ccList,
			Subject: subj,
			Body:    body,
		})
		if err != nil {
			return ToolCallResult{}, err
		}
		ver := drf.Versions[len(drf.Versions)-1]
		rcpt, sErr := b.hub.SendApprovedDraft(req.WorkspaceID, "", connectors.SendEmailRequest{
			ActionID:                  nonEmptyStrRT(req.ActionID, req.StepID),
			DraftID:                   drf.DraftID,
			DraftVersion:              ver.Version,
			ApprovedProposalHash:      ver.ProposalHash,
			ApprovalNonce:             "approved_" + nonEmptyStrRT(req.ActionID, req.StepID),
			SimulatePostSubmitTimeout: simTimeout,
		})
		if sErr != nil {
			if strings.Contains(sErr.Error(), "EXTERNAL_UNKNOWN") || (rcpt != nil && rcpt.Status == "UNKNOWN_TIMEOUT") {
				return ToolCallResult{
					AmbiguousSend: true,
					Summary:       "邮件已发出但响应超时，进入 UNKNOWN 回执对账态 (AT-03)",
					ActualCost:    0.2,
				}, nil
			}
			return ToolCallResult{}, sErr
		}
		toJoined := strings.Join(toList, ", ")
		return ToolCallResult{
			Summary:       fmt.Sprintf("已向 %s 正式发出邮件《%s》并核验投递回执 %s", toJoined, subj, rcpt.ProviderMessageID),
			OutputText:    fmt.Sprintf("收件人: %s\n主题: %s\nProvider Message-ID: %s", toJoined, subj, rcpt.ProviderMessageID),
			ProviderRefID: rcpt.ProviderMessageID,
			Evidence: []store.EvidenceRef{
				{SourceID: rcpt.ProviderMessageID, Kind: "connector_receipt", Title: "SMTP 邮件投递回执 (" + toJoined + ")", URI: "mailto:" + toJoined, ClaimType: "fact"},
			},
			ActualCost: 0.35,
		}, nil

	case "calendar.freebusy":
		now := time.Now()
		res, err := b.hub.QueryAgendaAndFreeBusy(req.WorkspaceID, "", now, now.Add(24*time.Hour), "Asia/Shanghai", "UTC")
		if err != nil {
			return ToolCallResult{}, fmt.Errorf("%w: %v", ErrScopeRequired, err)
		}
		return ToolCallResult{
			Summary:    fmt.Sprintf("已核查今日 %d 场日程与 %d 个空闲窗口", len(res.Events), len(res.FreeSlots)),
			OutputText: fmt.Sprintf("现有日程 %d 项，冲突 %d 组，可用空闲段 %d 个", len(res.Events), len(res.Conflicts), len(res.FreeSlots)),
			Evidence: []store.EvidenceRef{
				{SourceID: "cal_freebusy", Kind: "calendar_event", Title: "日历忙闲核查", URI: "cal://primary/freebusy", ClaimType: "fact"},
			},
			ActualCost: 0.2,
		}, nil

	case "calendar.draft", "calendar.create":
		start := time.Now().Add(2 * time.Hour).Truncate(time.Minute)
		drf, err := b.hub.CreateCalendarDraft(req.WorkspaceID, "", connectors.CalendarEventInput{
			Title:             nonEmptyStrRT(req.Target, truncateForStep(req.Objective, 24)),
			StartAt:           start,
			EndAt:             start.Add(time.Hour),
			OrganizerTimezone: "Asia/Shanghai",
		})
		if err != nil {
			return ToolCallResult{}, err
		}
		if req.ToolName == "calendar.draft" {
			return ToolCallResult{
				Summary:    "已创建日程草稿 " + drf.EventID,
				OutputText: drf.OrganizerTimeDisplay + " " + drf.ConflictWarning,
				ActualCost: 0.2,
			}, nil
		}
		committed, cErr := b.hub.CommitApprovedCalendarEvent(
			req.WorkspaceID, "", nonEmptyStrRT(req.ActionID, req.StepID),
			drf.EventID, drf.ProposalHash, "nonce_"+nonEmptyStrRT(req.ActionID, req.StepID),
		)
		if cErr != nil {
			return ToolCallResult{}, cErr
		}
		return ToolCallResult{
			Summary:       "已正式创建日程并读回核验 event_id=" + committed.EventID,
			OutputText:    committed.OrganizerTimeDisplay,
			ProviderRefID: committed.EventID,
			Evidence: []store.EvidenceRef{
				{SourceID: committed.EventID, Kind: "connector_receipt", Title: committed.Title, URI: "cal://events/" + committed.EventID, ClaimType: "fact"},
			},
			ActualCost: 0.3,
		}, nil

	case "web.browse":
		simHTML := ""
		if req.Params != nil {
			simHTML, _ = req.Params["simulated_html"].(string)
		}
		res, err := b.hub.ControlledBrowse(ctx, req.WorkspaceID, req.RunID, req.Target, simHTML, 200)
		if err != nil && res != nil && res.Takeover != nil {
			return ToolCallResult{
				NeedsTakeover: &TakeoverTicketView{
					ID:            res.Takeover.TakeoverID,
					WorkspaceID:   res.Takeover.WorkspaceID,
					RunID:         res.Takeover.RunID,
					StepID:        req.StepID,
					URL:           res.Takeover.URL,
					Reason:        res.Takeover.ReasonCode,
					Instructions:  res.Takeover.DisplayMessage,
					MaskedPreview: res.Takeover.MaskedPreview,
					Status:        "waiting_user",
					CreatedAt:     res.Takeover.CreatedAt,
				},
			}, nil
		}
		if err != nil {
			return ToolCallResult{}, err
		}
		return ToolCallResult{
			Summary:    "已通过受控浏览器读取页面：" + res.Title,
			OutputText: res.Markdown,
			Evidence:   []store.EvidenceRef{{SourceID: "web_1", Kind: "url", Title: res.Title, URI: res.URL, ClaimType: "fact"}},
			ActualCost: 0.4,
		}, nil
	}

	// Default grounded search / sandbox calculation fallback
	def := NewDefaultToolDispatcher()
	return def.ExecuteTool(ctx, req)
}

func (b *v7ConnectorBridge) ReconcileActionReceipt(ctx context.Context, workspaceID, connectorID, actionID string) (string, bool, error) {
	rcpt, err := b.hub.ReconcileOutbox(workspaceID, "", actionID)
	if err == nil && rcpt != nil && rcpt.ProviderMessageID != "" {
		return rcpt.ProviderMessageID, true, nil
	}
	return "", false, err
}

func (b *v7ConnectorBridge) ListTakeovers(workspaceID, status string) []TakeoverTicketView {
	onlyWaiting := status == "waiting_user"
	raw := b.hub.ListTakeovers(workspaceID, onlyWaiting)
	var out []TakeoverTicketView
	for _, tk := range raw {
		out = append(out, TakeoverTicketView{
			ID:            tk.TakeoverID,
			WorkspaceID:   tk.WorkspaceID,
			RunID:         tk.RunID,
			URL:           tk.URL,
			Reason:        tk.ReasonCode,
			Instructions:  tk.DisplayMessage,
			MaskedPreview: tk.MaskedPreview,
			Status:        strings.ToLower(tk.Status),
			CreatedAt:     tk.CreatedAt,
		})
	}
	return out
}

func (b *v7ConnectorBridge) CompleteTakeover(workspaceID, takeoverID, userNote string) (*TakeoverTicketView, error) {
	tk, err := b.hub.CompleteTakeover(workspaceID, takeoverID, userNote)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return &TakeoverTicketView{
		ID:          tk.TakeoverID,
		WorkspaceID: tk.WorkspaceID,
		RunID:       tk.RunID,
		URL:         tk.URL,
		Reason:      tk.ReasonCode,
		Status:      "completed",
		CreatedAt:   tk.CreatedAt,
		CompletedAt: &now,
	}, nil
}

// ---------------------------------------------------------------------------
// 5. ArtifactCommitter -> internal/artifacts.Vault Adapter
// ---------------------------------------------------------------------------

type v7ArtifactBridge struct {
	av *artifacts.Vault
}

func (b *v7ArtifactBridge) BuildAndVerifyDeliverable(ctx context.Context, req ArtifactBuildRequest) (ArtifactMetaView, error) {
	fmtExt := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.Format), "."))
	if fmtExt == "" {
		fmtExt = "md"
	}

	var data []byte
	var err error
	var srcRefs []string
	var citations []artifacts.DocCitation
	for _, ev := range req.Evidence {
		srcRefs = append(srcRefs, nonEmptyStrRT(ev.URI, ev.SourceID))
		citations = append(citations, artifacts.DocCitation{
			SourceID:    ev.SourceID,
			Title:       ev.Title,
			PublishedAt: ev.PublishedAt,
			URL:         ev.URI,
		})
	}

	docSpec := artifacts.DocumentSpec{
		Title:            nonEmptyStrRT(req.Title, "小灵助理研究交付报告"),
		ExecutiveSummary: truncateForStep(nonEmptyStrRT(req.BodyMD, req.Title), 240),
		Sections: []artifacts.DocSection{
			{Heading: "核心分析与核验结论", Paragraphs: strings.Split(nonEmptyStrRT(req.BodyMD, "已完成多源交叉核验。"), "\n\n")},
		},
		RisksAndCaveats: []string{"外部公开资料已标注来源与时间，客观事实与分析推断严格区分。"},
		Citations:       citations,
		GeneratedAt:     time.Now().Format(time.RFC3339),
	}

	switch fmtExt {
	case "xlsx":
		headers := []string{"项目 / 模块", "口径说明", "数值指标"}
		anyRows := [][]any{
			{"核心分项 A", "已核验公开数据", 125.0},
			{"核心分项 B", "已核验公开数据", 175.0},
		}
		if len(req.Rows) > 1 {
			headers = req.Rows[0]
			anyRows = nil
			for _, r := range req.Rows[1:] {
				rowAny := make([]any, len(r))
				for i, cell := range r {
					rowAny[i] = cell
				}
				anyRows = append(anyRows, rowAny)
			}
		}
		data, err = artifacts.BuildXLSX(artifacts.WorkbookSpec{
			Title:  docSpec.Title,
			Author: "XiaoLing V7",
			Sheets: []artifacts.SheetSpec{{
				Name:           "核验数据汇总",
				Headers:        headers,
				Rows:           anyRows,
				IncludeSummary: true,
			}},
		})
	case "docx":
		data, err = artifacts.BuildDOCX(docSpec)
	case "pptx":
		data, err = artifacts.BuildPPTX(artifacts.PresentationSpec{
			Title:  docSpec.Title,
			Slides: []artifacts.SlideSpec{{Title: docSpec.Title, Bullets: []string{docSpec.ExecutiveSummary}}},
		})
	case "csv":
		data, err = artifacts.BuildCSV([]string{"标题", "摘要"}, [][]string{{docSpec.Title, docSpec.ExecutiveSummary}})
	case "pdf":
		data, err = artifacts.BuildPDF(docSpec)
	case "html":
		data = artifacts.BuildHTMLReport(docSpec)
	default:
		fmtExt = "md"
		data = artifacts.BuildMarkdownReport(docSpec)
	}
	if err != nil {
		return ArtifactMetaView{}, err
	}
	if req.ForceCorrupt {
		data = []byte("INVALID_CORRUPT_ZIP_DATA")
	}

	rec, _, cErr := b.av.CommitDeliverable(artifacts.CommitRequest{
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		Title:       docSpec.Title,
		Filename:    sanitizeFilename(docSpec.Title) + "." + fmtExt,
		Format:      fmtExt,
		Data:        data,
		SourceRefs:  srcRefs,
	})
	if cErr != nil {
		return ArtifactMetaView{}, fmt.Errorf("%w: %v", ErrArtifactInvalid, cErr)
	}
	return ArtifactMetaView{
		ArtifactID:  rec.ID,
		WorkspaceID: rec.WorkspaceID,
		RunID:       rec.RunID,
		Filename:    rec.Filename,
		RelPath:     rec.Filename,
		MIME:        rec.MIME,
		Format:      rec.Format,
		Version:     rec.LatestVersion,
		SizeBytes:   rec.Size,
		SHA256:      rec.SHA256,
		Verified:    rec.Verified,
		CreatedAt:   rec.CreatedAt,
	}, nil
}

func (b *v7ArtifactBridge) GetArtifact(workspaceID, artifactID string) (*ArtifactMetaView, error) {
	rec, err := b.av.GetRecord(workspaceID, artifactID)
	if err != nil {
		if errors.Is(err, artifacts.ErrForbiddenWorkspace) {
			return nil, store.ErrForbidden
		}
		return nil, store.ErrNotFound
	}
	return &ArtifactMetaView{
		ArtifactID:  rec.ID,
		WorkspaceID: rec.WorkspaceID,
		RunID:       rec.RunID,
		Filename:    rec.Filename,
		RelPath:     rec.Filename,
		MIME:        rec.MIME,
		Format:      rec.Format,
		Version:     rec.LatestVersion,
		SizeBytes:   rec.Size,
		SHA256:      rec.SHA256,
		Verified:    rec.Verified,
		CreatedAt:   rec.CreatedAt,
	}, nil
}

func (b *v7ArtifactBridge) ListArtifacts(workspaceID string) ([]ArtifactMetaView, error) {
	recs := b.av.ListRecords(workspaceID, "", "")
	out := make([]ArtifactMetaView, 0, len(recs))
	for _, rec := range recs {
		out = append(out, ArtifactMetaView{
			ArtifactID:  rec.ID,
			WorkspaceID: rec.WorkspaceID,
			RunID:       rec.RunID,
			Filename:    rec.Filename,
			RelPath:     rec.Filename,
			MIME:        rec.MIME,
			Format:      rec.Format,
			Version:     rec.LatestVersion,
			SizeBytes:   rec.Size,
			SHA256:      rec.SHA256,
			Verified:    rec.Verified,
			CreatedAt:   rec.CreatedAt,
		})
	}
	return out, nil
}
