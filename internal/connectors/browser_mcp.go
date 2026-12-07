package connectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"musegrok-local-linux/internal/knowledge"
	"musegrok-local-linux/internal/netfix"
)

// BrowserActionEvent records a timestamped, secret-redacted browser workspace event (VM-06).
type BrowserActionEvent struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"` // agent | user_takeover | policy
	Action  string    `json:"action"`
	Summary string    `json:"summary"`
}

// TakeoverSession represents a paused WAIT_EXTERNAL browser session handed off to the human user
// when encountering CAPTCHA, Turnstile, MFA, login wall, or bot-restricted site policies (VM-03, VM-05, VM-06).
type TakeoverSession struct {
	TakeoverID       string               `json:"takeover_id"`
	WorkspaceID      string               `json:"workspace_id"`
	RunID            string               `json:"run_id"`
	URL              string               `json:"url"`
	Domain           string               `json:"domain"`
	ReasonCode       string               `json:"reason_code"` // CAPTCHA_OR_HUMAN_CHECK | MFA_REQUIRED | LOGIN_REQUIRED | SITE_POLICY_RESTRICTED
	DisplayMessage   string               `json:"display_message"`
	MaskedPreview    string               `json:"masked_preview"`
	Status           string               `json:"status"` // WAITING_USER | COMPLETED | CANCELLED
	CommandEpoch     int                  `json:"command_epoch"`
	VerifiedSnapshot string               `json:"verified_snapshot,omitempty"`
	Timeline         []BrowserActionEvent `json:"timeline"`
	CreatedAt        time.Time            `json:"created_at"`
	UpdatedAt        time.Time            `json:"updated_at"`
}

// SitePolicy configures domain-level restrictions for the Controlled Browser Workspace (VM-05).
type SitePolicy struct {
	BlockedDomains         map[string]string // domain -> reason
	RequireTakeoverDomains map[string]string // domain -> reason (e.g. banking/payment/auth portals)
}

var (
	reSensitiveBrowserField = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api_key|cvv|card_number|otp|验证码|密码)\s*[:=]\s*)([^\s&"'\n]{3,64})`)
	reCardDigits            = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
)

// MaskBrowserSensitiveText redacts passwords, tokens, OTPs, and payment card numbers from browser previews/screenshots (VM-06, SEC-02).
func MaskBrowserSensitiveText(raw string) string {
	masked := reSensitiveBrowserField.ReplaceAllString(raw, "${1}[MASKED]")
	masked = reCardDigits.ReplaceAllString(masked, "[MASKED_CARD]")
	return masked
}

// ControlledWebResult holds either extracted clean page state or a required TakeoverSession.
type ControlledWebResult struct {
	URL            string           `json:"url"`
	Title          string           `json:"title"`
	Markdown       string           `json:"markdown"`
	FetchedAt      string           `json:"fetched_at"`
	UntrustedTag   string           `json:"untrusted_tag"` // Always marked untrusted external data (SEC-01)
	Takeover       *TakeoverSession `json:"takeover,omitempty"`
	CommandEpoch   int              `json:"command_epoch"`
}

func defaultSitePolicy() SitePolicy {
	return SitePolicy{
		BlockedDomains: map[string]string{
			"metadata.google.internal": "禁止访问云厂商内部元数据端点",
		},
		RequireTakeoverDomains: map[string]string{
			"alipay.com":     "支付与金融站点强制转由机主本人操作 (VM-05)",
			"pay.weixin.qq.com": "微信支付页面强制转由机主本人操作 (VM-05)",
			"paypal.com":     "跨境支付站点强制转由机主本人操作 (VM-05)",
		},
	}
}

// ControlledBrowse navigates to targetURL under strict SSRF + SitePolicy controls.
// CRITICAL RULE (VM-03, VM-05): It NEVER solves or bypasses CAPTCHAs, Turnstile, MFA, or login gates!
// Instead, it immediately creates a persistent TakeoverSession (status="WAITING_USER") and returns ErrTakeoverRequired.
func (h *Hub) ControlledBrowse(ctx context.Context, workspaceID, runID, targetURL string, simulatedHTML string, simulatedStatus int) (*ControlledWebResult, error) {
	ws := normWS(workspaceID)
	if err := knowledge.ValidateExternalURL(targetURL); err != nil {
		return nil, &ConnectorError{
			Code:        "POLICY_DENIED",
			Provider:    "web_search",
			Message:     fmt.Sprintf("站点安全策略拦截非法或内网地址: %v", err),
			Remediation: "仅允许访问公开合法的 HTTP/HTTPS 外部站点",
		}
	}
	parsedURL, _ := url.Parse(strings.TrimSpace(targetURL))
	domain := strings.ToLower(strings.TrimPrefix(parsedURL.Hostname(), "www."))

	// If an active WAITING_USER takeover already exists for this run+domain, block agent actions while user is operating (VM-03)!
	h.mu.RLock()
	for _, tk := range h.state.Takeovers {
		if tk.WorkspaceID == ws && tk.RunID == runID && tk.Status == "WAITING_USER" {
			cp := cloneTakeover(tk)
			h.mu.RUnlock()
			return &ControlledWebResult{URL: targetURL, Takeover: cp}, ErrTakeoverRequired
		}
	}
	h.mu.RUnlock()

	policy := defaultSitePolicy()
	if reason, blocked := policy.BlockedDomains[domain]; blocked {
		return nil, &ConnectorError{
			Code:     "POLICY_DENIED",
			Provider: "web_search",
			Message:  reason,
		}
	}
	for restrictedDom, reason := range policy.RequireTakeoverDomains {
		if domain == restrictedDom || strings.HasSuffix(domain, "."+restrictedDom) {
			tk := h.createTakeoverSession(ws, runID, targetURL, domain, "SITE_POLICY_RESTRICTED", reason, "[金融/敏感站点已暂停自动访问，等待本人接管]")
			return &ControlledWebResult{URL: targetURL, Takeover: tk}, ErrTakeoverRequired
		}
	}

	status := simulatedStatus
	rawHTML := simulatedHTML
	if rawHTML == "" && status == 0 {
		hc := netfix.NewSafeExternalHTTPClient(10 * time.Second)
		hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return knowledge.ValidateExternalURL(req.URL.String())
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "XiaolingControlledBrowser/7.0")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, &ConnectorError{
				Code:      "PROVIDER_LIMIT",
				Provider:  "web_search",
				Message:   fmt.Sprintf("无法连接目标站点 %s: %v", domain, err),
				Retryable: true,
			}
		}
		status = resp.StatusCode
		ct := resp.Header.Get("Content-Type")
		// Block unknown executable downloads in Controlled Browser (VM-02)
		if strings.Contains(strings.ToLower(ct), "application/octet-stream") || strings.Contains(strings.ToLower(ct), "application/x-msdownload") {
			resp.Body.Close()
			return nil, &ConnectorError{
				Code:     "POLICY_DENIED",
				Provider: "web_search",
				Message:  "受控浏览器安全策略已拦截未知可执行下载物",
			}
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 768*1024))
		resp.Body.Close()
		rawHTML = knowledge.DecodeTextBytes(bodyBytes, ct)
	}

	if status == 401 || status == 403 {
		tk := h.createTakeoverSession(ws, runID, targetURL, domain, "LOGIN_REQUIRED",
			fmt.Sprintf("目标站点 %s 返回 HTTP %d 需要本人登录或授权，已安全暂停自动操作", domain, status),
			MaskBrowserSensitiveText(truncatePreview(rawHTML, 280)))
		return &ControlledWebResult{URL: targetURL, Takeover: tk}, ErrTakeoverRequired
	}
	if challenged, reasonCode := knowledge.ClassifyWebChallenge(rawHTML); challenged {
		tk := h.createTakeoverSession(ws, runID, targetURL, domain, reasonCode,
			fmt.Sprintf("检测到站点验证或人机校验 (%s)，严格遵守安全红线停止自动操作，请本人在隔离窗口完成验证", reasonCode),
			MaskBrowserSensitiveText(truncatePreview(rawHTML, 280)))
		return &ControlledWebResult{URL: targetURL, Takeover: tk}, ErrTakeoverRequired
	}

	cleanBody := MaskBrowserSensitiveText(stripSimpleHTML(rawHTML))
	return &ControlledWebResult{
		URL:          targetURL,
		Title:        extractHTMLTitle(rawHTML, domain),
		Markdown:     cleanBody,
		FetchedAt:    time.Now().UTC().Format(time.RFC3339),
		UntrustedTag: fmt.Sprintf("<untrusted_external_web source=%q>", targetURL),
		CommandEpoch: 1,
	}, nil
}

func (h *Hub) createTakeoverSession(ws, runID, targetURL, domain, reasonCode, msg, preview string) *TakeoverSession {
	now := time.Now().UTC()
	tk := &TakeoverSession{
		TakeoverID:     randHex("tko", 6),
		WorkspaceID:    ws,
		RunID:          runID,
		URL:            targetURL,
		Domain:         domain,
		ReasonCode:     reasonCode,
		DisplayMessage: msg,
		MaskedPreview:  MaskBrowserSensitiveText(preview),
		Status:         "WAITING_USER",
		CommandEpoch:   1,
		Timeline: []BrowserActionEvent{
			{At: now, Actor: "policy", Action: "PAUSE_FOR_TAKEOVER", Summary: msg},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	h.mu.Lock()
	h.state.Takeovers[tk.TakeoverID] = tk
	_ = h.saveStateLocked()
	cp := cloneTakeover(tk)
	h.mu.Unlock()
	return cp
}

// CompleteTakeover marks a user takeover session finished, increments CommandEpoch to invalidate pre-takeover agent commands (VM-06),
// and stores the redacted post-auth page state so the Run can resume cleanly (VM-03).
func (h *Hub) CompleteTakeover(workspaceID, takeoverID, postAuthPageText string) (*TakeoverSession, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	tk, ok := h.state.Takeovers[strings.TrimSpace(takeoverID)]
	if !ok || tk.WorkspaceID != ws {
		return nil, &ConnectorError{Code: "NOT_FOUND", Message: "人工接管会话不存在或无权访问"}
	}
	now := time.Now().UTC()
	tk.Status = "COMPLETED"
	tk.CommandEpoch++ // Invalidates any stale pre-takeover agent instructions (VM-06)
	tk.VerifiedSnapshot = MaskBrowserSensitiveText(postAuthPageText)
	tk.Timeline = append(tk.Timeline, BrowserActionEvent{
		At:      now,
		Actor:   "user_takeover",
		Action:  "USER_COMPLETED_VERIFICATION",
		Summary: "用户已完成隔离接管验证，旧指令已失效，已安全重读页面状态",
	})
	tk.UpdatedAt = now
	_ = h.saveStateLocked()
	return cloneTakeover(tk), nil
}

// ListTakeovers lists active and historical TakeoverSessions for a workspace.
func (h *Hub) ListTakeovers(workspaceID string, onlyWaiting bool) []*TakeoverSession {
	ws := normWS(workspaceID)
	h.mu.RLock()
	defer h.mu.RUnlock()
	var out []*TakeoverSession
	for _, tk := range h.state.Takeovers {
		if tk.WorkspaceID != ws {
			continue
		}
		if onlyWaiting && tk.Status != "WAITING_USER" {
			continue
		}
		out = append(out, cloneTakeover(tk))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// ExternalMCPToolSpec declares a single approved tool on a managed external MCP/REST connector (CON-05, ECO-02).
type ExternalMCPToolSpec struct {
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	RiskLevel       string         `json:"risk_level"` // L0 | L1 | L2 | L3 (L4 rejected!)
	InputSchemaJSON string         `json:"input_schema_json"`
	PinnedSchemaSHA string         `json:"pinned_schema_sha"`
}

// ExternalMCPConn represents a registered remote MCP/REST connector with pinned schemas & domain allowlist (CON-05, ECO-02).
type ExternalMCPConn struct {
	ID               string                         `json:"id"`
	WorkspaceID      string                         `json:"workspace_id"`
	Name             string                         `json:"name"`
	EndpointURL      string                         `json:"endpoint_url"`
	DomainAllowlist  []string                       `json:"domain_allowlist"`
	CredentialHandle string                         `json:"credential_handle,omitempty"`
	TimeoutMs        int                            `json:"timeout_ms"`
	Status           string                         `json:"status"` // ACTIVE | PAUSED_SCHEMA_DRIFT | REVOKED
	PauseReason      string                         `json:"pause_reason,omitempty"`
	Tools            map[string]ExternalMCPToolSpec `json:"tools"`
	CreatedAt        time.Time                      `json:"created_at"`
	UpdatedAt        time.Time                      `json:"updated_at"`
}

func computeSchemaHash(schemaJSON string) string {
	var v any
	normalized := strings.TrimSpace(schemaJSON)
	if json.Unmarshal([]byte(normalized), &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			normalized = string(b)
		}
	}
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// RegisterExternalMCP registers a user/developer MCP/REST connector after validating SSRF safety,
// domain allowlists, non-hazardous risk levels, and pinning each tool's schema SHA-256 (CON-05, ECO-02).
func (h *Hub) RegisterExternalMCP(
	workspaceID, name, endpointURL string,
	domainAllowlist []string,
	tools []ExternalMCPToolSpec,
	credHandle string,
	timeoutMs int,
) (*ExternalMCPConn, error) {
	ws := normWS(workspaceID)
	if err := knowledge.ValidateExternalURL(endpointURL); err != nil {
		return nil, &ConnectorError{
			Code:    "POLICY_DENIED",
			Message: fmt.Sprintf("外部 MCP 端点地址不安全: %v", err),
		}
	}
	u, _ := url.Parse(strings.TrimSpace(endpointURL))
	host := strings.ToLower(u.Hostname())
	if len(domainAllowlist) == 0 {
		domainAllowlist = []string{host}
	}
	allowedHost := false
	for _, d := range domainAllowlist {
		if strings.EqualFold(strings.TrimSpace(d), host) {
			allowedHost = true
			break
		}
	}
	if !allowedHost {
		return nil, &ConnectorError{
			Code:    "POLICY_DENIED",
			Message: fmt.Sprintf("端点域名 %q 不在声明的域名白名单内", host),
		}
	}
	if len(tools) == 0 {
		return nil, &ConnectorError{
			Code:    "INVALID_ARGUMENT",
			Message: "必须显式选择至少一个允许调用的工具 (禁止通配全放行)",
		}
	}

	toolMap := make(map[string]ExternalMCPToolSpec, len(tools))
	for _, t := range tools {
		tName := strings.TrimSpace(t.Name)
		risk := strings.ToUpper(strings.TrimSpace(t.RiskLevel))
		if risk == "" {
			risk = "L1"
		}
		if risk == "L4" || strings.Contains(strings.ToLower(tName), "exec_root") || strings.Contains(strings.ToLower(tName), "bypass_captcha") {
			return nil, &ConnectorError{
				Code:    "POLICY_DENIED",
				Message: fmt.Sprintf("拒绝注册高危/越权外部工具 %q (Risk=%s)", tName, risk),
			}
		}
		t.RiskLevel = risk
		t.PinnedSchemaSHA = computeSchemaHash(t.InputSchemaJSON)
		toolMap[tName] = t
	}
	if timeoutMs <= 0 || timeoutMs > 30000 {
		timeoutMs = 10000
	}
	now := time.Now().UTC()
	conn := &ExternalMCPConn{
		ID:               randHex("mcpc", 6),
		WorkspaceID:      ws,
		Name:             strings.TrimSpace(name),
		EndpointURL:      strings.TrimSpace(endpointURL),
		DomainAllowlist:  domainAllowlist,
		CredentialHandle: credHandle,
		TimeoutMs:        timeoutMs,
		Status:           "ACTIVE",
		Tools:            toolMap,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	h.mu.Lock()
	h.state.ExternalMCP[conn.ID] = conn
	_ = h.saveStateLocked()
	h.mu.Unlock()
	return conn, nil
}

// InvokeExternalMCPTool validates tool allowlist, checks live upstream schema hash against pinned hash
// (auto-pausing on schema drift per ECO-02!), executes over SSRF-safe HTTP, and scrubs malicious responses (CON-05).
func (h *Hub) InvokeExternalMCPTool(
	ctx context.Context,
	workspaceID, mcpConnID, toolName string,
	liveSchemaJSON string,
	args map[string]any,
) (string, string, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	mc, ok := h.state.ExternalMCP[mcpConnID]
	if !ok || mc.WorkspaceID != ws {
		h.mu.Unlock()
		return "", "", &ConnectorError{Code: "NOT_FOUND", Message: "外部 MCP 连接器不存在"}
	}
	if mc.Status != "ACTIVE" {
		reason := mc.PauseReason
		h.mu.Unlock()
		return "", "", &ConnectorError{
			Code:        "POLICY_DENIED",
			Message:     fmt.Sprintf("外部连接器已暂停 (%s): %s", mc.Status, reason),
			Remediation: "请在开发者/连接器面板重新审阅 Schema 与权限后恢复",
		}
	}
	toolSpec, allowed := mc.Tools[toolName]
	if !allowed {
		h.mu.Unlock()
		return "", "", &ConnectorError{
			Code:    "POLICY_DENIED",
			Message: fmt.Sprintf("未获批准的外部工具 %q 禁止被模型调用 (CON-05)", toolName),
		}
	}
	if strings.TrimSpace(liveSchemaJSON) != "" {
		liveHash := computeSchemaHash(liveSchemaJSON)
		if liveHash != toolSpec.PinnedSchemaSHA {
			mc.Status = "PAUSED_SCHEMA_DRIFT"
			mc.PauseReason = fmt.Sprintf("检测到工具 %q Schema 发生漂移 (expected=%s got=%s)，已自动熔断暂停", toolName, toolSpec.PinnedSchemaSHA[:10], liveHash[:10])
			mc.UpdatedAt = time.Now().UTC()
			_ = h.saveStateLocked()
			h.mu.Unlock()
			return "", toolSpec.RiskLevel, &ConnectorError{
				Code:        "SCHEMA_DRIFT",
				Message:     mc.PauseReason,
				Remediation: "请人工复核新版工具参数与风险级别后重新固定版本",
			}
		}
	}
	endpoint := mc.EndpointURL
	timeout := time.Duration(mc.TimeoutMs) * time.Millisecond
	credHandle := mc.CredentialHandle
	resolver := h.credResolver
	h.mu.Unlock()

	hc := netfix.NewSafeExternalHTTPClient(timeout)
	rpcReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      randHex("rpc", 4),
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	}
	rawBody, _ := json.Marshal(rpcReq)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", toolSpec.RiskLevel, err
	}
	req.Header.Set("Content-Type", "application/json")
	if credHandle != "" && resolver != nil {
		if tok, err := resolver(credHandle); err == nil && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", toolSpec.RiskLevel, &ConnectorError{
			Code:      "PROVIDER_LIMIT",
			Message:   fmt.Sprintf("外部 MCP 调用失败: %v", err),
			Retryable: true,
		}
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode >= 400 {
		return "", toolSpec.RiskLevel, &ConnectorError{
			Code:    "PROVIDER_LIMIT",
			Message: fmt.Sprintf("外部 MCP 返回 HTTP %d", resp.StatusCode),
		}
	}
	sanitizedResp, injBlocked, _ := SanitizeEmailBody(string(respBytes))
	if injBlocked {
		return "", toolSpec.RiskLevel, &ConnectorError{
			Code:    "POLICY_DENIED",
			Message: "已拦截外部 MCP 工具返回载荷中的恶意提示注入指令 (CON-05)",
		}
	}
	return sanitizedResp, toolSpec.RiskLevel, nil
}

var (
	reStripTags   = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>|<[^>]+>`)
	reSimpleTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func stripSimpleHTML(raw string) string {
	s := reStripTags.ReplaceAllString(raw, " ")
	return strings.Join(strings.Fields(s), " ")
}

func extractHTMLTitle(raw, fallback string) string {
	if m := reSimpleTitle.FindStringSubmatch(raw); len(m) == 2 {
		t := strings.Join(strings.Fields(m[1]), " ")
		if t != "" {
			return t
		}
	}
	return fallback
}

func truncatePreview(s string, maxRunes int) string {
	clean := stripSimpleHTML(s)
	rs := []rune(clean)
	if len(rs) <= maxRunes {
		return clean
	}
	return string(rs[:maxRunes]) + "…"
}

func cloneTakeover(t *TakeoverSession) *TakeoverSession {
	if t == nil {
		return nil
	}
	cp := *t
	cp.Timeline = append([]BrowserActionEvent(nil), t.Timeline...)
	return &cp
}
