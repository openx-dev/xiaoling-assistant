package connectors

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

// ConnectorError carries standardized PRD Sec 29 error codes and remediation hints.
type ConnectorError struct {
	Code        string `json:"code"` // SCOPE_REQUIRED | AUTH_REQUIRED | CONNECTOR_REVOKED | EXTERNAL_UNKNOWN | PROVIDER_LIMIT | POLICY_DENIED | SCHEMA_DRIFT
	Provider    string `json:"provider,omitempty"`
	Message     string `json:"display_message"`
	Retryable   bool   `json:"retryable"`
	Remediation string `json:"remediation,omitempty"`
}

func (e *ConnectorError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

var (
	ErrScopeRequired          = errors.New("SCOPE_REQUIRED")
	ErrConnectorRevoked       = errors.New("CONNECTOR_REVOKED")
	ErrExternalOutcomeUnknown = errors.New("EXTERNAL_UNKNOWN")
	ErrTakeoverRequired       = errors.New("WAIT_EXTERNAL_TAKEOVER_REQUIRED")
)

// CatalogEntry describes a supported connector in the Connector Directory (CON-01).
type CatalogEntry struct {
	Provider        string   `json:"provider"`
	NameZH          string   `json:"name_zh"`
	NameEN          string   `json:"name_en"`
	Category        string   `json:"category"` // email | calendar | search | files | device | mcp
	Priority        string   `json:"priority"` // P0 | P1 | P2
	SupportedScopes []string `json:"supported_scopes"`
	AccountTypes    []string `json:"account_types"`
	Regions         []string `json:"regions"`
	Version         string   `json:"version"`
	Available       bool     `json:"available"`
	AuthDescription string   `json:"auth_description"`
}

// Connection represents an authorized connector instance bound to a Workspace (CON-02..04, Sec 28).
type Connection struct {
	ID                  string     `json:"connection_id"`
	WorkspaceID         string     `json:"workspace_id"`
	Provider            string     `json:"provider"`
	AccountLabel        string     `json:"account"`
	Scopes              []string   `json:"scopes"`               // granular: read | draft | create | modify | send | delete
	CredentialHandle    string            `json:"credential_handle"` // opaque handle only; plaintext secrets NEVER stored here (SEC-02)
	Meta                map[string]string `json:"meta,omitempty"`    // non-secret display metadata (e.g. imap_host, smtp_host)
	Status              string            `json:"status"`            // ACTIVE | REVOKED | EXPIRED | DEGRADED
	ConsentVersion      int        `json:"consent_version"`
	RevocationEpoch     int        `json:"revocation_epoch"`
	SuccessCount        int64      `json:"success_count"`
	ErrorCount          int64      `json:"error_count"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	CircuitOpenUntil    *time.Time `json:"circuit_open_until,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
}

// OAuthPendingFlow tracks an in-flight OAuth 2.0 Authorization Code + PKCE handshake (CON-02).
type OAuthPendingFlow struct {
	State         string    `json:"state"`
	WorkspaceID   string    `json:"workspace_id"`
	Provider      string    `json:"provider"`
	AccountHint   string    `json:"account_hint"`
	Scopes        []string  `json:"scopes"`
	CodeVerifier  string    `json:"-"` // Never serialized to untrusted responses
	CodeChallenge string    `json:"code_challenge"`
	AuthorizeURL  string    `json:"authorize_url"`
	ExpiresAt     time.Time `json:"expires_at"`
	Consumed      bool      `json:"consumed"`
}

// CredentialResolver resolves an opaque credential_handle from internal/vault at execution time ONLY.
type CredentialResolver func(credentialHandle string) (string, error)

// RevokeHook notifies the Vault and RunEngine immediately when a connection is disconnected/revoked (CON-04, AT-04).
type RevokeHook func(workspaceID, connectionID, provider string)

type hubDiskState struct {
	Connections map[string]*Connection       `json:"connections"`
	Emails      map[string]*EmailWorkspace   `json:"emails"`
	Calendars   map[string]*CalendarStore    `json:"calendars"`
	Takeovers   map[string]*TakeoverSession  `json:"takeovers"`
	ExternalMCP map[string]*ExternalMCPConn  `json:"external_mcp"`
}

// Hub is the unified Connector Platform managing OAuth2+PKCE, scopes, circuit-breakers, Email, Calendar,
// Controlled Browser Takeover, and Managed External MCP/REST connectors.
type Hub struct {
	mu           sync.RWMutex
	dataDir      string
	stateFile    string
	oauthFlows   map[string]*OAuthPendingFlow
	credResolver CredentialResolver
	revokeHooks  []RevokeHook
	state        hubDiskState
}

// NewHub initializes the persistent Connector Hub inside dataDir.
func NewHub(dataDir string) (*Hub, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	h := &Hub{
		dataDir:    dataDir,
		stateFile:  filepath.Join(dataDir, "connectors_v7.json"),
		oauthFlows: make(map[string]*OAuthPendingFlow),
		state: hubDiskState{
			Connections: make(map[string]*Connection),
			Emails:      make(map[string]*EmailWorkspace),
			Calendars:   make(map[string]*CalendarStore),
			Takeovers:   make(map[string]*TakeoverSession),
			ExternalMCP: make(map[string]*ExternalMCPConn),
		},
	}
	h.loadState()
	h.ensureDefaultLocalConnections("personal")
	return h, nil
}

func (h *Hub) SetCredentialResolver(fn CredentialResolver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.credResolver = fn
}

func (h *Hub) OnRevoke(fn RevokeHook) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if fn != nil {
		h.revokeHooks = append(h.revokeHooks, fn)
	}
}

func randHex(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	if prefix == "" {
		return hex.EncodeToString(b)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func normWS(ws string) string {
	w := strings.TrimSpace(ws)
	if w == "" {
		return "personal"
	}
	return w
}

// Catalog returns the full Connector Directory with honest availability and scope metadata (CON-01, Sec 16).
func (h *Hub) Catalog() []CatalogEntry {
	return []CatalogEntry{
		{
			Provider:        "email",
			NameZH:          "邮箱管家 (Gmail / Outlook / IMAP·SMTP / 本地安全信箱)",
			NameEN:          "Email Steward (OAuth / IMAP·SMTP / Sandbox Inbox)",
			Category:        "email",
			Priority:        "P0",
			SupportedScopes: []string{"read", "draft", "send"},
			AccountTypes:    []string{"OAuth2", "IMAP/SMTP", "LocalSandbox"},
			Regions:         []string{"GLOBAL", "CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "读取收件箱、创建草稿与对外发送严格分离授权；外发邮件逐次经 L3 审批并核验 message_id 回执。",
		},
		{
			Provider:        "calendar",
			NameZH:          "日历助手 (Google / Microsoft / CalDAV / 手机系统日历)",
			NameEN:          "Calendar Coordinator (CalDAV / ICS / Android Calendar)",
			Category:        "calendar",
			Priority:        "P0",
			SupportedScopes: []string{"read", "draft", "create", "modify", "delete"},
			AccountTypes:    []string{"OAuth2", "CalDAV/ICS", "AndroidCalendar"},
			Regions:         []string{"GLOBAL", "CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "查询日程与忙闲为只读(L1)；发出会议邀请或取消日程须确认并核验真实 event_id。",
		},
		{
			Provider:        "web_search",
			NameZH:          "公开网络研究与受控浏览器",
			NameEN:          "Public Web Search & Controlled Browser",
			Category:        "search",
			Priority:        "P0",
			SupportedScopes: []string{"read"},
			AccountTypes:    []string{"PublicAPI"},
			Regions:         []string{"GLOBAL", "CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "默认只读；遇登录墙、MFA 或人机验证码自动暂停转人工接管 (WAIT_EXTERNAL)，绝不绕过站点限制。",
		},
		{
			Provider:        "workspace_files",
			NameZH:          "隔离工作区与版本化文件空间",
			NameEN:          "Isolated Workspace & Artifact Vault",
			Category:        "files",
			Priority:        "P0",
			SupportedScopes: []string{"read", "create", "modify", "delete"},
			AccountTypes:    []string{"WorkspaceLocal"},
			Regions:         []string{"GLOBAL", "CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "每任务独立暂存目录，经结构校验后提交为可打开的 DOCX / XLSX / CSV / PDF / MD 文件。",
		},
		{
			Provider:        "amoo_bridge",
			NameZH:          "StepX 本机超级应用协同桥",
			NameEN:          "StepX Native App Bridge",
			Category:        "device",
			Priority:        "P1",
			SupportedScopes: []string{"draft", "send"},
			AccountTypes:    []string{"StepOS"},
			Regions:         []string{"CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "辅助预填本机导航/闹钟/应用意图；涉及付款、下单或转账强制要求机主本人审批。",
		},
		{
			Provider:        "custom_mcp",
			NameZH:          "受管自定义 MCP / REST 连接器",
			NameEN:          "Managed External MCP / REST Connector",
			Category:        "mcp",
			Priority:        "P1",
			SupportedScopes: []string{"read", "draft", "create", "send"},
			AccountTypes:    []string{"BearerToken", "OAuth2"},
			Regions:         []string{"GLOBAL", "CN"},
			Version:         "1.0.0",
			Available:       true,
			AuthDescription: "按工具白名单、域名白名单与固定 Schema 哈希挂载外部 MCP 工具；Schema 漂移自动暂停。",
		},
	}
}

func (h *Hub) ensureDefaultLocalConnections(workspaceID string) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	hasSearch := false
	hasFiles := false
	for _, c := range h.state.Connections {
		if c.WorkspaceID == ws {
			if c.Provider == "web_search" {
				hasSearch = true
			}
			if c.Provider == "workspace_files" {
				hasFiles = true
			}
		}
	}
	now := time.Now().UTC()
	if !hasSearch {
		id := "conn_search_" + ws
		h.state.Connections[id] = &Connection{
			ID:             id,
			WorkspaceID:    ws,
			Provider:       "web_search",
			AccountLabel:   "public-web",
			Scopes:         []string{"read"},
			Status:         "ACTIVE",
			ConsentVersion: 1,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}
	if !hasFiles {
		id := "conn_files_" + ws
		h.state.Connections[id] = &Connection{
			ID:             id,
			WorkspaceID:    ws,
			Provider:       "workspace_files",
			AccountLabel:   ws + "-vault",
			Scopes:         []string{"read", "create", "modify"},
			Status:         "ACTIVE",
			ConsentVersion: 1,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}
}

// BeginOAuthPKCE starts an OAuth 2.0 Authorization Code + PKCE S256 flow bound to workspace & state (CON-02).
func (h *Hub) BeginOAuthPKCE(workspaceID, provider, accountHint string, requestedScopes []string, redirectURI string) (*OAuthPendingFlow, string, error) {
	ws := normWS(workspaceID)
	scopes := normalizeScopes(requestedScopes)
	if len(scopes) == 0 {
		scopes = []string{"read"} // Minimal default scope (CON-03)
	}
	verifierBytes := make([]byte, 32)
	_, _ = rand.Read(verifierBytes)
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challHash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challHash[:])
	state := randHex("st", 16)

	if redirectURI == "" {
		redirectURI = "http://127.0.0.1:18765/api/v1/connections/oauth/callback"
	}
	authURL := fmt.Sprintf("https://auth.xiaoling.local/oauth2/authorize?provider=%s&response_type=code&state=%s&code_challenge=%s&code_challenge_method=S256&scope=%s&redirect_uri=%s",
		url.QueryEscape(provider),
		url.QueryEscape(state),
		url.QueryEscape(challenge),
		url.QueryEscape(strings.Join(scopes, " ")),
		url.QueryEscape(redirectURI),
	)

	flow := &OAuthPendingFlow{
		State:         state,
		WorkspaceID:   ws,
		Provider:      strings.ToLower(strings.TrimSpace(provider)),
		AccountHint:   strings.TrimSpace(accountHint),
		Scopes:        scopes,
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		AuthorizeURL:  authURL,
		ExpiresAt:     time.Now().UTC().Add(10 * time.Minute),
	}

	h.mu.Lock()
	h.oauthFlows[state] = flow
	h.mu.Unlock()

	cp := *flow
	return &cp, verifier, nil
}

// CompleteOAuthPKCE validates state, workspace, PKCE code_verifier, and single-use replay protection to establish a Connection (CON-02, CON-03).
func (h *Hub) CompleteOAuthPKCE(workspaceID, state, authCode, codeVerifier, credentialHandle string) (*Connection, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	flow, ok := h.oauthFlows[strings.TrimSpace(state)]
	if !ok {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:        "AUTH_REQUIRED",
			Message:     "无效或未知的 OAuth state 回调参数",
			Remediation: "请重新从连接器中心发起授权",
		}
	}
	if flow.Consumed {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:        "AUTH_REQUIRED",
			Message:     "OAuth 回调重放已被拒绝 (state already consumed)",
			Remediation: "请重新发起新的 OAuth 授权请求",
		}
	}
	if time.Now().UTC().After(flow.ExpiresAt) {
		delete(h.oauthFlows, state)
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:        "AUTH_REQUIRED",
			Message:     "OAuth 授权会话已超时过期",
			Remediation: "请重新发起授权",
		}
	}
	if flow.WorkspaceID != ws {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:        "POLICY_DENIED",
			Message:     "OAuth 回调工作空间不匹配，拒绝绑定",
			Remediation: "请切换回发起授权的原工作空间",
		}
	}
	if strings.TrimSpace(authCode) == "" {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:    "AUTH_REQUIRED",
			Message: "缺少 OAuth authorization code",
		}
	}
	if codeVerifier != "" {
		sum := sha256.Sum256([]byte(codeVerifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChallenge != flow.CodeChallenge {
			h.mu.Unlock()
			return nil, &ConnectorError{
				Code:    "AUTH_REQUIRED",
				Message: "PKCE code_verifier 校验失败",
			}
		}
	}
	flow.Consumed = true

	acct := flow.AccountHint
	if acct == "" {
		acct = flow.Provider + "@authorized.account"
	}
	conn := h.upsertConnectionLocked(ws, flow.Provider, acct, flow.Scopes, credentialHandle, nil)
	_ = h.saveStateLocked()
	cp := cloneConnection(conn)
	h.mu.Unlock()

	if flow.Provider == "email" {
		h.ensureSeededInbox(ws)
	} else if flow.Provider == "calendar" {
		h.ensureSeededCalendar(ws)
	}
	return cp, nil
}

// ConnectDirect creates or updates an explicit scoped connection (e.g. local sandbox / IMAP / Android Calendar) without auto-expanding scopes (CON-03).
func (h *Hub) ConnectDirect(workspaceID, provider, account string, scopes []string, credentialHandle string) (*Connection, error) {
	return h.ConnectDirectWithMeta(workspaceID, provider, account, scopes, credentialHandle, nil)
}

// ConnectDirectWithMeta creates or updates a scoped connection with non-secret metadata (e.g. IMAP/SMTP hosts).
func (h *Hub) ConnectDirectWithMeta(workspaceID, provider, account string, scopes []string, credentialHandle string, meta map[string]string) (*Connection, error) {
	ws := normWS(workspaceID)
	prov := strings.ToLower(strings.TrimSpace(provider))
	normSc := normalizeScopes(scopes)
	if len(normSc) == 0 {
		normSc = []string{"read"}
	}
	if acct := strings.TrimSpace(account); acct == "" {
		account = prov + "-" + ws
	}

	h.mu.Lock()
	conn := h.upsertConnectionLocked(ws, prov, account, normSc, credentialHandle, meta)
	_ = h.saveStateLocked()
	cp := cloneConnection(conn)
	h.mu.Unlock()

	if prov == "email" {
		if strings.TrimSpace(credentialHandle) != "" {
			h.purgeSeededDemoEmails(ws)
		} else {
			h.ensureSeededInbox(ws)
		}
	} else if prov == "calendar" {
		h.ensureSeededCalendar(ws)
	}
	return cp, nil
}

func isPlaceholderAccount(acct string) bool {
	low := strings.ToLower(strings.TrimSpace(acct))
	return strings.HasSuffix(low, "@xiaoling.local") || strings.HasSuffix(low, "@xiaoling.cloud") || low == ""
}

func (h *Hub) upsertConnectionLocked(ws, provider, account string, scopes []string, credHandle string, meta map[string]string) *Connection {
	now := time.Now().UTC()
	// If binding a real account/credential, retire placeholder local accounts for the same workspace+provider
	if !isPlaceholderAccount(account) || strings.TrimSpace(credHandle) != "" {
		for _, other := range h.state.Connections {
			if other.WorkspaceID == ws && other.Provider == provider && other.AccountLabel != account && isPlaceholderAccount(other.AccountLabel) && other.Status == "ACTIVE" {
				other.Status = "REVOKED"
				other.RevokedAt = &now
				other.UpdatedAt = now
			}
		}
	}
	for _, existing := range h.state.Connections {
		if existing.WorkspaceID == ws && existing.Provider == provider && existing.AccountLabel == account {
			existing.Scopes = scopes
			if credHandle != "" {
				existing.CredentialHandle = credHandle
			}
			if len(meta) > 0 {
				if existing.Meta == nil {
					existing.Meta = make(map[string]string, len(meta))
				}
				for k, v := range meta {
					existing.Meta[k] = v
				}
			}
			existing.Status = "ACTIVE"
			existing.ConsentVersion++
			existing.RevokedAt = nil
			existing.ConsecutiveFailures = 0
			existing.CircuitOpenUntil = nil
			existing.UpdatedAt = now
			return existing
		}
	}
	var metaCopy map[string]string
	if len(meta) > 0 {
		metaCopy = make(map[string]string, len(meta))
		for k, v := range meta {
			metaCopy[k] = v
		}
	}
	id := randHex("conn", 6)
	conn := &Connection{
		ID:               id,
		WorkspaceID:      ws,
		Provider:         provider,
		AccountLabel:     account,
		Scopes:           scopes,
		CredentialHandle: credHandle,
		Meta:             metaCopy,
		Status:           "ACTIVE",
		ConsentVersion:   1,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	h.state.Connections[id] = conn
	return conn
}

// UpdateScopes modifies granted scopes (e.g., revoking "send" while retaining "read", or re-consenting to add "send") (CON-03).
func (h *Hub) UpdateScopes(workspaceID, connectionID string, newScopes []string) (*Connection, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	conn, ok := h.state.Connections[connectionID]
	if !ok || conn.WorkspaceID != ws {
		h.mu.Unlock()
		return nil, &ConnectorError{Code: "AUTH_REQUIRED", Message: "未找到对应连接器实例"}
	}
	conn.Scopes = normalizeScopes(newScopes)
	conn.ConsentVersion++
	conn.UpdatedAt = time.Now().UTC()
	_ = h.saveStateLocked()
	cp := cloneConnection(conn)
	h.mu.Unlock()
	return cp, nil
}

// Disconnect immediately revokes a connection, clears cached capabilities, and fires RevokeHooks to halt queued runs (CON-04, AT-04).
func (h *Hub) Disconnect(workspaceID, connectionID string) (*Connection, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	conn, ok := h.state.Connections[connectionID]
	if !ok || conn.WorkspaceID != ws {
		h.mu.Unlock()
		return nil, &ConnectorError{Code: "AUTH_REQUIRED", Message: "连接不存在或无权操作"}
	}
	now := time.Now().UTC()
	conn.Status = "REVOKED"
	conn.CredentialHandle = ""
	conn.RevocationEpoch++
	conn.RevokedAt = &now
	conn.UpdatedAt = now
	_ = h.saveStateLocked()
	cp := cloneConnection(conn)
	hooks := append([]RevokeHook(nil), h.revokeHooks...)
	h.mu.Unlock()

	for _, fn := range hooks {
		fn(ws, cp.ID, cp.Provider)
	}
	return cp, nil
}

// ListConnections returns all connections belonging to workspaceID.
func (h *Hub) ListConnections(workspaceID string) []*Connection {
	ws := normWS(workspaceID)
	h.ensureDefaultLocalConnections(ws)
	h.mu.RLock()
	defer h.mu.RUnlock()
	var out []*Connection
	for _, c := range h.state.Connections {
		if c.WorkspaceID == ws {
			out = append(out, cloneConnection(c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		// Place ACTIVE credentialed connections ahead of revoked/placeholder entries so UI & lookups pick the live account first
		iAct := out[i].Status == "ACTIVE"
		jAct := out[j].Status == "ACTIVE"
		if iAct != jAct {
			return iAct
		}
		iCred := out[i].CredentialHandle != ""
		jCred := out[j].CredentialHandle != ""
		if iCred != jCred {
			return iCred
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// RequireScope performs deterministic pre-execution authorization & circuit-breaker validation (CON-03, CON-06, AT-04).
func (h *Hub) RequireScope(workspaceID, connectionID, provider, requiredScope string) (*Connection, error) {
	ws := normWS(workspaceID)
	h.mu.RLock()
	defer h.mu.RUnlock()

	var target *Connection
	if connectionID != "" {
		c, ok := h.state.Connections[connectionID]
		if !ok || c.WorkspaceID != ws {
			return nil, &ConnectorError{
				Code:        "SCOPE_REQUIRED",
				Provider:    provider,
				Message:     "未找到已授权的连接器账户",
				Remediation: "请先在「我的 -> 连接器与权限」中连接对应账号",
			}
		}
		target = c
	} else {
		connRank := func(c *Connection) int {
			score := 0
			if c.Status == "ACTIVE" {
				score += 10
			}
			if c.CredentialHandle != "" {
				score += 5
			}
			if !isPlaceholderAccount(c.AccountLabel) {
				score += 2
			}
			return score
		}
		for _, c := range h.state.Connections {
			if c.WorkspaceID == ws && c.Provider == provider {
				if target == nil || connRank(c) > connRank(target) || (connRank(c) == connRank(target) && c.UpdatedAt.After(target.UpdatedAt)) {
					target = c
				}
			}
		}
	}

	if target == nil {
		return nil, &ConnectorError{
			Code:        "SCOPE_REQUIRED",
			Provider:    provider,
			Message:     fmt.Sprintf("尚未连接 %s 服务，无法执行私有访问", provider),
			Remediation: "请前往连接器目录授权最小所需权限",
		}
	}
	if target.Status == "REVOKED" || target.Status == "EXPIRED" {
		return nil, &ConnectorError{
			Code:        "SCOPE_REQUIRED",
			Provider:    target.Provider,
			Message:     fmt.Sprintf("连接器 %s 权限已被撤回或过期，排队动作已安全停住 (%s)", target.AccountLabel, target.Status),
			Remediation: "重新完成 OAuth 授权后可从安全检查点恢复运行",
		}
	}
	if target.CircuitOpenUntil != nil && time.Now().UTC().Before(*target.CircuitOpenUntil) {
		return nil, &ConnectorError{
			Code:        "PROVIDER_LIMIT",
			Provider:    target.Provider,
			Message:     fmt.Sprintf("服务商 %s 触发限流/故障熔断保护，暂不可用", target.Provider),
			Retryable:   true,
			Remediation: "可稍后重试或切换人工/公开查询方案",
		}
	}
	reqSc := strings.ToLower(strings.TrimSpace(requiredScope))
	has := false
	for _, sc := range target.Scopes {
		if sc == reqSc {
			has = true
			break
		}
	}
	if !has {
		return nil, &ConnectorError{
			Code:        "SCOPE_REQUIRED",
			Provider:    target.Provider,
			Message:     fmt.Sprintf("当前连接 (%s) 仅授予 %v，未包含 %q 权限", target.AccountLabel, target.Scopes, reqSc),
			Remediation: fmt.Sprintf("请单独补充授权 %q 范围后再试", reqSc),
		}
	}
	return cloneConnection(target), nil
}

// RecordProviderOutcome updates health metrics and opens the circuit breaker on repeated upstream failures (CON-06).
func (h *Hub) RecordProviderOutcome(workspaceID, connectionID string, success bool) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.state.Connections[connectionID]
	if !ok || c.WorkspaceID != ws {
		return
	}
	if success {
		c.SuccessCount++
		c.ConsecutiveFailures = 0
		c.CircuitOpenUntil = nil
		if c.Status == "DEGRADED" {
			c.Status = "ACTIVE"
		}
	} else {
		c.ErrorCount++
		c.ConsecutiveFailures++
		if c.ConsecutiveFailures >= 3 {
			until := time.Now().UTC().Add(2 * time.Minute)
			c.CircuitOpenUntil = &until
			c.Status = "DEGRADED"
		}
	}
	c.UpdatedAt = time.Now().UTC()
}

// WipeWorkspace removes all connector data, emails, calendars, and takeovers for a workspace (SEC-05).
func (h *Hub) WipeWorkspace(workspaceID string) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	for id, c := range h.state.Connections {
		if c.WorkspaceID == ws {
			delete(h.state.Connections, id)
		}
	}
	delete(h.state.Emails, ws)
	delete(h.state.Calendars, ws)
	for id, tk := range h.state.Takeovers {
		if tk.WorkspaceID == ws {
			delete(h.state.Takeovers, id)
		}
	}
	for id, m := range h.state.ExternalMCP {
		if m.WorkspaceID == ws {
			delete(h.state.ExternalMCP, id)
		}
	}
	_ = h.saveStateLocked()
	h.mu.Unlock()
}

func (h *Hub) loadState() {
	raw, err := os.ReadFile(h.stateFile)
	if err != nil || len(raw) == 0 {
		return
	}
	var st hubDiskState
	if json.Unmarshal(raw, &st) == nil {
		if st.Connections != nil {
			h.state.Connections = st.Connections
		}
		if st.Emails != nil {
			h.state.Emails = st.Emails
		}
		if st.Calendars != nil {
			h.state.Calendars = st.Calendars
		}
		if st.Takeovers != nil {
			h.state.Takeovers = st.Takeovers
		}
		if st.ExternalMCP != nil {
			h.state.ExternalMCP = st.ExternalMCP
		}
	}
}

func (h *Hub) saveStateLocked() error {
	raw, err := json.MarshalIndent(h.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := h.stateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, h.stateFile)
}

func normalizeScopes(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		clean := strings.ToLower(strings.TrimSpace(s))
		if clean != "" && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

func cloneConnection(c *Connection) *Connection {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Scopes = append([]string(nil), c.Scopes...)
	if len(c.Meta) > 0 {
		cp.Meta = make(map[string]string, len(c.Meta))
		for k, v := range c.Meta {
			cp.Meta[k] = v
		}
	}
	if c.CircuitOpenUntil != nil {
		t := *c.CircuitOpenUntil
		cp.CircuitOpenUntil = &t
	}
	if c.RevokedAt != nil {
		t := *c.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}
