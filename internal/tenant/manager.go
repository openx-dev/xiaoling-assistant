package tenant

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/agent"
	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/mcp"
	"musegrok-local-linux/internal/openclaw"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	v7rt "musegrok-local-linux/internal/runtime"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/vault"
	"musegrok-local-linux/internal/web"
	"musegrok-local-linux/internal/workstation"
)

const (
	PBKDF2Iterations = 100000
	pbkdf2KeyLen     = 32
	saltLen          = 16
	DefaultTokenTTL  = 30 * 24 * time.Hour
)

var (
	usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)
	userIDPattern   = regexp.MustCompile(`^usr_[0-9a-f]{16}$`)

	ErrUserExists         = web.ErrCloudUserExists
	ErrInvalidUsername    = web.ErrCloudInvalidUsername
	ErrWeakPassword       = web.ErrCloudWeakPassword
	ErrInvalidCredentials = web.ErrCloudInvalidCredentials
	ErrSessionInvalid     = web.ErrCloudSessionInvalid
)

// UserRecord stores a registered cloud user's credentials in cloud_users.json.
type UserRecord struct {
	UserID       string    `json:"user_id"`
	Username     string    `json:"username"`
	UsernameNorm string    `json:"username_norm"`
	DisplayName  string    `json:"display_name"`
	SaltHex      string    `json:"salt_hex"`
	HashHex      string    `json:"hash_hex"`
	Iterations   int       `json:"iterations"`
	CreatedAt    time.Time `json:"created_at"`
}

func (u UserRecord) Public() web.CloudUser {
	return web.CloudUser{
		UserID:      u.UserID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
	}
}

// SessionRecord stores a revocable session token digest with expiration in cloud_users.json.
type SessionRecord struct {
	TokenHash   string    `json:"token_hash"`
	TokenPrefix string    `json:"token_prefix"`
	UserID      string    `json:"user_id"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type registrySnapshot struct {
	Version   int             `json:"version"`
	UpdatedAt time.Time       `json:"updated_at"`
	Users     []UserRecord    `json:"users"`
	Sessions  []SessionRecord `json:"sessions"`
}

// TenantStack holds a single user's physically isolated Sovereign AI Agent OS stack
// rooted at <rootDir>/tenants/<user_id>/.
type TenantStack struct {
	UserID       string
	RootDir      string
	DataDir      string
	WorkspaceDir string

	Store        *store.Engine
	Vault        *vault.Manager
	Policy       *policy.Engine
	Budget       *router.BudgetLedger
	ModelRouter  *router.ModelRouter
	Intel        *intel.Engine
	Sentinel     *sentinel.Gatekeeper
	Workstation  *workstation.Manager
	Runtime      *v7rt.Engine
	Orchestrator *agent.Orchestrator
	MCPServer    *mcp.Server
	Console      *web.Console
	Mux          *http.ServeMux

	cancel context.CancelFunc
}

func (ts *TenantStack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL != nil && (r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/") || r.URL.Path == "/sse" || r.URL.Path == "/messages") {
		r2 := r.Clone(r.Context())
		r2.Header.Set("Authorization", "Bearer "+ts.Store.GetAuthToken())
		ts.Mux.ServeHTTP(w, r2)
		return
	}
	ts.Mux.ServeHTTP(w, r)
}

func (ts *TenantStack) Stop() {
	if ts.cancel != nil {
		ts.cancel()
	}
	if ts.Runtime != nil {
		ts.Runtime.Stop()
	}
}

// Manager manages cloud user authentication, session tokens, and isolated per-tenant stacks.
type Manager struct {
	rootDir     string
	usersFile   string
	listenAddr  string
	corsOrigins string
	tokenTTL    time.Duration
	dummySalt   []byte

	baseCtx    context.Context
	baseCancel context.CancelFunc

	authMu         sync.RWMutex
	usersByID      map[string]UserRecord
	usersByNorm    map[string]string // username_norm -> user_id
	sessionsByHash map[string]SessionRecord

	stackMu   sync.Mutex
	stacks    map[string]*TenantStack
	initLocks map[string]*sync.Mutex
	stopped   bool
}

// NewManager loads or creates <rootDir>/cloud_users.json (0600) and prepares lazy per-tenant isolation.
func NewManager(parentCtx context.Context, rootDir, listenAddr, corsOrigins string) (*Manager, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		absRoot = rootDir
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create cloud root dir %s: %w", absRoot, err)
	}
	if err := os.MkdirAll(filepath.Join(absRoot, "tenants"), 0o700); err != nil {
		return nil, fmt.Errorf("create tenants dir: %w", err)
	}

	dummy := make([]byte, saltLen)
	_, _ = rand.Read(dummy)

	ctx, cancel := context.WithCancel(parentCtx)
	m := &Manager{
		rootDir:        absRoot,
		usersFile:      filepath.Join(absRoot, "cloud_users.json"),
		listenAddr:     listenAddr,
		corsOrigins:    corsOrigins,
		tokenTTL:       DefaultTokenTTL,
		dummySalt:      dummy,
		baseCtx:        ctx,
		baseCancel:     cancel,
		usersByID:      make(map[string]UserRecord),
		usersByNorm:    make(map[string]string),
		sessionsByHash: make(map[string]SessionRecord),
		stacks:         make(map[string]*TenantStack),
		initLocks:      make(map[string]*sync.Mutex),
	}
	if err := m.loadOrInitRegistry(); err != nil {
		cancel()
		return nil, err
	}
	return m, nil
}

func (m *Manager) UsersFilePath() string {
	return m.usersFile
}

func (m *Manager) loadOrInitRegistry() error {
	m.authMu.Lock()
	defer m.authMu.Unlock()

	raw, err := os.ReadFile(m.usersFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m.saveRegistryLocked()
		}
		return fmt.Errorf("read %s: %w", m.usersFile, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return m.saveRegistryLocked()
	}

	var snap registrySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("corrupt cloud_users.json: %w", err)
	}
	now := time.Now()
	for _, u := range snap.Users {
		if u.UserID == "" || u.Username == "" {
			continue
		}
		if u.UsernameNorm == "" {
			u.UsernameNorm = strings.ToLower(strings.TrimSpace(u.Username))
		}
		if u.DisplayName == "" {
			u.DisplayName = u.Username
		}
		if u.Iterations <= 0 {
			u.Iterations = PBKDF2Iterations
		}
		m.usersByID[u.UserID] = u
		m.usersByNorm[u.UsernameNorm] = u.UserID
	}
	for _, s := range snap.Sessions {
		if s.TokenHash == "" || s.UserID == "" || !s.ExpiresAt.After(now) {
			continue
		}
		if _, ok := m.usersByID[s.UserID]; !ok {
			continue
		}
		m.sessionsByHash[s.TokenHash] = s
	}
	_ = os.Chmod(m.usersFile, 0o600)
	return nil
}

func (m *Manager) saveRegistryLocked() error {
	now := time.Now()
	users := make([]UserRecord, 0, len(m.usersByID))
	for _, u := range m.usersByID {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].CreatedAt.Before(users[j].CreatedAt)
	})

	sessions := make([]SessionRecord, 0, len(m.sessionsByHash))
	for k, s := range m.sessionsByHash {
		if !s.ExpiresAt.After(now) {
			delete(m.sessionsByHash, k)
			continue
		}
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].CreatedAt.Before(sessions[j].CreatedAt)
	})

	snap := registrySnapshot{
		Version:   1,
		UpdatedAt: now,
		Users:     users,
		Sessions:  sessions,
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.usersFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.usersFile); err != nil {
		return err
	}
	return os.Chmod(m.usersFile, 0o600)
}

// Register creates a new cloud user, persists credentials with 100k-iter PBKDF2-HMAC-SHA256,
// issues a fresh session token, and eagerly verifies the tenant directory.
func (m *Manager) Register(username, password, displayName string) (web.CloudUser, string, error) {
	cleanUser := strings.TrimSpace(username)
	if !usernamePattern.MatchString(cleanUser) {
		return web.CloudUser{}, "", ErrInvalidUsername
	}
	if len(password) < 6 {
		return web.CloudUser{}, "", ErrWeakPassword
	}
	norm := strings.ToLower(cleanUser)
	disp := strings.TrimSpace(displayName)
	if disp == "" {
		disp = cleanUser
	}

	// Perform expensive PBKDF2 hashing outside authMu write lock.
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return web.CloudUser{}, "", err
	}
	dk := pbkdf2HMACSHA256([]byte(password), salt, PBKDF2Iterations, pbkdf2KeyLen)

	uidBytes := make([]byte, 8)
	if _, err := rand.Read(uidBytes); err != nil {
		return web.CloudUser{}, "", err
	}
	userID := "usr_" + hex.EncodeToString(uidBytes)

	rawToken, tokHash, err := generateSessionToken()
	if err != nil {
		return web.CloudUser{}, "", err
	}

	now := time.Now()
	rec := UserRecord{
		UserID:       userID,
		Username:     cleanUser,
		UsernameNorm: norm,
		DisplayName:  disp,
		SaltHex:      hex.EncodeToString(salt),
		HashHex:      hex.EncodeToString(dk),
		Iterations:   PBKDF2Iterations,
		CreatedAt:    now,
	}
	sess := SessionRecord{
		TokenHash:   tokHash,
		TokenPrefix: rawToken[:15],
		UserID:      userID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(m.tokenTTL),
	}

	m.authMu.Lock()
	if _, exists := m.usersByNorm[norm]; exists {
		m.authMu.Unlock()
		return web.CloudUser{}, "", ErrUserExists
	}
	m.usersByID[userID] = rec
	m.usersByNorm[norm] = userID
	m.sessionsByHash[tokHash] = sess
	if err := m.saveRegistryLocked(); err != nil {
		delete(m.usersByID, userID)
		delete(m.usersByNorm, norm)
		delete(m.sessionsByHash, tokHash)
		m.authMu.Unlock()
		return web.CloudUser{}, "", err
	}
	m.authMu.Unlock()

	if _, err := m.GetOrInitStack(rec.Public()); err != nil {
		return web.CloudUser{}, "", err
	}
	return rec.Public(), rawToken, nil
}

// Login verifies username & password in constant time and issues a new 30-day session token.
func (m *Manager) Login(username, password string) (web.CloudUser, string, error) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if norm == "" || password == "" {
		_ = pbkdf2HMACSHA256([]byte(password), m.dummySalt, PBKDF2Iterations, pbkdf2KeyLen)
		return web.CloudUser{}, "", ErrInvalidCredentials
	}

	m.authMu.RLock()
	uid, found := m.usersByNorm[norm]
	var rec UserRecord
	if found {
		rec = m.usersByID[uid]
	}
	m.authMu.RUnlock()

	if !found {
		_ = pbkdf2HMACSHA256([]byte(password), m.dummySalt, PBKDF2Iterations, pbkdf2KeyLen)
		return web.CloudUser{}, "", ErrInvalidCredentials
	}

	if !verifyPassword(password, rec.SaltHex, rec.HashHex, rec.Iterations) {
		return web.CloudUser{}, "", ErrInvalidCredentials
	}

	rawToken, tokHash, err := generateSessionToken()
	if err != nil {
		return web.CloudUser{}, "", err
	}
	now := time.Now()
	sess := SessionRecord{
		TokenHash:   tokHash,
		TokenPrefix: rawToken[:15],
		UserID:      rec.UserID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(m.tokenTTL),
	}

	m.authMu.Lock()
	m.sessionsByHash[tokHash] = sess
	if err := m.saveRegistryLocked(); err != nil {
		delete(m.sessionsByHash, tokHash)
		m.authMu.Unlock()
		return web.CloudUser{}, "", err
	}
	m.authMu.Unlock()

	return rec.Public(), rawToken, nil
}

// Logout revokes an active session token and persists the revocation to cloud_users.json.
func (m *Manager) Logout(token string) error {
	tok := strings.TrimSpace(token)
	if !strings.HasPrefix(tok, "xl_tok_") {
		return nil
	}
	h := hashToken(tok)
	m.authMu.Lock()
	defer m.authMu.Unlock()
	if _, ok := m.sessionsByHash[h]; !ok {
		return nil
	}
	delete(m.sessionsByHash, h)
	return m.saveRegistryLocked()
}

// Authenticate validates a raw "xl_tok_..." bearer/cookie/query token and returns the user.
func (m *Manager) Authenticate(token string) (web.CloudUser, error) {
	tok := strings.TrimSpace(token)
	if !strings.HasPrefix(tok, "xl_tok_") || len(tok) < 24 {
		return web.CloudUser{}, ErrSessionInvalid
	}
	h := hashToken(tok)
	now := time.Now()

	m.authMu.RLock()
	sess, ok := m.sessionsByHash[h]
	var rec UserRecord
	var userExists bool
	if ok {
		rec, userExists = m.usersByID[sess.UserID]
	}
	m.authMu.RUnlock()

	if !ok || !userExists || !sess.ExpiresAt.After(now) {
		return web.CloudUser{}, ErrSessionInvalid
	}
	if subtle.ConstantTimeCompare([]byte(sess.TokenHash), []byte(h)) != 1 {
		return web.CloudUser{}, ErrSessionInvalid
	}
	return rec.Public(), nil
}

// ResolveSession validates token, lazily initializes the user's isolated tenant stack,
// and returns (CloudUser, TenantHTTPHandler, NeedsBYOKSetup, error).
func (m *Manager) ResolveSession(token string) (*web.CloudUser, http.Handler, bool, error) {
	user, err := m.Authenticate(token)
	if err != nil {
		return nil, nil, false, err
	}
	stack, err := m.GetOrInitStack(user)
	if err != nil {
		return nil, nil, false, err
	}
	_, _, needsBYOK := stack.Console.RuntimeEnvironmentFlags()
	return &user, stack, needsBYOK, nil
}

// GetOrInitStack lazily initializes and caches the full V7 Sovereign Agent OS stack for user.
func (m *Manager) GetOrInitStack(user web.CloudUser) (*TenantStack, error) {
	if !userIDPattern.MatchString(user.UserID) {
		return nil, fmt.Errorf("invalid tenant user_id %q", user.UserID)
	}

	m.stackMu.Lock()
	if m.stopped {
		m.stackMu.Unlock()
		return nil, errors.New("tenant manager is shutting down")
	}
	if existing, ok := m.stacks[user.UserID]; ok {
		m.stackMu.Unlock()
		return existing, nil
	}
	initLk, ok := m.initLocks[user.UserID]
	if !ok {
		initLk = &sync.Mutex{}
		m.initLocks[user.UserID] = initLk
	}
	m.stackMu.Unlock()

	initLk.Lock()
	defer initLk.Unlock()

	m.stackMu.Lock()
	if m.stopped {
		m.stackMu.Unlock()
		return nil, errors.New("tenant manager is shutting down")
	}
	if existing, ok := m.stacks[user.UserID]; ok {
		m.stackMu.Unlock()
		return existing, nil
	}
	m.stackMu.Unlock()

	stack, err := m.buildTenantStack(user)
	if err != nil {
		return nil, err
	}

	m.stackMu.Lock()
	if m.stopped {
		m.stackMu.Unlock()
		stack.Stop()
		return nil, errors.New("tenant manager is shutting down")
	}
	m.stacks[user.UserID] = stack
	m.stackMu.Unlock()
	return stack, nil
}

func (m *Manager) buildTenantStack(user web.CloudUser) (*TenantStack, error) {
	tenantRoot := filepath.Join(m.rootDir, "tenants", user.UserID)
	dataDir := filepath.Join(tenantRoot, "data")
	wsDir := filepath.Join(tenantRoot, "workspace")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tenant data dir: %w", err)
	}
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create tenant workspace dir: %w", err)
	}

	storeEngine, err := store.NewEngine(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init tenant store: %w", err)
	}
	if user.DisplayName != "" {
		prof := storeEngine.GetProfile()
		if !prof.OnboardingCompleted && (prof.DisplayName == "" || prof.DisplayName == "机主") {
			prof.DisplayName = user.DisplayName
			prof.PreferredAddress = user.DisplayName
			_, _, _ = storeEngine.UpdateProfileAndTimezone(prof)
		}
	}

	vaultMgr, err := vault.NewManager(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init tenant vault: %w", err)
	}
	policyEngine, err := policy.NewEngine(dataDir, vaultMgr)
	if err != nil {
		return nil, fmt.Errorf("init tenant policy: %w", err)
	}
	budgetLedger, err := router.NewBudgetLedger(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init tenant budget ledger: %w", err)
	}
	ocClient := openclaw.NewClient(dataDir)
	modelRouter, err := router.NewModelRouter(dataDir, vaultMgr, budgetLedger, ocClient)
	if err != nil {
		return nil, fmt.Errorf("init tenant model router: %w", err)
	}

	// Cloud Default LLM Env Injection when tenant's LLM config is still unconfigured stepx_builtin.
	injectCloudDefaultLLMIfNeeded(storeEngine, modelRouter)

	intelEngine := intel.NewEngineWithDataDir(dataDir)
	intelEngine.SetRouter(modelRouter)
	intelEngine.SetPromptGuard(policyEngine.PromptGuard())

	gatekeeper := sentinel.NewGatekeeperWithPolicy(wsDir, policyEngine, vaultMgr)
	wsManager, err := workstation.NewManager(wsDir, gatekeeper, storeEngine, intelEngine)
	if err != nil {
		return nil, fmt.Errorf("init tenant workstation: %w", err)
	}

	acctEmail := user.Username + "@xiaoling.cloud"
	connHub := wsManager.ConnectorHub()
	connHub.SetCredentialResolver(func(handle string) (string, error) {
		h := strings.TrimSpace(handle)
		if strings.HasPrefix(h, "vault:") {
			connKey := strings.TrimPrefix(h, "vault:")
			lease, err := vaultMgr.IssueLease(connKey, "", 2*time.Minute)
			if err != nil {
				return "", err
			}
			res, err := vaultMgr.ResolveLease(lease.Handle, "")
			if err != nil {
				return "", err
			}
			return res.Secret, nil
		}
		res, err := vaultMgr.ResolveLease(h, "")
		if err != nil {
			return "", err
		}
		return res.Secret, nil
	})
	for _, wsID := range []string{"personal", "work"} {
		if len(connHub.ListConnections(wsID)) == 0 {
			_, _ = connHub.ConnectDirect(wsID, "web_search", "public", []string{"read"}, "")
			_, _ = connHub.ConnectDirect(wsID, "workspace_files", "local", []string{"read", "create"}, "")
			_, _ = connHub.ConnectDirect(wsID, "email", acctEmail, []string{"read", "draft", "send"}, "")
			_, _ = connHub.ConnectDirect(wsID, "calendar", acctEmail, []string{"read", "draft", "create"}, "")
		}
	}

	rtEngine := v7rt.NewEngine(storeEngine, wsDir)
	rtEngine.BindV7Stack(policyEngine, budgetLedger, modelRouter, connHub, wsManager.ArtifactVault())

	orchestrator := agent.NewOrchestrator(storeEngine, intelEngine, wsManager, gatekeeper)
	orchestrator.SetRuntimeEngine(rtEngine)
	wsManager.SetGoalAlertHandler(func(title, summary string) {
		orchestrator.PushNotification("🛰️ "+title, summary)
	})

	tCtx, tCancel := context.WithCancel(m.baseCtx)
	wsManager.StartGoalScheduler(tCtx)
	rtEngine.Start(tCtx)

	publicURLFn := func(r *http.Request) string {
		if r != nil && r.Host != "" {
			scheme := "http"
			if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
				scheme = "https"
			}
			return scheme + "://" + r.Host
		}
		return "http://" + m.listenAddr
	}

	mcpSrv := mcp.NewServer(storeEngine, intelEngine, wsManager, gatekeeper, publicURLFn)
	console := web.NewConsole(m.listenAddr, tenantRoot, storeEngine, intelEngine, wsManager, gatekeeper, mcpSrv, orchestrator)
	console.BindV7Services(rtEngine, policyEngine, vaultMgr, budgetLedger, modelRouter)
	console.SetDeployConfig("cloud", m.corsOrigins)

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/mcp/", mcpSrv.HandleStreamableHTTP)
	mux.HandleFunc("/sse", mcpSrv.HandleLegacySSE)
	mux.HandleFunc("/messages", mcpSrv.HandleLegacyMessages)
	console.RegisterRoutes(mux)

	return &TenantStack{
		UserID:       user.UserID,
		RootDir:      tenantRoot,
		DataDir:      dataDir,
		WorkspaceDir: wsDir,
		Store:        storeEngine,
		Vault:        vaultMgr,
		Policy:       policyEngine,
		Budget:       budgetLedger,
		ModelRouter:  modelRouter,
		Intel:        intelEngine,
		Sentinel:     gatekeeper,
		Workstation:  wsManager,
		Runtime:      rtEngine,
		Orchestrator: orchestrator,
		MCPServer:    mcpSrv,
		Console:      console,
		Mux:          mux,
		cancel:       tCancel,
	}, nil
}

func injectCloudDefaultLLMIfNeeded(st *store.Engine, mr *router.ModelRouter) {
	apiKey := strings.TrimSpace(os.Getenv("XIAOLING_CLOUD_LLM_API_KEY"))
	if apiKey == "" || st == nil || mr == nil {
		return
	}
	cur := st.GetLLMConfig()
	mode, _, activeBYOK := mr.GetDeploymentMode()
	if (cur.Provider != "" && cur.Provider != store.DefaultBuiltinProvider) ||
		(mode == router.ModeBYOK && strings.TrimSpace(activeBYOK) != "") {
		return
	}

	rawProv := strings.TrimSpace(os.Getenv("XIAOLING_CLOUD_LLM_PROVIDER"))
	baseURL := strings.TrimSpace(os.Getenv("XIAOLING_CLOUD_LLM_BASE_URL"))
	modelName := strings.TrimSpace(os.Getenv("XIAOLING_CLOUD_LLM_MODEL"))

	provLower := strings.ToLower(rawProv)
	provider := rawProv
	switch provLower {
	case "deepseek":
		provider = "openai"
		if baseURL == "" {
			baseURL = "https://api.deepseek.com/v1"
		}
		if modelName == "" {
			modelName = "deepseek-chat"
		}
	case "siliconflow":
		provider = "openai"
		if baseURL == "" {
			baseURL = "https://api.siliconflow.cn/v1"
		}
		if modelName == "" {
			modelName = "deepseek-ai/DeepSeek-V3"
		}
	case "qwen", "dashscope":
		provider = "openai"
		if baseURL == "" {
			baseURL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
		}
		if modelName == "" {
			modelName = "qwen-plus"
		}
	case "anthropic", "claude":
		provider = "anthropic"
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		if modelName == "" {
			modelName = "claude-3-7-sonnet-latest"
		}
	case "gemini", "google":
		provider = "gemini"
		if baseURL == "" {
			baseURL = "https://generativelanguage.googleapis.com"
		}
		if modelName == "" {
			modelName = "gemini-2.5-flash"
		}
	default:
		if provider == "" {
			provider = "openai"
		}
		if baseURL == "" {
			baseURL = "https://api.openai.com/v1"
		}
		if modelName == "" {
			modelName = "gpt-4o-mini"
		}
	}

	_ = st.SetLLMConfig(store.LLMConfig{
		Provider: provider,
		BaseURL:  baseURL,
		Model:    modelName,
		APIKey:   apiKey,
	})
	_ = mr.SetDeploymentMode(router.ModeBYOK, router.StrategyAuto)
	_, _ = mr.RegisterOrUpdateModel(router.ModelSpec{
		ID:             "cloud_default_" + strings.ToLower(provider),
		DisplayName:    modelName,
		Provider:       provider,
		Protocol:       router.InferProtocol(provider, baseURL, modelName),
		BaseURL:        baseURL,
		ModelName:      modelName,
		SupportsTools:  true,
		SupportsVision: true,
		IsBYOK:         true,
		Enabled:        true,
		Verified:       true,
	}, apiKey)
}

func (m *Manager) ActiveRunCount() int {
	m.stackMu.Lock()
	stacks := make([]*TenantStack, 0, len(m.stacks))
	for _, s := range m.stacks {
		stacks = append(stacks, s)
	}
	m.stackMu.Unlock()

	total := 0
	for _, s := range stacks {
		if s.Console != nil {
			total += s.Console.ActiveRunCount()
		}
	}
	return total
}

func (m *Manager) StopAll() {
	m.stackMu.Lock()
	m.stopped = true
	stacks := make([]*TenantStack, 0, len(m.stacks))
	for _, s := range m.stacks {
		stacks = append(stacks, s)
	}
	m.stacks = make(map[string]*TenantStack)
	m.stackMu.Unlock()

	if m.baseCancel != nil {
		m.baseCancel()
	}
	for _, s := range stacks {
		s.Stop()
	}
}

// ============================================================================
// Pure-Go PBKDF2-HMAC-SHA256 (RFC 2898) & Constant-Time Password Verification
// ============================================================================

func pbkdf2HMACSHA256(password, salt []byte, iter, keyLen int) []byte {
	if iter < 1 {
		iter = 1
	}
	prf := hmac.New(sha256.New, password)
	const hashLen = sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)

	var blockIdx [4]byte
	var u [hashLen]byte
	var t [hashLen]byte

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		prf.Write(blockIdx[:])
		sum := prf.Sum(u[:0])
		copy(t[:], sum)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u[:])
			_ = prf.Sum(u[:0])
			for k := 0; k < hashLen; k++ {
				t[k] ^= u[k]
			}
		}
		dk = append(dk, t[:]...)
	}
	return dk[:keyLen]
}

func verifyPassword(password, saltHex, hashHex string, iter int) bool {
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := hex.DecodeString(hashHex)
	if err != nil || len(expected) == 0 {
		return false
	}
	if iter <= 0 {
		iter = PBKDF2Iterations
	}
	derived := pbkdf2HMACSHA256([]byte(password), salt, iter, len(expected))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

func generateSessionToken() (rawToken string, tokenHash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	rawToken = "xl_tok_" + hex.EncodeToString(buf)
	tokenHash = hashToken(rawToken)
	return rawToken, tokenHash, nil
}

func hashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}
