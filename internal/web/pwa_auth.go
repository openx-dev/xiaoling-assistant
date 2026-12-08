package web

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/router"
	"musegrok-local-linux/internal/store"
)

var (
	ErrCloudUserExists         = errors.New("该用户名已被注册，请更换其他用户名")
	ErrCloudInvalidUsername    = errors.New("用户名需为 3~32 位字母、数字或 . _ - 字符")
	ErrCloudWeakPassword       = errors.New("登录密码长度至少需要 6 位")
	ErrCloudInvalidCredentials = errors.New("用户名或密码错误")
	ErrCloudSessionInvalid     = errors.New("登录会话不存在或已过期，请重新登录")
)

// CloudUser represents the public identity of an authenticated multi-tenant cloud user.
type CloudUser struct {
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

// CloudAuthProvider decouples the HTTP dispatcher & auth endpoints from internal/tenant.Manager.
type CloudAuthProvider interface {
	Register(username, password, displayName string) (CloudUser, string, error)
	Login(username, password string) (CloudUser, string, error)
	Logout(token string) error
	ResolveSession(token string) (*CloudUser, http.Handler, bool, error)
	ActiveRunCount() int
	StopAll()
}

type cloudUserCtxKey struct{}

func withCloudUserContext(ctx context.Context, u CloudUser) context.Context {
	return context.WithValue(ctx, cloudUserCtxKey{}, u)
}

func cloudUserFromContext(ctx context.Context) (*CloudUser, bool) {
	if ctx == nil {
		return nil, false
	}
	u, ok := ctx.Value(cloudUserCtxKey{}).(CloudUser)
	if !ok {
		return nil, false
	}
	return &u, true
}

// ============================================================================
// Cross-Brand StepX :18792 Gateway Probe (30s TTL, 120ms dial timeout)
// ============================================================================

var (
	stepxProbeMu        sync.Mutex
	stepxProbeCheckedAt time.Time
	stepxProbeReachable bool
	stepxProbeAddr      = "127.0.0.1:18792"
)

func isStepXBuiltinGatewayReachable() bool {
	stepxProbeMu.Lock()
	if !stepxProbeCheckedAt.IsZero() && time.Since(stepxProbeCheckedAt) < 30*time.Second {
		val := stepxProbeReachable
		stepxProbeMu.Unlock()
		return val
	}
	addr := stepxProbeAddr
	stepxProbeMu.Unlock()

	conn, err := net.DialTimeout("tcp", addr, 120*time.Millisecond)
	ok := err == nil
	if conn != nil {
		_ = conn.Close()
	}

	stepxProbeMu.Lock()
	stepxProbeReachable = ok
	stepxProbeCheckedAt = time.Now()
	stepxProbeMu.Unlock()
	return ok
}

// IsStepXBuiltinGatewayReachable exposes the cached 127.0.0.1:18792 probe for external callers & tests.
func IsStepXBuiltinGatewayReachable() bool {
	return isStepXBuiltinGatewayReachable()
}

// ComputeNeedsBYOKSetup returns true when StepX Neo local :18792 gateway is unavailable AND
// the active LLM config is still unconfigured stepx_builtin (or missing external API key on 127.0.0.1:18792).
func ComputeNeedsBYOKSetup(stepxDetected bool, st *store.Engine, mr *router.ModelRouter) bool {
	if stepxDetected {
		return false
	}
	if mr != nil {
		mode, _, activeBYOK := mr.GetDeploymentMode()
		if mode == router.ModeBYOK && strings.TrimSpace(activeBYOK) != "" {
			return false
		}
	}
	if st == nil {
		return strings.TrimSpace(os.Getenv("XIAOLING_CLOUD_LLM_API_KEY")) == ""
	}
	cfg := st.GetLLMConfig()
	prov := strings.ToLower(strings.TrimSpace(cfg.Provider))
	base := strings.ToLower(strings.TrimSpace(cfg.BaseURL))
	key := strings.TrimSpace(cfg.APIKey)

	if prov == "" || prov == store.DefaultBuiltinProvider {
		return true
	}
	if strings.Contains(base, "127.0.0.1:18792") || strings.Contains(base, "localhost:18792") {
		if key == "" || key == store.DefaultBuiltinToken {
			return true
		}
	}
	if (key == "" || key == store.DefaultBuiltinToken) &&
		strings.TrimSpace(cfg.OpenClawToken) == "" &&
		prov != "self_hosted_runner" &&
		prov != "remote_custom" {
		return true
	}
	return false
}

func (c *Console) SetDeployConfig(mode, corsOrigins string) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "cloud" {
		m = "local"
	}
	c.deployMode = m
	c.corsOrigins = strings.TrimSpace(corsOrigins)
}

func (c *Console) DeployMode() string {
	if strings.EqualFold(strings.TrimSpace(c.deployMode), "cloud") {
		return "cloud"
	}
	return "local"
}

func (c *Console) RuntimeEnvironmentFlags() (deployMode string, stepxDetected bool, needsBYOK bool) {
	deployMode = c.DeployMode()
	stepxDetected = isStepXBuiltinGatewayReachable()
	needsBYOK = ComputeNeedsBYOKSetup(stepxDetected, c.store, c.modelRouter)
	return
}

// ============================================================================
// Token Extraction & Cookie Helpers
// ============================================================================

// ExtractCloudToken extracts the cloud session token in strict priority order:
// 1) Authorization: Bearer <token>
// 2) xl_session cookie
// 3) ?access_token=<token> query parameter
func ExtractCloudToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		if tok := strings.TrimSpace(auth[7:]); tok != "" {
			return tok
		}
	}
	if ck, err := r.Cookie("xl_session"); err == nil {
		if tok := strings.TrimSpace(ck.Value); tok != "" {
			return tok
		}
	}
	if r.URL != nil {
		if tok := strings.TrimSpace(r.URL.Query().Get("access_token")); tok != "" {
			return tok
		}
	}
	return ""
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func setCloudSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "xl_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   2592000, // 30 days
		Secure:   isHTTPSRequest(r),
	})
}

func clearCloudSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "xl_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Secure:   isHTTPSRequest(r),
	})
}

// ============================================================================
// Local Console Auth Status & Logout Handlers
// ============================================================================

func (c *Console) handleV1AuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	deployMode, stepxDetected, needsBYOK := c.RuntimeEnvironmentFlags()
	var userVal any = nil
	authReq := deployMode == "cloud"
	authed := deployMode != "cloud"
	if u, ok := cloudUserFromContext(r.Context()); ok && u != nil {
		userVal = u
		authed = true
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":                     true,
		"deploy_mode":            deployMode,
		"auth_required":          authReq,
		"authenticated":          authed,
		"stepx_gateway_detected": stepxDetected,
		"needs_byok_setup":       needsBYOK,
		"user":                   userVal,
	})
}

func (c *Console) handleV1AuthLogoutLocal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

// ============================================================================
// Cloud HTTP Dispatcher & Multi-Tenant Auth Endpoints
// ============================================================================

type CloudDispatcher struct {
	startedAt   time.Time
	auth        CloudAuthProvider
	corsOrigins []string
	allowAll    bool
}

// NewCloudDispatcher creates the multi-tenant HTTP ingress router for `-mode cloud`.
func NewCloudDispatcher(auth CloudAuthProvider, corsOrigins string) *CloudDispatcher {
	trimmed := strings.TrimSpace(corsOrigins)
	allowAll := trimmed == "" || trimmed == "*"
	var list []string
	if !allowAll {
		for _, part := range strings.Split(trimmed, ",") {
			p := strings.TrimSpace(part)
			if p == "*" {
				allowAll = true
				break
			}
			if p != "" {
				list = append(list, strings.TrimRight(p, "/"))
			}
		}
	}
	return &CloudDispatcher{
		startedAt:   time.Now(),
		auth:        auth,
		corsOrigins: list,
		allowAll:    allowAll,
	}
}

func (d *CloudDispatcher) applyCORS(w http.ResponseWriter, r *http.Request) {
	origin := ""
	if r != nil {
		origin = strings.TrimSpace(r.Header.Get("Origin"))
	}
	if d.allowAll {
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	} else if origin != "" {
		normOrigin := strings.TrimRight(origin, "/")
		matched := false
		for _, allowed := range d.corsOrigins {
			if strings.EqualFold(allowed, normOrigin) {
				matched = true
				break
			}
		}
		if !matched && r != nil && r.Host != "" {
			scheme := "http"
			if isHTTPSRequest(r) {
				scheme = "https"
			}
			if strings.EqualFold(normOrigin, scheme+"://"+r.Host) {
				matched = true
			}
		}
		if matched {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
	}
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Workspace-ID, X-Xiaoling-QA-Faults")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
}

func (d *CloudDispatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.applyCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	path := r.URL.Path
	switch path {
	case "/", "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(consoleHTML)
		return
	case "/healthz":
		d.handleCloudHealth(w, r)
		return
	case "/manifest.json":
		ServePWAManifest(w, r)
		return
	case "/sw.js":
		ServePWAServiceWorker(w, r)
		return
	case "/icon.svg":
		ServePWAIconSVG(w, r)
		return
	case "/apple-touch-icon.png", "/favicon.ico":
		ServePWAAppleTouchIconPNG(w, r)
		return
	case "/api/v1/auth/status":
		d.handleCloudAuthStatus(w, r)
		return
	case "/api/v1/auth/register":
		d.handleCloudAuthRegister(w, r)
		return
	case "/api/v1/auth/login":
		d.handleCloudAuthLogin(w, r)
		return
	case "/api/v1/auth/logout":
		d.handleCloudAuthLogout(w, r)
		return
	}

	if strings.HasPrefix(path, "/api/") || path == "/mcp" || strings.HasPrefix(path, "/mcp/") || path == "/sse" || path == "/messages" {
		tok := ExtractCloudToken(r)
		if tok == "" || d.auth == nil {
			writeV1Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "请先登录云端小灵账号", false, "请登录或注册小灵云端账号后继续")
			return
		}
		user, tenantHandler, _, err := d.auth.ResolveSession(tok)
		if err != nil || user == nil || tenantHandler == nil {
			writeV1Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "请先登录云端小灵账号", false, "登录会话已失效，请重新登录")
			return
		}
		reqWithUser := r.WithContext(withCloudUserContext(r.Context(), *user))
		tenantHandler.ServeHTTP(w, reqWithUser)
		return
	}

	http.NotFound(w, r)
}

func (d *CloudDispatcher) handleCloudHealth(w http.ResponseWriter, r *http.Request) {
	activeRuns := 0
	if d.auth != nil {
		activeRuns = d.auth.ActiveRunCount()
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":          true,
		"service":     "xiaoling-agent",
		"version":     EngineVersion,
		"build_id":    EngineBuildID,
		"deploy_mode": "cloud",
		"active_runs": activeRuns,
		"pid":         os.Getpid(),
		"arch":        runtime.GOOS + "/" + runtime.GOARCH,
		"uptime":      time.Since(d.startedAt).Round(time.Second).String(),
	})
}

func (d *CloudDispatcher) handleCloudAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	stepxDetected := isStepXBuiltinGatewayReachable()
	needsBYOK := ComputeNeedsBYOKSetup(stepxDetected, nil, nil)
	authed := false
	var userVal any = nil

	tok := ExtractCloudToken(r)
	if tok != "" && d.auth != nil {
		if user, _, tenantNeedsBYOK, err := d.auth.ResolveSession(tok); err == nil && user != nil {
			authed = true
			userVal = user
			needsBYOK = tenantNeedsBYOK
		}
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":                     true,
		"deploy_mode":            "cloud",
		"auth_required":          true,
		"authenticated":          authed,
		"stepx_gateway_detected": stepxDetected,
		"needs_byok_setup":       needsBYOK,
		"user":                   userVal,
	})
}

func (d *CloudDispatcher) handleCloudAuthRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.auth == nil {
		writeV1Error(w, r, http.StatusServiceUnavailable, "AUTH_UNAVAILABLE", "Cloud tenant manager not initialized", false, "")
		return
	}
	var body struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeV1Error(w, r, http.StatusBadRequest, "BAD_REQUEST", "请求格式无效", false, "")
		return
	}
	user, token, err := d.auth.Register(body.Username, body.Password, body.DisplayName)
	if err != nil {
		switch {
		case errors.Is(err, ErrCloudUserExists):
			writeV1Error(w, r, http.StatusConflict, "USER_EXISTS", err.Error(), false, "请直接登录或更换用户名")
		case errors.Is(err, ErrCloudInvalidUsername):
			writeV1Error(w, r, http.StatusBadRequest, "INVALID_USERNAME", err.Error(), false, "请使用 3~32 位字母、数字或 . _ -")
		case errors.Is(err, ErrCloudWeakPassword):
			writeV1Error(w, r, http.StatusBadRequest, "WEAK_PASSWORD", err.Error(), false, "请设置至少 6 位密码")
		default:
			writeV1Error(w, r, http.StatusBadRequest, "REGISTER_FAILED", err.Error(), false, "")
		}
		return
	}
	setCloudSessionCookie(w, r, token)
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"ok":    true,
		"token": token,
		"user":  user,
	})
}

func (d *CloudDispatcher) handleCloudAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.auth == nil {
		writeV1Error(w, r, http.StatusServiceUnavailable, "AUTH_UNAVAILABLE", "Cloud tenant manager not initialized", false, "")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeV1Error(w, r, http.StatusBadRequest, "BAD_REQUEST", "请求格式无效", false, "")
		return
	}
	user, token, err := d.auth.Login(body.Username, body.Password)
	if err != nil {
		writeV1Error(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "用户名或密码错误", false, "请核对用户名与密码")
		return
	}
	setCloudSessionCookie(w, r, token)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":    true,
		"token": token,
		"user":  user,
	})
}

func (d *CloudDispatcher) handleCloudAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tok := ExtractCloudToken(r)
	if tok != "" && d.auth != nil {
		_ = d.auth.Logout(tok)
	}
	clearCloudSessionCookie(w, r)
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

// ============================================================================
// iOS Safari & Android Chrome Standalone PWA Assets
// ============================================================================

const pwaManifestJSON = `{
  "name": "小灵助理 · 主权个人智能体 OS",
  "short_name": "小灵助理",
  "description": "小灵助理 V7.1 — 本机主权与云端多租户协同个人 AI 智能体系统",
  "start_url": "/",
  "scope": "/",
  "display": "standalone",
  "orientation": "portrait-primary",
  "background_color": "#0b1120",
  "theme_color": "#0b1120",
  "lang": "zh-CN",
  "icons": [
    {
      "src": "/icon.svg",
      "sizes": "any",
      "type": "image/svg+xml",
      "purpose": "any maskable"
    },
    {
      "src": "/apple-touch-icon.png",
      "sizes": "180x180",
      "type": "image/png",
      "purpose": "any"
    }
  ]
}
`

const pwaIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <linearGradient id="xlBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="52%" stop-color="#1e1b4b"/>
      <stop offset="100%" stop-color="#0e7490"/>
    </linearGradient>
    <linearGradient id="xlOrb" x1="15%" y1="10%" x2="85%" y2="90%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#c084fc"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="116" fill="url(#xlBg)"/>
  <circle cx="256" cy="256" r="144" fill="none" stroke="url(#xlOrb)" stroke-width="22" opacity="0.92"/>
  <path d="M256 138 L283 229 L374 256 L283 283 L256 374 L229 283 L138 256 L229 229 Z" fill="url(#xlOrb)"/>
  <circle cx="352" cy="160" r="18" fill="#38bdf8"/>
</svg>
`

// Network-first pass-through Service Worker: never intercepts or caches /api/*, SSE streams, or MCP endpoints.
const pwaServiceWorkerJS = `const CACHE_NAME = 'xiaoling-shell-v7.1';
const SHELL_ASSETS = ['/', '/manifest.json', '/icon.svg', '/apple-touch-icon.png'];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (
    url.origin !== self.location.origin ||
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/mcp') ||
    url.pathname === '/sse' ||
    url.pathname === '/messages' ||
    url.pathname === '/healthz' ||
    (req.headers.get('accept') || '').includes('text/event-stream')
  ) {
    return;
  }
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.ok && res.type === 'basic') {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req))
  );
});
`

var (
	appleIconOnce sync.Once
	appleIconPNG  []byte
)

func getAppleTouchIconPNG() []byte {
	appleIconOnce.Do(func() {
		const sz = 180
		img := image.NewNRGBA(image.Rect(0, 0, sz, sz))
		cx, cy := float64(sz)/2.0, float64(sz)/2.0
		for y := 0; y < sz; y++ {
			for x := 0; x < sz; x++ {
				tx := float64(x) / float64(sz-1)
				ty := float64(y) / float64(sz-1)
				t := (tx + ty) * 0.5
				r := uint8(15 + t*20)
				g := uint8(23 + t*55)
				b := uint8(46 + t*110)

				dx := float64(x) - cx
				dy := float64(y) - cy
				dist := math.Hypot(dx, dy)

				// Outer glowing ring
				if math.Abs(dist-52.0) < 6.5 {
					r, g, b = 96, 165, 250
				}
				// Four-point star emblem in center
				star := math.Pow(math.Abs(dx)/44.0, 0.65) + math.Pow(math.Abs(dy)/44.0, 0.65)
				if star <= 1.0 {
					r, g, b = 129, 140, 248
					if star <= 0.55 {
						r, g, b = 224, 242, 254
					}
				}
				img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: 255})
			}
		}
		var buf bytes.Buffer
		_ = png.Encode(&buf, img)
		appleIconPNG = buf.Bytes()
	})
	return appleIconPNG
}

func ServePWAManifest(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pwaManifestJSON))
}

func ServePWAIconSVG(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pwaIconSVG))
}

func ServePWAAppleTouchIconPNG(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(getAppleTouchIconPNG())
}

func ServePWAServiceWorker(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Service-Worker-Allowed", "/")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pwaServiceWorkerJS))
}
