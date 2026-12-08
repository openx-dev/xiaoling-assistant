package web

import (
	"context"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"musegrok-local-linux/internal/agent"
	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/knowledge"
	"musegrok-local-linux/internal/mcp"
	"musegrok-local-linux/internal/netfix"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	v7rt "musegrok-local-linux/internal/runtime"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/vault"
	"musegrok-local-linux/internal/workstation"
)

const EngineVersion = "7.0.0"
const EngineBuildID = "v7.1.0-hybrid-cloud-verified"

//go:embed assets/index.html
var consoleHTML []byte

type Console struct {
	startedAt    time.Time
	listenAddr   string
	rootDir      string
	deployMode   string
	corsOrigins  string
	store        *store.Engine
	intel        *intel.Engine
	workstation  *workstation.Manager
	sentinel     *sentinel.Gatekeeper
	mcpServer    *mcp.Server
	orchestrator *agent.Orchestrator
	v7Runtime    *v7rt.Engine
	policyEngine *policy.Engine
	vaultMgr     *vault.Manager
	budgetLedger *router.BudgetLedger
	modelRouter  *router.ModelRouter
	ttsClient    *http.Client
	shutdownFn   func()
}

func NewConsole(
	listenAddr, rootDir string,
	st *store.Engine,
	in *intel.Engine,
	ws *workstation.Manager,
	gk *sentinel.Gatekeeper,
	ms *mcp.Server,
	orch *agent.Orchestrator,
) *Console {
	return &Console{
		startedAt:    time.Now(),
		listenAddr:   listenAddr,
		rootDir:      rootDir,
		deployMode:   "local",
		store:        st,
		intel:        in,
		workstation:  ws,
		sentinel:     gk,
		mcpServer:    ms,
		orchestrator: orch,
		ttsClient:    netfix.NewHTTPClient(10 * time.Second),
	}
}

func (c *Console) BindV7Services(
	rt *v7rt.Engine,
	pol *policy.Engine,
	vm *vault.Manager,
	bl *router.BudgetLedger,
	mr *router.ModelRouter,
) {
	c.v7Runtime = rt
	c.policyEngine = pol
	c.vaultMgr = vm
	c.budgetLedger = bl
	c.modelRouter = mr
}

func (c *Console) ActiveRunCount() int {
	if c.v7Runtime != nil {
		return c.v7Runtime.ActiveRunCount()
	}
	if c.store != nil {
		return c.store.ActiveRunCount()
	}
	return 0
}

func (c *Console) SetShutdownFunc(fn func()) {
	c.shutdownFn = fn
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// GuardMiddleware restricts cross-origin browser requests and requires Bearer AuthToken or session cookie for any non-loopback LAN client.
func (c *Console) GuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			setLocalCORS(w, r)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" && !strings.HasPrefix(origin, "http://127.0.0.1:") && !strings.HasPrefix(origin, "http://localhost:") && origin != "null" {
			http.Error(w, "Cross-origin access denied", http.StatusForbidden)
			return
		}
		if !isLoopbackRemote(r.RemoteAddr) && r.URL.Path != "/healthz" {
			authTok := c.store.GetAuthToken()
			want := "Bearer " + authTok
			authorized := r.Header.Get("Authorization") == want
			if !authorized && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				rawTok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				authorized = c.store.ValidateDeviceToken(rawTok)
			}
			if !authorized {
				if ck, err := r.Cookie("xl_session"); err == nil && ck.Value != "" {
					authorized = ck.Value == authTok || c.store.ValidateDeviceToken(ck.Value)
				}
			}
			if !authorized {
				writeV1Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "Unauthorized LAN client: Bearer token required", false, "Provide Authorization: Bearer <token>")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (c *Console) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", c.handleHealth)
	mux.HandleFunc("/manifest.json", ServePWAManifest)
	mux.HandleFunc("/sw.js", ServePWAServiceWorker)
	mux.HandleFunc("/icon.svg", ServePWAIconSVG)
	mux.HandleFunc("/apple-touch-icon.png", ServePWAAppleTouchIconPNG)
	mux.HandleFunc("/favicon.ico", ServePWAAppleTouchIconPNG)
	c.registerV1Routes(mux)
	mux.HandleFunc("/api/status", c.handleStatus)
	mux.HandleFunc("/api/home/overview", c.handleHomeOverview)
	mux.HandleFunc("/api/pulse", c.handleGlobalPulse)
	mux.HandleFunc("/api/tts", c.handleTTS)
	mux.HandleFunc("/api/agent/turn", c.handleAgentTurn)
	mux.HandleFunc("/api/agent/stream", c.handleAgentStream)
	mux.HandleFunc("/api/article/read", c.handleArticleRead)
	mux.HandleFunc("/api/article/interpret", c.handleArticleInterpret)
	mux.HandleFunc("/api/threads", c.handleThreads)
	mux.HandleFunc("/api/persona", c.handlePersona)
	mux.HandleFunc("/api/memory", c.handleMemory)
	mux.HandleFunc("/api/deliverables", c.handleDeliverables)
	mux.HandleFunc("/api/workspace", c.handleWorkspace)
	mux.HandleFunc("/api/goals", c.handleGoals)
	mux.HandleFunc("/api/goals/run_due", c.handleGoalsRunDue)
	mux.HandleFunc("/api/journeys", c.handleJourneys)
	mux.HandleFunc("/api/journeys/followup", c.handleJourneyFollowUp)
	mux.HandleFunc("/api/journeys/replan", c.handleJourneyReplan)
	mux.HandleFunc("/api/journeys/checklist", c.handleJourneyChecklist)
	mux.HandleFunc("/api/journeys/expense", c.handleJourneyExpense)
	mux.HandleFunc("/api/sentinel", c.handleSentinel)
	mux.HandleFunc("/api/amoo/delegate", c.handleAmooDelegate)
	mux.HandleFunc("/api/notifications/pop", c.handlePopNotifications)
	mux.HandleFunc("/api/config/llm", c.handleLLMConfig)
	mux.HandleFunc("/api/config/llm/test", c.handleLLMTest)
	mux.HandleFunc("/api/internal/net-sync", c.handleInternalNetSync)
	mux.HandleFunc("/api/internal/shutdown", c.handleInternalShutdown)
	mux.HandleFunc("/", c.handleIndexHTML)
}

func (c *Console) handleHealth(w http.ResponseWriter, r *http.Request) {
	stateMode := ""
	if isLoopbackRemote(r.RemoteAddr) {
		if info, err := os.Stat(filepath.Join(c.store.DataDir(), "musegrok_state.json")); err == nil {
			stateMode = fmt.Sprintf("%04o", info.Mode().Perm())
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":               true,
		"service":          "xiaoling-agent",
		"version":          EngineVersion,
		"build_id":         EngineBuildID,
		"deploy_mode":      c.DeployMode(),
		"active_runs":      c.ActiveRunCount(),
		"pid":              os.Getpid(),
		"arch":             runtime.GOOS + "/" + runtime.GOARCH,
		"uptime":           time.Since(c.startedAt).Round(time.Second).String(),
		"next_due_minutes": c.store.NextDueMinutes(),
		"state_mode":       stateMode,
	})
}

func (c *Console) handleInternalNetSync(w http.ResponseWriter, r *http.Request) {
	if c.DeployMode() == "cloud" || !isLoopbackRemote(r.RemoteAddr) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var body struct {
		DNS            string `json:"dns"`
		ReloadLLM      bool   `json:"reload_llm"`
		TriggerDueScan bool   `json:"trigger_due_scan"`
	}
	_ = decodeBodyLimit(r, &body, 64*1024)
	servers := netfix.UpdateDNSServers(body.DNS)
	if body.ReloadLLM {
		c.store.ReloadBootstrapIfNeeded()
	}
	ran, hits := 0, 0
	jPushed := 0
	if body.TriggerDueScan {
		ran, hits = c.workstation.RunDueGoals(r.Context(), false)
		jPushed = c.orchestrator.RunDueJourneys(r.Context())
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":               true,
		"dns_servers":      servers,
		"ran_trackers":     ran,
		"hits":             hits + jPushed,
		"journeys_pushed":  jPushed,
		"next_due_minutes": c.store.NextDueMinutes(),
	})
}

func (c *Console) handleInternalShutdown(w http.ResponseWriter, r *http.Request) {
	if c.DeployMode() == "cloud" || !isLoopbackRemote(r.RemoteAddr) || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "stopping_pid": os.Getpid()})
	if c.shutdownFn != nil {
		go func() {
			time.Sleep(120 * time.Millisecond)
			c.shutdownFn()
		}()
	}
}

func (c *Console) handleGoalsRunDue(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1"
	ran, hits := c.workstation.RunDueGoals(r.Context(), force)
	jPushed := c.orchestrator.RunDueJourneys(r.Context())
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":               true,
		"ran":              ran,
		"hits":             hits + jPushed,
		"journeys_pushed":  jPushed,
		"notifications":    c.orchestrator.PopNotifications(),
		"next_due_minutes": c.store.NextDueMinutes(),
	})
}

func (c *Console) handleGlobalPulse(w http.ResponseWriter, r *http.Request) {
	topic := r.URL.Query().Get("topic")
	scope := r.URL.Query().Get("scope")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if page < 1 {
		page = 1
	}
	if limit < 12 || limit > 50 {
		limit = 24
	}
	items, spec := c.orchestrator.GlobalPulse(r.Context(), topic, scope, page, limit)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"topic": spec.DisplayTitle,
		"scope": spec.SourceScope,
		"page":  page,
		"count": len(items),
		"items": items,
	})
}

func (c *Console) handleHomeOverview(w http.ResponseWriter, r *http.Request) {
	threads := c.store.ListSideChats()
	type recentItem struct {
		ID        string    `json:"id"`
		Title     string    `json:"title"`
		LastQuery string    `json:"last_query"`
		UpdatedAt time.Time `json:"updated_at"`
	}
	var recent []recentItem
	sort.Slice(threads, func(i, j int) bool { return threads[i].UpdatedAt.After(threads[j].UpdatedAt) })
	for _, t := range threads {
		if t.ID == "side_quick" || len(t.Messages) == 0 {
			continue
		}
		lastQ := ""
		for i := len(t.Messages) - 1; i >= 0; i-- {
			if t.Messages[i].Role == "user" && strings.TrimSpace(t.Messages[i].Content) != "" {
				lastQ = t.Messages[i].Content
				break
			}
		}
		if lastQ == "" {
			continue
		}
		title := t.Title
		if title == "" || title == "默认对话" {
			rns := []rune(lastQ)
			if len(rns) > 16 {
				title = string(rns[:16]) + "…"
			} else {
				title = lastQ
			}
		}
		recent = append(recent, recentItem{ID: t.ID, Title: title, LastQuery: lastQ, UpdatedAt: t.UpdatedAt})
		if len(recent) >= 6 {
			break
		}
	}

	goals := c.store.ListGoals()
	type trkBrief struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Target   string `json:"target"`
		Headline string `json:"headline"`
		Count    int    `json:"count"`
		Price    string `json:"price,omitempty"`
	}
	var activeTrk []trkBrief
	for _, g := range goals {
		if !g.Enabled {
			continue
		}
		hl := g.LastSummary
		if len(g.LatestItems) > 0 {
			hl = g.LatestItems[0].Title
		}
		px := ""
		if g.QuoteSnapshot != nil && g.QuoteSnapshot.Price > 0 {
			sg := ""
			if g.QuoteSnapshot.ChangePct >= 0 {
				sg = "+"
			}
			px = fmt.Sprintf("%.2f (%s%.2f%%)", g.QuoteSnapshot.Price, sg, g.QuoteSnapshot.ChangePct)
		}
		disp := g.Title
		if disp == "" {
			disp = g.Target
		}
		activeTrk = append(activeTrk, trkBrief{ID: g.ID, Title: disp, Target: g.Target, Headline: hl, Count: len(g.LatestItems), Price: px})
		if len(activeTrk) >= 4 {
			break
		}
	}

	journeys := c.store.ListJourneys()
	writeJSON(w, r, http.StatusOK, map[string]any{
		"recent_threads": recent,
		"trackers":       activeTrk,
		"tracker_total":  len(goals),
		"active_journey": c.store.ActiveJourney(),
		"journey_total":  len(journeys),
	})
}

func (c *Console) handleTTS(w http.ResponseWriter, r *http.Request) {
	txt := strings.TrimSpace(r.URL.Query().Get("text"))
	if txt == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	rns := []rune(txt)
	if len(rns) > 220 {
		txt = string(rns[:220])
	}
	sum := sha1.Sum([]byte(txt))
	cacheDir := filepath.Join(c.rootDir, "tts_cache")
	_ = os.MkdirAll(cacheDir, 0o755)
	cacheFile := filepath.Join(cacheDir, hex.EncodeToString(sum[:])+".mp3")
	if cached, err := os.ReadFile(cacheFile); err == nil && len(cached) > 256 {
		w.Header().Set("Content-Type", "audio/mpeg")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(cached)
		return
	}

	// Evict oldest files if tts_cache exceeds 80 MP3 files
	if entries, err := os.ReadDir(cacheDir); err == nil && len(entries) > 80 {
		for i := 0; i < 20 && i < len(entries); i++ {
			_ = os.Remove(filepath.Join(cacheDir, entries[i].Name()))
		}
	}

	var audioBytes []byte
	if len(audioBytes) < 512 {
		ttsURL := "https://fanyi.baidu.com/gettts?lan=zh&spd=5&source=web&text=" + url.QueryEscape(txt)
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, ttsURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36")
		req.Header.Set("Referer", "https://fanyi.baidu.com/")
		resp, err := c.ttsClient.Do(req)
		if err != nil || resp.StatusCode >= 300 {
			if resp != nil {
				resp.Body.Close()
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		audioBytes, _ = io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
	}

	if len(audioBytes) < 512 {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	_ = os.WriteFile(cacheFile, audioBytes, 0o644)
	w.Header().Set("Content-Type", "audio/mpeg")
	_, _ = w.Write(audioBytes)
}

func (c *Console) handleStatus(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()
	userMems := c.store.CountUserMemories()
	goals := c.store.ListGoals()
	activeGoals := 0
	for _, g := range goals {
		if g.Enabled {
			activeGoals++
		}
	}
	journeys := c.store.ListJourneys()
	activeJourneys := 0
	for _, j := range journeys {
		if j.Status == "active" {
			activeJourneys++
		}
	}
	files, _ := c.workstation.ListFiles("")
	docCount := 0
	for _, f := range files {
		if !f.IsDir && strings.HasSuffix(f.Path, ".md") && f.Path != "README.md" {
			docCount++
		}
	}
	cfg := c.store.GetLLMConfig()
	llmReady := cfg.Provider == store.DefaultBuiltinProvider || cfg.APIKey != "" || cfg.OpenClawToken != "" || cfg.Provider == "remote_custom"

	writeJSON(w, r, http.StatusOK, map[string]any{
		"app":              "小灵助理",
		"version":          EngineVersion,
		"pid":              os.Getpid(),
		"hostname":         hostname,
		"os_arch":          runtime.GOOS + "/" + runtime.GOARCH,
		"uptime":           time.Since(c.startedAt).Round(time.Second).String(),
		"persona":          c.store.GetPersonaState(),
		"memory_count":     userMems,
		"active_watchers":  activeGoals,
		"total_watchers":   len(goals),
		"active_journeys":  activeJourneys,
		"total_journeys":   len(journeys),
		"deliverables_cnt": docCount,
		"has_llm_key":      cfg.APIKey != "",
		"llm_ready":        llmReady,
		"llm_provider":     cfg.Provider,
		"llm_model":        cfg.Model,
		"fast_model":       intel.FastModelOf(cfg),
		"vision_model":     cfg.VisionModel,
		"reasoning_effort": cfg.ReasoningEffort,
		"dns_servers":      netfix.ActiveDNSServers(),
	})
}

func (c *Console) handleAgentTurn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ThreadID       string `json:"thread_id"`
		Message        string `json:"message"`
		Mode           string `json:"mode"`
		AttachmentName string `json:"attachment_name"`
		AttachmentText string `json:"attachment_text"`
		ImageBase64    string `json:"image_base64"`
	}
	if err := decodeBodyLimit(r, &body, 20*1024*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := c.orchestrator.RunTurnWithOptions(r.Context(), body.ThreadID, body.Message, agent.TurnOptions{
		Mode:           body.Mode,
		AttachmentName: body.AttachmentName,
		AttachmentText: body.AttachmentText,
		ImageBase64:    body.ImageBase64,
	}, nil)
	if err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, res)
}

func (c *Console) handleAgentStream(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		setLocalCORS(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		c.handleAgentTurn(w, r)
		return
	}
	var body struct {
		ThreadID       string `json:"thread_id"`
		Message        string `json:"message"`
		Mode           string `json:"mode"`
		AttachmentName string `json:"attachment_name"`
		AttachmentText string `json:"attachment_text"`
		ImageBase64    string `json:"image_base64"`
	}
	if err := decodeBodyLimit(r, &body, 20*1024*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")

	sendEvent := func(ev string, payload any) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, string(raw))
		flusher.Flush()
	}

	_, err := c.orchestrator.RunTurnWithOptions(r.Context(), body.ThreadID, body.Message, agent.TurnOptions{
		Mode:           body.Mode,
		AttachmentName: body.AttachmentName,
		AttachmentText: body.AttachmentText,
		ImageBase64:    body.ImageBase64,
	}, sendEvent)
	if err != nil {
		sendEvent("error", map[string]string{"error": err.Error()})
	}
}

func (c *Console) handleArticleRead(w http.ResponseWriter, r *http.Request) {
	targetURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if targetURL == "" {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": "url is required"})
		return
	}
	art, err := c.orchestrator.ReadArticle(r.Context(), targetURL)
	if err != nil {
		writeJSON(w, r, http.StatusBadGateway, map[string]any{"error": "无法读取原文: " + err.Error()})
		return
	}
	savedPath := ""
	if r.URL.Query().Get("save") == "1" && len(art.Paragraphs) > 0 {
		fn := fmt.Sprintf("snapshots/article_%s.md", time.Now().Format("0102_150405"))
		title := art.Title
		if title == "" {
			title = "原文快照"
		}
		doc := fmt.Sprintf("# %s\n\n> 来源：%s · 原文链接：%s\n\n%s\n", title, art.Source, art.URL, art.Markdown)
		if fi, err := c.workstation.WriteFile(fn, doc, false); err == nil {
			savedPath = fi.Path
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"article":    art,
		"saved_path": savedPath,
	})
}

// handleArticleInterpret provides streaming (SSE) or synchronous JSON AI Deep News Interpretation ("✨ AI 深度解读").
func (c *Console) handleArticleInterpret(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		setLocalCORS(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req intel.InterpretRequest
	if err := decodeBodyLimit(r, &req, 512*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	wantStream := r.URL.Query().Get("stream") == "1" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	flusher, ok := w.(http.Flusher)
	if wantStream && ok {
		setLocalCORS(w, r)
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		sendEv := func(ev string, payload any) {
			raw, err := json.Marshal(payload)
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, string(raw))
			flusher.Flush()
		}
		sendEv("stage", "正在抓取原文并交叉比对全球+国内背景信源…")
		sentThinkStage := false
		res, err := c.orchestrator.StreamInterpretNews(r.Context(), req, func(rDelta, cDelta string) {
			if rDelta != "" && !sentThinkStage {
				sentThinkStage = true
				sendEv("stage", "🧠 正在深度推演核心本质与产业影响…")
			}
			if cDelta != "" {
				sendEv("content_delta", cDelta)
			}
		})
		if err != nil {
			sendEv("error", map[string]string{"error": err.Error()})
			return
		}
		sendEv("done", res)
		return
	}

	res, err := c.orchestrator.StreamInterpretNews(r.Context(), req, nil)
	if err != nil {
		writeJSON(w, r, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, res)
}

func (c *Console) handleThreads(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, r, http.StatusOK, c.store.ListSideChats())
	case http.MethodPost:
		var body struct {
			Title string `json:"title"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		th, err := c.store.AppendSideChat("", body.Title, "", "", "", "")
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, r, http.StatusOK, th)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		ok := c.store.DeleteSideChat(id)
		writeJSON(w, r, http.StatusOK, map[string]any{"deleted": ok})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handlePersona(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			PersonaID      string `json:"persona_id"`
			Mood           string `json:"mood"`
			UserNickname   string `json:"user_nickname"`
			AffectionDelta int    `json:"affection_delta"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		st, err := c.store.UpdatePersona(body.PersonaID, body.Mood, body.UserNickname, body.AffectionDelta)
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, r, http.StatusOK, st)
		return
	}
	writeJSON(w, r, http.StatusOK, c.store.GetPersonaState())
}

func (c *Console) handleMemory(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query().Get("q")
		dom := r.URL.Query().Get("domain")
		all := c.store.SearchMemoriesReadOnly(q, dom, 80)
		userFacing := make([]store.MemoryItem, 0, len(all))
		for _, m := range all {
			if m.Category == "routing_policy" || m.Category == "device_context" {
				continue
			}
			userFacing = append(userFacing, m)
		}
		writeJSON(w, r, http.StatusOK, userFacing)
	case http.MethodPost:
		var body struct {
			Domain     string   `json:"domain"`
			Category   string   `json:"category"`
			Title      string   `json:"title"`
			Content    string   `json:"content"`
			Tags       []string `json:"tags"`
			Importance int      `json:"importance"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if body.Title == "" {
			rns := []rune(body.Content)
			if len(rns) > 18 {
				body.Title = string(rns[:18]) + "…"
			} else {
				body.Title = body.Content
			}
		}
		it, err := c.store.UpsertMemory(body.Domain, body.Category, body.Title, body.Content, body.Tags, body.Importance, "")
		if err != nil {
			writeJSON(w, r, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, r, http.StatusOK, it)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		ok := c.store.DeleteMemory(id)
		writeJSON(w, r, http.StatusOK, map[string]any{"deleted": ok})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleDeliverables(w http.ResponseWriter, r *http.Request) {
	files, err := c.workstation.ListFiles("")
	if err != nil {
		writeJSON(w, r, http.StatusOK, []any{})
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].UpdatedAt.After(files[j].UpdatedAt) })
	type docItem struct {
		Path      string    `json:"path"`
		Kind      string    `json:"kind"` // report | snapshot | note
		Title     string    `json:"title"`
		Size      int64     `json:"size"`
		UpdatedAt time.Time `json:"updated_at"`
		Preview   string    `json:"preview"`
	}
	out := make([]docItem, 0, len(files))
	for _, f := range files {
		if f.IsDir || f.Path == "README.md" || strings.HasPrefix(f.Path, "runs/") || strings.HasPrefix(f.Path, ".artifact_vault") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(f.Path))
		switch ext {
		case ".md", ".xlsx", ".docx", ".pptx", ".pdf", ".csv", ".html", ".txt":
		default:
			continue
		}
		kind := "report"
		if strings.HasPrefix(f.Path, "snapshots/") {
			kind = "snapshot"
		} else if strings.HasPrefix(f.Path, "notes/") {
			kind = "note"
		}
		title := filepath.Base(f.Path)
		preview := strings.ToUpper(strings.TrimPrefix(ext, ".")) + " 办公交付产物"
		if ext == ".md" || ext == ".txt" {
			txt, _ := c.workstation.ReadFile(f.Path)
			preview = ""
			for _, ln := range strings.Split(txt, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "# ") && title == filepath.Base(f.Path) {
					title = strings.TrimPrefix(ln, "# ")
				} else if ln != "" && !strings.HasPrefix(ln, ">") && !strings.HasPrefix(ln, "---") && !strings.HasPrefix(ln, "#") && preview == "" {
					preview = ln
				}
			}
		}
		rns := []rune(preview)
		if len(rns) > 95 {
			preview = string(rns[:95]) + "…"
		}
		out = append(out, docItem{
			Path:      f.Path,
			Kind:      kind,
			Title:     title,
			Size:      f.Size,
			UpdatedAt: f.UpdatedAt,
			Preview:   preview,
		})
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (c *Console) handleWorkspace(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p := r.URL.Query().Get("path")
		if p != "" {
			txt, err := c.workstation.ReadFile(p)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"path": p, "content": txt})
			return
		}
		files, _ := c.workstation.ListFiles("")
		writeJSON(w, r, http.StatusOK, files)
	case http.MethodPost:
		var body struct {
			Kind    string `json:"kind"` // note | report
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if err := decodeBodyLimit(r, &body, 2*1024*1024); err != nil || strings.TrimSpace(body.Content) == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": "内容不能为空"})
			return
		}
		t := strings.TrimSpace(body.Title)
		if t == "" {
			t = "随手笔记 " + time.Now().Format("01-02 15:04")
		}
		dir := "notes/note_"
		if body.Kind == "report" {
			dir = "artifacts/interpret_"
		}
		fn := fmt.Sprintf("%s%s.md", dir, time.Now().Format("0102_150405"))
		fi, err := c.workstation.WriteFile(fn, "# "+t+"\n\n"+body.Content+"\n", false)
		if err != nil {
			writeJSON(w, r, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, r, http.StatusOK, fi)
	case http.MethodDelete:
		p := r.URL.Query().Get("path")
		abs, err := c.sentinel.ValidateWorkspacePath(p)
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		_ = os.Remove(abs)
		writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleGoals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		id := r.URL.Query().Get("id")
		if id != "" {
			g := c.store.GetGoal(id)
			if g == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "未找到该追踪项"})
				return
			}
			writeJSON(w, r, http.StatusOK, g)
			return
		}
		writeJSON(w, r, http.StatusOK, c.store.ListGoals())

	case http.MethodPost:
		var body struct {
			Action       string `json:"action"` // "" | "run_now" | "load_more" | "toggle" | "set_interval" | "update_options" | "export_report"
			GoalID       string `json:"goal_id"`
			Page         int    `json:"page"`
			Enabled      bool   `json:"enabled"`
			Title        string `json:"title"`
			Category     string `json:"category"`
			WatchType    string `json:"watch_type"`
			SourceScope  string `json:"source_scope"`
			FetchLimit   int    `json:"fetch_limit"`
			Target       string `json:"target"`
			MatchKeyword string `json:"match_keyword"`
			EveryMinutes int    `json:"every_minutes"`
		}
		_ = decodeBodyLimit(r, &body, 256*1024)
		switch body.Action {
		case "run_now":
			g := c.store.GetGoal(body.GoalID)
			if g == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "未找到该追踪项"})
				return
			}
			if body.FetchLimit >= 15 {
				c.store.UpdateGoalOptions(body.GoalID, 0, body.FetchLimit, body.SourceScope)
				g = c.store.GetGoal(body.GoalID)
			}
			updated, hit := c.workstation.InspectTracker(r.Context(), *g, false)
			sum := ""
			if updated != nil {
				sum = updated.LastSummary
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"hit":     hit,
				"summary": sum,
				"tracker": updated,
			})
			return

		case "load_more":
			g := c.store.GetGoal(body.GoalID)
			if g == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "未找到该追踪项"})
				return
			}
			pg := body.Page
			if pg < 2 {
				pg = 2
			}
			updated, _ := c.workstation.InspectTrackerWithPage(r.Context(), *g, pg, false)
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":      true,
				"page":    pg,
				"tracker": updated,
			})
			return

		case "toggle":
			ok := c.store.ToggleGoal(body.GoalID, body.Enabled)
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok, "tracker": c.store.GetGoal(body.GoalID)})
			return

		case "set_interval", "update_options":
			ok := c.store.UpdateGoalOptions(body.GoalID, body.EveryMinutes, body.FetchLimit, body.SourceScope)
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok, "tracker": c.store.GetGoal(body.GoalID)})
			return

		case "export_report":
			g := c.store.GetGoal(body.GoalID)
			if g == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "未找到该追踪项"})
				return
			}
			var sb strings.Builder
			docTitle := g.Title + " · 全球与国内追踪情报汇编"
			sb.WriteString("# " + docTitle + "\n\n")
			sb.WriteString(fmt.Sprintf("> 导出时间：%s · 累计巡检 %d 次 · 当前收录 %d 条\n\n", time.Now().Format("2006-01-02 15:04"), g.RunCount, len(g.LatestItems)))

			// Synthesize an executive AI summary if LLM is ready!
			llmCfg := c.store.GetLLMConfig()
			if llmCfg.APIKey != "" && !strings.HasPrefix(llmCfg.BaseURL, "ws") && len(g.LatestItems) > 0 {
				var itemLines strings.Builder
				for i, it := range g.LatestItems {
					if i >= 20 {
						break
					}
					itemLines.WriteString(fmt.Sprintf("%d. [%s · %s] %s — %s\n", i+1, it.Region, it.Source, it.Title, it.Summary))
				}
				ectx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
				aiSum, err := c.intel.CallLLMQuick(ectx, llmCfg, intel.FastModelOf(llmCfg),
					"你是首席情报参谋。请将以下国内外追踪情报提炼为一份结构清晰的中文高管综述（包含核心趋势判断、国际前沿动向、国内产业进展与关注重点，450字左右）。",
					itemLines.String(), 2048)
				cancel()
				if err == nil && aiSum != "" {
					sb.WriteString("## ✨ AI 跨源深度综述\n" + aiSum + "\n\n")
				}
			} else if g.LatestDigest != "" {
				sb.WriteString("## 本期核心态势\n" + g.LatestDigest + "\n\n")
			}

			sb.WriteString("## 详细情报列表\n")
			for i, it := range g.LatestItems {
				reg := "🇨🇳 国内"
				if it.Region == "global" {
					reg = "🌐 国际"
				} else if it.Region == "paper" {
					reg = "🔬 论文/开源"
				}
				sb.WriteString(fmt.Sprintf("### %d. %s\n- 渠道：%s · %s · %s\n", i+1, it.Title, reg, it.Source, it.PublishedAt))
				if it.OriginalTitle != "" && it.OriginalTitle != it.Title {
					sb.WriteString("- 英文原题：" + it.OriginalTitle + "\n")
				}
				if it.Summary != "" {
					sb.WriteString("- 摘要：" + it.Summary + "\n")
				}
				for _, kp := range it.KeyPoints {
					sb.WriteString("  - 要点：" + kp + "\n")
				}
				if it.URL != "" {
					sb.WriteString(fmt.Sprintf("- [查看原文](%s)\n", it.URL))
				}
				sb.WriteString("\n")
			}
			fn := fmt.Sprintf("artifacts/tracker_%s.md", time.Now().Format("0102_150405"))
			fi, err := c.workstation.WriteFile(fn, sb.String(), false)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"path": fi.Path, "title": docTitle})
			return
		}

		target := strings.TrimSpace(body.Target)
		if target == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": "请输入追踪主题"})
			return
		}
		spec := knowledge.ParseTrackerGoal(target)
		title := strings.TrimSpace(body.Title)
		if title == "" || title == target {
			title = spec.DisplayTitle
		}
		scope := body.SourceScope
		if scope == "" {
			scope = spec.SourceScope
		}
		limit := body.FetchLimit
		if limit < 15 {
			limit = 24
		}
		job, err := c.store.UpsertGoalJobWithSpec(store.GoalUpsertSpec{
			Title:         title,
			Category:      body.Category,
			WatchType:     body.WatchType,
			SourceScope:   scope,
			FetchLimit:    limit,
			TranslateToZH: true,
			Target:        target,
			CleanTopic:    spec.CleanTopic,
			QueryEN:       spec.QueryEN,
			MatchKeyword:  body.MatchKeyword,
			EveryMinutes:  body.EveryMinutes,
			Enabled:       true,
		})
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := c.workstation.InspectTracker(r.Context(), job, false)
		if updated != nil {
			writeJSON(w, r, http.StatusOK, updated)
			return
		}
		writeJSON(w, r, http.StatusOK, job)

	case http.MethodDelete:
		ok := c.store.DeleteGoal(r.URL.Query().Get("id"))
		writeJSON(w, r, http.StatusOK, map[string]any{"deleted": ok})
	}
}

func (c *Console) handleSentinel(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			TicketID string `json:"ticket_id"`
			Approve  bool   `json:"approve"`
			Note     string `json:"note"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		t, err := c.sentinel.ResolveTicket(body.TicketID, body.Approve, body.Note)
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error(), "ticket": t})
			return
		}
		writeJSON(w, r, http.StatusOK, t)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"tickets": c.sentinel.ListTickets(),
		"audit":   c.sentinel.ListAudit(25),
	})
}

func (c *Console) handleAmooDelegate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskPrompt string `json:"task_prompt"`
		ActionMode string `json:"action_mode"`
		ExecuteNow bool   `json:"execute_now"`
		TicketID   string `json:"approval_ticket_id"`
	}
	_ = decodeBodyLimit(r, &body, 128*1024)
	if body.ActionMode == "" {
		body.ActionMode = "OPEN_CHAT_SHEET"
	}
	res := c.workstation.BuildAndDispatchAmooAction(r.Context(), body.TaskPrompt, body.ActionMode, body.ExecuteNow, body.TicketID)
	writeJSON(w, r, http.StatusOK, res)
}

func (c *Console) handlePopNotifications(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{"items": c.orchestrator.PopNotifications()})
}

func (c *Console) handleLLMConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			store.LLMConfig
			ClearKey bool `json:"clear_key"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		if body.ClearKey {
			c.store.ClearLLMKey()
		} else if err := c.store.SetLLMConfig(body.LLMConfig); err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	cfg := c.store.GetLLMConfig()
	maskedKey := cfg.APIKey
	if len(maskedKey) > 8 {
		maskedKey = maskedKey[:4] + "****" + maskedKey[len(maskedKey)-4:]
	} else if maskedKey != "" {
		maskedKey = "****"
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"provider":         cfg.Provider,
		"base_url":         cfg.BaseURL,
		"model":            cfg.Model,
		"fast_model":       intel.FastModelOf(cfg),
		"vision_model":     cfg.VisionModel,
		"reasoning_effort": cfg.ReasoningEffort,
		"api_key":          maskedKey,
		"has_key":          cfg.APIKey != "" || cfg.OpenClawToken != "",
	})
}

func (c *Console) handleLLMTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var reqCfg store.LLMConfig
	_ = decodeBodyLimit(r, &reqCfg, 64*1024)
	saved := c.store.GetLLMConfig()
	if reqCfg.Provider == "" {
		reqCfg.Provider = saved.Provider
	}
	if reqCfg.APIKey == "" {
		reqCfg.APIKey = saved.APIKey
	}
	if reqCfg.OpenClawToken == "" {
		reqCfg.OpenClawToken = saved.OpenClawToken
	}
	if reqCfg.BaseURL == "" {
		reqCfg.BaseURL = saved.BaseURL
	}
	if reqCfg.Model == "" {
		reqCfg.Model = saved.Model
	}
	modelEcho, ms, err := c.orchestrator.PingLLM(r.Context(), reqCfg)
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "model": modelEcho, "latency_ms": ms})
}

func decodeBodyLimit(r *http.Request, dst any, maxBytes int64) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func setLocalCORS(w http.ResponseWriter, r *http.Request) {
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		return
	}
	if r != nil {
		origin := r.Header.Get("Origin")
		if strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://localhost:") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Workspace-ID, X-Xiaoling-QA-Faults")
}

func (c *Console) handleIndexHTML(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	if c.DeployMode() != "cloud" && isLoopbackRemote(r.RemoteAddr) && c.store != nil {
		http.SetCookie(w, &http.Cookie{
			Name:     "xl_session",
			Value:    c.store.GetAuthToken(),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(consoleHTML)
}
