package mcp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/workstation"
)

type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type sseSession struct {
	id      string
	msgChan chan []byte
	created time.Time
}

type Server struct {
	store       *store.Engine
	intel       *intel.Engine
	workstation *workstation.Manager
	sentinel    *sentinel.Gatekeeper
	publicURLFn func(r *http.Request) string

	mu        sync.RWMutex
	sessions  map[string]*sseSession
	toolCalls int64
}

func NewServer(st *store.Engine, in *intel.Engine, ws *workstation.Manager, gk *sentinel.Gatekeeper, urlFn func(r *http.Request) string) *Server {
	return &Server{
		store:       st,
		intel:       in,
		workstation: ws,
		sentinel:    gk,
		publicURLFn: urlFn,
		sessions:    make(map[string]*sseSession),
	}
}

func (s *Server) Stats() (activeSessions int, totalCalls int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions), s.toolCalls
}

func newSessionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "mcp_" + hex.EncodeToString(b)
}

// authorizeMCP enforces AuthToken Bearer verification on all MCP HTTP & SSE endpoints (SEC-02).
func (s *Server) authorizeMCP(w http.ResponseWriter, r *http.Request, allowQueryToken bool) bool {
	if s.store == nil {
		return true
	}
	want := strings.TrimSpace(s.store.GetAuthToken())
	if want == "" {
		return true
	}
	got := ""
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		got = strings.TrimSpace(authHdr[7:])
	}
	if got == "" {
		got = strings.TrimSpace(r.Header.Get("X-Xiaoling-Token"))
	}
	if got == "" && allowQueryToken {
		got = strings.TrimSpace(r.URL.Query().Get("auth_token"))
	}
	if len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="xiaoling-mcp"`)
	writeJSON(w, r, http.StatusUnauthorized, rpcErr(nil, -32001, "AUTH_REQUIRED: valid Bearer AuthToken is required to access MCP"))
	return false
}

func callerWorkspace(r *http.Request) string {
	if r == nil {
		return "personal"
	}
	ws := strings.TrimSpace(r.Header.Get("X-Workspace-Id"))
	if ws == "" {
		ws = "personal"
	}
	return ws
}

func (s *Server) HandleStreamableHTTP(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.authorizeMCP(w, r, r.Method == http.MethodGet) {
		return
	}
	if r.Method == http.MethodDelete {
		sid := r.Header.Get("Mcp-Session-Id")
		if sid != "" {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet {
		s.serveSSEStream(w, r, false)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	trimmed := strings.TrimSpace(string(body))
	sid := r.Header.Get("Mcp-Session-Id")
	if sid == "" {
		sid = newSessionID()
	}
	w.Header().Set("Mcp-Session-Id", sid)

	if strings.HasPrefix(trimmed, "[") {
		var batch []JSONRPCRequest
		if err := json.Unmarshal(body, &batch); err != nil {
			writeJSON(w, r, http.StatusBadRequest, rpcErr(nil, -32700, "Parse error"))
			return
		}
		var responses []JSONRPCResponse
		for _, req := range batch {
			if resp, hasReply := s.dispatchRPC(r.Context(), r, req); hasReply {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, r, http.StatusOK, responses)
		return
	}

	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, r, http.StatusBadRequest, rpcErr(nil, -32700, "Parse error"))
		return
	}
	resp, hasReply := s.dispatchRPC(r.Context(), r, req)
	if !hasReply {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) HandleLegacySSE(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.authorizeMCP(w, r, true) {
		return
	}
	s.serveSSEStream(w, r, true)
}

func (s *Server) serveSSEStream(w http.ResponseWriter, r *http.Request, emitLegacyEndpoint bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	s.mu.Lock()
	// Prevent session ID collision/hijack of an existing live SSE stream
	if sid == "" || s.sessions[sid] != nil {
		sid = newSessionID()
	}
	sess := &sseSession{
		id:      sid,
		msgChan: make(chan []byte, 32),
		created: time.Now(),
	}
	s.sessions[sid] = sess
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.sessions, sid)
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Mcp-Session-Id", sid)

	if emitLegacyEndpoint {
		endpointURI := "/messages?sessionId=" + sid
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", endpointURI)
		flusher.Flush()
	}

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-sess.msgChan:
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", string(msg))
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = fmt.Fprintf(w, ": ping %d\n\n", time.Now().Unix())
			flusher.Flush()
		}
	}
}

func (s *Server) HandleLegacyMessages(w http.ResponseWriter, r *http.Request) {
	setLocalCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.authorizeMCP(w, r, false) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := r.URL.Query().Get("sessionId")
	s.mu.RLock()
	sess, exists := s.sessions[sid]
	s.mu.RUnlock()

	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, r, http.StatusBadRequest, rpcErr(nil, -32700, "Parse error"))
		return
	}

	resp, hasReply := s.dispatchRPC(r.Context(), r, req)
	if !hasReply {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	rawResp, _ := json.Marshal(resp)
	if exists {
		select {
		case sess.msgChan <- rawResp:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("Accepted"))
		return
	}
	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) dispatchRPC(ctx context.Context, r *http.Request, req JSONRPCRequest) (JSONRPCResponse, bool) {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "notifications/initialized", "notifications/cancelled", "initialized":
		return JSONRPCResponse{}, false

	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		proto := "2024-11-05"
		if initParams.ProtocolVersion == "2025-03-26" {
			proto = "2025-03-26"
		}
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": true},
					"prompts":   map[string]any{"listChanged": true},
					"resources": map[string]any{"listChanged": true},
				},
				"serverInfo": map[string]any{
					"name":    "xiaoling-assistant-mcp",
					"version": "5.0.0",
				},
				"instructions": "小灵助理 V5.0 (Muse × Grok 级国际化个人智能体引擎)，提供全球+国内实时双语情报检索、单篇新闻 AI 深度解读、四专家并行会诊、本地隔离工作站、系统级定时追踪、长期记忆档案与 Sentinel 安全审批。",
			},
		}, true

	case "ping":
		return JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.ToolDefinitions()},
		}, true

	case "tools/call":
		s.mu.Lock()
		s.toolCalls++
		s.mu.Unlock()

		var callParams struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			return rpcErr(req.ID, -32602, "Invalid tool call params"), true
		}
		text, isErr := s.ExecuteTool(ctx, r, callParams.Name, callParams.Arguments)
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}, true

	case "prompts/list":
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"prompts": []map[string]any{
					{"name": "xiaoling_soul", "description": "导出当前小灵助理激活人格与长期记忆档案提示词"},
					{"name": "muse_daily_briefing", "description": "结合本机长期记忆、追踪动态与全球科技热点生成私人早间简报"},
				},
			},
		}, true

	case "prompts/get":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &p)
		mcpURL := s.publicURLFn(r) + "/mcp"
		promptText := s.store.BuildSoulPrompt(mcpURL)
		if p.Name == "muse_daily_briefing" {
			promptText = "请结合我的长期记忆档案与今日全球及国内最新科技财经动态，用当前激活人格生成一份高信息密度的私人简报。"
		}
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"description": "Xiaoling Dynamic Prompt",
				"messages": []map[string]any{
					{"role": "user", "content": map[string]any{"type": "text", "text": promptText}},
				},
			},
		}, true

	case "resources/list":
		ws := callerWorkspace(r)
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []map[string]any{
					{"uri": "memory://workspace/" + ws, "name": "Confirmed Scoped Memories (" + ws + ")", "mimeType": "application/json"},
					{"uri": "memory://all", "name": "Confirmed Active Memories (Current Workspace)", "mimeType": "application/json"},
					{"uri": "persona://soul", "name": "Active Persona & Memory Prompt", "mimeType": "text/markdown"},
					{"uri": "sentinel://audit", "name": "Sentinel Security Audit Trail", "mimeType": "application/json"},
				},
			},
		}, true

	case "resources/read":
		var rp struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(req.Params, &rp)
		var text string
		mime := "application/json"
		reqWS := callerWorkspace(r)
		switch {
		case rp.URI == "persona://soul":
			mime = "text/markdown"
			text = s.redactIfPossible(s.store.BuildSoulPrompt(s.publicURLFn(r) + "/mcp"))
		case rp.URI == "sentinel://audit":
			b, _ := json.MarshalIndent(s.sentinel.ListAudit(30), "", "  ")
			text = s.redactIfPossible(string(b))
		case rp.URI == "memory://all" || rp.URI == "memory://confirmed" || strings.HasPrefix(rp.URI, "memory://workspace/"):
			targetWS := reqWS
			if strings.HasPrefix(rp.URI, "memory://workspace/") {
				targetWS = strings.TrimSpace(strings.TrimPrefix(rp.URI, "memory://workspace/"))
			}
			// Enforce strict workspace isolation (SEC-03, AT-05)!
			if targetWS != "" && targetWS != reqWS {
				if s.sentinel != nil && s.sentinel.PolicyEngine() != nil {
					s.sentinel.PolicyEngine().EvaluateProposal(policy.ActionProposal{
						WorkspaceID:  reqWS,
						Tool:         "mcp.resources.read",
						ActionType:   "read",
						Target:       rp.URI,
						ExplicitRisk: policy.RiskL4,
						Summary:      fmt.Sprintf("cross-workspace memory access denied (%s -> %s)", reqWS, targetWS),
					}, "")
				}
				return rpcErr(req.ID, -32003, "POLICY_DENIED: cross-workspace memory resource access forbidden"), true
			}
			scoped := s.readScopedConfirmedMemories(reqWS, "", "all", 50)
			b, _ := json.MarshalIndent(scoped, "", "  ")
			text = s.redactIfPossible(string(b))
		default:
			return rpcErr(req.ID, -32602, fmt.Sprintf("Unknown resource URI: %s", rp.URI)), true
		}
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{{"uri": rp.URI, "mimeType": mime, "text": text}},
			},
		}, true

	default:
		if isNotification {
			return JSONRPCResponse{}, false
		}
		return rpcErr(req.ID, -32601, fmt.Sprintf("Method not found: %s", req.Method)), true
	}
}

func (s *Server) ToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "grok_live_intel_search",
			Description: "【全球+国内双语实时情报检索】并发检索 Google News Global、HackerNews、The Verge、Ars Technica、ArXiv 论文、GitHub 与国内权威媒体。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":       map[string]any{"type": "string", "description": "搜索关键词或问题（支持中英文）"},
					"max_results": map[string]any{"type": "integer", "description": "返回最大条数 (默认 16，最高 50)"},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "grok_multi_bot_council",
			Description: "【四专家并行会诊】针对复杂决策或多维对比任务，并发调度 @Scout、@Architect、@Critic、@Concierge 输出联合研判。",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"task": map[string]any{"type": "string", "description": "需要多专家分析的议题"}},
				"required":   []string{"task"},
			},
		},
		{
			Name:        "grok_persona_soul",
			Description: "【人格灵魂状态机】查看或切换当前智能体人格（grok_unfiltered / muse_chief / companion_ani / sharp_critic）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":          map[string]any{"type": "string", "enum": []string{"status", "switch", "export_soul"}},
					"persona_id":      map[string]any{"type": "string", "enum": []string{"grok_unfiltered", "muse_chief", "companion_ani", "sharp_critic"}},
					"mood":            map[string]any{"type": "string"},
					"user_nickname":   map[string]any{"type": "string"},
					"affection_delta": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "muse_web_extract",
			Description: "【网页原文精读与 AI 解读】安全抓取指定外部 URL 正文并提取结构化 Markdown。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url":           map[string]any{"type": "string"},
					"max_chars":     map[string]any{"type": "integer"},
					"save_snapshot": map[string]any{"type": "boolean"},
				},
				"required": []string{"url"},
			},
		},
		{
			Name:        "muse_workspace_files",
			Description: "【本地隔离工作台文件管理】列出、读取、写入或追加报告、笔记与快照。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"operation": map[string]any{"type": "string", "enum": []string{"list", "read", "write", "append"}},
					"path":      map[string]any{"type": "string"},
					"content":   map[string]any{"type": "string"},
				},
				"required": []string{"operation"},
			},
		},
		{
			Name:        "muse_linux_sandbox_exec",
			Description: "【受控工作站命令执行】在隔离工作站目录内执行安全命令（受 Sentinel 软链与目标绑定票据保护）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":            map[string]any{"type": "string"},
					"approval_ticket_id": map[string]any{"type": "string"},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "muse_goal_cron",
			Description: "【7×24 全球主动追踪守护】创建、查看、立即运行或删除周期性全球+国内情报追踪任务。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string", "enum": []string{"list", "create", "run_now", "delete"}},
					"goal_id":       map[string]any{"type": "string"},
					"title":         map[string]any{"type": "string"},
					"watch_type":    map[string]any{"type": "string", "enum": []string{"live_search", "url_contains", "workspace_cmd"}},
					"target":        map[string]any{"type": "string"},
					"match_keyword": map[string]any{"type": "string"},
					"every_minutes": map[string]any{"type": "integer"},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:        "memory_upsert",
			Description: "【长期记忆档案写入】保存机主偏好、经验技能或长期目标。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"domain":     map[string]any{"type": "string", "enum": []string{"user_profile", "agent_skill", "episodic", "goal"}},
					"category":   map[string]any{"type": "string"},
					"title":      map[string]any{"type": "string"},
					"content":    map[string]any{"type": "string"},
					"tags":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"importance": map[string]any{"type": "integer"},
				},
				"required": []string{"title", "content"},
			},
		},
		{
			Name:        "memory_recall",
			Description: "【长期记忆档案检索】使用中英文混合分词检索机主偏好与历史记忆。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":  map[string]any{"type": "string"},
					"domain": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "sentinel_approval",
			Description: "【Sentinel 安全审批网关】查看票据状态、安全审计日志或发起人工确认票据。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":      map[string]any{"type": "string", "enum": []string{"list_tickets", "check_ticket", "request_ticket", "audit_log"}},
					"ticket_id":   map[string]any{"type": "string"},
					"action_type": map[string]any{"type": "string"},
					"target":      map[string]any{"type": "string"},
					"summary":     map[string]any{"type": "string"},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:        "amoo_delegate_action",
			Description: "【本机超级 App 协同桥接】封装需要操控本机应用的指令并受 Sentinel 审批保护。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_prompt":        map[string]any{"type": "string"},
					"action_mode":        map[string]any{"type": "string", "enum": []string{"STEP_ASSISTANT", "OPEN_CHAT", "SHARE_TEXT"}},
					"execute_now":        map[string]any{"type": "boolean"},
					"approval_ticket_id": map[string]any{"type": "string"},
				},
				"required": []string{"task_prompt"},
			},
		},
	}
}

func (s *Server) ExecuteTool(ctx context.Context, r *http.Request, name string, args map[string]any) (string, bool) {
	// Enforce Global Emergency Kill Switch across all MCP mutation/execution tools (PERM-05, AT-10)
	if s.sentinel != nil && s.sentinel.PolicyEngine() != nil && s.sentinel.PolicyEngine().GetKillSwitchStatus().Active {
		isReadOnly := name == "grok_live_intel_search" ||
			name == "memory_recall" ||
			(name == "muse_workspace_files" && (getStr(args, "operation") == "list" || getStr(args, "operation") == "read")) ||
			(name == "sentinel_approval" && getStr(args, "action") != "request_ticket") ||
			(name == "grok_persona_soul" && getStr(args, "action") != "switch")
		if !isReadOnly {
			return "EMERGENCY_STOPPED: 全局紧急停止已激活，已拦截一切外部连接与写入操作", true
		}
	}

	switch name {
	case "grok_live_intel_search":
		q := getStr(args, "query")
		if q == "" {
			return "missing required parameter: query", true
		}
		maxR := getInt(args, "max_results", 16)
		items, warnings := s.intel.LiveSearch(ctx, q, maxR)
		out, _ := json.MarshalIndent(map[string]any{
			"query":        q,
			"result_count": len(items),
			"items":        items,
			"warnings":     warnings,
		}, "", "  ")
		return string(out), false

	case "grok_multi_bot_council":
		task := getStr(args, "task")
		if task == "" {
			return "missing required parameter: task", true
		}
		mems := s.store.SearchMemoriesReadOnly(task, "all", 5)
		res := s.intel.RunMultiBotCouncil(ctx, task, mems, s.store.GetLLMConfig())
		out, _ := json.MarshalIndent(res, "", "  ")
		return string(out), false

	case "grok_persona_soul":
		act := getStr(args, "action")
		switch act {
		case "switch":
			st, err := s.store.UpdatePersona(
				getStr(args, "persona_id"),
				getStr(args, "mood"),
				getStr(args, "user_nickname"),
				getInt(args, "affection_delta", 2),
			)
			if err != nil {
				return err.Error(), true
			}
			b, _ := json.MarshalIndent(st, "", "  ")
			return string(b), false
		case "export_soul":
			mcpURL := "http://127.0.0.1:18765/mcp"
			if r != nil && s.publicURLFn != nil {
				mcpURL = s.publicURLFn(r) + "/mcp"
			}
			return s.store.BuildSoulPrompt(mcpURL), false
		default:
			b, _ := json.MarshalIndent(s.store.GetPersonaState(), "", "  ")
			return string(b), false
		}

	case "muse_web_extract":
		u := getStr(args, "url")
		if u == "" {
			return "missing required parameter: url", true
		}
		res, err := s.intel.ExtractWebPage(ctx, u, getInt(args, "max_chars", 5000))
		if err != nil {
			return fmt.Sprintf("web extract failed: %v", err), true
		}
		savedPath := ""
		if getBool(args, "save_snapshot") {
			fn := fmt.Sprintf("snapshots/snap_%d.md", time.Now().Unix())
			content := fmt.Sprintf("# %s\n\n- Source: %s\n- Fetched: %s\n\n%s\n", res.Title, res.URL, res.FetchedAt, res.Markdown)
			if fi, err := s.workstation.WriteFile(fn, content, false); err == nil {
				savedPath = fi.Path
			}
		}
		out, _ := json.MarshalIndent(map[string]any{"extract": res, "snapshot_path": savedPath}, "", "  ")
		return string(out), false

	case "muse_workspace_files":
		op := getStr(args, "operation")
		relPath := getStr(args, "path")
		switch op {
		case "list":
			items, err := s.workstation.ListFiles(relPath)
			if err != nil {
				return err.Error(), true
			}
			b, _ := json.MarshalIndent(map[string]any{
				"workspace_root": filepath.ToSlash(s.workstation.WorkspaceDir()),
				"files":          items,
			}, "", "  ")
			return string(b), false
		case "read":
			txt, err := s.workstation.ReadFile(relPath)
			if err != nil {
				return err.Error(), true
			}
			return txt, false
		case "write", "append":
			if relPath == "" {
				return "missing required parameter: path", true
			}
			fi, err := s.workstation.WriteFile(relPath, getStr(args, "content"), op == "append")
			if err != nil {
				return err.Error(), true
			}
			b, _ := json.MarshalIndent(fi, "", "  ")
			return string(b), false
		default:
			return "unsupported operation: " + op, true
		}

	case "muse_linux_sandbox_exec":
		cmdStr := getStr(args, "command")
		if cmdStr == "" {
			return "missing required parameter: command", true
		}
		res := s.workstation.ExecInWorkspace(ctx, cmdStr, getStr(args, "approval_ticket_id"))
		b, _ := json.MarshalIndent(res, "", "  ")
		return string(b), res.Decision == sentinel.DecisionBlock

	case "muse_goal_cron":
		act := getStr(args, "action")
		switch act {
		case "create":
			wt := getStr(args, "watch_type")
			if wt == "" {
				wt = "live_search"
			}
			job, err := s.store.UpsertGoalJob(
				getStr(args, "title"),
				wt,
				getStr(args, "target"),
				getStr(args, "match_keyword"),
				getInt(args, "every_minutes", 30),
				true,
			)
			if err != nil {
				return err.Error(), true
			}
			b, _ := json.MarshalIndent(job, "", "  ")
			return string(b), false
		case "run_now":
			gid := getStr(args, "goal_id")
			g := s.store.GetGoal(gid)
			if g == nil {
				return "goal_id not found: " + gid, true
			}
			hit, sum := s.workstation.RunSingleGoalJob(ctx, *g)
			b, _ := json.MarshalIndent(map[string]any{"goal_id": gid, "hit": hit, "summary": sum}, "", "  ")
			return string(b), false
		case "delete":
			ok := s.store.DeleteGoal(getStr(args, "goal_id"))
			return fmt.Sprintf(`{"deleted": %v}`, ok), !ok
		default:
			b, _ := json.MarshalIndent(s.store.ListGoals(), "", "  ")
			return string(b), false
		}

	case "memory_upsert":
		var tags []string
		if rawTags, ok := args["tags"].([]any); ok {
			for _, t := range rawTags {
				if ts, ok := t.(string); ok && ts != "" {
					tags = append(tags, ts)
				}
			}
		}
		item, err := s.store.UpsertMemory(
			getStr(args, "domain"),
			getStr(args, "category"),
			getStr(args, "title"),
			getStr(args, "content"),
			tags,
			getInt(args, "importance", 3),
			getStr(args, "thread_id"),
		)
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(item, "", "  ")
		return string(b), false

	case "memory_recall":
		items := s.readScopedConfirmedMemories(callerWorkspace(r), getStr(args, "query"), getStr(args, "domain"), getInt(args, "limit", 8))
		b, _ := json.MarshalIndent(map[string]any{"count": len(items), "memories": items}, "", "  ")
		return s.redactIfPossible(string(b)), false

	case "sentinel_approval":
		act := getStr(args, "action")
		switch act {
		case "check_ticket":
			t := s.sentinel.GetTicket(getStr(args, "ticket_id"))
			if t == nil {
				return "ticket not found", true
			}
			b, _ := json.MarshalIndent(t, "", "  ")
			return string(b), false
		case "request_ticket":
			at := getStr(args, "action_type")
			if at == "" {
				at = "custom_sensitive"
			}
			t := s.sentinel.CreateTicket(at, getStr(args, "target"), getStr(args, "summary"), "HIGH")
			b, _ := json.MarshalIndent(t, "", "  ")
			return string(b), false
		case "audit_log":
			b, _ := json.MarshalIndent(s.sentinel.ListAudit(30), "", "  ")
			return string(b), false
		default:
			b, _ := json.MarshalIndent(s.sentinel.ListTickets(), "", "  ")
			return string(b), false
		}

	case "amoo_delegate_action":
		tp := getStr(args, "task_prompt")
		if tp == "" {
			return "missing required parameter: task_prompt", true
		}
		res := s.workstation.BuildAndDispatchAmooAction(
			ctx,
			tp,
			getStr(args, "action_mode"),
			getBool(args, "execute_now"),
			getStr(args, "approval_ticket_id"),
		)
		b, _ := json.MarshalIndent(res, "", "  ")
		return string(b), false

	default:
		return "unknown tool: " + name, true
	}
}

func rpcErr(id json.RawMessage, code int, msg string) JSONRPCResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &JSONRPCError{Code: code, Message: msg},
	}
}

func setLocalCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://localhost:") {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Xiaoling-Token, X-Workspace-Id, Mcp-Session-Id, Accept")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
}

func (s *Server) redactIfPossible(text string) string {
	if s.sentinel != nil && s.sentinel.PolicyEngine() != nil {
		return s.sentinel.PolicyEngine().DLP().Redact(text)
	}
	return text
}

// readScopedConfirmedMemories filters memories to the caller's workspace, excluding internal system anchors,
// revoked/deleted/hidden entries, and unconfirmed inferences (MEM-03, SEC-03, AT-05).
func (s *Server) readScopedConfirmedMemories(workspaceID, query, domain string, limit int) []map[string]any {
	rawItems := s.store.SearchMemoriesReadOnly(query, domain, limit+10)
	b, err := json.Marshal(rawItems)
	if err != nil {
		return nil
	}
	var generic []map[string]any
	if json.Unmarshal(b, &generic) != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(generic))
	for _, item := range generic {
		cat, _ := item["category"].(string)
		if cat == "routing_policy" || cat == "device_context" {
			continue
		}
		if st, ok := item["status"].(string); ok && st != "" && !strings.EqualFold(st, "active") {
			continue
		}
		if conf, ok := item["confidence"].(string); ok && strings.EqualFold(conf, "rejected") {
			continue
		}
		if rev, ok := item["revoked"].(bool); ok && rev {
			continue
		}
		if ws, ok := item["workspace_id"].(string); ok && ws != "" && workspaceID != "" && ws != workspaceID {
			continue
		}
		if scope, ok := item["scope"].(string); ok && strings.EqualFold(scope, "task") {
			continue // Task-only ephemeral memories do not leak across MCP sessions
		}
		out = append(out, item)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func getStr(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k]; ok && v != nil {
		return fmt.Sprintf("%v", v)
	}
	return ""
}

func getInt(m map[string]any, k string, def int) int {
	if m == nil {
		return def
	}
	if v, ok := m[k]; ok && v != nil {
		switch tv := v.(type) {
		case float64:
			return int(tv)
		case int:
			return tv
		}
	}
	return def
}

func getBool(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	if v, ok := m[k]; ok && v != nil {
		if b, ok := v.(bool); ok {
			return b
		}
		return strings.EqualFold(fmt.Sprintf("%v", v), "true")
	}
	return false
}
