package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/workstation"
)

func TestMCPAuthTokenAndWorkspaceScopedMemoryIsolation(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewEngine(tmp + "/data")
	if err != nil {
		t.Fatalf("store init: %v", err)
	}
	in := intel.NewEngineWithDataDir(tmp + "/data")
	gk := sentinel.NewGatekeeper(tmp + "/ws")
	ws, err := workstation.NewManager(tmp+"/ws", gk, st, in)
	if err != nil {
		t.Fatalf("ws init: %v", err)
	}
	srv := NewServer(st, in, ws, gk, func(r *http.Request) string { return "http://127.0.0.1:18765" })

	_, _ = st.UpsertMemory("user_profile", "preference", "报告语言偏好", "所有研究报告统一中文输出并附引用来源", []string{"偏好"}, 5, "main")

	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "resources/read",
		"params":  map[string]any{"uri": "memory://all"},
	})

	// 1. Unauthenticated request MUST return 401 Unauthorized!
	reqUnauth := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	recUnauth := httptest.NewRecorder()
	srv.HandleStreamableHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without Bearer AuthToken, got %d", recUnauth.Code)
	}

	// 2. Authenticated request reads user memory while excluding internal system routing_policy/device_context!
	tok := st.GetAuthToken()
	reqAuth := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	reqAuth.Header.Set("Authorization", "Bearer "+tok)
	reqAuth.Header.Set("X-Workspace-Id", "personal")
	recAuth := httptest.NewRecorder()
	srv.HandleStreamableHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with valid Bearer token, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	outStr := recAuth.Body.String()
	if !strings.Contains(outStr, "报告语言偏好") || strings.Contains(outStr, "routing_policy") {
		t.Fatalf("unexpected memory filtering output: %s", outStr)
	}

	// 3. Cross-workspace resource read (workspace B reading workspace A) MUST be denied (AT-05)!
	crossBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "resources/read",
		"params":  map[string]any{"uri": "memory://workspace/personal"},
	})
	reqCross := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(crossBody))
	reqCross.Header.Set("Authorization", "Bearer "+tok)
	reqCross.Header.Set("X-Workspace-Id", "work_team_b")
	recCross := httptest.NewRecorder()
	srv.HandleStreamableHTTP(recCross, reqCross)
	if !strings.Contains(recCross.Body.String(), "POLICY_DENIED") {
		t.Fatalf("expected cross-workspace read to return POLICY_DENIED, got: %s", recCross.Body.String())
	}

	// 4. Emergency Stop blocks MCP mutation tools immediately (AT-10)!
	gk.PolicyEngine().EmergencyStop("test stop", "admin")
	mutBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "muse_workspace_files",
			"arguments": map[string]any{"operation": "write", "path": "notes/a.md", "content": "hi"},
		},
	})
	reqMut := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(mutBody))
	reqMut.Header.Set("Authorization", "Bearer "+tok)
	recMut := httptest.NewRecorder()
	srv.HandleStreamableHTTP(recMut, reqMut)
	if !strings.Contains(recMut.Body.String(), "EMERGENCY_STOPPED") {
		t.Fatalf("expected Emergency Stop to block MCP write tool, got: %s", recMut.Body.String())
	}
}
