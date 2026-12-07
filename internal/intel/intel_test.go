package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"musegrok-local-linux/internal/router"
	"musegrok-local-linux/internal/store"
)

func TestStepXBuiltinKeylessMultiBotCouncilCallsRealLLM(t *testing.T) {
	var llmCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": "LIVE_STEPX_SPECIALIST_ANALYSIS"}},
			},
		})
	}))
	defer srv.Close()

	eng := NewEngineWithDataDir(t.TempDir())
	// Configure StepX builtin provider WITHOUT an APIKey (keyless hardware relay scenario on StepX Neo!)
	cfg := store.LLMConfig{
		Provider: store.DefaultBuiltinProvider,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "",
		Model:    store.DefaultBuiltinModel,
	}

	res := eng.RunMultiBotCouncil(context.Background(), "评估端侧智能体安全隔离方案", nil, cfg)
	if llmCalls.Load() < 3 {
		t.Fatalf("expected 3 parallel LLM specialist calls on keyless StepX builtin relay, got %d calls (mode=%s)", llmCalls.Load(), res.Mode)
	}
	if !strings.HasPrefix(res.Mode, "llm_live") {
		t.Fatalf("expected llm_live mode instead of static fallback, got %q", res.Mode)
	}
	if res.ExecutiveSummary != "LIVE_STEPX_SPECIALIST_ANALYSIS" {
		t.Fatalf("unexpected specialist output: %q", res.ExecutiveSummary)
	}
}

func TestMultimodalAnthropicAndBYOKSSRFBlockInIntel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rawBytes, _ := json.Marshal(body)
		if !strings.Contains(string(rawBytes), `"type":"image"`) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": "CLAUDE_VISION_VERIFIED"},
			},
		})
	}))
	defer srv.Close()

	eng := NewEngineWithDataDir(t.TempDir())
	_ = eng.Router().SetDeploymentMode(router.ModeSelfHostedRunner, router.StrategyAuto)

	ans, _, err := eng.StreamMultimodalLLM(
		context.Background(),
		store.LLMConfig{
			Provider: "anthropic",
			BaseURL:  srv.URL,
			APIKey:   "sk-ant-test-key",
			Model:    "claude-sonnet-4",
		},
		"claude-sonnet-4",
		"low",
		"You are a vision analyst.",
		"Describe image",
		[]router.ImageAttachment{{MIMEType: "image/jpeg", Base64: "/9j/4AAQSkZJRg=="}},
		nil,
	)
	if err != nil || ans != "CLAUDE_VISION_VERIFIED" {
		t.Fatalf("expected CLAUDE_VISION_VERIFIED, got ans=%q err=%v", ans, err)
	}

	// Switch router to public ModeBYOK -> calling remote_custom against cloud metadata 100.100.100.200 MUST fail SSRF!
	_ = eng.Router().SetDeploymentMode(router.ModeBYOK, router.StrategyAuto)
	if _, err := eng.CallLLMQuick(context.Background(), store.LLMConfig{
		Provider: "remote_custom",
		BaseURL:  "http://100.100.100.200/v1",
		APIKey:   "sk-any",
		Model:    "gpt-4o",
	}, "gpt-4o", "", "hi", 128); err == nil {
		t.Fatal("expected metadata CGNAT BaseURL in BYOK mode to be blocked by SSRF check!")
	}
}
