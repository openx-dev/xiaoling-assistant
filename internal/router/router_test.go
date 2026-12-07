package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"musegrok-local-linux/internal/vault"
)

func TestAT07_ParentChildSharedBudgetHardCapAndIdempotentSettlement(t *testing.T) {
	dir := t.TempDir()
	bl, err := NewBudgetLedger(dir)
	if err != nil {
		t.Fatalf("NewBudgetLedger: %v", err)
	}

	// Parent run has total budget cap of 1.00 unit; two parallel sub-agents each request 0.65 unit!
	bl.SetRunBudgetCap("run_parent_7", 1.00)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		reserved []*LedgerEntry
		rejected []error
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			subID := "sub_run_a"
			if idx == 1 {
				subID = "sub_run_b"
			}
			le, err := bl.Reserve(ReserveReq{
				WorkspaceID: "personal",
				RunID:       subID,
				ParentRunID: "run_parent_7",
				StepID:      "step_1",
				Category:    "llm",
				ModelID:     "stepx_deepseek_v41_flash",
				Amount:      0.65,
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rejected = append(rejected, err)
			} else {
				reserved = append(reserved, le)
			}
		}(i)
	}
	wg.Wait()

	if len(reserved) != 1 || len(rejected) != 1 {
		t.Fatalf("AT-07 failed: expected exactly 1 child reserved and 1 rejected on budget cap, got reserved=%d rejected=%d", len(reserved), len(rejected))
	}
	be, ok := rejected[0].(*BudgetError)
	if !ok || be.Code != ErrCodeBudgetExhausted {
		t.Fatalf("expected BUDGET_EXHAUSTED error, got %v", rejected[0])
	}

	// Settle first child at 0.30 actual cost -> idempotent across duplicate Settle calls!
	s1, err := bl.Settle(reserved[0].LedgerID, 0.30, 500, 300)
	if err != nil {
		t.Fatalf("Settle failed: %v", err)
	}
	s2, err := bl.Settle(reserved[0].LedgerID, 0.90, 999, 999)
	if err != nil || s2.SettledUnits != s1.SettledUnits {
		t.Fatalf("Settle must be idempotent, got s1=%.2f s2=%.2f", s1.SettledUnits, s2.SettledUnits)
	}

	// Now 0.70 remains under parent 1.00 cap -> second child asking 0.65 now succeeds!
	le2, err := bl.Reserve(ReserveReq{
		WorkspaceID: "personal",
		RunID:       "sub_run_b",
		ParentRunID: "run_parent_7",
		StepID:      "step_1",
		Category:    "llm",
		Amount:      0.65,
	})
	if err != nil || le2 == nil {
		t.Fatalf("expected second child to succeed after headroom release, got %v", err)
	}

	usage := bl.GetRunUsage("run_parent_7")
	if usage.TotalCommitted > 1.00 {
		t.Fatalf("parent total committed %.2f exceeded hard cap 1.00!", usage.TotalCommitted)
	}
}

func TestMultiProtocolRouterVisionGuardBYOKAndSSRF(t *testing.T) {
	// Spin up local mock server speaking OpenAI, Anthropic, and Gemini wire protocols!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"content": "OPENAI_OK", "reasoning_content": "think_oa"}},
				},
				"usage": map[string]int{"prompt_tokens": 20, "completion_tokens": 10},
			})
		case strings.HasSuffix(r.URL.Path, "/v1/messages"):
			if r.Header.Get("x-api-key") != "sk-ant-test-1234567890" || r.Header.Get("anthropic-version") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]any{
					{"type": "thinking", "thinking": "think_claude"},
					{"type": "text", "text": "ANTHROPIC_OK"},
				},
				"usage": map[string]int{"input_tokens": 25, "output_tokens": 12},
			})
		case strings.Contains(r.URL.Path, ":generateContent"):
			if r.Header.Get("x-goog-api-key") != "AIzaSyTestKey1234567890123456789012" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{"content": map[string]any{"parts": []map[string]any{{"text": "GEMINI_OK"}}}},
				},
				"usageMetadata": map[string]int{"promptTokenCount": 18, "candidatesTokenCount": 8},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	vm, _ := vault.NewManager(dir)
	bl, _ := NewBudgetLedger(dir)
	mr, err := NewModelRouter(dir, vm, bl, nil)
	if err != nil {
		t.Fatalf("NewModelRouter: %v", err)
	}
	// Disable default StepX :18792 builtin for isolated mock test
	mr.SetModelEnabled("stepx_deepseek_v41_flash", false)

	ctx := context.Background()

	// 1. Public BYOK probe against 127.0.0.1 with allowLocalRunner=false MUST be blocked by SSRF guard (DEP-02)!
	ssrfProbe := mr.ProbeAndActivateBYOK(ctx, ModelSpec{
		ID:        "byok_ssrf",
		Provider:  "openai",
		BaseURL:   srv.URL,
		ModelName: "gpt-4o",
	}, "sk-test-1234567890", false, true)
	if ssrfProbe.OK || ssrfProbe.ErrorCode != "POLICY_DENIED" {
		t.Fatalf("expected public BYOK probe to loopback to be blocked by SSRF, got %+v", ssrfProbe)
	}

	// 2. Register & test Anthropic + Gemini + OpenAI in SelfHostedRunner mode (which permits local runner loopback, still blocking metadata)
	_ = mr.SetDeploymentMode(ModeSelfHostedRunner, StrategyAuto)

	_, err = mr.RegisterOrUpdateModel(ModelSpec{
		ID:             "claude_text_only",
		Provider:       "anthropic",
		Protocol:       ProtoAnthropic,
		BaseURL:        srv.URL,
		ModelName:      "claude-sonnet-4",
		SupportsVision: false,
		SupportsTools:  true,
		Tier:           "deep",
		Enabled:        true,
		Verified:       true,
	}, "sk-ant-test-1234567890")
	if err != nil {
		t.Fatalf("register anthropic: %v", err)
	}

	_, err = mr.RegisterOrUpdateModel(ModelSpec{
		ID:             "gemini_vision",
		Provider:       "gemini",
		Protocol:       ProtoGemini,
		BaseURL:        srv.URL,
		ModelName:      "gemini-2.5-pro",
		SupportsVision: true,
		SupportsTools:  true,
		Tier:           "balanced",
		Enabled:        true,
		Verified:       true,
	}, "AIzaSyTestKey1234567890123456789012")
	if err != nil {
		t.Fatalf("register gemini: %v", err)
	}

	// Deep text query -> routes to Anthropic
	r1, err := mr.RouteAndStream(ctx, CompletionRequest{
		WorkspaceID:   "personal",
		RunID:         "run_r1",
		Complexity:    "high",
		UserPrompt:    "Analyze semiconductor supply chain",
		EnforceBudget: true,
	}, nil)
	if err != nil || r1.Content != "ANTHROPIC_OK" || r1.Reasoning != "think_claude" {
		t.Fatalf("expected Anthropic route to return ANTHROPIC_OK, got resp=%+v err=%v", r1, err)
	}

	// Vision query with PreferredModelID="claude_text_only" -> MOD-02 NEVER sends vision to text-only model; routes to gemini_vision with DowngradeNote!
	r2, err := mr.RouteAndStream(ctx, CompletionRequest{
		WorkspaceID:      "personal",
		RunID:            "run_r2",
		PreferredModelID: "claude_text_only",
		UserPrompt:       "Read this chart",
		Images:           []ImageAttachment{{MIMEType: "image/png", Base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="}},
		EnforceBudget:    true,
	}, nil)
	if err != nil || r2.Content != "GEMINI_OK" || r2.ModelID != "gemini_vision" || r2.DowngradeNote == "" {
		t.Fatalf("expected vision task to route to gemini_vision with downgrade note, got resp=%+v err=%v", r2, err)
	}

	// DEP-01: In ModeBYOK with unconfigured BYOK models, router MUST return ErrBYOKUnconfigured and NEVER silently fall back to non-BYOK models!
	_ = mr.SetDeploymentMode(ModeBYOK, StrategyAuto)
	if _, err := mr.RouteAndStream(ctx, CompletionRequest{
		WorkspaceID: "personal",
		UserPrompt:  "test byok",
	}, nil); err != ErrBYOKUnconfigured {
		t.Fatalf("expected ErrBYOKUnconfigured in ModeBYOK without BYOK model, got %v", err)
	}
}
