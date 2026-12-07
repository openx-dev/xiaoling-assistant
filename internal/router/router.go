package router

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/netfix"
	"musegrok-local-linux/internal/openclaw"
	"musegrok-local-linux/internal/vault"
)

// DeploymentMode implements PRD DEP-01 explicit deployment & billing separation.
type DeploymentMode string

const (
	ModeStepXLocal       DeploymentMode = "stepx_local"        // Default on StepX Neo (:18792 / OpenClaw :18789)
	ModeHostedAuto       DeploymentMode = "hosted_auto"        // Multi-provider smart routing
	ModeBYOK             DeploymentMode = "byok"               // User's own API key/endpoint (NEVER silently falls back to billed models!)
	ModeSelfHostedRunner DeploymentMode = "self_hosted_runner" // User-specified local/LAN inference & execution runner
)

// Protocol enumerates the 5 natively supported model wire protocols.
type Protocol string

const (
	ProtoStepXBuiltin Protocol = "stepx_builtin" // http://127.0.0.1:18792/v1/chat/completions
	ProtoOpenClawWS   Protocol = "openclaw_ws"   // ws://127.0.0.1:18789 Ed25519 v3 RPC
	ProtoOpenAI       Protocol = "openai"        // OpenAI-compatible /chat/completions (DeepSeek, Qwen, GLM, Kimi, OpenAI, vLLM)
	ProtoAnthropic    Protocol = "anthropic"     // Anthropic /v1/messages
	ProtoGemini       Protocol = "gemini"        // Google Gemini /v1beta/models/{m}:generateContent
)

// RoutingStrategy implements PRD MOD-02 task-aware routing strategies.
type RoutingStrategy string

const (
	StrategyAuto      RoutingStrategy = "auto"
	StrategyFast      RoutingStrategy = "fast"
	StrategyBalanced  RoutingStrategy = "balanced"
	StrategyDeep      RoutingStrategy = "deep"
	StrategyLocalOnly RoutingStrategy = "local_only"
	StrategyPinned    RoutingStrategy = "pinned"
)

var (
	ErrNoEligibleModel   = errors.New("no eligible healthy model matches task modality, privacy, and deployment constraints")
	ErrVisionUnsupported = errors.New("VISION_UNSUPPORTED: selected model does not support image/multimodal inputs")
	ErrBYOKUnconfigured  = errors.New("BYOK_UNCONFIGURED: BYOK mode is active but no verified BYOK endpoint/key is configured")
)

// ModelSpec defines a registered provider model in the ModelRouter (MOD-01).
type ModelSpec struct {
	ID              string    `json:"id"`
	DisplayName     string    `json:"display_name"`
	Provider        string    `json:"provider"`
	Protocol        Protocol  `json:"protocol"`
	BaseURL         string    `json:"base_url"`
	ModelName       string    `json:"model_name"`
	ContextWindow   int       `json:"context_window"`
	SupportsTools   bool      `json:"supports_tools"`
	SupportsVision  bool      `json:"supports_vision"`
	Tier            string    `json:"tier"`         // fast | balanced | deep
	PrivacyTier     string    `json:"privacy_tier"` // local | standard | enterprise
	Region          string    `json:"region"`       // local | cn | global
	InputCostPer1K  float64   `json:"input_cost_per_1k"`
	OutputCostPer1K float64   `json:"output_cost_per_1k"`
	CredentialConn  string    `json:"credential_conn,omitempty"` // vault connection_id for API key
	InlineAPIKey    string    `json:"-"`                         // transient runtime key, never serialized to JSON!
	IsBYOK          bool      `json:"is_byok"`
	Enabled         bool      `json:"enabled"`
	Verified        bool      `json:"verified"`
	ConsecFailures  int       `json:"consec_failures"`
	CircuitOpenTill time.Time `json:"circuit_open_till,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ImageAttachment carries a base64 image + MIME type for multimodal requests (CHAT-03, MOD-02).
type ImageAttachment struct {
	MIMEType string `json:"mime_type"` // e.g. image/jpeg, image/png
	Base64   string `json:"base64"`    // raw base64 or data:image/...;base64,...
}

// CompletionRequest is a unified request routed by ModelRouter.
type CompletionRequest struct {
	WorkspaceID       string            `json:"workspace_id"`
	RunID             string            `json:"run_id,omitempty"`
	ParentRunID       string            `json:"parent_run_id,omitempty"`
	StepID            string            `json:"step_id,omitempty"`
	Strategy          RoutingStrategy   `json:"strategy"`
	PreferredModelID  string            `json:"preferred_model_id,omitempty"`
	Complexity        string            `json:"complexity,omitempty"`   // low | medium | high
	PrivacyTier       string            `json:"privacy_tier,omitempty"` // any | strict_local
	RequireTools      bool              `json:"require_tools,omitempty"`
	SystemPrompt      string            `json:"system_prompt"`
	UserPrompt        string            `json:"user_prompt"`
	Images            []ImageAttachment `json:"images,omitempty"`
	MaxTokens         int               `json:"max_tokens,omitempty"`
	Temperature       float64           `json:"temperature,omitempty"`
	ReasoningEffort   string            `json:"reasoning_effort,omitempty"` // low | medium | high
	DisableFailover   bool              `json:"disable_failover,omitempty"` // set true when non-idempotent side-effect already occurred (MOD-03)
	EnforceBudget     bool              `json:"enforce_budget,omitempty"`
	ParentBudgetCap   float64           `json:"parent_budget_cap,omitempty"`
	WrapBuiltinPrompt func(sys, usr string) string
	AcquireSlot       func(ctx context.Context) (func(), error)
}

func (r CompletionRequest) HasVision() bool {
	return len(r.Images) > 0
}

// CompletionResponse records exact model used, content, reasoning, tokens, cost, latency, and any downgrade note (MOD-01..04).
type CompletionResponse struct {
	ModelID          string  `json:"model_id"`
	Provider         string  `json:"provider"`
	Protocol         string  `json:"protocol"`
	ModelName        string  `json:"model_name"`
	Content          string  `json:"content"`
	Reasoning        string  `json:"reasoning,omitempty"`
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	SettledCostUnits float64 `json:"settled_cost_units"`
	LatencyMs        int64   `json:"latency_ms"`
	FailoverCount    int     `json:"failover_count,omitempty"`
	DowngradeNote    string  `json:"downgrade_note,omitempty"`
	LedgerID         string  `json:"ledger_id,omitempty"`
}

// ProbeResult is returned by ProbeEndpoint when validating BYOK or custom runner endpoints (MOD-05, DEP-02).
type ProbeResult struct {
	OK             bool     `json:"ok"`
	Protocol       Protocol `json:"protocol"`
	Endpoint       string   `json:"endpoint"`
	ModelName      string   `json:"model_name"`
	LatencyMs      int64    `json:"latency_ms"`
	SupportsVision bool     `json:"supports_vision"`
	SampleReply    string   `json:"sample_reply,omitempty"`
	ErrorCode      string   `json:"error_code,omitempty"`
	ErrorMessage   string   `json:"error_message,omitempty"`
}

type persistedRouterState struct {
	Mode           DeploymentMode        `json:"mode"`
	DefaultStrat   RoutingStrategy       `json:"default_strategy"`
	ActiveBYOKID   string                `json:"active_byok_id,omitempty"`
	Models         map[string]*ModelSpec `json:"models"`
	AllowedDomains []string              `json:"allowed_domains,omitempty"`
}

type ModelRouter struct {
	mu           sync.RWMutex
	dataDir      string
	stateFile    string
	localClient  *http.Client
	safeClient   *http.Client
	ocClient     *openclaw.Client
	vaultMgr     *vault.Manager
	budgetLedger *BudgetLedger

	mode           DeploymentMode
	defaultStrat   RoutingStrategy
	activeBYOKID   string
	models         map[string]*ModelSpec
	allowedDomains []string
}

func NewModelRouter(dataDir string, vm *vault.Manager, bl *BudgetLedger, oc *openclaw.Client) (*ModelRouter, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if oc == nil {
		oc = openclaw.NewClient(dataDir)
	}
	if bl == nil {
		bl, _ = NewBudgetLedger(dataDir)
	}
	mr := &ModelRouter{
		dataDir:      dataDir,
		stateFile:    filepath.Join(dataDir, "router_state.json"),
		localClient:  netfix.NewHTTPClient(95 * time.Second),
		safeClient:   netfix.NewSafeExternalHTTPClient(95 * time.Second),
		ocClient:     oc,
		vaultMgr:     vm,
		budgetLedger: bl,
		mode:         ModeStepXLocal,
		defaultStrat: StrategyAuto,
		models:       make(map[string]*ModelSpec),
	}
	mr.seedBuiltinModelsLocked()
	mr.loadState()
	return mr, nil
}

func (mr *ModelRouter) Budget() *BudgetLedger { return mr.budgetLedger }

func (mr *ModelRouter) seedBuiltinModelsLocked() {
	now := time.Now()
	builtins := []*ModelSpec{
		{
			ID:              "stepx_deepseek_v41_flash",
			DisplayName:     "StepX 本机 · DeepSeek-V4.1 Flash Adaptive",
			Provider:        "stepx_builtin",
			Protocol:        ProtoStepXBuiltin,
			BaseURL:         "http://127.0.0.1:18792/v1",
			ModelName:       "deepseek-v4.1-flash-adaptive",
			ContextWindow:   425984,
			SupportsTools:   true,
			SupportsVision:  true,
			Tier:            "balanced",
			PrivacyTier:     "local",
			Region:          "local",
			InputCostPer1K:  0.01,
			OutputCostPer1K: 0.02,
			Enabled:         true,
			Verified:        true,
			UpdatedAt:       now,
		},
		{
			ID:              "stepx_openclaw_v3",
			DisplayName:     "StepX OpenClaw 网关 (WS v3)",
			Provider:        "openclaw",
			Protocol:        ProtoOpenClawWS,
			BaseURL:         "ws://127.0.0.1:18789",
			ModelName:       "deepseek-v4.1-flash-adaptive",
			ContextWindow:   131072,
			SupportsTools:   true,
			SupportsVision:  false,
			Tier:            "deep",
			PrivacyTier:     "local",
			Region:          "local",
			InputCostPer1K:  0.01,
			OutputCostPer1K: 0.02,
			Enabled:         false, // enabled automatically when gateway token is configured
			Verified:        true,
			UpdatedAt:       now,
		},
	}
	for _, m := range builtins {
		mr.models[m.ID] = m
	}
}

func (mr *ModelRouter) loadState() {
	raw, err := os.ReadFile(mr.stateFile)
	if err != nil || len(raw) == 0 {
		return
	}
	var ps persistedRouterState
	if json.Unmarshal(raw, &ps) != nil {
		return
	}
	if ps.Mode != "" {
		mr.mode = ps.Mode
	}
	if ps.DefaultStrat != "" {
		mr.defaultStrat = ps.DefaultStrat
	}
	mr.activeBYOKID = ps.ActiveBYOKID
	mr.allowedDomains = ps.AllowedDomains
	for id, m := range ps.Models {
		if m != nil {
			mr.models[id] = m
		}
	}
}

func (mr *ModelRouter) saveLocked() error {
	ps := persistedRouterState{
		Mode:           mr.mode,
		DefaultStrat:   mr.defaultStrat,
		ActiveBYOKID:   mr.activeBYOKID,
		Models:         mr.models,
		AllowedDomains: mr.allowedDomains,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	tmp := mr.stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, mr.stateFile)
}

func (mr *ModelRouter) SetDeploymentMode(mode DeploymentMode, defaultStrat RoutingStrategy) error {
	switch mode {
	case ModeStepXLocal, ModeHostedAuto, ModeBYOK, ModeSelfHostedRunner:
	default:
		return fmt.Errorf("unsupported deployment mode %q", mode)
	}
	mr.mu.Lock()
	defer mr.mu.Unlock()
	mr.mode = mode
	if defaultStrat != "" {
		mr.defaultStrat = defaultStrat
	}
	return mr.saveLocked()
}

func (mr *ModelRouter) GetDeploymentMode() (DeploymentMode, RoutingStrategy, string) {
	mr.mu.RLock()
	defer mr.mu.RUnlock()
	return mr.mode, mr.defaultStrat, mr.activeBYOKID
}

// RegisterOrUpdateModel registers a model and stores any API key safely inside Vault (MOD-01, MOD-05, SEC-02).
func (mr *ModelRouter) RegisterOrUpdateModel(spec ModelSpec, rawAPIKey string) (ModelSpec, error) {
	if strings.TrimSpace(spec.ID) == "" {
		spec.ID = "mdl_" + strings.ToLower(strings.ReplaceAll(spec.Provider, " ", "_")) + "_" + strings.ToLower(strings.ReplaceAll(spec.ModelName, "/", "_"))
	}
	if spec.Protocol == "" {
		spec.Protocol = InferProtocol(spec.Provider, spec.BaseURL, spec.ModelName)
	}
	if spec.ContextWindow <= 0 {
		spec.ContextWindow = 128000
	}
	if spec.Tier == "" {
		spec.Tier = "balanced"
	}
	if spec.PrivacyTier == "" {
		if spec.Protocol == ProtoStepXBuiltin || spec.Protocol == ProtoOpenClawWS {
			spec.PrivacyTier = "local"
		} else {
			spec.PrivacyTier = "standard"
		}
	}
	spec.UpdatedAt = time.Now()
	spec.InlineAPIKey = ""

	if strings.TrimSpace(rawAPIKey) != "" && mr.vaultMgr != nil {
		connID := "llm_" + spec.ID
		if _, err := mr.vaultMgr.PutCredential(connID, "personal", spec.Provider, spec.ModelName, strings.TrimSpace(rawAPIKey), []string{"infer"}, nil); err != nil {
			return ModelSpec{}, err
		}
		spec.CredentialConn = connID
	} else if strings.TrimSpace(rawAPIKey) != "" {
		spec.InlineAPIKey = strings.TrimSpace(rawAPIKey)
	}

	mr.mu.Lock()
	defer mr.mu.Unlock()
	cp := spec
	mr.models[cp.ID] = &cp
	if cp.IsBYOK && cp.Enabled && cp.Verified {
		mr.activeBYOKID = cp.ID
	}
	_ = mr.saveLocked()
	out := cp
	out.InlineAPIKey = ""
	return out, nil
}

func (mr *ModelRouter) SetModelEnabled(modelID string, enabled bool) bool {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	m, ok := mr.models[strings.TrimSpace(modelID)]
	if !ok || m == nil {
		return false
	}
	m.Enabled = enabled
	m.UpdatedAt = time.Now()
	_ = mr.saveLocked()
	return true
}

func (mr *ModelRouter) DeleteModel(modelID string) bool {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	id := strings.TrimSpace(modelID)
	m, ok := mr.models[id]
	if !ok || m == nil {
		return false
	}
	if m.CredentialConn != "" && mr.vaultMgr != nil {
		_, _ = mr.vaultMgr.RevokeByConnection(m.CredentialConn)
	}
	delete(mr.models, id)
	if mr.activeBYOKID == id {
		mr.activeBYOKID = ""
	}
	_ = mr.saveLocked()
	return true
}

func (mr *ModelRouter) ListModels() []ModelSpec {
	mr.mu.RLock()
	defer mr.mu.RUnlock()
	out := make([]ModelSpec, 0, len(mr.models))
	for _, m := range mr.models {
		if m == nil {
			continue
		}
		cp := *m
		cp.InlineAPIKey = ""
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsBYOK != out[j].IsBYOK {
			return out[i].IsBYOK
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// InferProtocol detects wire protocol from provider/baseURL/model name.
func InferProtocol(provider, baseURL, modelName string) Protocol {
	p := strings.ToLower(strings.TrimSpace(provider))
	u := strings.ToLower(strings.TrimSpace(baseURL))
	m := strings.ToLower(strings.TrimSpace(modelName))

	if p == "stepx_builtin" || strings.Contains(u, "127.0.0.1:18792") || strings.Contains(u, "localhost:18792") {
		return ProtoStepXBuiltin
	}
	if p == "openclaw" || p == "openclaw_ws" || strings.HasPrefix(u, "ws://") || strings.HasPrefix(u, "wss://") {
		return ProtoOpenClawWS
	}
	if p == "anthropic" || p == "claude" || strings.Contains(u, "anthropic.com") || strings.HasPrefix(u, "https://api.anthropic") || (strings.HasPrefix(m, "claude-") && strings.HasSuffix(u, "/v1/messages")) {
		return ProtoAnthropic
	}
	if p == "gemini" || p == "google" || strings.Contains(u, "generativelanguage.googleapis.com") || strings.Contains(u, ":generatecontent") {
		return ProtoGemini
	}
	return ProtoOpenAI
}

// ProbeAndActivateBYOK validates an endpoint safely against SSRF and tests real protocol connectivity
// BEFORE activating it; failed probes leave existing valid configuration untouched (MOD-05, DEP-02).
func (mr *ModelRouter) ProbeAndActivateBYOK(ctx context.Context, spec ModelSpec, rawAPIKey string, allowLocalRunner bool, activateOnSuccess bool) ProbeResult {
	proto := spec.Protocol
	if proto == "" {
		proto = InferProtocol(spec.Provider, spec.BaseURL, spec.ModelName)
		spec.Protocol = proto
	}
	// SSRF validation (DEP-02): public BYOK mode blocks loopback/RFC1918/metadata; self_hosted_runner allows loopback/LAN but STILL blocks cloud metadata!
	isLoopbackStepX := proto == ProtoStepXBuiltin || (proto == ProtoOpenClawWS && strings.Contains(spec.BaseURL, "127.0.0.1"))
	if !isLoopbackStepX {
		if err := netfix.ValidateExternalEndpointURL(ctx, spec.BaseURL, allowLocalRunner); err != nil {
			return ProbeResult{
				OK:           false,
				Protocol:     proto,
				Endpoint:     spec.BaseURL,
				ModelName:    spec.ModelName,
				ErrorCode:    "POLICY_DENIED",
				ErrorMessage: fmt.Sprintf("端点安全校验拒绝 (SSRF 防护): %v", err),
			}
		}
	}

	t0 := time.Now()
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tempSpec := spec
	tempSpec.InlineAPIKey = strings.TrimSpace(rawAPIKey)
	if tempSpec.ModelName == "" {
		tempSpec.ModelName = "deepseek-v4.1-flash-adaptive"
	}

	if proto == ProtoOpenClawWS {
		label, lat, err := mr.ocClient.Ping(pctx, tempSpec.BaseURL, tempSpec.InlineAPIKey, tempSpec.ModelName)
		if err != nil {
			return ProbeResult{
				OK:           false,
				Protocol:     proto,
				Endpoint:     tempSpec.BaseURL,
				ModelName:    tempSpec.ModelName,
				LatencyMs:    lat,
				ErrorCode:    "AUTH_REQUIRED",
				ErrorMessage: err.Error(),
			}
		}
		if activateOnSuccess {
			tempSpec.Enabled = true
			tempSpec.Verified = true
			tempSpec.IsBYOK = true
			_, _ = mr.RegisterOrUpdateModel(tempSpec, rawAPIKey)
		}
		return ProbeResult{
			OK:          true,
			Protocol:    proto,
			Endpoint:    tempSpec.BaseURL,
			ModelName:   tempSpec.ModelName,
			LatencyMs:   lat,
			SampleReply: label,
		}
	}

	hc := mr.safeClient
	if allowLocalRunner || isLoopbackStepX {
		hc = mr.localClient
	}
	ans, _, _, _, err := mr.invokeSingleModel(pctx, hc, tempSpec, tempSpec.InlineAPIKey, CompletionRequest{
		SystemPrompt: "Reply strictly with OK.",
		UserPrompt:   "ping",
		MaxTokens:    32,
		Temperature:  0.0,
	}, nil)
	lat := time.Since(t0).Milliseconds()
	if err != nil {
		return ProbeResult{
			OK:           false,
			Protocol:     proto,
			Endpoint:     tempSpec.BaseURL,
			ModelName:    tempSpec.ModelName,
			LatencyMs:    lat,
			ErrorCode:    "PROVIDER_ERROR",
			ErrorMessage: err.Error(),
		}
	}

	if activateOnSuccess {
		tempSpec.Enabled = true
		tempSpec.Verified = true
		tempSpec.IsBYOK = true
		saved, regErr := mr.RegisterOrUpdateModel(tempSpec, rawAPIKey)
		if regErr == nil {
			mr.mu.Lock()
			mr.activeBYOKID = saved.ID
			if allowLocalRunner {
				mr.mode = ModeSelfHostedRunner
			} else {
				mr.mode = ModeBYOK
			}
			_ = mr.saveLocked()
			mr.mu.Unlock()
		}
	}
	return ProbeResult{
		OK:             true,
		Protocol:       proto,
		Endpoint:       tempSpec.BaseURL,
		ModelName:      tempSpec.ModelName,
		LatencyMs:      lat,
		SupportsVision: tempSpec.SupportsVision,
		SampleReply:    truncateRouter(ans, 80),
	}
}

// RouteAndStream selects the optimal ordered candidate models per deployment mode, modality, complexity & privacy,
// reserves budget in BudgetLedger, executes with backoff/failover, and settles actual tokens & cost!
func (mr *ModelRouter) RouteAndStream(ctx context.Context, req CompletionRequest, onDelta func(reasoningDelta, contentDelta string)) (*CompletionResponse, error) {
	candidates, downgradeNote, err := mr.selectCandidates(req)
	if err != nil {
		return nil, err
	}

	primary := candidates[0]
	var ledgerEntry *LedgerEntry
	if req.EnforceBudget && mr.budgetLedger != nil {
		estUnits := mr.estimateCostUnits(primary, req)
		le, bErr := mr.budgetLedger.Reserve(ReserveReq{
			WorkspaceID:    req.WorkspaceID,
			RunID:          req.RunID,
			ParentRunID:    req.ParentRunID,
			StepID:         req.StepID,
			Category:       "llm",
			ModelID:        primary.ID,
			Amount:         estUnits,
			ParentHardCap:  req.ParentBudgetCap,
			IsBYOKExternal: primary.IsBYOK,
		})
		if bErr != nil {
			return nil, bErr
		}
		ledgerEntry = le
	}

	maxCandidates := len(candidates)
	if req.DisableFailover {
		maxCandidates = 1
	}

	var lastErr error
	for idx := 0; idx < maxCandidates; idx++ {
		cand := candidates[idx]
		apiKey, keyErr := mr.resolveModelSecret(cand)
		if keyErr != nil {
			lastErr = keyErr
			// BILL-05: Invalid BYOK key must NOT consume platform long-task budget!
			if cand.IsBYOK {
				break
			}
			continue
		}

		hc := mr.safeClient
		if cand.Protocol == ProtoStepXBuiltin || cand.Protocol == ProtoOpenClawWS || mr.isLocalRunnerAllowed() {
			hc = mr.localClient
		}

		t0 := time.Now()
		content, reasoning, pTok, cTok, callErr := mr.callWithRetry(ctx, hc, cand, apiKey, req, onDelta)
		latMs := time.Since(t0).Milliseconds()

		if callErr == nil && strings.TrimSpace(content) != "" {
			mr.recordSuccess(cand.ID)
			actualUnits := mr.computeActualUnits(cand, pTok, cTok)
			var ledgerID string
			if ledgerEntry != nil && mr.budgetLedger != nil {
				settled, _ := mr.budgetLedger.Settle(ledgerEntry.LedgerID, actualUnits, pTok, cTok)
				if settled != nil {
					ledgerID = settled.LedgerID
					actualUnits = settled.SettledUnits
				}
			}
			note := downgradeNote
			if idx > 0 {
				failNote := fmt.Sprintf("主模型瞬时不可用，已自动切换至容灾模型 %s", cand.ModelName)
				if note != "" {
					note += "; " + failNote
				} else {
					note = failNote
				}
			}
			return &CompletionResponse{
				ModelID:          cand.ID,
				Provider:         cand.Provider,
				Protocol:         string(cand.Protocol),
				ModelName:        cand.ModelName,
				Content:          content,
				Reasoning:        reasoning,
				PromptTokens:     pTok,
				CompletionTokens: cTok,
				SettledCostUnits: actualUnits,
				LatencyMs:        latMs,
				FailoverCount:    idx,
				DowngradeNote:    note,
				LedgerID:         ledgerID,
			}, nil
		}

		lastErr = callErr
		if lastErr == nil {
			lastErr = errors.New("empty completion response")
		}
		mr.recordFailure(cand.ID)
	}

	if ledgerEntry != nil && mr.budgetLedger != nil {
		_, _ = mr.budgetLedger.Release(ledgerEntry.LedgerID)
	}
	return nil, lastErr
}

func (mr *ModelRouter) isLocalRunnerAllowed() bool {
	mr.mu.RLock()
	defer mr.mu.RUnlock()
	return mr.mode == ModeSelfHostedRunner || mr.mode == ModeStepXLocal
}

func (mr *ModelRouter) selectCandidates(req CompletionRequest) ([]ModelSpec, string, error) {
	mr.mu.RLock()
	defer mr.mu.RUnlock()

	now := time.Now()
	strat := req.Strategy
	if strat == "" {
		strat = mr.defaultStrat
	}

	// DEP-01 strict guarantee: when user selects ModeBYOK, NEVER silently fall back to platform-billed non-BYOK models!
	if mr.mode == ModeBYOK {
		var byokPool []ModelSpec
		for _, m := range mr.models {
			if m != nil && m.Enabled && m.IsBYOK {
				if req.PreferredModelID != "" && m.ID != req.PreferredModelID && m.ModelName != req.PreferredModelID {
					continue
				}
				byokPool = append(byokPool, *m)
			}
		}
		if len(byokPool) == 0 {
			return nil, "", ErrBYOKUnconfigured
		}
		var visionFiltered []ModelSpec
		for _, m := range byokPool {
			if req.HasVision() && !m.SupportsVision {
				continue
			}
			if now.Before(m.CircuitOpenTill) {
				continue
			}
			visionFiltered = append(visionFiltered, m)
		}
		if req.HasVision() && len(visionFiltered) == 0 {
			return nil, "", ErrVisionUnsupported
		}
		if len(visionFiltered) == 0 {
			// Even if circuit was open, give BYOK a chance rather than switching to platform model
			visionFiltered = byokPool
		}
		return visionFiltered, "", nil
	}

	var eligible []ModelSpec
	hasAnyVisionInPool := false
	for _, m := range mr.models {
		if m == nil || !m.Enabled {
			continue
		}
		if m.SupportsVision {
			hasAnyVisionInPool = true
		}
		if req.PrivacyTier == "strict_local" || strat == StrategyLocalOnly {
			if m.PrivacyTier != "local" {
				continue
			}
		}
		if req.HasVision() && !m.SupportsVision {
			continue // MOD-02: Vision tasks NEVER routed to text-only models!
		}
		if req.RequireTools && !m.SupportsTools {
			continue
		}
		if now.Before(m.CircuitOpenTill) {
			continue
		}
		eligible = append(eligible, *m)
	}

	if len(eligible) == 0 {
		if req.HasVision() && !hasAnyVisionInPool {
			return nil, "", ErrVisionUnsupported
		}
		if req.HasVision() {
			return nil, "", ErrVisionUnsupported
		}
		return nil, "", ErrNoEligibleModel
	}

	targetTier := "balanced"
	switch strat {
	case StrategyFast:
		targetTier = "fast"
	case StrategyDeep:
		targetTier = "deep"
	case StrategyAuto:
		switch strings.ToLower(req.Complexity) {
		case "low":
			targetTier = "fast"
		case "high":
			targetTier = "deep"
		default:
			targetTier = "balanced"
		}
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		a, b := eligible[i], eligible[j]
		if req.PreferredModelID != "" {
			aPref := a.ID == req.PreferredModelID || a.ModelName == req.PreferredModelID
			bPref := b.ID == req.PreferredModelID || b.ModelName == req.PreferredModelID
			if aPref != bPref {
				return aPref
			}
		}
		aTierMatch := a.Tier == targetTier
		bTierMatch := b.Tier == targetTier
		if aTierMatch != bTierMatch {
			return aTierMatch
		}
		if mr.mode == ModeStepXLocal && (a.PrivacyTier == "local") != (b.PrivacyTier == "local") {
			return a.PrivacyTier == "local"
		}
		return (a.InputCostPer1K + a.OutputCostPer1K) < (b.InputCostPer1K + b.OutputCostPer1K)
	})

	downgradeNote := ""
	if req.PreferredModelID != "" && eligible[0].ID != req.PreferredModelID && eligible[0].ModelName != req.PreferredModelID {
		downgradeNote = fmt.Sprintf("首选模型 %s 不满足当前模态/健康要求，已路由至兼容模型 %s", req.PreferredModelID, eligible[0].ModelName)
	}
	return eligible, downgradeNote, nil
}

func (mr *ModelRouter) resolveModelSecret(m ModelSpec) (string, error) {
	if m.InlineAPIKey != "" {
		return m.InlineAPIKey, nil
	}
	if m.CredentialConn != "" && mr.vaultMgr != nil {
		lease, err := mr.vaultMgr.IssueLease(m.CredentialConn, "infer", 2*time.Minute)
		if err != nil {
			return "", fmt.Errorf("credential lease failed for %s: %w", m.ID, err)
		}
		sec, err := mr.vaultMgr.ResolveLease(lease.Handle, "infer")
		if err != nil {
			return "", fmt.Errorf("credential resolve failed for %s: %w", m.ID, err)
		}
		return sec.Secret, nil
	}
	if m.Protocol == ProtoStepXBuiltin {
		return "stepbridge-phone-native", nil
	}
	if m.IsBYOK {
		return "", fmt.Errorf("missing API key for BYOK model %s", m.ID)
	}
	return "", nil
}

func (mr *ModelRouter) recordSuccess(modelID string) {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	if m, ok := mr.models[modelID]; ok && m != nil {
		if m.ConsecFailures > 0 || !m.CircuitOpenTill.IsZero() {
			m.ConsecFailures = 0
			m.CircuitOpenTill = time.Time{}
		}
	}
}

func (mr *ModelRouter) recordFailure(modelID string) {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	if m, ok := mr.models[modelID]; ok && m != nil {
		m.ConsecFailures++
		// Trip circuit breaker for 45 seconds after 3 consecutive transient failures (MOD-03)
		if m.ConsecFailures >= 3 {
			m.CircuitOpenTill = time.Now().Add(45 * time.Second)
		}
	}
}

func (mr *ModelRouter) estimateCostUnits(m ModelSpec, req CompletionRequest) float64 {
	inTok := (len([]rune(req.SystemPrompt))+len([]rune(req.UserPrompt)))/2 + len(req.Images)*512
	outTok := req.MaxTokens
	if outTok <= 0 {
		outTok = 1536
	}
	inRate := m.InputCostPer1K
	if inRate <= 0 {
		inRate = 0.02
	}
	outRate := m.OutputCostPer1K
	if outRate <= 0 {
		outRate = 0.04
	}
	est := (float64(inTok)/1000.0)*inRate + (float64(outTok)/1000.0)*outRate
	if est < 0.05 {
		est = 0.05
	}
	return roundUnits(est)
}

func (mr *ModelRouter) computeActualUnits(m ModelSpec, promptTok, compTok int) float64 {
	inRate := m.InputCostPer1K
	if inRate <= 0 {
		inRate = 0.02
	}
	outRate := m.OutputCostPer1K
	if outRate <= 0 {
		outRate = 0.04
	}
	cost := (float64(promptTok)/1000.0)*inRate + (float64(compTok)/1000.0)*outRate
	if cost < 0.01 {
		cost = 0.01
	}
	return roundUnits(cost)
}

func (mr *ModelRouter) callWithRetry(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, error) {
	maxAttempts := 3
	if req.DisableFailover {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 600 * time.Millisecond
			select {
			case <-ctx.Done():
				return "", "", 0, 0, ctx.Err()
			case <-time.After(backoff):
			}
		}
		c, r, pt, ct, retryable, err := mr.invokeSingleModelWithRetryFlag(ctx, hc, spec, apiKey, req, onDelta)
		if err == nil {
			return c, r, pt, ct, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	return "", "", 0, 0, lastErr
}

func (mr *ModelRouter) invokeSingleModel(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, error) {
	c, r, pt, ct, _, err := mr.invokeSingleModelWithRetryFlag(ctx, hc, spec, apiKey, req, onDelta)
	return c, r, pt, ct, err
}

func (mr *ModelRouter) invokeSingleModelWithRetryFlag(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, bool, error) {
	switch spec.Protocol {
	case ProtoOpenClawWS:
		prompt := req.UserPrompt
		if strings.TrimSpace(req.SystemPrompt) != "" {
			prompt = req.SystemPrompt + "\n\n" + req.UserPrompt
		}
		c, r, err := mr.ocClient.StreamChat(ctx, spec.BaseURL, apiKey, spec.ModelName, "agent:main:main", prompt, onDelta)
		if err != nil {
			return "", "", 0, 0, false, err
		}
		return c, r, estimateTokens(prompt), estimateTokens(c + r), false, nil

	case ProtoAnthropic:
		return invokeAnthropic(ctx, hc, spec, apiKey, req, onDelta)

	case ProtoGemini:
		return invokeGemini(ctx, hc, spec, apiKey, req, onDelta)

	case ProtoStepXBuiltin, ProtoOpenAI:
		fallthrough
	default:
		return invokeOpenAICompat(ctx, hc, spec, apiKey, req, onDelta)
	}
}

func normalizeOpenAIEndpoint(baseURL string) string {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		u = "http://127.0.0.1:18792/v1"
	}
	if strings.HasSuffix(u, "/chat/completions") {
		return u
	}
	if strings.HasSuffix(u, "/v1") || strings.HasSuffix(u, "/v3") || strings.HasSuffix(u, "/v4") {
		return u + "/chat/completions"
	}
	return u + "/v1/chat/completions"
}

func invokeOpenAICompat(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, bool, error) {
	if spec.Protocol == ProtoStepXBuiltin && req.AcquireSlot != nil {
		rel, err := req.AcquireSlot(ctx)
		if err != nil {
			return "", "", 0, 0, false, err
		}
		defer rel()
	}

	endpoint := normalizeOpenAIEndpoint(spec.BaseURL)
	userText := req.UserPrompt
	if spec.Protocol == ProtoStepXBuiltin && req.WrapBuiltinPrompt != nil {
		userText = req.WrapBuiltinPrompt(req.SystemPrompt, req.UserPrompt)
	}

	var userContent any = userText
	if len(req.Images) > 0 {
		parts := make([]map[string]any, 0, len(req.Images)+1)
		if strings.TrimSpace(userText) != "" {
			parts = append(parts, map[string]any{"type": "text", "text": userText})
		}
		for _, img := range req.Images {
			dataURI := img.Base64
			if !strings.HasPrefix(dataURI, "data:") {
				mime := img.MIMEType
				if mime == "" {
					mime = "image/jpeg"
				}
				dataURI = "data:" + mime + ";base64," + strings.TrimSpace(img.Base64)
			}
			parts = append(parts, map[string]any{
				"type":      "image_url",
				"image_url": map[string]any{"url": dataURI},
			})
		}
		userContent = parts
	}

	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	temp := req.Temperature
	if temp <= 0 {
		temp = 0.35
	}

	msgs := make([]map[string]any, 0, 2)
	if strings.TrimSpace(req.SystemPrompt) != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": req.SystemPrompt})
	}
	msgs = append(msgs, map[string]any{"role": "user", "content": userContent})

	wantStream := onDelta != nil || spec.Protocol == ProtoStepXBuiltin
	payload := map[string]any{
		"model":       spec.ModelName,
		"messages":    msgs,
		"max_tokens":  maxTok,
		"temperature": temp,
		"stream":      wantStream,
	}
	if req.ReasoningEffort != "" && strings.Contains(strings.ToLower(spec.ModelName), "grok") {
		payload["reasoning_effort"] = req.ReasoningEffort
	}

	rawBody, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", "", 0, 0, false, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if wantStream {
		httpReq.Header.Set("Accept", "text/event-stream")
	}
	if strings.TrimSpace(apiKey) != "" {
		httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}

	resp, err := hc.Do(httpReq)
	if err != nil {
		return "", "", 0, 0, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode >= 500 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", "", 0, 0, true, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 180))
	}
	if resp.StatusCode >= 300 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", "", 0, 0, false, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 200))
	}

	if !strings.Contains(resp.Header.Get("Content-Type"), "event-stream") {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		var parsed struct {
			Choices []struct {
				Message struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(raw, &parsed) != nil || len(parsed.Choices) == 0 {
			return "", "", 0, 0, false, errors.New("empty OpenAI completion choices")
		}
		c := strings.TrimSpace(parsed.Choices[0].Message.Content)
		rc := strings.TrimSpace(parsed.Choices[0].Message.ReasoningContent)
		if rc == "" {
			rc = strings.TrimSpace(parsed.Choices[0].Message.Reasoning)
		}
		if onDelta != nil && c != "" {
			onDelta(rc, c)
		}
		pt, ct := parsed.Usage.PromptTokens, parsed.Usage.CompletionTokens
		if pt == 0 {
			pt = estimateTokens(req.SystemPrompt + req.UserPrompt)
		}
		if ct == 0 {
			ct = estimateTokens(c + rc)
		}
		return c, rc, pt, ct, false, nil
	}

	var contentBuf, reasonBuf strings.Builder
	var pTok, cTok int
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if dataStr == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage,omitempty"`
		}
		if json.Unmarshal([]byte(dataStr), &chunk) != nil {
			continue
		}
		if chunk.Usage != nil {
			if chunk.Usage.PromptTokens > 0 {
				pTok = chunk.Usage.PromptTokens
			}
			if chunk.Usage.CompletionTokens > 0 {
				cTok = chunk.Usage.CompletionTokens
			}
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		d := chunk.Choices[0].Delta
		rc := d.ReasoningContent
		if rc == "" {
			rc = d.Reasoning
		}
		if rc != "" {
			reasonBuf.WriteString(rc)
			if onDelta != nil {
				onDelta(rc, "")
			}
		}
		if d.Content != "" {
			contentBuf.WriteString(d.Content)
			if onDelta != nil {
				onDelta("", d.Content)
			}
		}
	}
	cOut := strings.TrimSpace(contentBuf.String())
	rOut := strings.TrimSpace(reasonBuf.String())
	if pTok == 0 {
		pTok = estimateTokens(req.SystemPrompt + req.UserPrompt)
	}
	if cTok == 0 {
		cTok = estimateTokens(cOut + rOut)
	}
	return cOut, rOut, pTok, cTok, false, nil
}

func normalizeAnthropicEndpoint(baseURL string) string {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		return "https://api.anthropic.com/v1/messages"
	}
	if strings.HasSuffix(u, "/messages") {
		return u
	}
	if strings.HasSuffix(u, "/v1") {
		return u + "/messages"
	}
	return u + "/v1/messages"
}

func invokeAnthropic(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, bool, error) {
	endpoint := normalizeAnthropicEndpoint(spec.BaseURL)

	blocks := make([]map[string]any, 0, len(req.Images)+1)
	for _, img := range req.Images {
		rawB64, mime := stripDataURI(img.Base64, img.MIMEType)
		blocks = append(blocks, map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": mime,
				"data":       rawB64,
			},
		})
	}
	blocks = append(blocks, map[string]any{
		"type": "text",
		"text": req.UserPrompt,
	})

	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	wantStream := onDelta != nil
	payload := map[string]any{
		"model":      spec.ModelName,
		"max_tokens": maxTok,
		"messages": []map[string]any{
			{"role": "user", "content": blocks},
		},
		"stream": wantStream,
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		payload["system"] = req.SystemPrompt
	}

	rawBody, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", "", 0, 0, false, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if strings.TrimSpace(apiKey) != "" {
		httpReq.Header.Set("x-api-key", strings.TrimSpace(apiKey))
	}

	resp, err := hc.Do(httpReq)
	if err != nil {
		return "", "", 0, 0, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode >= 500 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", "", 0, 0, true, fmt.Errorf("Anthropic HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 180))
	}
	if resp.StatusCode >= 300 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", "", 0, 0, false, fmt.Errorf("Anthropic HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 200))
	}

	if !strings.Contains(resp.Header.Get("Content-Type"), "event-stream") {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		var parsed struct {
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
			} `json:"content"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(raw, &parsed) != nil || len(parsed.Content) == 0 {
			return "", "", 0, 0, false, errors.New("empty Anthropic messages response")
		}
		var cBuf, rBuf strings.Builder
		for _, blk := range parsed.Content {
			switch blk.Type {
			case "thinking":
				rBuf.WriteString(blk.Thinking)
			case "text":
				cBuf.WriteString(blk.Text)
			}
		}
		cOut, rOut := strings.TrimSpace(cBuf.String()), strings.TrimSpace(rBuf.String())
		if onDelta != nil && cOut != "" {
			onDelta(rOut, cOut)
		}
		return cOut, rOut, maxInt(parsed.Usage.InputTokens, estimateTokens(req.UserPrompt)), maxInt(parsed.Usage.OutputTokens, estimateTokens(cOut)), false, nil
	}

	var cBuf, rBuf strings.Builder
	var inTok, outTok int
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev struct {
			Type    string `json:"type"`
			Message struct {
				Usage struct {
					InputTokens int `json:"input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			Delta struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
			} `json:"delta"`
			Usage struct {
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(dataStr), &ev) != nil {
			continue
		}
		if ev.Message.Usage.InputTokens > 0 {
			inTok = ev.Message.Usage.InputTokens
		}
		if ev.Usage.OutputTokens > 0 {
			outTok = ev.Usage.OutputTokens
		}
		if ev.Type == "content_block_delta" {
			if ev.Delta.Thinking != "" {
				rBuf.WriteString(ev.Delta.Thinking)
				if onDelta != nil {
					onDelta(ev.Delta.Thinking, "")
				}
			}
			if ev.Delta.Text != "" {
				cBuf.WriteString(ev.Delta.Text)
				if onDelta != nil {
					onDelta("", ev.Delta.Text)
				}
			}
		}
	}
	cOut, rOut := strings.TrimSpace(cBuf.String()), strings.TrimSpace(rBuf.String())
	return cOut, rOut, maxInt(inTok, estimateTokens(req.UserPrompt)), maxInt(outTok, estimateTokens(cOut)), false, nil
}

func normalizeGeminiEndpoint(baseURL, modelName string, stream bool) string {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		u = "https://generativelanguage.googleapis.com/v1beta"
	}
	action := ":generateContent"
	if stream {
		action = ":streamGenerateContent?alt=sse"
	}
	if strings.Contains(u, ":generateContent") || strings.Contains(u, ":streamGenerateContent") {
		return u
	}
	m := strings.TrimPrefix(strings.TrimSpace(modelName), "models/")
	if strings.HasSuffix(u, "/v1beta") || strings.HasSuffix(u, "/v1") {
		return u + "/models/" + m + action
	}
	return u + "/v1beta/models/" + m + action
}

func invokeGemini(
	ctx context.Context,
	hc *http.Client,
	spec ModelSpec,
	apiKey string,
	req CompletionRequest,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, int, int, bool, error) {
	wantStream := onDelta != nil
	endpoint := normalizeGeminiEndpoint(spec.BaseURL, spec.ModelName, wantStream)

	parts := make([]map[string]any, 0, len(req.Images)+1)
	for _, img := range req.Images {
		rawB64, mime := stripDataURI(img.Base64, img.MIMEType)
		parts = append(parts, map[string]any{
			"inlineData": map[string]any{
				"mimeType": mime,
				"data":     rawB64,
			},
		})
	}
	parts = append(parts, map[string]any{"text": req.UserPrompt})

	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	payload := map[string]any{
		"contents": []map[string]any{
			{"role": "user", "parts": parts},
		},
		"generationConfig": map[string]any{
			"maxOutputTokens": maxTok,
			"temperature":     0.35,
		},
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]any{{"text": req.SystemPrompt}},
		}
	}

	rawBody, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", "", 0, 0, false, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// SEC-02: Send Gemini API key via x-goog-api-key header rather than query string so URLs in logs never leak keys!
	if strings.TrimSpace(apiKey) != "" {
		httpReq.Header.Set("x-goog-api-key", strings.TrimSpace(apiKey))
	}

	resp, err := hc.Do(httpReq)
	if err != nil {
		return "", "", 0, 0, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode >= 500 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", "", 0, 0, true, fmt.Errorf("Gemini HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 180))
	}
	if resp.StatusCode >= 300 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", "", 0, 0, false, fmt.Errorf("Gemini HTTP %d: %s", resp.StatusCode, truncateRouter(string(errBytes), 200))
	}

	type geminiPayload struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}

	if !strings.Contains(resp.Header.Get("Content-Type"), "event-stream") {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		var gp geminiPayload
		if json.Unmarshal(raw, &gp) != nil || len(gp.Candidates) == 0 {
			return "", "", 0, 0, false, errors.New("empty Gemini candidates")
		}
		var cBuf strings.Builder
		for _, p := range gp.Candidates[0].Content.Parts {
			cBuf.WriteString(p.Text)
		}
		cOut := strings.TrimSpace(cBuf.String())
		if onDelta != nil && cOut != "" {
			onDelta("", cOut)
		}
		return cOut, "", maxInt(gp.UsageMetadata.PromptTokenCount, estimateTokens(req.UserPrompt)), maxInt(gp.UsageMetadata.CandidatesTokenCount, estimateTokens(cOut)), false, nil
	}

	var cBuf strings.Builder
	var pTok, cTok int
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var gp geminiPayload
		if json.Unmarshal([]byte(dataStr), &gp) != nil {
			continue
		}
		if gp.UsageMetadata.PromptTokenCount > 0 {
			pTok = gp.UsageMetadata.PromptTokenCount
		}
		if gp.UsageMetadata.CandidatesTokenCount > 0 {
			cTok = gp.UsageMetadata.CandidatesTokenCount
		}
		if len(gp.Candidates) > 0 {
			for _, p := range gp.Candidates[0].Content.Parts {
				if p.Text != "" {
					cBuf.WriteString(p.Text)
					if onDelta != nil {
						onDelta("", p.Text)
					}
				}
			}
		}
	}
	cOut := strings.TrimSpace(cBuf.String())
	return cOut, "", maxInt(pTok, estimateTokens(req.UserPrompt)), maxInt(cTok, estimateTokens(cOut)), false, nil
}

func stripDataURI(b64, defaultMIME string) (string, string) {
	mime := strings.TrimSpace(defaultMIME)
	if mime == "" {
		mime = "image/jpeg"
	}
	s := strings.TrimSpace(b64)
	if strings.HasPrefix(s, "data:") {
		if comma := strings.Index(s, ","); comma > 0 {
			header := s[5:comma]
			if semi := strings.Index(header, ";"); semi > 0 {
				mime = header[:semi]
			}
			return s[comma+1:], mime
		}
	}
	return s, mime
}

func estimateTokens(s string) int {
	n := len([]rune(s)) / 2
	if n < 1 && s != "" {
		return 1
	}
	return n
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func truncateRouter(s string, maxRunes int) string {
	rs := []rune(strings.TrimSpace(s))
	if len(rs) <= maxRunes {
		return string(rs)
	}
	return string(rs[:maxRunes]) + "…"
}
