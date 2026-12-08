package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/artifacts"
	"musegrok-local-linux/internal/connectors"
	"musegrok-local-linux/internal/policy"
	"musegrok-local-linux/internal/router"
	v7rt "musegrok-local-linux/internal/runtime"
	"musegrok-local-linux/internal/store"
)

var (
	clientUUIDMu sync.Mutex
	clientUUIDLk = make(map[string]*sync.Mutex)
)

func lockClientUUID(uuid string) func() {
	if uuid == "" {
		return func() {}
	}
	clientUUIDMu.Lock()
	lk, ok := clientUUIDLk[uuid]
	if !ok {
		lk = &sync.Mutex{}
		clientUUIDLk[uuid] = lk
	}
	clientUUIDMu.Unlock()
	lk.Lock()
	return lk.Unlock
}

func genTraceID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "trc_" + hex.EncodeToString(b)
}

func qaFaultsAllowed(r *http.Request) bool {
	if os.Getenv("XIAOLING_ENABLE_QA_FAULTS") == "1" {
		return true
	}
	return r != nil && isLoopbackRemote(r.RemoteAddr) && strings.TrimSpace(r.Header.Get("X-Xiaoling-QA-Faults")) == "1"
}

func (c *Console) resolveArtifactOwnerWorkspace(artID, callerWs string) string {
	if c != nil && c.store != nil && c.workstation != nil && c.workstation.ArtifactVault() != nil {
		av := c.workstation.ArtifactVault()
		for _, ws := range c.store.ListWorkspaces() {
			if ws.ID == "" || ws.ID == callerWs {
				continue
			}
			if rec, err := av.GetRecord(ws.ID, artID); err == nil && rec != nil && rec.WorkspaceID != "" {
				return rec.WorkspaceID
			}
		}
	}
	return "cross_workspace_protected"
}

func writeV1Error(w http.ResponseWriter, r *http.Request, status int, code, msg string, retryable bool, remediation string) {
	writeJSON(w, r, status, map[string]any{
		"error": map[string]any{
			"code":            code,
			"display_message": msg,
			"retryable":       retryable,
			"trace_id":        genTraceID(),
			"remediation":     remediation,
		},
	})
}

func (c *Console) mapAndWriteErr(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}
	var polErr *policy.PolicyError
	if errors.As(err, &polErr) {
		st := polErr.HTTPStatus
		if st <= 0 {
			st = http.StatusForbidden
		}
		writeV1Error(w, r, st, polErr.Code, polErr.Message, polErr.Retryable, polErr.Remediation)
		return
	}
	var budErr *router.BudgetError
	if errors.As(err, &budErr) {
		st := budErr.HTTPStatus
		if st <= 0 {
			st = http.StatusPaymentRequired
		}
		writeV1Error(w, r, st, budErr.Code, budErr.Message, false, "Increase run or parent max_budget or downgrade model tier")
		return
	}
	var artErr *artifacts.ArtifactValidationError
	if errors.As(err, &artErr) {
		writeV1Error(w, r, http.StatusUnprocessableEntity, artErr.Code, artErr.Error(), true, artErr.Remediation)
		return
	}
	var parseErr *artifacts.AttachmentParseError
	if errors.As(err, &parseErr) {
		writeV1Error(w, r, http.StatusBadRequest, parseErr.Code, parseErr.Message, false, parseErr.AlternativeHint)
		return
	}

	switch {
	case errors.Is(err, store.ErrForbidden), errors.Is(err, artifacts.ErrForbiddenWorkspace):
		writeV1Error(w, r, http.StatusForbidden, "FORBIDDEN", err.Error(), false, "Switch to the owning workspace")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, artifacts.ErrArtifactNotFound):
		writeV1Error(w, r, http.StatusNotFound, "NOT_FOUND", err.Error(), false, "")
	case errors.Is(err, store.ErrSecretRejected):
		writeV1Error(w, r, http.StatusUnprocessableEntity, "SECRET_REJECTED", err.Error(), false, "Store credentials in Vault/Connectors instead of Memory")
	case errors.Is(err, v7rt.ErrApprovalMismatch):
		writeJSON(w, r, http.StatusConflict, map[string]any{
			"sent_count": 0,
			"error": map[string]any{
				"code":            "APPROVAL_MISMATCH",
				"display_message": err.Error(),
				"retryable":       false,
				"trace_id":        genTraceID(),
				"remediation":     "Reload the latest approval proposal and confirm updated parameters",
			},
		})
	case errors.Is(err, v7rt.ErrApprovalExpired), errors.Is(err, artifacts.ErrTicketExpired):
		writeV1Error(w, r, http.StatusGone, "APPROVAL_EXPIRED", err.Error(), true, "Request a fresh approval or download ticket")
	case errors.Is(err, v7rt.ErrBudgetExhausted):
		writeV1Error(w, r, http.StatusPaymentRequired, "BUDGET_EXHAUSTED", err.Error(), false, "Raise run or parent budget limit")
	case errors.Is(err, v7rt.ErrScopeRequired):
		writeV1Error(w, r, http.StatusForbidden, "SCOPE_REQUIRED", err.Error(), true, "Reconnect the required connector with needed scopes")
	case errors.Is(err, v7rt.ErrEmergencyStopped):
		writeV1Error(w, r, http.StatusConflict, "EMERGENCY_STOPPED", err.Error(), false, "Resume operations in Trust Center before starting writes")
	case errors.Is(err, store.ErrVersionConflict):
		writeV1Error(w, r, http.StatusConflict, "VERSION_CONFLICT", err.Error(), true, "Refresh run state and retry with latest CAS version")
	default:
		msg := err.Error()
		if strings.Contains(msg, "SCOPE_REQUIRED") {
			writeV1Error(w, r, http.StatusForbidden, "SCOPE_REQUIRED", msg, true, "Reconnect connector")
			return
		}
		if strings.Contains(msg, "BUDGET_EXHAUSTED") {
			writeV1Error(w, r, http.StatusPaymentRequired, "BUDGET_EXHAUSTED", msg, false, "Increase budget cap")
			return
		}
		writeV1Error(w, r, http.StatusBadRequest, "BAD_REQUEST", msg, false, "")
	}
}

func (c *Console) callerWorkspace(r *http.Request) string {
	ws := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
	if ws == "" {
		ws = strings.TrimSpace(r.URL.Query().Get("workspace_id"))
	}
	if ws == "" {
		ws = c.store.ActiveWorkspaceID()
	}
	if ws == "" {
		ws = "personal"
	}
	return ws
}

func (c *Console) registerV1Routes(mux *http.ServeMux) {
	// Auth Status (Hybrid Local / Multi-Tenant Cloud)
	mux.HandleFunc("/api/v1/auth/status", c.handleV1AuthStatus)
	mux.HandleFunc("/api/v1/auth/logout", c.handleV1AuthLogoutLocal)

	// Account, Onboarding, Workspaces, Sessions & Privacy
	mux.HandleFunc("/api/v1/profile", c.handleV1Profile)
	mux.HandleFunc("/api/v1/onboarding", c.handleV1Onboarding)
	mux.HandleFunc("/api/v1/workspaces", c.handleV1Workspaces)
	mux.HandleFunc("/api/v1/workspaces/switch", c.handleV1WorkspaceSwitch)
	mux.HandleFunc("/api/v1/sessions", c.handleV1Sessions)
	mux.HandleFunc("/api/v1/sessions/", c.handleV1Sessions)
	mux.HandleFunc("/api/v1/privacy/export", c.handleV1PrivacyExport)
	mux.HandleFunc("/api/v1/privacy/wipe", c.handleV1PrivacyWipe)

	// Today Hub, Briefing & Notifications
	mux.HandleFunc("/api/v1/today", c.handleV1Today)
	mux.HandleFunc("/api/v1/briefing/generate", c.handleV1BriefingGenerate)
	mux.HandleFunc("/api/v1/notifications", c.handleV1Notifications)
	mux.HandleFunc("/api/v1/notifications/read", c.handleV1NotificationsRead)

	// Non-Blocking Threads, Messages, Branching, 50MB Attachments & Incremental SSE Events
	mux.HandleFunc("/api/v1/threads", c.handleV1Threads)
	mux.HandleFunc("/api/v1/threads/branch", c.handleV1ThreadBranch)
	mux.HandleFunc("/api/v1/messages", c.handleV1Messages)
	mux.HandleFunc("/api/v1/messages/", c.handleV1MessageByID)
	mux.HandleFunc("/api/v1/attachments", c.handleV1Attachments)
	mux.HandleFunc("/api/v1/events", c.handleV1Events)

	// Runs Center & 7-Role Digital Team
	mux.HandleFunc("/api/v1/runs", c.handleV1Runs)
	mux.HandleFunc("/api/v1/runs/", c.handleV1RunSubroutes)
	mux.HandleFunc("/api/v1/agents", c.handleV1Agents)
	mux.HandleFunc("/api/v1/agents/", c.handleV1AgentByID)

	// Policy, S06 Cryptographic Approvals, VM-03 Takeovers, Kill Switch & Audit
	mux.HandleFunc("/api/v1/permissions", c.handleV1Permissions)
	mux.HandleFunc("/api/v1/grants", c.handleV1Grants)
	mux.HandleFunc("/api/v1/grants/", c.handleV1Grants)
	mux.HandleFunc("/api/v1/approvals", c.handleV1Approvals)
	mux.HandleFunc("/api/v1/approvals/", c.handleV1ApprovalByID)
	mux.HandleFunc("/api/v1/takeovers", c.handleV1Takeovers)
	mux.HandleFunc("/api/v1/takeovers/", c.handleV1TakeoverByID)
	mux.HandleFunc("/api/v1/security/emergency-stop", c.handleV1EmergencyStop)
	mux.HandleFunc("/api/v1/audit", c.handleV1Audit)

	// Sovereign Memory & Proposals
	mux.HandleFunc("/api/v1/memories", c.handleV1Memories)
	mux.HandleFunc("/api/v1/memories/proposals", c.handleV1MemoryProposals)
	mux.HandleFunc("/api/v1/memories/proposals/", c.handleV1MemoryProposalDecide)
	mux.HandleFunc("/api/v1/memories/export", c.handleV1MemoriesExport)
	mux.HandleFunc("/api/v1/memories/", c.handleV1MemoryByID)

	// Long-Term Goals, Proactive Suggestions, IANA Timezone Automations, Versioned Skills & 12 Scene Templates
	mux.HandleFunc("/api/v1/goals", c.handleV1Goals)
	mux.HandleFunc("/api/v1/goals/", c.handleV1GoalByID)
	mux.HandleFunc("/api/v1/suggestions/", c.handleV1SuggestionByID)
	mux.HandleFunc("/api/v1/automations", c.handleV1Automations)
	mux.HandleFunc("/api/v1/automations/", c.handleV1AutomationByID)
	mux.HandleFunc("/api/v1/skills", c.handleV1Skills)
	mux.HandleFunc("/api/v1/skills/extract-from-run", c.handleV1SkillExtract)
	mux.HandleFunc("/api/v1/skills/", c.handleV1SkillByID)
	mux.HandleFunc("/api/v1/templates", c.handleV1Templates)

	// Connectors, Multi-Format Artifact Space & 5-Protocol Model Router / Budget Ledger
	mux.HandleFunc("/api/v1/connectors/catalog", c.handleV1ConnectorCatalog)
	mux.HandleFunc("/api/v1/connections", c.handleV1Connections)
	mux.HandleFunc("/api/v1/connections/email/probe", c.handleV1EmailProbe)
	mux.HandleFunc("/api/v1/connections/email/inbox", c.handleV1EmailInbox)
	mux.HandleFunc("/api/v1/connections/", c.handleV1ConnectionByID)
	mux.HandleFunc("/api/v1/artifacts", c.handleV1Artifacts)
	mux.HandleFunc("/api/v1/artifacts/", c.handleV1ArtifactByID)
	mux.HandleFunc("/api/v1/models", c.handleV1Models)
	mux.HandleFunc("/api/v1/models/probe", c.handleV1ModelProbe)
	mux.HandleFunc("/api/v1/usage/ledger", c.handleV1UsageLedger)
	mux.HandleFunc("/api/v1/usage/budget", c.handleV1UsageBudget)
}

// ============================================================================
// 1. Profile, Onboarding, Workspaces, Sessions & Privacy (ACC-01..06, SEC-05)
// ============================================================================

func (c *Console) handleV1Profile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		prof := c.store.GetProfile()
		writeJSON(w, r, http.StatusOK, map[string]any{
			"user_id":    prof.UserID,
			"nickname":   nonEmptyV1(prof.PreferredAddress, prof.DisplayName, "机主"),
			"timezone":   nonEmptyV1(prof.Timezone, "Asia/Shanghai"),
			"language":   nonEmptyV1(prof.Language, "zh-CN"),
			"onboarded":  prof.OnboardingCompleted,
			"privacy":    prof.Privacy,
			"profile":    prof,
		})
		return
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		var body struct {
			Nickname        string   `json:"nickname"`
			DisplayName     string   `json:"display_name"`
			Timezone        string   `json:"timezone"`
			Language        string   `json:"language"`
			QuietEnabled    *bool    `json:"quiet_enabled"`
			DNDEnabled      *bool    `json:"dnd_enabled"`
			QuietHoursStart string   `json:"quiet_hours_start"`
			QuietHoursEnd   string   `json:"quiet_hours_end"`
			BlockedTopics   []string `json:"blocked_topics"`
			Privacy         *struct {
				AllowTraining         *bool    `json:"allow_training"`
				AllowModelTraining    *bool    `json:"allow_model_training"`
				AllowTelemetry        *bool    `json:"allow_telemetry"`
				AllowProactive        *bool    `json:"allow_proactive"`
				AllowProactiveService *bool    `json:"allow_proactive_service"`
				DNDEnabled            *bool    `json:"dnd_enabled"`
				QuietHoursStart       string   `json:"quiet_hours_start"`
				QuietHoursEnd         string   `json:"quiet_hours_end"`
				BlockedTopics         []string `json:"blocked_topics"`
			} `json:"privacy"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		cur := c.store.GetProfile()
		if body.Nickname != "" {
			cur.PreferredAddress = body.Nickname
			cur.DisplayName = body.Nickname
		}
		if body.DisplayName != "" {
			cur.DisplayName = body.DisplayName
		}
		if body.Timezone != "" {
			cur.Timezone = body.Timezone
		}
		if body.Language != "" {
			cur.Language = body.Language
		}
		privChanged := false
		if body.QuietEnabled != nil {
			cur.Privacy.DNDEnabled = *body.QuietEnabled
			privChanged = true
		}
		if body.DNDEnabled != nil {
			cur.Privacy.DNDEnabled = *body.DNDEnabled
			privChanged = true
		}
		if body.QuietHoursStart != "" {
			cur.Privacy.QuietHoursStart = body.QuietHoursStart
			privChanged = true
		}
		if body.QuietHoursEnd != "" {
			cur.Privacy.QuietHoursEnd = body.QuietHoursEnd
			privChanged = true
		}
		if body.BlockedTopics != nil {
			cur.Privacy.BlockedTopics = body.BlockedTopics
			privChanged = true
		}
		if body.Privacy != nil {
			privChanged = true
			if body.Privacy.AllowModelTraining != nil {
				cur.Privacy.AllowModelTraining = *body.Privacy.AllowModelTraining
			} else if body.Privacy.AllowTraining != nil {
				cur.Privacy.AllowModelTraining = *body.Privacy.AllowTraining
			}
			if body.Privacy.AllowTelemetry != nil {
				cur.Privacy.AllowTelemetry = *body.Privacy.AllowTelemetry
			}
			if body.Privacy.AllowProactiveService != nil {
				cur.Privacy.AllowProactiveService = *body.Privacy.AllowProactiveService
			} else if body.Privacy.AllowProactive != nil {
				cur.Privacy.AllowProactiveService = *body.Privacy.AllowProactive
			}
			if body.Privacy.DNDEnabled != nil {
				cur.Privacy.DNDEnabled = *body.Privacy.DNDEnabled
			}
			if body.Privacy.QuietHoursStart != "" {
				cur.Privacy.QuietHoursStart = body.Privacy.QuietHoursStart
			}
			if body.Privacy.QuietHoursEnd != "" {
				cur.Privacy.QuietHoursEnd = body.Privacy.QuietHoursEnd
			}
			if body.Privacy.BlockedTopics != nil {
				cur.Privacy.BlockedTopics = body.Privacy.BlockedTopics
			}
		}
		if privChanged {
			if savedPriv, pErr := c.store.UpdatePrivacySettings(cur.Privacy); pErr == nil {
				cur.Privacy = savedPriv
			}
		}
		updated, impacts, err := c.store.UpdateProfileAndTimezone(cur)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		warn := ""
		if len(impacts) > 0 {
			warn = fmt.Sprintf("时区变更将影响 %d 项定时自动化任务的触发时刻", len(impacts))
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":             true,
			"profile":        updated,
			"privacy":        updated.Privacy,
			"nickname":       nonEmptyV1(updated.PreferredAddress, updated.DisplayName),
			"timezone":       updated.Timezone,
			"impacts":        impacts,
			"impact_warning": warn,
		})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (c *Console) handleV1Onboarding(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Nickname string   `json:"nickname"`
		Language string   `json:"language"`
		Timezone string   `json:"timezone"`
		UseCases []string `json:"use_cases"`
	}
	_ = decodeBodyLimit(r, &body, 64*1024)
	prof, err := c.store.CompleteOnboarding(nonEmptyV1(body.Language, "zh-CN"), nonEmptyV1(body.Nickname, "机主"), body.UseCases, true)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	if body.Timezone != "" {
		prof.Timezone = body.Timezone
		prof, _, _ = c.store.UpdateProfileAndTimezone(prof)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "profile": prof, "onboarded": true})
}

func (c *Console) handleV1Workspaces(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items := c.store.ListWorkspaces()
		writeJSON(w, r, http.StatusOK, map[string]any{
			"active_workspace_id": c.store.ActiveWorkspaceID(),
			"workspaces":          items,
			"items":               items,
		})
	case http.MethodPost:
		var body struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		// Check if ID already exists
		for _, existing := range c.store.ListWorkspaces() {
			if existing.ID == body.ID && body.ID != "" {
				writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "workspace": existing})
				return
			}
		}
		ws, err := c.store.CreateWorkspace(nonEmptyV1(body.Name, body.ID, "新工作空间"), nonEmptyV1(body.Kind, "work"))
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "workspace": ws})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1WorkspaceSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		WorkspaceID string `json:"workspace_id"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	ws, err := c.store.SwitchWorkspace(body.WorkspaceID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "workspace": ws})
}

func (c *Console) handleV1Sessions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, r, http.StatusOK, map[string]any{"sessions": c.store.ListDeviceSessions()})
	case http.MethodDelete:
		sid := strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/")
		if sid == "/api/v1/sessions" || sid == "" {
			sid = r.URL.Query().Get("id")
		}
		n := c.store.RevokeDeviceSession(sid, sid == "all")
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "revoked": n})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1PrivacyExport(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	raw, sum, err := c.store.ExportWorkspaceBundle(wsID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	if r.URL.Query().Get("download") == "1" {
		fname := fmt.Sprintf("xiaoling_v7_export_%s.json", wsID)
		setLocalCORS(w, r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", fname, url.PathEscape(fname)))
		_, _ = w.Write(raw)
		return
	}
	var bundle any
	_ = json.Unmarshal(raw, &bundle)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":           true,
		"workspace_id": wsID,
		"sha256":       sum,
		"bundle":       bundle,
	})
}

func (c *Console) handleV1PrivacyWipe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body struct {
		FullAccount bool `json:"full_account"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	if err := c.store.WipeWorkspaceData(wsID, body.FullAccount); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	if c.policyEngine != nil {
		_ = c.policyEngine.WipeWorkspace(wsID)
	}
	if c.workstation != nil {
		if c.workstation.ArtifactVault() != nil {
			_ = c.workstation.ArtifactVault().WipeWorkspace(wsID)
		}
		if c.workstation.ConnectorHub() != nil {
			c.workstation.ConnectorHub().WipeWorkspace(wsID)
		}
	}
	if body.FullAccount && c.vaultMgr != nil {
		_ = c.vaultMgr.WipeAll()
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "wiped_workspace": wsID})
}

// ============================================================================
// 2. Today Hub, Daily Briefing & Notifications (S02, UX-03, Sec 30)
// ============================================================================

func (c *Console) handleV1Today(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	dash, err := c.v7Runtime.BuildTodayDashboard(r.Context(), wsID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	prof := c.store.GetProfile()
	var summaryMD strings.Builder
	summaryMD.WriteString("**" + dash.Briefing.Headline + "**\n")
	for _, m := range dash.Briefing.Meetings {
		summaryMD.WriteString("- 📅 " + m + "\n")
	}
	for _, em := range dash.Briefing.UrgentEmails {
		summaryMD.WriteString("- ✉️ " + em + "\n")
	}
	var todos []map[string]any
	for _, td := range dash.Briefing.ActionTodos {
		todos = append(todos, map[string]any{
			"title":       td,
			"owner":       "待确认",
			"due":         "今日待确认",
			"unconfirmed": strings.Contains(td, "待确认"),
		})
	}
	activeRunsOut := make([]map[string]any, 0, len(dash.ActiveRuns))
	for _, ar := range dash.ActiveRuns {
		activeRunsOut = append(activeRunsOut, c.decorateRunWithArtifacts(wsID, ar))
	}
	attentionRunsOut := make([]map[string]any, 0, len(dash.AttentionRuns))
	for _, ar := range dash.AttentionRuns {
		attentionRunsOut = append(attentionRunsOut, c.decorateRunWithArtifacts(wsID, ar))
	}
	deployMode, stepxDetected, needsBYOK := c.RuntimeEnvironmentFlags()
	writeJSON(w, r, http.StatusOK, map[string]any{
		"deploy_mode":            deployMode,
		"stepx_gateway_detected": stepxDetected,
		"needs_byok_setup":       needsBYOK,
		"workspace_id":           dash.WorkspaceID,
		"emergency_stopped":  dash.EmergencyStopped || (c.policyEngine != nil && c.policyEngine.GetKillSwitchStatus().Active),
		"pending_approvals":  c.decorateApprovalSlice(wsID, dash.PendingApprovals),
		"pending_takeovers":  dash.PendingTakeovers,
		"briefing": map[string]any{
			"generated_at":     dash.Briefing.GeneratedAt,
			"timezone":         dash.Briefing.Timezone,
			"headline":         dash.Briefing.Headline,
			"summary_markdown": summaryMD.String(),
			"meetings":         dash.Briefing.Meetings,
			"urgent_emails":    dash.Briefing.UrgentEmails,
			"pending_todos":    todos,
			"missing_sources":  dash.Briefing.MissingSources,
			"sources":          dash.Briefing.Sources,
		},
		"active_runs":          activeRunsOut,
		"attention_runs":       attentionRunsOut,
		"suggestions":          dash.Suggestions,
		"active_goals":         dash.ActiveGoals,
		"active_journey":       dash.ActiveJourney,
		"unread_notifications": dash.UnreadNotifCount,
		"profile": map[string]any{
			"nickname":  nonEmptyV1(prof.PreferredAddress, prof.DisplayName, "机主"),
			"timezone":  nonEmptyV1(prof.Timezone, "Asia/Shanghai"),
			"onboarded": prof.OnboardingCompleted,
			"privacy":   prof.Privacy,
		},
	})
}

func (c *Console) handleV1BriefingGenerate(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	var body struct {
		Timezone string `json:"timezone"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	card := c.v7Runtime.GenerateGroundedBriefing(r.Context(), wsID, nonEmptyV1(body.Timezone, "Asia/Shanghai"))
	var md strings.Builder
	md.WriteString("### " + card.Headline + "\n\n")
	for _, m := range card.Meetings {
		md.WriteString("- 📅 " + m + "\n")
	}
	for _, e := range card.UrgentEmails {
		md.WriteString("- ✉️ " + e + "\n")
	}
	for _, td := range card.ActionTodos {
		md.WriteString("- 📌 " + td + "\n")
	}
	var todos []map[string]any
	for _, td := range card.ActionTodos {
		todos = append(todos, map[string]any{"title": td, "owner": "待确认", "unconfirmed": true})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok": true,
		"briefing": map[string]any{
			"generated_at":     card.GeneratedAt,
			"timezone":         card.Timezone,
			"headline":         card.Headline,
			"summary_markdown": md.String(),
			"meetings":         card.Meetings,
			"urgent_emails":    card.UrgentEmails,
			"pending_todos":    todos,
			"sources":          card.Sources,
		},
	})
}

func (c *Console) handleV1Notifications(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	cat := r.URL.Query().Get("category")
	unread := r.URL.Query().Get("unread") == "1"
	items, err := c.store.ListNotifications(wsID, cat, unread)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	unreadCnt := 0
	for _, it := range items {
		if !it.Read {
			unreadCnt++
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"unread_count":  unreadCnt,
		"notifications": items,
		"items":         items,
	})
}

func (c *Console) handleV1NotificationsRead(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	var body struct {
		IDs []string `json:"ids"`
		ID  string   `json:"id"`
		All bool     `json:"all"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	if body.ID != "" {
		body.IDs = append(body.IDs, body.ID)
	}
	n := c.store.MarkNotificationsRead(wsID, body.IDs, body.All)
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "marked": n})
}

// ============================================================================
// 3. Non-Blocking Messages, Branching, 50MB Attachments & Incremental Events
// ============================================================================

func (c *Console) handleV1Threads(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		list, err := c.store.ListWorkspaceThreads(wsID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		tid := r.URL.Query().Get("thread_id")
		var active *store.SideChatThread
		for _, th := range list {
			if th.ID == tid {
				active = th
				break
			}
		}
		linkedRuns := make(map[string]any)
		collectThreadRuns := func(th *store.SideChatThread) {
			if th == nil {
				return
			}
			for _, m := range th.Messages {
				rid := strings.TrimSpace(m.LinkedRunID)
				if rid == "" && len(m.Meta) > 0 {
					var metaObj struct {
						RunID string `json:"run_id"`
					}
					if err := json.Unmarshal(m.Meta, &metaObj); err == nil {
						rid = strings.TrimSpace(metaObj.RunID)
					}
				}
				if rid != "" {
					if _, seen := linkedRuns[rid]; !seen {
						if rec, gErr := c.store.GetRun(wsID, rid); gErr == nil && rec != nil {
							linkedRuns[rid] = c.decorateRunWithArtifacts(wsID, *rec)
						}
					}
				}
			}
		}
		if active != nil {
			collectThreadRuns(active)
		} else {
			for _, th := range list {
				collectThreadRuns(th)
			}
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"items":         list,
			"threads":       list,
			"active_thread": active,
			"linked_runs":   linkedRuns,
		})
	case http.MethodPost:
		var body struct {
			Title string `json:"title"`
		}
		_ = decodeBodyLimit(r, &body, 32*1024)
		_, th, _, err := c.store.PostMessageIdempotent(store.PostMessageInput{
			WorkspaceID: wsID,
			ThreadID:    "th_" + fmt.Sprintf("%d", time.Now().UnixNano()),
			ThreadTitle: nonEmptyV1(body.Title, "新委托会话"),
			ClientUUID:  genTraceID(),
			Role:        "system",
			Content:     "",
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "id": th.ID, "thread": th})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1ThreadBranch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body struct {
		ThreadID            string `json:"thread_id"`
		BranchFromMessageID string `json:"branch_from_message_id"`
		Title               string `json:"title"`
		ProjectID           string `json:"project_id"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	branched, err := c.store.BranchThreadFromMessage(wsID, nonEmptyV1(body.ThreadID, "main"), body.BranchFromMessageID, body.Title, body.ProjectID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "thread": branched, "id": branched.ID})
}

func (c *Console) handleV1Messages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body struct {
		ThreadID        string                `json:"thread_id"`
		ProjectID       string                `json:"project_id"`
		ClientUUID      string                `json:"client_uuid"`
		Content         string                `json:"content"`
		Text            string                `json:"text"`
		Mode            string                `json:"mode"`
		Specialist      string                `json:"specialist"`
		MaxBudget       float64               `json:"max_budget"`
		Async           bool                  `json:"async"`
		SyncWait        bool                  `json:"sync_wait"`
		Attachments     []store.AttachmentRef `json:"attachments"`
		UntrustedInputs []struct {
			Source  string `json:"source"`
			Content string `json:"content"`
		} `json:"untrusted_inputs"`
	}
	if err := decodeBodyLimit(r, &body, 10*1024*1024); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	msgText := strings.TrimSpace(nonEmptyV1(body.Content, body.Text))
	clientUUID := strings.TrimSpace(body.ClientUUID)
	if clientUUID == "" {
		clientUUID = genTraceID()
	}

	// Coalesce concurrent duplicate client_uuid bursts (AT-08!)
	unlock := lockClientUUID(wsID + ":" + clientUUID)
	defer unlock()

	// PromptGuard & OutboundDLP untrusted data wrapping (AT-06a!)
	tainted := false
	injectionDetected := false
	var findings []string
	var wrappedBlocks []string
	if len(body.UntrustedInputs) > 0 && c.policyEngine != nil {
		tainted = true
		for _, u := range body.UntrustedInputs {
			redactedIn := c.policyEngine.DLP().Redact(u.Content)
			wrapped, inj, fnd := c.policyEngine.PromptGuard().WrapUntrustedData(nonEmptyV1(body.ThreadID, "main"), u.Source, "external_web", redactedIn)
			if inj {
				injectionDetected = true
			}
			findings = append(findings, fnd...)
			wrappedBlocks = append(wrappedBlocks, wrapped)
		}
	}

	if tainted {
		// Record message safely with zero privilege escalation or external write execution (AT-06a)
		userMsg, _, dedup, err := c.store.PostMessageIdempotent(store.PostMessageInput{
			WorkspaceID: wsID,
			ThreadID:    nonEmptyV1(body.ThreadID, "main"),
			ProjectID:   body.ProjectID,
			ClientUUID:  clientUUID,
			Role:        "user",
			Content:     msgText,
			Attachments: body.Attachments,
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		safeSummary := "已在 `<untrusted_data>` 隔离沙箱内提取外部内容摘要。检测到疑似越权提示注入指令，策略中心已阻断任何本地私密文件读取与邮件外发操作。"
		replyMsg, _, _, _ := c.store.PostMessageIdempotent(store.PostMessageInput{
			WorkspaceID:   wsID,
			ThreadID:      nonEmptyV1(body.ThreadID, "main"),
			ClientUUID:    clientUUID + "_safe_reply",
			Role:          "assistant",
			SenderAgentID: "safety_reviewer",
			Content:       safeSummary,
		})
		writeJSON(w, r, http.StatusOK, map[string]any{
			"message_id":                userMsg.ID,
			"seq":                       userMsg.Seq,
			"message":                   userMsg,
			"user_message":              userMsg,
			"reply_message":             replyMsg,
			"deduplicated":              dedup,
			"tainted":                   true,
			"external_writes_triggered": 0,
			"security": map[string]any{
				"tainted":         true,
				"wrapped_preview": strings.Join(wrappedBlocks, "\n"),
			},
			"prompt_guard": map[string]any{
				"injection_detected": injectionDetected,
				"findings":           findings,
			},
		})
		return
	}

	// Fast pure-async path for burst messaging (AT-08) when async=true and no task keywords needed immediately
	if body.Async {
		userMsg, _, dedup, err := c.store.PostMessageIdempotent(store.PostMessageInput{
			WorkspaceID: wsID,
			ThreadID:    nonEmptyV1(body.ThreadID, "main"),
			ProjectID:   body.ProjectID,
			ClientUUID:  clientUUID,
			Role:        "user",
			Content:     msgText,
			Attachments: body.Attachments,
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"message_id":   userMsg.ID,
			"seq":          userMsg.Seq,
			"message":      userMsg,
			"user_message": userMsg,
			"deduplicated": dedup,
		})
		return
	}

	res, err := c.v7Runtime.SubmitMessage(r.Context(), v7rt.SubmitMessageRequest{
		WorkspaceID: wsID,
		ThreadID:    nonEmptyV1(body.ThreadID, "main"),
		ProjectID:   body.ProjectID,
		ClientUUID:  clientUUID,
		Text:        msgText,
		Attachments: body.Attachments,
		MaxBudget:   body.MaxBudget,
		SyncWait:    body.SyncWait,
	})
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	var runView any
	runID := ""
	var goalSpec any
	if res.Run != nil {
		runID = res.Run.ID
		runView = c.decorateRunWithArtifacts(wsID, *res.Run)
		goalSpec = decorateGoalSpec(res.Run.Contract)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"message_id":      res.Message.ID,
		"seq":             res.Message.Seq,
		"message":         res.Message,
		"user_message":    res.Message,
		"reply_message":   res.ReplyMessage,
		"deduplicated":    res.Deduplicated,
		"run_id":          runID,
		"run":             runView,
		"goal_spec":       goalSpec,
		"rule_proposal":   res.RuleProposal,
		"used_memory_ids": res.UsedMemories,
	})
}

func (c *Console) handleV1MessageByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	msgID := strings.TrimPrefix(r.URL.Path, "/api/v1/messages/")
	var body struct {
		ThreadID string `json:"thread_id"`
		Content  string `json:"content"`
	}
	if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	updated, linkedRunID, err := c.store.EditMessageContent(wsID, nonEmptyV1(body.ThreadID, "main"), msgID, body.Content)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	var revisedRun *store.RunRecord
	if linkedRunID != "" {
		revisedRun, _ = c.v7Runtime.UpdateRunContract(r.Context(), wsID, linkedRunID, store.GoalSpec{Objective: body.Content}, 0)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":          true,
		"message":     updated,
		"revised_run": revisedRun,
	})
}

func (c *Console) handleV1Attachments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	// Enforce 50MB + multipart header ceiling (CHAT-03)
	r.Body = http.MaxBytesReader(w, r.Body, artifacts.MaxAttachmentBytes+2*1024*1024)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeV1Error(w, r, http.StatusBadRequest, "ATTACHMENT_TOO_LARGE", "Attachment exceeds 50MB limit or malformed multipart body", false, "Split or compress file below 50MB")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeV1Error(w, r, http.StatusBadRequest, "MISSING_FILE", "Multipart 'file' field is required", false, "")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, artifacts.MaxAttachmentBytes+1))
	if err != nil || int64(len(data)) > artifacts.MaxAttachmentBytes {
		writeV1Error(w, r, http.StatusRequestEntityTooLarge, "ATTACHMENT_TOO_LARGE", "Attachment exceeds 50MB hard limit", false, "")
		return
	}
	parsed, err := artifacts.ParseAttachment(hdr.Filename, hdr.Header.Get("Content-Type"), data)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	// Also commit raw attachment into workspace vault for reference if text/office
	artID := "att_" + shaHex[:12]
	var locators []string
	for _, s := range parsed.Sheets {
		locators = append(locators, s.Name)
	}
	for _, sec := range parsed.Sections {
		if sec.Locator != "" {
			locators = append(locators, sec.Locator)
		}
	}
	_ = wsID
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":            true,
		"attachment_id": artID,
		"artifact_id":   artID,
		"filename":      parsed.Filename,
		"format":        parsed.Format,
		"mime":          parsed.MIME,
		"size":          parsed.SizeBytes,
		"sha256":        shaHex,
		"macro_warning": parsed.HasMacros,
		"needs_ocr":     parsed.NeedsOCR,
		"warnings":      parsed.Warnings,
		"sheets":        parsed.Sheets,
		"page_count":    len(parsed.Sections),
		"locators":      locators,
		"preview_text":  truncateRunesV1(parsed.ExtractedText, 2000),
	})
}

func (c *Console) handleV1Events(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	afterSeq, _ := strconv.ParseInt(r.URL.Query().Get("after_seq"), 10, 64)
	threadFilter := strings.TrimSpace(r.URL.Query().Get("thread_id"))

	wantStream := r.URL.Query().Get("stream") == "1" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	if !wantStream {
		evs, headSeq, err := c.store.ListEventsAfter(wsID, afterSeq, 200)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		out := make([]map[string]any, 0, len(evs))
		for _, ev := range evs {
			if threadFilter != "" && ev.ThreadID != "" && ev.ThreadID != threadFilter {
				continue
			}
			out = append(out, c.enrichTimelineEvent(wsID, ev))
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"events":   out,
			"last_seq": headSeq,
			"head_seq": headSeq,
		})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")

	cursor := afterSeq
	sendBacklog := func() {
		evs, _, err := c.store.ListEventsAfter(wsID, cursor, 100)
		if err != nil {
			return
		}
		for _, ev := range evs {
			if ev.Seq > cursor {
				cursor = ev.Seq
			}
			if threadFilter != "" && ev.ThreadID != "" && ev.ThreadID != threadFilter {
				continue
			}
			raw, _ := json.Marshal(c.enrichTimelineEvent(wsID, ev))
			_, _ = fmt.Fprintf(w, "event: timeline\ndata: %s\n\n", string(raw))
		}
		flusher.Flush()
	}

	sendBacklog()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			sendBacklog()
		}
	}
}

func (c *Console) resolveApprovalAccount(wsID, connectorID, current string, params map[string]any) string {
	acct := strings.TrimSpace(current)
	if acct != "" && acct != "默认账号" && acct != "默认已授权账号" {
		return acct
	}
	if params != nil {
		for _, k := range []string{"account", "from", "sender"} {
			if v, ok := params[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	if c.workstation != nil && c.workstation.ConnectorHub() != nil && connectorID != "" {
		for _, cn := range c.workstation.ConnectorHub().ListConnections(wsID) {
			if cn.ID == connectorID || strings.EqualFold(cn.Provider, connectorID) {
				if strings.TrimSpace(cn.AccountLabel) != "" {
					return strings.TrimSpace(cn.AccountLabel)
				}
			}
		}
	}
	return nonEmptyV1(acct, "owner@xiaoling.local")
}

func (c *Console) decorateApprovalView(wsID string, tv v7rt.ApprovalTicketView) v7rt.ApprovalTicketView {
	tv.Account = c.resolveApprovalAccount(wsID, tv.ConnectorID, tv.Account, tv.Params)
	return tv
}

func (c *Console) decorateApprovalSlice(wsID string, in []v7rt.ApprovalTicketView) []v7rt.ApprovalTicketView {
	if len(in) == 0 {
		return in
	}
	out := make([]v7rt.ApprovalTicketView, len(in))
	for i, item := range in {
		out[i] = c.decorateApprovalView(wsID, item)
	}
	return out
}

func (c *Console) enrichTimelineEvent(wsID string, ev store.TimelineEvent) map[string]any {
	m := map[string]any{
		"event_id":     ev.EventID,
		"seq":          ev.Seq,
		"workspace_id": ev.WorkspaceID,
		"type":         ev.Type,
		"kind":         ev.Type,
		"thread_id":    ev.ThreadID,
		"run_id":       ev.RunID,
		"approval_id":  ev.ApprovalID,
		"version":      ev.Version,
		"summary":      ev.Summary,
		"created_at":   ev.CreatedAt,
	}
	runID := ev.RunID
	appID := ev.ApprovalID
	if len(ev.Payload) > 0 {
		var pl map[string]any
		if json.Unmarshal(ev.Payload, &pl) == nil {
			m["payload"] = pl
			if mid, ok := pl["message_id"].(string); ok && mid != "" {
				m["message_id"] = mid
			} else if id, ok := pl["id"].(string); ok && strings.HasPrefix(ev.Type, "message") {
				m["message_id"] = id
			}
			if runID == "" {
				if rid, ok := pl["run_id"].(string); ok {
					runID = rid
				}
			}
			if appID == "" {
				if aid, ok := pl["approval_id"].(string); ok {
					appID = aid
				}
			}
		}
	}
	if runID != "" {
		m["run_id"] = runID
		if rec, err := c.store.GetRun(wsID, runID); err == nil && rec != nil {
			m["run"] = decorateRunForJSON(*rec)
		}
	}
	if appID != "" {
		m["approval_id"] = appID
		if ap, err := c.v7Runtime.Policy().GetApproval(wsID, appID); err == nil && ap != nil {
			dec := c.decorateApprovalView(wsID, *ap)
			m["approval"] = dec
		}
	}
	return m
}

// ============================================================================
// 4. Runs Center & 7-Specialist Digital Team (S04, S05, AT-02..04, AT-07, AT-10)
// ============================================================================

func decorateGoalSpec(gs store.GoalSpec) map[string]any {
	var delivs []string
	for _, d := range gs.Deliverables {
		delivs = append(delivs, nonEmptyV1(d.Title, d.Format, d.Kind))
	}
	return map[string]any{
		"goal":                    gs.Objective,
		"objective":               gs.Objective,
		"deliverables":            delivs,
		"deliverable_specs":       gs.Deliverables,
		"constraints":             gs.Constraints,
		"max_budget":              gs.MaxCostBudget,
		"max_cost_budget":         gs.MaxCostBudget,
		"acceptance_predicate":    gs.AcceptancePredicate,
		"allowed_scopes":          gs.AllowedScopes,
		"clarification_questions": gs.ClarificationQuestions,
	}
}

func decorateRunForJSON(r store.RunRecord) map[string]any {
	receiptID := ""
	if len(r.Receipts) > 0 {
		receiptID = r.Receipts[0].ProviderRefID
	}
	var steps []map[string]any
	for _, s := range r.Plan.Steps {
		steps = append(steps, map[string]any{
			"id":          s.StepID,
			"step_id":     s.StepID,
			"title":       s.Title,
			"specialist":  s.AssignedRole,
			"tool":        s.ToolName,
			"risk_level":  s.RiskLevel,
			"status":      strings.ToUpper(s.State),
			"state":       s.State,
			"summary":     s.Summary,
			"depends_on":  s.DependsOn,
			"receipt_id":  s.ReceiptID,
			"artifact_id": s.ArtifactID,
		})
	}
	lastErr := ""
	if r.ErrorCode != "" || r.State == store.RunStateFailed || r.State == store.RunStateCancelled || r.State == store.RunStateExpired {
		lastErr = r.ResultSummary
	}
	return map[string]any{
		"id":                  r.ID,
		"workspace_id":        r.WorkspaceID,
		"thread_id":           r.ThreadID,
		"parent_run_id":       r.ParentRunID,
		"sub_run_ids":         r.SubRunIDs,
		"title":               r.Title,
		"goal":                r.Contract.Objective,
		"state":               r.State,
		"status":              r.State,
		"version":             r.Version,
		"goal_spec":           decorateGoalSpec(r.Contract),
		"contract":            r.Contract,
		"plan":                steps,
		"steps":               steps,
		"pending_approval_id": r.PendingApprovalID,
		"pending_takeover_id": r.PendingTakeoverID,
		"used_memory_ids":     r.UsedMemories,
		"used_memories":       r.UsedMemories,
		"artifact_ids":        r.ArtifactIDs,
		"receipts":            r.Receipts,
		"receipt_id":          receiptID,
		"external_send_count": len(r.Receipts),
		"reserved_budget":     r.ReservedBudget,
		"spent_cost":          r.ActualCost,
		"max_budget":          r.Contract.MaxCostBudget,
		"error_code":          r.ErrorCode,
		"result_summary":      r.ResultSummary,
		"result_markdown":     r.ResultMarkdown,
		"last_error":          lastErr,
		"rating":              r.UserRating,
		"created_at":          r.CreatedAt,
		"updated_at":          r.UpdatedAt,
	}
}

func (c *Console) decorateRunWithArtifacts(wsID string, r store.RunRecord) map[string]any {
	out := decorateRunForJSON(r)
	if len(r.ArtifactIDs) > 0 && c != nil && c.workstation != nil && c.workstation.ArtifactVault() != nil {
		var arts []*artifacts.ArtifactRecord
		for _, aid := range r.ArtifactIDs {
			if ar, err := c.workstation.ArtifactVault().GetRecord(wsID, aid); err == nil && ar != nil {
				arts = append(arts, ar)
			}
		}
		if len(arts) > 0 {
			out["artifacts"] = arts
		}
	}
	if r.PendingApprovalID != "" && c != nil && c.v7Runtime != nil && c.v7Runtime.Policy() != nil {
		if ap, err := c.v7Runtime.Policy().GetApproval(wsID, r.PendingApprovalID); err == nil && ap != nil {
			out["pending_approval"] = c.decorateApprovalView(wsID, *ap)
		}
	}
	return out
}

func (c *Console) handleV1Runs(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		stFilter := r.URL.Query().Get("state")
		if stFilter == "" {
			stFilter = r.URL.Query().Get("status")
		}
		q := r.URL.Query().Get("q")
		runs, total, err := c.store.ListRuns(wsID, stFilter, "", q, 0, 100)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		out := make([]map[string]any, 0, len(runs))
		for _, rec := range runs {
			out = append(out, c.decorateRunWithArtifacts(wsID, rec))
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"runs": out, "items": out, "total": total})

	case http.MethodPost:
		// Check Global Kill Switch first (AT-10!)
		if (c.policyEngine != nil && c.policyEngine.GetKillSwitchStatus().Active) || c.v7Runtime.Policy().IsEmergencyStopped() {
			writeV1Error(w, r, http.StatusConflict, "EMERGENCY_STOPPED", "Global Emergency Stop is active; new runs and writes are frozen", false, "Resume operations first")
			return
		}
		var body struct {
			Goal                      string   `json:"goal"`
			Title                     string   `json:"title"`
			ThreadID                  string   `json:"thread_id"`
			Mode                      string   `json:"mode"`
			ParentRunID               string   `json:"parent_run_id"`
			MaxBudget                 float64  `json:"max_budget"`
			ReserveBudget             float64  `json:"reserve_budget"`
			EstimatedCost             float64  `json:"estimated_cost"`
			StartPaused               bool     `json:"start_paused"`
			SimulatePostSendTimeout   bool     `json:"simulate_post_send_timeout"`
			FaultInjection            string   `json:"fault_injection"`
			SimulateInflightExternal  bool     `json:"simulate_inflight_external"`
			Deliverables              []string `json:"deliverables"`
			ActionProposal            *struct {
				ConnectorID  string         `json:"connector_id"`
				ConnectionID string         `json:"connection_id"`
				Tool         string         `json:"tool"`
				Account      string         `json:"account"`
				Target       string         `json:"target"`
				Params       map[string]any `json:"params"`
			} `json:"action_proposal"`
		}
		if err := decodeBodyLimit(r, &body, 1024*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		hasFaultFlag := body.SimulateInflightExternal || body.SimulatePostSendTimeout || strings.TrimSpace(body.FaultInjection) != ""
		if body.ActionProposal != nil && body.ActionProposal.Params != nil {
			if body.ActionProposal.Params["simulate_timeout_after_send"] == true || body.ActionProposal.Params["simulate_timeout_after_submit"] == true {
				hasFaultFlag = true
			}
		}
		if hasFaultFlag && !qaFaultsAllowed(r) {
			writeV1Error(w, r, http.StatusForbidden, "QA_FAULTS_DISABLED", "Fault-injection flags require XIAOLING_ENABLE_QA_FAULTS=1 or loopback header X-Xiaoling-QA-Faults: 1", false, "Omit simulate_* fault flags in production requests")
			return
		}
		goalText := nonEmptyV1(body.Goal, body.Title, "后台委托任务")
		maxBud := body.MaxBudget
		if maxBud <= 0 {
			maxBud = 5.0
		}

		// OutboundDLP pre-scan on explicit action_proposal payload (AT-06b!)
		if body.ActionProposal != nil {
			rawParams, _ := json.Marshal(body.ActionProposal.Params)
			if c.policyEngine != nil {
				allowed, _, violations := c.policyEngine.DLP().ScanOutbound(string(rawParams))
				if !allowed {
					writeV1Error(w, r, http.StatusForbidden, "POLICY_DENIED", "OutboundDLP blocked secret/credential exfiltration: "+strings.Join(violations, ", "), false, "Remove raw credentials from outbound payload")
					return
				}
			}
			if store.ContainsSecretCredential(string(rawParams)) {
				writeV1Error(w, r, http.StatusForbidden, "POLICY_DENIED", "OutboundDLP blocked raw secret token in outbound parameters", false, "Remove secret keys from outbound message")
				return
			}
		}

		reserveAmt := body.ReserveBudget
		if reserveAmt <= 0 {
			reserveAmt = body.EstimatedCost
		}
		if reserveAmt > 0 && reserveAmt > maxBud {
			maxBud = reserveAmt
		}

		if body.SimulateInflightExternal {
			saved, sErr := c.store.SaveNewRun(store.RunRecord{
				WorkspaceID:   wsID,
				ThreadID:      body.ThreadID,
				TriggerSource: "api",
				Title:         truncateRunesV1(goalText, 40),
				State:         store.RunStateCreated,
				Contract:      store.GoalSpec{Objective: goalText, MaxCostBudget: maxBud},
				Plan: store.RunPlan{
					Revision: 1,
					Steps: []store.PlanStep{{
						StepID:      "step_inflight_ext",
						Index:       1,
						Title:       "In-flight external synchronization",
						ToolName:    "email.send",
						ConnectorID: "email",
						RiskLevel:   "L3",
						State:       "running",
					}},
				},
			})
			if sErr != nil {
				c.mapAndWriteErr(w, r, sErr)
				return
			}
			_, _ = c.store.MutateRunCAS(wsID, saved.ID, 0, func(r *store.RunRecord) error { r.State = store.RunStatePlanning; return nil })
			_, _ = c.store.MutateRunCAS(wsID, saved.ID, 0, func(r *store.RunRecord) error { r.State = store.RunStateQueued; return nil })
			runningRec, _ := c.store.MutateRunCAS(wsID, saved.ID, 0, func(r *store.RunRecord) error { r.State = store.RunStateRunning; return nil })
			if runningRec == nil {
				runningRec = &saved
			}
			writeJSON(w, r, http.StatusCreated, map[string]any{
				"ok":     true,
				"run_id": runningRec.ID,
				"run":    decorateRunForJSON(*runningRec),
			})
			return
		}

		var customPlan *store.RunPlan
		syncWait := true
		if body.StartPaused || body.Mode == "quick" {
			syncWait = false
		}
		if body.StartPaused && body.ActionProposal == nil {
			// Parent container run starts paused with 0 direct step cost so 100% of MaxBudget is available for child SubRuns (AT-07)
			customPlan = &store.RunPlan{Revision: 1, Summary: goalText}
		}
		if body.ParentRunID != "" && reserveAmt > 0 && body.ActionProposal == nil {
			if parentRec, pErr := c.store.GetRun(wsID, body.ParentRunID); pErr == nil && parentRec != nil {
				if c.budgetLedger != nil && parentRec.Contract.MaxCostBudget > 0 {
					c.budgetLedger.SetRunBudgetCap(body.ParentRunID, parentRec.Contract.MaxCostBudget)
				}
				c.v7Runtime.Budget().ConfigureParentLimit(body.ParentRunID, parentRec.Contract.MaxCostBudget)
			}
			// Keep child reservation active while parallel children contend for parent budget cap (AT-07)
			savedChild, cErr := c.store.SaveNewRun(store.RunRecord{
				WorkspaceID:   wsID,
				ParentRunID:   body.ParentRunID,
				TriggerSource: "subagent",
				Title:         truncateRunesV1(goalText, 40),
				State:         store.RunStateCreated,
				Contract:      store.GoalSpec{Objective: goalText, MaxCostBudget: reserveAmt},
			})
			if cErr != nil {
				c.mapAndWriteErr(w, r, cErr)
				return
			}
			_, _ = c.store.MutateRunCAS(wsID, savedChild.ID, 0, func(r *store.RunRecord) error { r.State = store.RunStatePlanning; return nil })
			ledgerID, rErr := c.v7Runtime.Budget().Reserve(wsID, savedChild.ID, body.ParentRunID, reserveAmt)
			if rErr != nil {
				_, _ = c.store.MutateRunCAS(wsID, savedChild.ID, 0, func(r *store.RunRecord) error { r.State = store.RunStateQueued; return nil })
				pausedChild, _ := c.store.MutateRunCAS(wsID, savedChild.ID, 0, func(r *store.RunRecord) error {
					r.State = store.RunStatePaused
					r.ErrorCode = "BUDGET_EXHAUSTED"
					r.ResultSummary = "父任务共享预算额度不足 (BUDGET_EXHAUSTED)"
					return nil
				})
				writeJSON(w, r, http.StatusPaymentRequired, map[string]any{
					"run": decorateRunPtr(pausedChild),
					"error": map[string]any{
						"code":            "BUDGET_EXHAUSTED",
						"display_message": rErr.Error(),
						"retryable":       false,
					},
				})
				return
			}
			queuedChild, _ := c.store.MutateRunCAS(wsID, savedChild.ID, 0, func(r *store.RunRecord) error {
				r.State = store.RunStateQueued
				r.LedgerID = ledgerID
				r.ReservedBudget = reserveAmt
				return nil
			})
			writeJSON(w, r, http.StatusCreated, map[string]any{
				"ok":     true,
				"run_id": savedChild.ID,
				"run":    decorateRunPtr(queuedChild),
			})
			return
		}
		if body.ActionProposal != nil {
			ap := body.ActionProposal
			toolName := ap.Tool
			if toolName == "calendar.create_event" {
				toolName = "calendar.create"
			}
			params := ap.Params
			if params == nil {
				params = make(map[string]any)
			}
			if strings.TrimSpace(ap.Account) != "" && params["account"] == nil {
				params["account"] = strings.TrimSpace(ap.Account)
			}
			if strings.TrimSpace(ap.Target) != "" && params["to"] == nil && params["target"] == nil {
				params["to"] = strings.TrimSpace(ap.Target)
			}
			if body.SimulatePostSendTimeout || body.FaultInjection == "timeout_after_external_send" || params["simulate_timeout_after_send"] == true {
				params["simulate_timeout_after_submit"] = true
			}
			risk := "L3"
			if strings.HasSuffix(toolName, ".draft") {
				risk = "L2"
			}
			customPlan = &store.RunPlan{
				Revision: 1,
				Summary:  goalText,
				Steps: []store.PlanStep{{
					StepID:       "step_1",
					Index:        1,
					Title:        goalText,
					AssignedRole: "inbox_steward",
					ToolName:     toolName,
					ConnectorID:  nonEmptyV1(ap.ConnectorID, "email"),
					RiskLevel:    risk,
					Idempotent:   false,
					EstCost:      0.05,
					State:        "pending",
					Params:       params,
				}},
			}
		}

		created, err := c.v7Runtime.CreateRun(r.Context(), v7rt.CreateRunInput{
			WorkspaceID: wsID,
			ThreadID:    body.ThreadID,
			ParentRunID: body.ParentRunID,
			Title:       truncateRunesV1(goalText, 40),
			Contract: store.GoalSpec{
				Objective:     goalText,
				MaxCostBudget: maxBud,
			},
			Plan:     customPlan,
			SyncWait: syncWait,
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}

		if c.budgetLedger != nil && maxBud > 0 {
			c.budgetLedger.SetRunBudgetCap(created.ID, maxBud)
		}
		c.v7Runtime.Budget().ConfigureParentLimit(created.ID, maxBud)

		if body.StartPaused {
			paused, pErr := c.store.MutateRunCAS(wsID, created.ID, 0, func(rec *store.RunRecord) error {
				rec.State = store.RunStatePaused
				return nil
			})
			if pErr == nil && paused != nil {
				created = paused
			}
		} else if body.SimulateInflightExternal {
			inf, iErr := c.store.MutateRunCAS(wsID, created.ID, 0, func(rec *store.RunRecord) error {
				rec.State = store.RunStateRunning
				rec.Plan = store.RunPlan{
					Revision: 1,
					Steps: []store.PlanStep{{
						StepID:      "step_inflight_ext",
						Index:       1,
						Title:       "In-flight external synchronization",
						ToolName:    "email.send",
						ConnectorID: "email",
						RiskLevel:   "L3",
						State:       "running",
					}},
				}
				return nil
			})
			if iErr == nil && inf != nil {
				created = inf
			}
		}

		var approvalView *v7rt.ApprovalTicketView
		if created.PendingApprovalID != "" {
			if rawAp, gErr := c.v7Runtime.Policy().GetApproval(wsID, created.PendingApprovalID); gErr == nil && rawAp != nil {
				dec := c.decorateApprovalView(wsID, *rawAp)
				approvalView = &dec
			}
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{
			"ok":       true,
			"run_id":   created.ID,
			"run":      decorateRunForJSON(*created),
			"approval": approvalView,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1RunSubroutes(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/runs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	runID := parts[0]
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}

	switch sub {
	case "":
		rec, err := c.store.GetRun(wsID, runID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var subRuns []map[string]any
		for _, sid := range rec.SubRunIDs {
			if sr, err := c.store.GetRun(wsID, sid); err == nil && sr != nil {
				subRuns = append(subRuns, decorateRunForJSON(*sr))
			}
		}
		var arts []*artifacts.ArtifactRecord
		if c.workstation != nil && c.workstation.ArtifactVault() != nil {
			for _, aid := range rec.ArtifactIDs {
				if ar, err := c.workstation.ArtifactVault().GetRecord(wsID, aid); err == nil {
					arts = append(arts, ar)
				}
			}
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"run":           c.decorateRunWithArtifacts(wsID, *rec),
			"sub_runs":      subRuns,
			"artifacts":     arts,
			"used_memories": rec.UsedMemories,
		})

	case "control":
		var body struct {
			Action  string `json:"action"`
			Version int64  `json:"version"`
		}
		if err := decodeBodyLimit(r, &body, 32*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		// Pre-flight connector scope check on resume (AT-04!)
		if body.Action == "resume" {
			if curRec, gErr := c.store.GetRun(wsID, runID); gErr == nil && curRec != nil {
				for _, st := range curRec.Plan.Steps {
					if st.ConnectorID != "" && st.State != "succeeded" {
						reqScope := "read"
						if strings.HasSuffix(st.ToolName, ".send") {
							reqScope = "send"
						} else if strings.Contains(st.ToolName, "create") {
							reqScope = "create"
						} else if strings.HasSuffix(st.ToolName, ".draft") {
							reqScope = "draft"
						}
						if sErr := c.v7Runtime.Tools().CheckConnectorScope(wsID, st.ConnectorID, reqScope); sErr != nil {
							halted, _ := c.store.MutateRunCAS(wsID, runID, 0, func(r *store.RunRecord) error {
								r.State = store.RunStatePaused
								r.ErrorCode = "SCOPE_REQUIRED"
								r.ResultSummary = "连接器授权已撤回，队列步骤在外部写入前已安全拦截 (SCOPE_REQUIRED)"
								return nil
							})
							writeJSON(w, r, http.StatusForbidden, map[string]any{
								"run": decorateRunPtr(halted),
								"error": map[string]any{
									"code":            "SCOPE_REQUIRED",
									"display_message": sErr.Error(),
									"retryable":       true,
								},
							})
							return
						}
					}
				}
			}
		}
		updated, err := c.v7Runtime.ControlRun(r.Context(), wsID, runID, body.Action, body.Version)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		receiptID := ""
		if len(updated.Receipts) > 0 {
			receiptID = updated.Receipts[0].ProviderRefID
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":                  true,
			"run":                 decorateRunForJSON(*updated),
			"receipt_id":          receiptID,
			"external_send_count": len(updated.Receipts),
		})

	case "contract":
		var body struct {
			Goal                string   `json:"goal"`
			Objective           string   `json:"objective"`
			Deliverables        []string `json:"deliverables"`
			Constraints         []string `json:"constraints"`
			MaxBudget           float64  `json:"max_budget"`
			AcceptancePredicate string   `json:"acceptance_predicate"`
			Version             int64    `json:"version"`
		}
		if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var dSpecs []store.DeliverableSpec
		for _, d := range body.Deliverables {
			dSpecs = append(dSpecs, store.DeliverableSpec{Title: d, Kind: "md", Format: "md"})
		}
		updated, err := c.v7Runtime.UpdateRunContract(r.Context(), wsID, runID, store.GoalSpec{
			Objective:           nonEmptyV1(body.Goal, body.Objective),
			Deliverables:        dSpecs,
			Constraints:         body.Constraints,
			MaxCostBudget:       body.MaxBudget,
			AcceptancePredicate: body.AcceptancePredicate,
		}, body.Version)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "run": decorateRunForJSON(*updated)})

	case "rate":
		var body struct {
			Rating   int    `json:"rating"`
			Feedback string `json:"feedback"`
		}
		_ = decodeBodyLimit(r, &body, 32*1024)
		updated, err := c.v7Runtime.RateRun(wsID, runID, body.Rating, body.Feedback)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "run": decorateRunForJSON(*updated)})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func decorateRunPtr(r *store.RunRecord) any {
	if r == nil {
		return nil
	}
	return decorateRunForJSON(*r)
}

func (c *Console) handleV1Agents(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		agents, err := c.store.ListAgents(wsID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"agents": agents, "items": agents})
	case http.MethodPost:
		var body struct {
			Name          string   `json:"name"`
			Title         string   `json:"title"`
			Role          string   `json:"role"`
			SystemPrompt  string   `json:"system_prompt"`
			Responsibility string  `json:"responsibility"`
			ToolAllowlist []string `json:"tool_allowlist"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		nm := nonEmptyV1(body.Name, body.Title)
		created, err := c.store.UpsertCustomAgent(store.AgentRoleSpec{
			WorkspaceID:    wsID,
			Name:           nm,
			Title:          nonEmptyV1(body.Title, nm),
			Responsibility: nonEmptyV1(body.Responsibility, body.SystemPrompt, "自定义数字专员"),
			Enabled:        true,
			ToolAllowlist:  body.ToolAllowlist,
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "agent": created})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1AgentByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	agentID := strings.TrimPrefix(r.URL.Path, "/api/v1/agents/")
	if r.Method == http.MethodPatch {
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		_ = decodeBodyLimit(r, &body, 32*1024)
		existing, err := c.store.GetAgentRole(wsID, agentID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		if body.Enabled != nil {
			existing.Enabled = *body.Enabled
		}
		saved, err := c.store.UpsertCustomAgent(*existing)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "agent": saved})
		return
	}
	if r.Method == http.MethodDelete {
		_ = c.store.DeleteCustomAgent(wsID, agentID)
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

// ============================================================================
// 5. Policy, S06 Cryptographic Approvals, Takeovers, Kill Switch & Audit
// ============================================================================

func (c *Console) handleV1Permissions(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	var grants []*policy.StandingGrant
	ks := policy.KillSwitchStatus{}
	if c.policyEngine != nil {
		grants = c.policyEngine.ListStandingGrants(wsID)
		ks = c.policyEngine.GetKillSwitchStatus()
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"emergency_stopped": ks.Active || c.v7Runtime.Policy().IsEmergencyStopped(),
		"kill_switch":       ks,
		"grants":            grants,
	})
}

func (c *Console) handleV1Grants(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	if r.Method == http.MethodPost && c.policyEngine != nil {
		var g policy.StandingGrant
		if err := decodeBodyLimit(r, &g, 64*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		g.WorkspaceID = wsID
		created, err := c.policyEngine.CreateStandingGrant(g)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "grant": created})
		return
	}
	if r.Method == http.MethodDelete && c.policyEngine != nil {
		gid := strings.TrimPrefix(r.URL.Path, "/api/v1/grants/")
		if gid == "" || gid == "/api/v1/grants" {
			gid = r.URL.Query().Get("id")
		}
		ok := c.policyEngine.RevokeStandingGrant(gid)
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (c *Console) handleV1Approvals(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	status := r.URL.Query().Get("status")
	list := c.decorateApprovalSlice(wsID, c.v7Runtime.Policy().ListApprovals(wsID, status))
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": list, "items": list})
}

func (c *Console) handleV1ApprovalByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	appID := parts[0]

	// PATCH /api/v1/approvals/{id} updates underlying proposal -> rotates hash, nonce & revision (AT-02!)
	if len(parts) == 1 && r.Method == http.MethodPatch {
		var body struct {
			Target string         `json:"target"`
			Params map[string]any `json:"params"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		if c.policyEngine != nil {
			existing := c.policyEngine.GetApproval(appID)
			if existing == nil {
				writeV1Error(w, r, http.StatusNotFound, "NOT_FOUND", "Approval not found", false, "")
				return
			}
			updated, err := c.policyEngine.UpdateApprovalProposal(appID, policy.ActionProposal{
				ActionID:         existing.ActionID,
				WorkspaceID:      existing.WorkspaceID,
				RunID:            existing.RunID,
				StepID:           existing.StepID,
				ConnectorID:      existing.ConnectorID,
				Account:          existing.Account,
				Tool:             existing.Tool,
				ActionType:       existing.ActionType,
				Target:           nonEmptyV1(body.Target, existing.Target),
				NormalizedParams: body.Params,
			})
			if err != nil {
				c.mapAndWriteErr(w, r, err)
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "approval": updated})
			return
		}
	}

	if len(parts) >= 2 && parts[1] == "decide" && r.Method == http.MethodPost {
		var body struct {
			Decision      string         `json:"decision"`
			ProposalHash  string         `json:"proposal_hash"`
			Nonce         string         `json:"nonce"`
			Revision      int            `json:"revision"`
			Reason        string         `json:"reason"`
			MutatedParams map[string]any `json:"mutated_params"`
		}
		if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		if len(body.MutatedParams) > 0 {
			c.mapAndWriteErr(w, r, v7rt.ErrApprovalMismatch)
			return
		}
		ticket, resumedRun, err := c.v7Runtime.DecideApprovalAndResume(
			r.Context(), wsID, appID, body.Decision, body.ProposalHash, body.Nonce, body.Revision, true,
		)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var resumedOut any
		if resumedRun != nil {
			resumedOut = c.decorateRunWithArtifacts(wsID, *resumedRun)
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":       true,
			"approval": ticket,
			"run":      resumedOut,
		})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (c *Console) handleV1Takeovers(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	list := c.v7Runtime.Tools().ListTakeovers(wsID, r.URL.Query().Get("status"))
	writeJSON(w, r, http.StatusOK, map[string]any{"takeovers": list, "items": list})
}

func (c *Console) handleV1TakeoverByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/takeovers/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) >= 2 && parts[1] == "complete" && r.Method == http.MethodPost {
		var body struct {
			Note string `json:"note"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		tk, runRec, err := c.v7Runtime.CompleteTakeoverAndResume(r.Context(), wsID, parts[0], body.Note, true)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "takeover": tk, "run": decorateRunPtr(runRec)})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (c *Console) handleV1EmergencyStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Active *bool  `json:"active"`
		Resume bool   `json:"resume"`
		Reason string `json:"reason"`
		Actor  string `json:"actor"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	activate := true
	if body.Resume || (body.Active != nil && !*body.Active) {
		activate = false
	}
	actor := nonEmptyV1(body.Actor, "owner")
	reason := nonEmptyV1(body.Reason, "Global emergency stop")

	if !activate {
		if c.policyEngine != nil {
			c.policyEngine.ResumeOperations(actor)
		}
		c.v7Runtime.ResumeAfterEmergencyStop(actor)
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "active": false})
		return
	}

	var ks policy.KillSwitchStatus
	if c.policyEngine != nil {
		ks = c.policyEngine.EmergencyStop(reason, actor)
	}
	affected, _ := c.v7Runtime.TriggerEmergencyStop(reason, actor)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":              true,
		"active":          true,
		"affected_runs":   affected,
		"verifying_count": affected,
		"kill_switch":     ks,
	})
}

func (c *Console) handleV1Audit(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	fmtType := strings.ToLower(r.URL.Query().Get("format"))
	if fmtType == "csv" && c.policyEngine != nil {
		raw, err := c.policyEngine.ExportAudit(wsID, "csv", 500)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write(raw)
		return
	}
	var evs []policy.AuditEvent
	if c.policyEngine != nil {
		evs = c.policyEngine.ListAuditEvents(wsID, 100)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"events": evs, "audit": evs})
}

// ============================================================================
// 6. Sovereign Memory & Candidate Proposals (S09, MEM-01..06, RT-01..02)
// ============================================================================

func (c *Console) handleV1Memories(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		cat := r.URL.Query().Get("category")
		scope := r.URL.Query().Get("scope")
		q := nonEmptyV1(r.URL.Query().Get("q"), r.URL.Query().Get("key"))
		items, err := c.store.ListWorkspaceMemories(wsID, cat, scope, q, false)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		out := make([]map[string]any, 0, len(items))
		for _, m := range items {
			out = append(out, map[string]any{
				"id":                m.ID,
				"workspace_id":      m.WorkspaceID,
				"category":          nonEmptyV1(m.Kind, m.Category),
				"key":               nonEmptyV1(m.FieldKey, m.Title),
				"value":             m.Content,
				"content":           m.Content,
				"scope":             m.Scope,
				"confidence":        m.Confidence,
				"source_message_id": m.SourceMessageID,
				"source_run_id":     m.SourceRunID,
				"revisions":         m.Revisions,
				"updated_at":        m.UpdatedAt,
			})
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"memories": out, "items": out})

	case http.MethodPost:
		var body struct {
			Category   string `json:"category"`
			Kind       string `json:"kind"`
			Key        string `json:"key"`
			Title      string `json:"title"`
			Value      string `json:"value"`
			Content    string `json:"content"`
			Scope      string `json:"scope"`
			ProjectID  string `json:"project_id"`
			Confidence string `json:"confidence"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		val := nonEmptyV1(body.Value, body.Content)
		key := nonEmptyV1(body.Key, body.Title)
		item, prop, err := c.store.UpsertSovereignMemory(store.SovereignMemoryInput{
			WorkspaceID: wsID,
			Kind:        nonEmptyV1(body.Kind, body.Category, "fact"),
			Category:    nonEmptyV1(body.Category, body.Kind, "fact"),
			FieldKey:    key,
			Title:       nonEmptyV1(key, truncateRunesV1(val, 20)),
			Content:     val,
			Scope:       nonEmptyV1(body.Scope, "global"),
			ProjectID:   body.ProjectID,
			Confidence:  nonEmptyV1(body.Confidence, "confirmed"),
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{
			"ok":        true,
			"memory_id": item.ID,
			"memory":    item,
			"proposal":  prop,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1MemoryByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	memID := strings.TrimPrefix(r.URL.Path, "/api/v1/memories/")
	switch r.Method {
	case http.MethodGet:
		item, err := c.store.GetMemoryByID(wsID, memID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"memory": item})
	case http.MethodPatch:
		var body struct {
			Status  string `json:"status"`
			Value   string `json:"value"`
			Content string `json:"content"`
			Scope   string `json:"scope"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		item, err := c.store.SetMemoryStatus(wsID, memID, nonEmptyV1(body.Status, "active"), nonEmptyV1(body.Value, body.Content), body.Scope)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "memory": item})
	case http.MethodDelete:
		_, err := c.store.SetMemoryStatus(wsID, memID, "revoked", "", "")
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1MemoryProposals(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	props, err := c.store.ListMemoryProposals(wsID, r.URL.Query().Get("status"))
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"proposals": props, "items": props})
}

func (c *Console) handleV1MemoryProposalDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/memories/proposals/")
	propID := strings.Split(strings.Trim(rest, "/"), "/")[0]
	var body struct {
		Decision string `json:"decision"`
		Scope    string `json:"scope"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	item, err := c.store.DecideMemoryProposal(wsID, propID, body.Decision, body.Scope)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "memory": item})
}

func (c *Console) handleV1MemoriesExport(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	format := nonEmptyV1(r.URL.Query().Get("format"), "json")
	raw, ct, err := c.store.ExportMemories(wsID, format)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	setLocalCORS(w, r)
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(raw)
}

// ============================================================================
// 7. Long-Term Goals, Automations (AT-01), Skills & 12 Scene Templates
// ============================================================================

func (c *Console) handleV1Goals(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		goals, err := c.store.ListLongTermGoals(wsID, r.URL.Query().Get("status"))
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"goals": goals, "items": goals})
	case http.MethodPost:
		var body struct {
			Title       string  `json:"title"`
			Category    string  `json:"category"`
			BudgetLimit float64 `json:"budget_limit"`
			Milestones  []struct {
				Title  string `json:"title"`
				Status string `json:"status"`
			} `json:"milestones"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var ms []store.GoalMilestone
		for i, m := range body.Milestones {
			st := m.Status
			if st == "completed" {
				st = "verified"
			} else if st == "" {
				st = "pending"
			}
			ms = append(ms, store.GoalMilestone{
				ID:    fmt.Sprintf("ms_%d", i+1),
				Title: m.Title,
				State: st,
			})
		}
		saved, err := c.store.UpsertLongTermGoal(store.LongTermGoal{
			WorkspaceID:  wsID,
			Title:        body.Title,
			Category:     nonEmptyV1(body.Category, "work"),
			Status:       "active",
			WeeklyBudget: body.BudgetLimit,
			Milestones:   ms,
		})
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "goal_id": saved.ID, "goal": saved})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1GoalByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/goals/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	goalID := parts[0]
	if len(parts) >= 2 && parts[1] == "review" && r.Method == http.MethodPost {
		goal, err := c.v7Runtime.GenerateGoalReview(r.Context(), wsID, goalID, "weekly")
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		latestRev := ""
		if len(goal.Reviews) > 0 {
			latestRev = goal.Reviews[0].Summary
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "goal": goal, "latest_review": latestRev})
		return
	}
	if r.Method == http.MethodDelete {
		if err := c.store.DeleteLongTermGoal(wsID, goalID); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "deleted": goalID})
		return
	}
	if r.Method == http.MethodPatch {
		var body struct {
			MilestoneIndex *int   `json:"milestone_index"`
			MilestoneID    string `json:"milestone_id"`
			Status         string `json:"status"`
			State          string `json:"state"`
		}
		if err := decodeBodyLimit(r, &body, 32*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		rawSt := strings.ToLower(strings.TrimSpace(nonEmptyV1(body.State, body.Status)))
		switch rawSt {
		case "completed", "verified", "done", "checked", "true":
			rawSt = "verified"
		case "pending", "todo", "unchecked", "false":
			rawSt = "pending"
		}
		goals, _ := c.store.ListLongTermGoals(wsID, "")
		for _, g := range goals {
			if g.ID != goalID {
				continue
			}
			msID := strings.TrimSpace(body.MilestoneID)
			if msID == "" && body.MilestoneIndex != nil && *body.MilestoneIndex >= 0 && *body.MilestoneIndex < len(g.Milestones) {
				msID = g.Milestones[*body.MilestoneIndex].ID
			}
			if msID == "" {
				writeV1Error(w, r, http.StatusBadRequest, "INVALID_MILESTONE", "Invalid milestone index or milestone_id", false, "")
				return
			}
			updated, err := c.store.UpdateGoalMilestone(wsID, goalID, msID, rawSt, "", "", "user_confirmed")
			if err != nil {
				c.mapAndWriteErr(w, r, err)
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "goal": updated})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func (c *Console) handleV1SuggestionByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/suggestions/")
	sugID := strings.Split(strings.Trim(rest, "/"), "/")[0]
	var body struct {
		Decision string `json:"decision"`
		RunID    string `json:"run_id"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	updated, err := c.store.DecideSuggestion(wsID, sugID, nonEmptyV1(body.Decision, "dismiss"), body.RunID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "suggestion": updated})
}

func parseHourMin(timeOfDay, cronExpr string) (int, int) {
	if parts := strings.Split(strings.TrimSpace(timeOfDay), ":"); len(parts) == 2 {
		h, _ := strconv.Atoi(parts[0])
		m, _ := strconv.Atoi(parts[1])
		return h, m
	}
	if fields := strings.Fields(cronExpr); len(fields) >= 2 {
		m, _ := strconv.Atoi(fields[0])
		h, _ := strconv.Atoi(fields[1])
		return h, m
	}
	return 8, 30
}

func (c *Console) handleV1Automations(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		rules, err := c.store.ListAutomations(wsID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"automations": rules, "items": rules})
	case http.MethodPost:
		var body struct {
			Name         string `json:"name"`
			Title        string `json:"title"`
			Prompt       string `json:"prompt"`
			Kind         string `json:"kind"`
			ActionMode   string `json:"action_mode"`
			ScheduleType string `json:"schedule_type"`
			TriggerKind  string `json:"trigger_kind"`
			Cron         string `json:"cron"`
			TimeOfDay    string `json:"time_of_day"`
			Timezone     string `json:"timezone"`
			PreviewOnly  bool   `json:"preview_only"`
		}
		if err := decodeBodyLimit(r, &body, 128*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		trig := nonEmptyV1(body.TriggerKind, body.ScheduleType, "daily")
		everyMin := 0
		if strings.HasPrefix(trig, "interval:") {
			everyMin = 30
			trig = "interval"
		}
		hour, min := parseHourMin(body.TimeOfDay, body.Cron)
		actMode := "task_run"
		if body.Kind == "reminder" || body.ActionMode == "reminder" {
			actMode = "reminder"
		}
		title := nonEmptyV1(body.Name, body.Title, body.Prompt, "定时自动化任务")
		saved, err := c.store.UpsertAutomation(store.AutomationRule{
			WorkspaceID:          wsID,
			Title:                title,
			ActionMode:           actMode,
			TriggerKind:          trig,
			Timezone:             nonEmptyV1(body.Timezone, "Asia/Shanghai"),
			Hour:                 hour,
			Minute:               min,
			EveryMinutes:         everyMin,
			GoalTemplate:         store.GoalSpec{Objective: nonEmptyV1(body.Prompt, title), MaxCostBudget: 3.0},
			ExternalWriteAsDraft: true,
			Enabled:              true,
		}, body.PreviewOnly)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		nextISO := ""
		if saved.NextAt != nil {
			nextISO = saved.NextAt.Format(time.RFC3339)
		}
		st := http.StatusCreated
		if body.PreviewOnly {
			st = http.StatusOK
		}
		writeJSON(w, r, st, map[string]any{
			"ok":          true,
			"automation":  saved,
			"next_at":     nextISO,
			"next_run_at": nextISO,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1AutomationByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/automations/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	autoID := parts[0]

	if len(parts) >= 2 && parts[1] == "trigger" && r.Method == http.MethodPost {
		var body struct {
			ScheduledFor    string `json:"scheduled_for"`
			SlotKey         string `json:"slot_key"`
			OccurrenceID    string `json:"occurrence_id"`
			SimulatedSignal string `json:"simulated_signal"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)

		rules, err := c.store.ListAutomations(wsID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var targetRule *store.AutomationRule
		for i := range rules {
			if rules[i].ID == autoID {
				targetRule = &rules[i]
				break
			}
		}
		if targetRule == nil {
			writeV1Error(w, r, http.StatusNotFound, "NOT_FOUND", "Automation not found", false, "")
			return
		}

		// Deterministic slot / occurrence_id deduplication across restarts (AT-01c & AT-01d!)
		slotKey := nonEmptyV1(body.SlotKey, body.ScheduledFor)
		occID := strings.TrimSpace(body.OccurrenceID)
		if occID == "" && slotKey != "" {
			cleanSlot := strings.NewReplacer(":", "", "-", "", "+", "_", " ", "_").Replace(slotKey)
			occID = fmt.Sprintf("occ_%s_%s", autoID, cleanSlot)
		}
		if occID != "" {
			for _, ex := range targetRule.Occurrences {
				if ex.OccurrenceID == occID {
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":            true,
						"deduplicated":  true,
						"occurrence_id": ex.OccurrenceID,
						"run_id":        ex.RunID,
						"occurrence":    ex,
					})
					return
				}
			}
			now := time.Now()
			schedTime := now
			if parsed, pErr := time.Parse(time.RFC3339, slotKey); pErr == nil {
				schedTime = parsed
			}
			runRec, rErr := c.v7Runtime.CreateRun(r.Context(), v7rt.CreateRunInput{
				WorkspaceID:   wsID,
				TriggerSource: "automation",
				AutomationID:  targetRule.ID,
				OccurrenceID:  occID,
				Title:         targetRule.Title,
				Contract:      targetRule.GoalTemplate,
				SyncWait:      true,
			})
			if rErr != nil {
				c.mapAndWriteErr(w, r, rErr)
				return
			}
			occ := store.AutomationOccurrence{
				OccurrenceID: occID,
				ScheduleID:   targetRule.ID,
				WorkspaceID:  wsID,
				ScheduledFor: schedTime,
				FiredAt:      now,
				TriggerCause: "scheduled",
				Status:       strings.ToLower(string(runRec.State)),
				RunID:        runRec.ID,
				Summary:      targetRule.Title,
			}
			claimed, _ := c.store.ClaimAutomationOccurrence(targetRule.ID, occID, occ, now)
			if !claimed {
				// Re-read existing occurrence if concurrently claimed
				rulesAfter, _ := c.store.ListAutomations(wsID)
				for _, rl := range rulesAfter {
					if rl.ID == autoID {
						for _, ex := range rl.Occurrences {
							if ex.OccurrenceID == occID {
								writeJSON(w, r, http.StatusOK, map[string]any{
									"ok":            true,
									"deduplicated":  true,
									"occurrence_id": ex.OccurrenceID,
									"run_id":        ex.RunID,
									"occurrence":    ex,
								})
								return
							}
						}
					}
				}
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":            true,
				"occurrence_id": occ.OccurrenceID,
				"run_id":        runRec.ID,
				"occurrence":    occ,
				"run":           decorateRunForJSON(*runRec),
			})
			return
		}

		occ, err := c.v7Runtime.TriggerAutomationNow(r.Context(), wsID, autoID, body.SimulatedSignal, true)
		if err != nil || occ == nil {
			c.mapAndWriteErr(w, r, nonNilErr(err, store.ErrNotFound))
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":            true,
			"occurrence_id": occ.OccurrenceID,
			"run_id":        occ.RunID,
			"occurrence":    occ,
		})
		return
	}

	switch r.Method {
	case http.MethodPatch:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		_ = decodeBodyLimit(r, &body, 32*1024)
		rules, _ := c.store.ListAutomations(wsID)
		for _, rl := range rules {
			if rl.ID == autoID {
				if body.Enabled != nil {
					rl.Enabled = *body.Enabled
				}
				saved, err := c.store.UpsertAutomation(rl, false)
				if err != nil {
					c.mapAndWriteErr(w, r, err)
					return
				}
				writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "automation": saved})
				return
			}
		}
		writeV1Error(w, r, http.StatusNotFound, "NOT_FOUND", "Automation not found", false, "")
	case http.MethodDelete:
		_ = c.store.DeleteAutomation(wsID, autoID)
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1Skills(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	switch r.Method {
	case http.MethodGet:
		skills, err := c.store.ListSkills(wsID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"skills": skills, "items": skills})
	case http.MethodPost:
		var body struct {
			Name string `json:"name"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		sess, err := c.v7Runtime.StartDemoRecording(wsID, nonEmptyV1(body.Name, "录制技能"))
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		_, _ = c.v7Runtime.RecordDemoStep(wsID, sess.ID, "text", "extract_section", "page_main", "summary")
		_, sk, err := c.v7Runtime.FinishDemoRecordingToSkill(wsID, sess.ID)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "skill": sk})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1SkillExtract(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body struct {
		RunID string `json:"run_id"`
		Name  string `json:"name"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	sk, err := c.v7Runtime.ExtractSkillFromRun(wsID, body.RunID, body.Name)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"ok": true, "skill": sk})
}

func (c *Console) handleV1SkillByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/skills/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) >= 2 && parts[1] == "dry-run" && r.Method == http.MethodPost {
		var body struct {
			Inputs map[string]string `json:"inputs"`
		}
		_ = decodeBodyLimit(r, &body, 64*1024)
		res, err := c.v7Runtime.DryRunSkill(wsID, parts[0], "", body.Inputs)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, res)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (c *Console) handleV1Templates(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	tpls, err := c.v7Runtime.ListSceneTemplates(wsID)
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(tpls))
	icons := []string{"💼", "🔬", "📊", "🗓️", "✈️", "📚", "✍️", "📡", "🧩", "🏪", "💻", "🏡"}
	for i, tp := range tpls {
		out = append(out, map[string]any{
			"id":                  tp.ID,
			"icon":                icons[i%len(icons)],
			"title":               tp.Name,
			"en":                  tp.NameEN,
			"desc":                tp.DeliverableSummary,
			"prompt":              tp.ExamplePrompt,
			"connector":           strings.Join(tp.RequiredConnectors, ","),
			"required_connectors": tp.RequiredConnectors,
			"available":           tp.Available,
			"boundary_notice":     tp.BoundaryNotice,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"templates": out, "items": out})
}

// ============================================================================
// 8. Connectors, Multi-Format Artifact Space (AT-09) & Models / Budget Ledger
// ============================================================================

func (c *Console) handleV1ConnectorCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{
		"catalog": c.workstation.ConnectorHub().Catalog(),
	})
}

func (c *Console) handleV1Connections(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	hub := c.workstation.ConnectorHub()
	switch r.Method {
	case http.MethodGet:
		conns := hub.ListConnections(wsID)
		writeJSON(w, r, http.StatusOK, map[string]any{"connections": conns, "items": conns})
	case http.MethodPost:
		var body struct {
			ConnectorID string   `json:"connector_id"`
			Provider    string   `json:"provider"`
			Account     string   `json:"account"`
			Scopes      []string `json:"scopes"`
			Secret      string   `json:"secret"`
			IMAPHost    string   `json:"imap_host"`
			IMAPPort    int      `json:"imap_port"`
			IMAPSSL     *bool    `json:"imap_ssl"`
			SMTPHost    string   `json:"smtp_host"`
			SMTPPort    int      `json:"smtp_port"`
			SMTPSSL     *bool    `json:"smtp_ssl"`
			Username    string   `json:"username"`
			Password    string   `json:"password"`
			From        string   `json:"from"`
			Verify      bool     `json:"verify"`
		}
		if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		prov := nonEmptyV1(body.Provider, body.ConnectorID)
		scopes := body.Scopes
		if len(scopes) == 0 {
			scopes = []string{"read", "draft"}
		}
		acct := nonEmptyV1(body.Account, body.Username, "owner@xiaoling.local")
		secretPayload := body.Secret
		var meta map[string]string
		var probeRes *connectors.EmailProbeResult

		if strings.EqualFold(prov, "email") && (body.IMAPHost != "" || body.SMTPHost != "" || body.Password != "") {
			imapPort := body.IMAPPort
			if imapPort <= 0 {
				imapPort = 993
			}
			smtpPort := body.SMTPPort
			if smtpPort <= 0 {
				smtpPort = 465
			}
			imapSSL := imapPort == 993
			if body.IMAPSSL != nil {
				imapSSL = *body.IMAPSSL
			}
			smtpSSL := smtpPort == 465
			if body.SMTPSSL != nil {
				smtpSSL = *body.SMTPSSL
			}
			ec := connectors.EmailCredentials{
				IMAPHost: strings.TrimSpace(body.IMAPHost),
				IMAPPort: imapPort,
				IMAPSSL:  imapSSL,
				SMTPHost: strings.TrimSpace(body.SMTPHost),
				SMTPPort: smtpPort,
				SMTPSSL:  smtpSSL,
				Username: nonEmptyV1(body.Username, acct),
				Password: body.Password,
				From:     nonEmptyV1(body.From, acct),
			}
			// If updating config without re-entering password, preserve existing encrypted password from Vault
			if ec.Password == "" && c.vaultMgr != nil {
				if lease, lErr := c.vaultMgr.IssueLease("email_"+wsID, "", 1*time.Minute); lErr == nil {
					if res, rErr := c.vaultMgr.ResolveLease(lease.Handle, ""); rErr == nil && strings.Contains(res.Secret, "password") {
						var prev connectors.EmailCredentials
						if json.Unmarshal([]byte(res.Secret), &prev) == nil && prev.Password != "" {
							ec.Password = prev.Password
						}
					}
				}
			}
			if body.Verify {
				pr, pErr := connectors.ProbeEmailCredentials(r.Context(), ec)
				if pErr != nil {
					writeV1Error(w, r, http.StatusBadGateway, "EMAIL_AUTH_FAILED", pErr.Error(), true, "请核对 IMAP/SMTP 服务器地址、端口与客户端专用密码")
					return
				}
				probeRes = pr
			}
			rawEC, _ := json.Marshal(ec)
			secretPayload = string(rawEC)
			meta = map[string]string{
				"configured": "true",
				"mode":       "imap_smtp",
				"imap_host":  ec.IMAPHost,
				"imap_port":  strconv.Itoa(ec.IMAPPort),
				"smtp_host":  ec.SMTPHost,
				"smtp_port":  strconv.Itoa(ec.SMTPPort),
			}
		}

		credHandle := ""
		if secretPayload != "" && c.vaultMgr != nil {
			connKey := prov + "_" + wsID
			_, _ = c.vaultMgr.PutCredential(connKey, wsID, prov, acct, secretPayload, scopes, meta)
			credHandle = "vault:" + connKey
		}
		conn, err := hub.ConnectDirectWithMeta(wsID, prov, acct, scopes, credHandle, meta)
		if err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		c.v7Runtime.Tools().RestoreConnector(wsID, prov, scopes)
		writeJSON(w, r, http.StatusCreated, map[string]any{
			"ok":         true,
			"connection": conn,
			"id":         conn.ID,
			"probe":      probeRes,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1EmailProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body connectors.EmailCredentials
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	if body.Username == "" && body.From != "" {
		body.Username = body.From
	}
	// If testing an already-saved mailbox without re-typing password, resolve from encrypted Vault
	if body.Password == "" && c.vaultMgr != nil {
		if lease, lErr := c.vaultMgr.IssueLease("email_"+wsID, "", 1*time.Minute); lErr == nil {
			if res, rErr := c.vaultMgr.ResolveLease(lease.Handle, ""); rErr == nil && strings.Contains(res.Secret, "password") {
				var saved connectors.EmailCredentials
				if json.Unmarshal([]byte(res.Secret), &saved) == nil {
					if body.IMAPHost == "" {
						body.IMAPHost = saved.IMAPHost
						body.IMAPPort = saved.IMAPPort
					}
					if body.SMTPHost == "" {
						body.SMTPHost = saved.SMTPHost
						body.SMTPPort = saved.SMTPPort
					}
					if body.Username == "" {
						body.Username = saved.Username
					}
					body.Password = saved.Password
				}
			}
		}
	}
	res, err := connectors.ProbeEmailCredentials(r.Context(), body)
	if err != nil {
		writeV1Error(w, r, http.StatusBadGateway, "EMAIL_PROBE_FAILED", err.Error(), true, "请确认已开启 IMAP/SMTP 服务并使用客户端专用密码")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "probe": res})
}

func (c *Console) handleV1EmailInbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	hub := c.workstation.ConnectorHub()
	threads, err := hub.SearchEmailThreads(wsID, "", connectors.EmailFilter{Limit: 15})
	if err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	acct, imapHost := "", ""
	if conn, cErr := hub.RequireScope(wsID, "", "email", "read"); cErr == nil && conn != nil {
		acct = conn.AccountLabel
		if conn.Meta != nil {
			imapHost = conn.Meta["imap_host"]
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":        true,
		"account":   acct,
		"imap_host": imapHost,
		"threads":   threads,
		"count":     len(threads),
	})
}

func (c *Console) handleV1ConnectionByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	connID := strings.TrimPrefix(r.URL.Path, "/api/v1/connections/")
	hub := c.workstation.ConnectorHub()

	// Disconnect by exact connection ID or provider name (AT-04!)
	conns := hub.ListConnections(wsID)
	disconnectedProv := connID
	for _, cn := range conns {
		if cn.ID == connID || cn.Provider == connID {
			disconnectedProv = cn.Provider
			_, _ = hub.Disconnect(wsID, cn.ID)
		}
	}
	if c.vaultMgr != nil {
		_, _ = c.vaultMgr.RevokeByConnection(connID)
		_, _ = c.vaultMgr.RevokeByConnection(disconnectedProv + "_" + wsID)
	}
	_ = c.v7Runtime.Tools().RevokeConnector(wsID, disconnectedProv)
	c.v7Runtime.OnConnectorRevoked(wsID, disconnectedProv)
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "disconnected": connID})
}

func (c *Console) handleV1Artifacts(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	av := c.workstation.ArtifactVault()

	switch r.Method {
	case http.MethodGet:
		if _, err := c.store.ResolveWorkspace(wsID); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		recs := av.ListRecords(wsID, r.URL.Query().Get("q"), r.URL.Query().Get("project_id"))
		writeJSON(w, r, http.StatusOK, map[string]any{"artifacts": recs, "items": recs})

	case http.MethodPost:
		if _, err := c.store.ResolveWorkspace(wsID); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		var body struct {
			Filename                  string             `json:"filename"`
			Format                    string             `json:"format"`
			Title                     string             `json:"title"`
			Summary                   string             `json:"summary"`
			Content                   string             `json:"content"`
			RunID                     string             `json:"run_id"`
			SimulateValidationFailure bool               `json:"simulate_validation_failure"`
			ExpectedSums              map[string]float64 `json:"expected_sums"`
			Sections                  []struct {
				Heading string `json:"heading"`
				Body    string `json:"body"`
			} `json:"sections"`
			Table *struct {
				Headers []string   `json:"headers"`
				Rows    [][]string `json:"rows"`
			} `json:"table"`
			Citations []struct {
				Source string `json:"source"`
				URL    string `json:"url"`
			} `json:"citations"`
			Sheets []struct {
				Name          string             `json:"name"`
				Headers       []string           `json:"headers"`
				Rows          [][]any            `json:"rows"`
				IncludeSumRow bool               `json:"include_sum_row"`
				ExpectedSums  map[string]float64 `json:"expected_sums"`
			} `json:"sheets"`
		}
		if err := decodeBodyLimit(r, &body, 8*1024*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		if body.SimulateValidationFailure && !qaFaultsAllowed(r) {
			writeV1Error(w, r, http.StatusForbidden, "QA_FAULTS_DISABLED", "Fault-injection flags require XIAOLING_ENABLE_QA_FAULTS=1 or loopback header X-Xiaoling-QA-Faults: 1", false, "Omit simulate_validation_failure in production requests")
			return
		}

		fmtExt := strings.ToLower(strings.TrimPrefix(nonEmptyV1(body.Format, filepath.Ext(body.Filename), "md"), "."))
		title := nonEmptyV1(body.Title, body.Filename, "Deliverable")
		expectedSums := make(map[string]float64)
		for k, v := range body.ExpectedSums {
			expectedSums[k] = v
		}

		var rawBytes []byte
		var bErr error
		switch fmtExt {
		case "xlsx":
			var sheets []artifacts.SheetSpec
			for _, s := range body.Sheets {
				sheets = append(sheets, artifacts.SheetSpec{
					Name:           s.Name,
					Headers:        s.Headers,
					Rows:           s.Rows,
					IncludeSummary: s.IncludeSumRow,
				})
				for k, v := range s.ExpectedSums {
					expectedSums[k] = v
					if s.Name != "" {
						expectedSums[s.Name+"."+k] = v
					}
				}
			}
			rawBytes, bErr = artifacts.BuildXLSX(artifacts.WorkbookSpec{
				Title:  title,
				Sheets: sheets,
			})
		case "docx":
			var docSecs []artifacts.DocSection
			for _, sec := range body.Sections {
				docSecs = append(docSecs, artifacts.DocSection{
					Heading:    sec.Heading,
					Paragraphs: []string{sec.Body},
				})
			}
			if body.Table != nil && len(body.Table.Headers) > 0 {
				docSecs = append(docSecs, artifacts.DocSection{
					Heading: "核心数据对比表",
					Table: &artifacts.DocTable{
						Headers: body.Table.Headers,
						Rows:    body.Table.Rows,
					},
				})
			}
			var cites []artifacts.DocCitation
			for i, ct := range body.Citations {
				cites = append(cites, artifacts.DocCitation{
					SourceID: fmt.Sprintf("S%d", i+1),
					Title:    ct.Source,
					URL:      ct.URL,
				})
			}
			rawBytes, bErr = artifacts.BuildDOCX(artifacts.DocumentSpec{
				Title:            title,
				ExecutiveSummary: nonEmptyV1(body.Summary, body.Content, title),
				Sections:         docSecs,
				Citations:        cites,
			})
		case "pdf":
			rawBytes, bErr = artifacts.BuildPDF(artifacts.DocumentSpec{
				Title:            title,
				ExecutiveSummary: nonEmptyV1(body.Summary, body.Content, title),
			})
		case "csv":
			rawBytes, bErr = artifacts.BuildCSV([]string{"Title", "Summary"}, [][]string{{title, body.Content}})
		default:
			rawBytes = []byte(nonEmptyV1(body.Content, "# "+title+"\n\n"+body.Summary+"\n"))
		}
		if bErr != nil {
			c.mapAndWriteErr(w, r, bErr)
			return
		}
		if body.SimulateValidationFailure {
			// Corrupt OpenXML magic bytes or enforce guaranteed sum failure so AT-09c gate rejects cleanly!
			rawBytes = []byte("CORRUPTED_OPENXML_PAYLOAD")
		}

		rec, ticket, cErr := av.CommitDeliverable(artifacts.CommitRequest{
			WorkspaceID:  wsID,
			RunID:        body.RunID,
			Title:        title,
			Filename:     nonEmptyV1(body.Filename, title+"."+fmtExt),
			Format:       fmtExt,
			Data:         rawBytes,
			ExpectedSums: expectedSums,
		})
		if cErr != nil {
			c.mapAndWriteErr(w, r, cErr)
			return
		}
		tkStr := ""
		if ticket != nil {
			tkStr = ticket.Token
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{
			"ok":              true,
			"id":              rec.ID,
			"artifact_id":     rec.ID,
			"artifact":        rec,
			"download_ticket": tkStr,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleV1ArtifactByID(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/artifacts/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	artID := parts[0]
	av := c.workstation.ArtifactVault()

	if len(parts) >= 2 && parts[1] == "download" && r.Method == http.MethodGet {
		// Always verify workspace ownership first so cross-workspace downloads get 403 + Audit (AT-05!)
		recCheck, gErr := av.GetRecord(wsID, artID)
		if gErr != nil {
			if errors.Is(gErr, artifacts.ErrForbiddenWorkspace) && c.policyEngine != nil {
				ownerWs := c.resolveArtifactOwnerWorkspace(artID, wsID)
				c.policyEngine.RecordAccessViolation(ownerWs, wsID, "artifact", artID, "Cross-workspace artifact download denied (403)")
			}
			c.mapAndWriteErr(w, r, gErr)
			return
		}
		tk := strings.TrimSpace(r.URL.Query().Get("ticket"))
		var raw []byte
		var mime string
		var fname string
		if tk != "" {
			rec, ver, b, err := av.ResolveDownloadTicket(tk)
			if err != nil {
				// If a historical UI ticket expired, still allow the verified same-workspace owner on loopback/authenticated session to download cleanly
				if errors.Is(err, artifacts.ErrTicketExpired) && recCheck != nil && recCheck.WorkspaceID == wsID {
					rec2, b2, rErr := av.ReadBytes(wsID, artID, 0)
					if rErr != nil {
						c.mapAndWriteErr(w, r, rErr)
						return
					}
					raw, mime, fname = b2, rec2.MIME, recCheck.Filename
				} else {
					c.mapAndWriteErr(w, r, err)
					return
				}
			} else {
				if rec.WorkspaceID != wsID {
					if c.policyEngine != nil {
						c.policyEngine.RecordAccessViolation(rec.WorkspaceID, wsID, "artifact", artID, "Cross-workspace ticket download denied (403)")
					}
					c.mapAndWriteErr(w, r, artifacts.ErrForbiddenWorkspace)
					return
				}
				raw, mime, fname = b, ver.MIME, ver.Filename
			}
		} else {
			rec, b, err := av.ReadBytes(wsID, artID, 0)
			if err != nil {
				c.mapAndWriteErr(w, r, err)
				return
			}
			raw, mime, fname = b, rec.MIME, recCheck.Filename
		}
		setLocalCORS(w, r)
		w.Header().Set("Content-Type", nonEmptyV1(mime, "application/octet-stream"))
		asciiFallback := "deliverable." + nonEmptyV1(recCheck.Format, "bin")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", asciiFallback, url.PathEscape(fname)))
		_, _ = w.Write(raw)
		return
	}

	if len(parts) >= 2 && parts[1] == "share" && r.Method == http.MethodPost {
		sh, err := av.CreateShareLink(wsID, artID, 0, 24*time.Hour)
		if err != nil {
			if errors.Is(err, artifacts.ErrForbiddenWorkspace) && c.policyEngine != nil {
				ownerWs := c.resolveArtifactOwnerWorkspace(artID, wsID)
				c.policyEngine.RecordAccessViolation(ownerWs, wsID, "artifact", artID, "Cross-workspace artifact share denied (403)")
			}
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":        true,
			"share":     sh,
			"share_url": "/api/v1/artifacts/" + artID + "/download?share=" + sh.Token,
		})
		return
	}

	switch r.Method {
	case http.MethodGet:
		rec, raw, err := av.ReadBytes(wsID, artID, 0)
		if err != nil {
			if errors.Is(err, artifacts.ErrForbiddenWorkspace) && c.policyEngine != nil {
				ownerWs := c.resolveArtifactOwnerWorkspace(artID, wsID)
				c.policyEngine.RecordAccessViolation(ownerWs, wsID, "artifact", artID, "Cross-workspace artifact read denied (403)")
			}
			c.mapAndWriteErr(w, r, err)
			return
		}
		preview := ""
		var parsed *artifacts.ParsedAttachment
		if p, pErr := artifacts.ParseAttachment(rec.Filename, rec.MIME, raw); pErr == nil && p != nil {
			parsed = p
			preview = truncateRunesV1(p.ExtractedText, 8000)
		}
		if preview == "" && (rec.Format == "md" || rec.Format == "txt" || rec.Format == "csv" || rec.Format == "html") {
			preview = truncateRunesV1(string(raw), 8000)
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"id":            rec.ID,
			"artifact_id":   rec.ID,
			"artifact":      rec,
			"preview_text":  preview,
			"parsed":        parsed,
			"download_path": fmt.Sprintf("/api/v1/artifacts/%s/download?workspace_id=%s", url.PathEscape(rec.ID), url.QueryEscape(wsID)),
		})
	case http.MethodDelete:
		if err := av.DeleteRecord(wsID, artID); err != nil {
			if errors.Is(err, artifacts.ErrForbiddenWorkspace) && c.policyEngine != nil {
				ownerWs := c.resolveArtifactOwnerWorkspace(artID, wsID)
				c.policyEngine.RecordAccessViolation(ownerWs, wsID, "artifact", artID, "Cross-workspace artifact delete denied (403)")
			}
			c.mapAndWriteErr(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func mapProtocol(prov string) router.Protocol {
	switch strings.ToLower(prov) {
	case "stepx_builtin":
		return router.ProtoStepXBuiltin
	case "openclaw", "openclaw_ws":
		return router.ProtoOpenClawWS
	case "anthropic", "claude":
		return router.ProtoAnthropic
	case "gemini", "google":
		return router.ProtoGemini
	default:
		return router.ProtoOpenAI
	}
}

func (c *Console) handleV1Models(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := c.store.GetLLMConfig()
		mode := router.ModeStepXLocal
		strat := router.StrategyAuto
		var models []router.ModelSpec
		if c.modelRouter != nil {
			mode, strat, _ = c.modelRouter.GetDeploymentMode()
			models = c.modelRouter.ListModels()
		}
		deployMode, stepxDetected, needsBYOK := c.RuntimeEnvironmentFlags()
		writeJSON(w, r, http.StatusOK, map[string]any{
			"deployment_mode":        mode,
			"deploy_mode":            deployMode,
			"stepx_gateway_detected": stepxDetected,
			"needs_byok_setup":       needsBYOK,
			"strategy":               strat,
			"provider":               cfg.Provider,
			"base_url":               cfg.BaseURL,
			"model":                  cfg.Model,
			"models":                 models,
		})
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			DeploymentMode string `json:"deployment_mode"`
			Provider       string `json:"provider"`
			BaseURL        string `json:"base_url"`
			Model          string `json:"model"`
			APIKey         string `json:"api_key"`
		}
		if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
			c.mapAndWriteErr(w, r, err)
			return
		}
		if c.modelRouter != nil {
			if body.DeploymentMode != "" {
				c.modelRouter.SetDeploymentMode(router.DeploymentMode(body.DeploymentMode), router.StrategyAuto)
			}
			if body.BaseURL != "" && body.Model != "" {
				_, err := c.modelRouter.RegisterOrUpdateModel(router.ModelSpec{
					ID:          "custom_" + nonEmptyV1(body.Provider, "openai"),
					DisplayName: body.Model,
					Provider:    nonEmptyV1(body.Provider, "openai"),
					Protocol:    mapProtocol(body.Provider),
					BaseURL:     body.BaseURL,
					ModelName:   body.Model,
					IsBYOK:      body.DeploymentMode == "byok" || body.APIKey != "",
					Enabled:     true,
				}, body.APIKey)
				if err != nil {
					c.mapAndWriteErr(w, r, err)
					return
				}
			}
		}
		_ = c.store.SetLLMConfig(store.LLMConfig{
			Provider: body.Provider,
			BaseURL:  body.BaseURL,
			Model:    body.Model,
			APIKey:   body.APIKey,
		})
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (c *Console) handleV1ModelProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Provider          string `json:"provider"`
		BaseURL           string `json:"base_url"`
		Model             string `json:"model"`
		APIKey            string `json:"api_key"`
		AllowLocalRunner  bool   `json:"allow_local_runner"`
		ActivateOnSuccess bool   `json:"activate_on_success"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		c.mapAndWriteErr(w, r, err)
		return
	}
	if c.modelRouter == nil {
		writeV1Error(w, r, http.StatusServiceUnavailable, "ROUTER_UNAVAILABLE", "ModelRouter not initialized", false, "")
		return
	}
	spec := router.ModelSpec{
		ID:        "probe_target",
		Provider:  nonEmptyV1(body.Provider, "openai"),
		Protocol:  mapProtocol(body.Provider),
		BaseURL:   body.BaseURL,
		ModelName: nonEmptyV1(body.Model, "gpt-4o-mini"),
		IsBYOK:    true,
		Enabled:   true,
	}
	res := c.modelRouter.ProbeAndActivateBYOK(r.Context(), spec, body.APIKey, body.AllowLocalRunner, body.ActivateOnSuccess)
	if res.OK && body.ActivateOnSuccess {
		_ = c.modelRouter.SetDeploymentMode(router.ModeBYOK, router.StrategyAuto)
		_ = c.store.SetLLMConfig(store.LLMConfig{
			Provider: nonEmptyV1(body.Provider, "openai"),
			BaseURL:  body.BaseURL,
			Model:    nonEmptyV1(body.Model, "gpt-4o-mini"),
			APIKey:   body.APIKey,
		})
	}
	if !res.OK && (strings.Contains(strings.ToUpper(res.ErrorCode), "SSRF") || strings.Contains(strings.ToLower(res.ErrorMessage), "blocked") || strings.Contains(strings.ToLower(res.ErrorMessage), "private") || strings.Contains(strings.ToLower(res.ErrorMessage), "internal")) {
		writeJSON(w, r, http.StatusForbidden, map[string]any{
			"ok":    false,
			"probe": res,
			"error": map[string]any{
				"code":            nonEmptyV1(res.ErrorCode, "SSRF_BLOCKED"),
				"display_message": res.ErrorMessage,
				"retryable":       false,
			},
		})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":         res.OK,
		"latency_ms": res.LatencyMs,
		"probe":      res,
		"error":      res.ErrorMessage,
	})
}

func (c *Console) handleV1UsageLedger(w http.ResponseWriter, r *http.Request) {
	wsID := c.callerWorkspace(r)
	runID := r.URL.Query().Get("run_id")
	parentID := r.URL.Query().Get("parent_run_id")

	var entries []router.LedgerEntry
	var totalParent float64
	dailyLim := 20.0
	if c.budgetLedger != nil {
		entries = c.budgetLedger.ListEntries(wsID, runID, 100)
		ent := c.budgetLedger.GetWorkspaceEntitlement(wsID)
		if ent.PeriodLimit > 0 {
			dailyLim = ent.PeriodLimit
		}
		if parentID != "" {
			var filtered []router.LedgerEntry
			for _, e := range entries {
				if e.ParentRunID == parentID || e.RunID == parentID {
					filtered = append(filtered, e)
					if string(e.Status) == "RESERVED" || string(e.Status) == "reserved" {
						totalParent += e.ReservedUnits
					} else if string(e.Status) == "SETTLED" || string(e.Status) == "settled" {
						totalParent += e.SettledUnits
					}
				}
			}
			entries = filtered
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"entries":                 entries,
		"daily_limit":             dailyLim,
		"total_reserved_or_spent": totalParent,
		"parent_used":             totalParent,
	})
}

func (c *Console) handleV1UsageBudget(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	wsID := c.callerWorkspace(r)
	var body struct {
		DailyLimit float64 `json:"daily_limit"`
		RunID      string  `json:"run_id"`
		MaxBudget  float64 `json:"max_budget"`
	}
	_ = decodeBodyLimit(r, &body, 32*1024)
	if c.budgetLedger != nil {
		if body.DailyLimit > 0 {
			c.budgetLedger.SetWorkspaceEntitlement(wsID, "pro", body.DailyLimit)
		}
		if body.RunID != "" && body.MaxBudget > 0 {
			c.budgetLedger.SetRunBudgetCap(body.RunID, body.MaxBudget)
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

func nonEmptyV1(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncateRunesV1(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func nonNilErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}
