package store

import (
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrForbidden       = errors.New("FORBIDDEN: cross-workspace or unauthorized access denied")
	ErrNotFound        = errors.New("NOT_FOUND: requested resource does not exist")
	ErrVersionConflict = errors.New("CONFLICT: state version mismatch (CAS failed)")
	ErrSecretRejected  = errors.New("POLICY_DENIED: credentials, OTPs, and secret keys cannot be stored in memory")
	ErrInvalidInput    = errors.New("INVALID_INPUT: missing or malformed parameters")
)

// RunState enumerates the deterministic 12+ lifecycle states defined in PRD Section 26.
type RunState string

const (
	RunStateCreated      RunState = "CREATED"
	RunStatePlanning     RunState = "PLANNING"
	RunStateWaitInput    RunState = "WAIT_INPUT"
	RunStateQueued       RunState = "QUEUED"
	RunStateRunning      RunState = "RUNNING"
	RunStateWaitApproval RunState = "WAIT_APPROVAL"
	RunStateWaitExternal RunState = "WAIT_EXTERNAL"
	RunStatePaused       RunState = "PAUSED"
	RunStateVerifying    RunState = "VERIFYING"
	RunStateUnknown      RunState = "UNKNOWN"
	RunStateSucceeded    RunState = "SUCCEEDED"
	RunStatePartial      RunState = "PARTIAL"
	RunStateFailed       RunState = "FAILED"
	RunStateCancelled    RunState = "CANCELLED"
	RunStateExpired      RunState = "EXPIRED"
)

func (s RunState) IsTerminal() bool {
	switch s {
	case RunStateSucceeded, RunStatePartial, RunStateFailed, RunStateCancelled, RunStateExpired:
		return true
	default:
		return false
	}
}

func (s RunState) IsActiveExecution() bool {
	switch s {
	case RunStatePlanning, RunStateQueued, RunStateRunning, RunStateVerifying:
		return true
	default:
		return false
	}
}

// IsLegalRunTransition enforces PRD Section 26 deterministic state transitions.
func IsLegalRunTransition(from, to RunState) bool {
	if from == to {
		return true
	}
	if from.IsTerminal() {
		return false
	}
	switch from {
	case RunStateCreated:
		return to == RunStatePlanning || to == RunStateCancelled
	case RunStatePlanning:
		return to == RunStateWaitInput || to == RunStateQueued || to == RunStateFailed || to == RunStateCancelled
	case RunStateWaitInput:
		return to == RunStatePlanning || to == RunStateQueued || to == RunStateCancelled || to == RunStateExpired
	case RunStateQueued:
		return to == RunStateRunning || to == RunStatePaused || to == RunStateWaitApproval || to == RunStateCancelled
	case RunStateRunning:
		return to == RunStateWaitApproval || to == RunStateWaitExternal || to == RunStatePaused ||
			to == RunStateVerifying || to == RunStateFailed || to == RunStateCancelled || to == RunStateUnknown
	case RunStateWaitApproval:
		return to == RunStateQueued || to == RunStatePlanning || to == RunStatePaused || to == RunStateCancelled || to == RunStateExpired
	case RunStateWaitExternal:
		return to == RunStateQueued || to == RunStateVerifying || to == RunStatePaused || to == RunStateFailed || to == RunStateCancelled || to == RunStateExpired
	case RunStatePaused:
		return to == RunStateQueued || to == RunStatePlanning || to == RunStateCancelled
	case RunStateVerifying:
		return to == RunStateSucceeded || to == RunStatePartial || to == RunStateFailed || to == RunStateUnknown
	case RunStateUnknown:
		// UNKNOWN may ONLY transition to terminal states after receipt reconciliation or manual review (never back to RUNNING/QUEUED!)
		return to == RunStateSucceeded || to == RunStatePartial || to == RunStateFailed
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// Account, Onboarding, Workspaces, Sessions & Privacy (ACC-01..06, SEC-03..05)
// ---------------------------------------------------------------------------

type WorkspaceInfo struct {
	ID          string    `json:"id"` // e.g. "personal", "work", "ws_xxx"
	OwnerUserID string    `json:"owner_user_id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"` // personal | work | team
	Role        string    `json:"role"` // owner | restricted_member
	CreatedAt   time.Time `json:"created_at"`
}

type PrivacySettings struct {
	AllowModelTraining    bool     `json:"allow_model_training"` // default false (ACC-05)
	AllowTelemetry        bool     `json:"allow_telemetry"`      // default false
	AllowProactiveService bool     `json:"allow_proactive_service"`
	AllowMemoryProposals  bool     `json:"allow_memory_proposals"`
	QuietHoursStart       string   `json:"quiet_hours_start"` // e.g. "22:30"
	QuietHoursEnd         string   `json:"quiet_hours_end"`   // e.g. "08:00"
	DailySuggestionLimit  int      `json:"daily_suggestion_limit"`
	DNDEnabled            bool     `json:"dnd_enabled"`
	EmergencyBypassDND    bool     `json:"emergency_bypass_dnd"`
	BlockedTopics         []string `json:"blocked_topics,omitempty"`
}

type UserProfile struct {
	UserID              string          `json:"user_id"`
	ActiveWorkspaceID   string          `json:"active_workspace_id"`
	DisplayName         string          `json:"display_name"`
	PreferredAddress    string          `json:"preferred_address"`
	Email               string          `json:"email,omitempty"`
	Region              string          `json:"region"`
	Language            string          `json:"language"`        // zh-CN | en-US
	Timezone            string          `json:"timezone"`        // IANA name e.g. Asia/Shanghai
	PreferredUnits      string          `json:"preferred_units"` // metric | imperial
	NotifyDigestWindow  string          `json:"notify_digest_window"`
	CommStyle           string          `json:"comm_style"` // concise | balanced | thorough
	OnboardingCompleted bool            `json:"onboarding_completed"`
	OnboardingUseCases  []string        `json:"onboarding_use_cases,omitempty"`
	TermsAcceptedAt     *time.Time      `json:"terms_accepted_at,omitempty"`
	Privacy             PrivacySettings `json:"privacy"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

type DeviceSession struct {
	SessionID    string    `json:"session_id"`
	UserID       string    `json:"user_id"`
	DeviceName   string    `json:"device_name"`
	Platform     string    `json:"platform"` // android | ios | web
	TokenHash    string    `json:"token_hash,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	Revoked      bool      `json:"revoked"`
}

type TimezoneShiftImpact struct {
	ScheduleID  string    `json:"schedule_id"`
	Title       string    `json:"title"`
	OldTimezone string    `json:"old_timezone"`
	NewTimezone string    `json:"new_timezone"`
	OldNextAt   time.Time `json:"old_next_at"`
	NewNextAt   time.Time `json:"new_next_at"`
}

// ---------------------------------------------------------------------------
// Chat Revisions, Attachments, Timeline Events & Notifications (CHAT-01..05, UX-01..04)
// ---------------------------------------------------------------------------

type MessageRevision struct {
	Revision int       `json:"revision"`
	Content  string    `json:"content"`
	EditedAt time.Time `json:"edited_at"`
}

type AttachmentRef struct {
	ID              string   `json:"id"`
	Filename        string   `json:"filename"`
	MIME            string   `json:"mime"`
	SizeBytes       int64    `json:"size_bytes"`
	ArtifactID      string   `json:"artifact_id,omitempty"`
	Summary         string   `json:"summary,omitempty"`
	Locators        []string `json:"locators,omitempty"` // page or sheet names (CHAT-03)
	HasMacroWarning bool     `json:"has_macro_warning,omitempty"`
}

type TimelineEvent struct {
	EventID     string          `json:"event_id"`
	Seq         int64           `json:"seq"`
	WorkspaceID string          `json:"workspace_id"`
	Type        string          `json:"type"` // message.created | message.edited | run.updated | approval.requested | takeover.requested | automation.fired | connector.revoked | emergency.stopped
	ThreadID    string          `json:"thread_id,omitempty"`
	RunID       string          `json:"run_id,omitempty"`
	ApprovalID  string          `json:"approval_id,omitempty"`
	Version     int64           `json:"version,omitempty"`
	TraceID     string          `json:"trace_id,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

type NotificationItem struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	Category    string    `json:"category"` // approval | takeover | task_done | task_failed | goal_review | system
	Title       string    `json:"title"`
	Body        string    `json:"body"` // redacted summary (never full email/payment/token)
	RunID       string    `json:"run_id,omitempty"`
	ApprovalID  string    `json:"approval_id,omitempty"`
	TakeoverID  string    `json:"takeover_id,omitempty"`
	ThreadID    string    `json:"thread_id,omitempty"`
	Read        bool      `json:"read"`
	ActionState string    `json:"action_state,omitempty"` // active | handled | expired
	CreatedAt   time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Sovereign Memory & Proposals (MEM-01..06)
// ---------------------------------------------------------------------------

type MemoryRevision struct {
	Version         int       `json:"version"`
	Content         string    `json:"content"`
	Confidence      string    `json:"confidence"`
	SourceMessageID string    `json:"source_message_id,omitempty"`
	SourceRunID     string    `json:"source_run_id,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	ReplacedAt      time.Time `json:"replaced_at"`
}

type MemoryProposal struct {
	ID                string     `json:"id"`
	WorkspaceID       string     `json:"workspace_id"`
	Kind              string     `json:"kind"` // fact | preference | project | rule | relation
	Category          string     `json:"category"`
	FieldKey          string     `json:"field_key,omitempty"`
	Title             string     `json:"title"`
	Content           string     `json:"content"`
	SuggestedScope    string     `json:"suggested_scope"` // task | project | global
	ProjectID         string     `json:"project_id,omitempty"`
	EvidenceMessageID string     `json:"evidence_message_id,omitempty"`
	EvidenceRunID     string     `json:"evidence_run_id,omitempty"`
	Fingerprint       string     `json:"fingerprint"`
	IsSensitive       bool       `json:"is_sensitive,omitempty"`
	ConflictMemoryID  string     `json:"conflict_memory_id,omitempty"`
	Status            string     `json:"status"` // pending | accepted | rejected
	CooldownUntil     *time.Time `json:"cooldown_until,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	DecidedAt         *time.Time `json:"decided_at,omitempty"`
}

type UsedMemorySummary struct {
	MemoryID        string `json:"memory_id"`
	Title           string `json:"title"`
	Scope           string `json:"scope"`
	Confidence      string `json:"confidence"`
	SourceMessageID string `json:"source_message_id,omitempty"`
	SourceRunID     string `json:"source_run_id,omitempty"`
}

// ---------------------------------------------------------------------------
// Master Agent Contract (GoalSpec), DAG Plan & Run Center (AGT-01..06, RUN-01..06)
// ---------------------------------------------------------------------------

type DeliverableSpec struct {
	Kind        string `json:"kind"` // md | docx | xlsx | csv | pdf | email_draft | calendar_event | briefing
	Title       string `json:"title"`
	Format      string `json:"format"`
	MustVerify  bool   `json:"must_verify"`
	Description string `json:"description,omitempty"`
}

type GoalSpec struct {
	Objective              string            `json:"objective"`
	Deliverables           []DeliverableSpec `json:"deliverables,omitempty"`
	Constraints            []string          `json:"constraints,omitempty"`
	InputRefs              []string          `json:"input_refs,omitempty"`
	ProjectID              string            `json:"project_id,omitempty"`
	Deadline               *time.Time        `json:"deadline,omitempty"`
	MaxCostBudget          float64           `json:"max_cost_budget"`
	MaxSteps               int               `json:"max_steps"`
	MaxDurationSec         int               `json:"max_duration_sec"`
	AcceptancePredicate    string            `json:"acceptance_predicate"`
	AllowedScopes          []string          `json:"allowed_scopes,omitempty"`
	Assumptions            []string          `json:"assumptions,omitempty"`
	ClarificationQuestions []string          `json:"clarification_questions,omitempty"`
	RequiresClarification  bool              `json:"requires_clarification,omitempty"`
}

type EvidenceRef struct {
	SourceID    string `json:"source_id"`
	Kind        string `json:"kind"` // url | email_thread | calendar_event | artifact | connector_receipt
	Title       string `json:"title"`
	URI         string `json:"uri,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	ClaimType   string `json:"claim_type,omitempty"` // fact | inference | recommendation | unverified
}

type ActionReceipt struct {
	ActionID      string    `json:"action_id"`
	StepID        string    `json:"step_id"`
	ConnectorID   string    `json:"connector_id"`
	Tool          string    `json:"tool"`
	Target        string    `json:"target"`
	ProviderRefID string    `json:"provider_ref_id"` // e.g. SMTP/IMAP message_id or Calendar event_id
	Status        string    `json:"status"`          // verified | unknown | failed
	Summary       string    `json:"summary"`
	VerifiedAt    time.Time `json:"verified_at"`
}

type PlanStep struct {
	StepID       string        `json:"step_id"`
	Index        int           `json:"index"`
	Title        string        `json:"title"`
	Description  string        `json:"description,omitempty"`
	AssignedRole string        `json:"assigned_role"` // researcher | doc_writer | inbox_steward | calendar_coord | web_executor | data_analyst | safety_reviewer
	ToolName     string        `json:"tool_name"`
	ConnectorID  string        `json:"connector_id,omitempty"`
	RiskLevel    string        `json:"risk_level"` // L0 | L1 | L2 | L3 | L4
	DependsOn    []string      `json:"depends_on,omitempty"`
	Idempotent   bool          `json:"idempotent"`
	EstCost      float64       `json:"est_cost"`
	Params       map[string]any `json:"params,omitempty"`
	State        string        `json:"state"` // pending | running | waiting_approval | waiting_external | succeeded | failed | skipped | unknown
	Summary      string        `json:"summary,omitempty"`
	OutputText   string        `json:"output_text,omitempty"`
	Evidence     []EvidenceRef `json:"evidence,omitempty"`
	ActionID     string        `json:"action_id,omitempty"`
	ApprovalID   string        `json:"approval_id,omitempty"`
	TakeoverID   string        `json:"takeover_id,omitempty"`
	ReceiptID    string        `json:"receipt_id,omitempty"`
	ArtifactID   string        `json:"artifact_id,omitempty"`
	SubRunID     string        `json:"sub_run_id,omitempty"`
	ErrorCode    string        `json:"error_code,omitempty"`
	ErrorMessage string        `json:"error_message,omitempty"`
	StartedAt    *time.Time    `json:"started_at,omitempty"`
	CompletedAt  *time.Time    `json:"completed_at,omitempty"`
	DurationMs   int64         `json:"duration_ms,omitempty"`
}

type RunPlan struct {
	Revision  int        `json:"revision"`
	Summary   string     `json:"summary"`
	Steps     []PlanStep `json:"steps"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type CrossReviewNote struct {
	ReviewerRole string   `json:"reviewer_role"`
	StepID       string   `json:"step_id,omitempty"`
	SubRunID     string   `json:"sub_run_id,omitempty"`
	Severity     string   `json:"severity"` // info | unverified_claim | source_conflict | policy_block
	Summary      string   `json:"summary"`
	Sources      []string `json:"sources,omitempty"`
}

type RunRecord struct {
	ID                string              `json:"id"`
	WorkspaceID       string              `json:"workspace_id"`
	ThreadID          string              `json:"thread_id,omitempty"`
	TriggerSource     string              `json:"trigger_source"` // chat | automation | goal | share | subagent | skill
	AutomationID      string              `json:"automation_id,omitempty"`
	OccurrenceID      string              `json:"occurrence_id,omitempty"`
	GoalID            string              `json:"goal_id,omitempty"`
	SkillID           string              `json:"skill_id,omitempty"`
	SkillVersion      string              `json:"skill_version,omitempty"`
	ParentRunID       string              `json:"parent_run_id,omitempty"`
	SubRunIDs         []string            `json:"sub_run_ids,omitempty"`
	AssignedAgentID   string              `json:"assigned_agent_id"`
	IdempotencyKey    string              `json:"idempotency_key,omitempty"`
	Title             string              `json:"title"`
	State             RunState            `json:"state"`
	Version           int64               `json:"version"` // monotonic CAS counter
	LeaseOwner        string              `json:"lease_owner,omitempty"`
	LeaseExpiresAt    *time.Time          `json:"lease_expires_at,omitempty"`
	CheckpointStepIdx int                 `json:"checkpoint_step_idx"`
	Contract          GoalSpec            `json:"contract"`
	Plan              RunPlan             `json:"plan"`
	PendingApprovalID string              `json:"pending_approval_id,omitempty"`
	PendingTakeoverID string              `json:"pending_takeover_id,omitempty"`
	UsedMemories      []UsedMemorySummary `json:"used_memories,omitempty"`
	ArtifactIDs       []string            `json:"artifact_ids,omitempty"`
	Evidence          []EvidenceRef       `json:"evidence,omitempty"`
	Receipts          []ActionReceipt     `json:"receipts,omitempty"`
	CrossReviews      []CrossReviewNote   `json:"cross_reviews,omitempty"`
	UnfinishedItems   []string            `json:"unfinished_items,omitempty"`
	LedgerID          string              `json:"ledger_id,omitempty"`
	ReservedBudget    float64             `json:"reserved_budget"`
	ActualCost        float64             `json:"actual_cost"`
	StepsExecuted     int                 `json:"steps_executed"`
	ModelUsed         string              `json:"model_used,omitempty"`
	ResultSummary     string              `json:"result_summary,omitempty"`
	ResultMarkdown    string              `json:"result_markdown,omitempty"`
	FailureCategory   string              `json:"failure_category,omitempty"` // network | auth | budget | site_policy | model | validation | policy_denied
	ErrorCode         string              `json:"error_code,omitempty"`
	RemediationHint   string              `json:"remediation_hint,omitempty"`
	UserRating        int                 `json:"user_rating,omitempty"`
	UserFeedback      string              `json:"user_feedback,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	UpdatedAt         time.Time           `json:"updated_at"`
	CompletedAt       *time.Time          `json:"completed_at,omitempty"`
}

// ---------------------------------------------------------------------------
// Digital Agent Team & Handoff Packets (TEAM-01..06, AGT-06)
// ---------------------------------------------------------------------------

type AgentRoleSpec struct {
	ID                 string    `json:"id"` // researcher | doc_writer | inbox_steward | calendar_coord | web_executor | data_analyst | safety_reviewer | custom_*
	WorkspaceID        string    `json:"workspace_id"`
	Name               string    `json:"name"`
	Title              string    `json:"title"`
	Responsibility     string    `json:"responsibility"`
	BuiltIn            bool      `json:"built_in"`
	Enabled            bool      `json:"enabled"`
	HealthStatus       string    `json:"health_status"` // healthy | busy | paused
	ToolAllowlist      []string  `json:"tool_allowlist"`
	ConnectorAllowlist []string  `json:"connector_allowlist,omitempty"`
	PreferredModel     string    `json:"preferred_model,omitempty"`
	MaxSubBudget       float64   `json:"max_sub_budget"`
	ActiveHours        string    `json:"active_hours,omitempty"` // e.g. "00:00-23:59"
	CompletedRuns      int       `json:"completed_runs"`
	LastRunID          string    `json:"last_run_id,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type HandoffPacket struct {
	PacketID            string    `json:"packet_id"`
	ParentRunID         string    `json:"parent_run_id"`
	SubRunID            string    `json:"sub_run_id"`
	FromAgentID         string    `json:"from_agent_id"`
	ToAgentID           string    `json:"to_agent_id"`
	Objective           string    `json:"objective"`
	InputRefs           []string  `json:"input_refs,omitempty"` // scoped references only — never full chat history or raw secrets!
	ExpectedFormat      string    `json:"expected_format"`
	AcceptancePredicate string    `json:"acceptance_predicate"`
	GrantedScopes       []string  `json:"granted_scopes,omitempty"`
	BudgetLimit         float64   `json:"budget_limit"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// ---------------------------------------------------------------------------
// Long-Term Goals & Proactive Suggestions (GOAL-01..06)
// ---------------------------------------------------------------------------

type GoalMilestone struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description,omitempty"`
	State       string     `json:"state"` // pending | in_progress | completed_unverified | verified
	LinkedRunID string     `json:"linked_run_id,omitempty"`
	ArtifactID  string     `json:"artifact_id,omitempty"`
	DueAt       *time.Time `json:"due_at,omitempty"`
	VerifiedBy  string     `json:"verified_by,omitempty"` // system_receipt | user_confirmed
	UpdatedAt   time.Time  `json:"updated_at"`
}

type GoalReviewEntry struct {
	ID            string    `json:"id"`
	Period        string    `json:"period"` // weekly | monthly | on_demand
	Summary       string    `json:"summary"`
	ProgressDelta int       `json:"progress_delta"`
	Blockers      []string  `json:"blockers,omitempty"`
	NextSteps     []string  `json:"next_steps,omitempty"`
	SpentBudget   float64   `json:"spent_budget"`
	CreatedAt     time.Time `json:"created_at"`
}

type LongTermGoal struct {
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	Title           string            `json:"title"`
	DesiredOutcome  string            `json:"desired_outcome"`
	Category        string            `json:"category"` // work | research | travel | learning | health | family
	Status          string            `json:"status"`   // active | paused | completed | cancelled
	ProgressPct     int               `json:"progress_pct"`
	Deadline        *time.Time        `json:"deadline,omitempty"`
	WeeklyBudget    float64           `json:"weekly_budget"`
	WeeklySpent     float64           `json:"weekly_spent"`
	ReviewCadence   string            `json:"review_cadence"` // weekly | monthly | off
	LinkedJourneyID string            `json:"linked_journey_id,omitempty"`
	AutomationIDs   []string          `json:"automation_ids,omitempty"`
	AllowedSources  []string          `json:"allowed_sources,omitempty"`
	Milestones      []GoalMilestone   `json:"milestones"`
	Reviews         []GoalReviewEntry `json:"reviews,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

type ProactiveSuggestion struct {
	ID               string     `json:"id"`
	WorkspaceID      string     `json:"workspace_id"`
	GoalID           string     `json:"goal_id,omitempty"`
	Category         string     `json:"category"`
	Title            string     `json:"title"`
	Rationale        string     `json:"rationale"`
	ProposedAction   string     `json:"proposed_action"`
	RequiresApproval bool       `json:"requires_approval"`
	DedupeKey        string     `json:"dedupe_key"`
	Status           string     `json:"status"` // pending | accepted | dismissed
	CooldownUntil    *time.Time `json:"cooldown_until,omitempty"`
	SpawnedRunID     string     `json:"spawned_run_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Server-Side Automations & Occurrences (AUTO-01..06)
// ---------------------------------------------------------------------------

type ConditionMonitorSpec struct {
	SourceKind      string     `json:"source_kind"` // public_web | email_signal | calendar_signal | news_topic
	Target          string     `json:"target"`      // URL, query, or sender/calendar filter
	Predicate       string     `json:"predicate"`   // contains | changed | price_below | free_slot
	ThresholdValue  string     `json:"threshold_value,omitempty"`
	PollMinutes     int        `json:"poll_minutes"`
	CooldownMinutes int        `json:"cooldown_minutes"`
	LastEvalState   bool       `json:"last_eval_state"` // edge-trigger memory: only fire on false -> true!
	LastSignalHash  string     `json:"last_signal_hash,omitempty"`
	LastFiredAt     *time.Time `json:"last_fired_at,omitempty"`
}

type AutomationOccurrence struct {
	OccurrenceID string    `json:"occurrence_id"`
	ScheduleID   string    `json:"schedule_id"`
	WorkspaceID  string    `json:"workspace_id"`
	ScheduledFor time.Time `json:"scheduled_for"`
	FiredAt      time.Time `json:"fired_at"`
	TriggerCause string    `json:"trigger_cause"` // scheduled | catchup | condition_edge | manual_test
	Status       string    `json:"status"`        // running | reminded | succeeded | waiting_approval | blocked_auth | skipped | failed
	RunID        string    `json:"run_id,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	Cost         float64   `json:"cost,omitempty"`
}

type AutomationRule struct {
	ID                   string                 `json:"id"`
	WorkspaceID          string                 `json:"workspace_id"`
	GoalID               string                 `json:"goal_id,omitempty"`
	Title                string                 `json:"title"`
	ActionMode           string                 `json:"action_mode"` // reminder | task_run
	TriggerKind          string                 `json:"trigger_kind"` // once | daily | weekly | monthly | workdays | interval | condition
	Timezone             string                 `json:"timezone"`     // IANA timezone e.g. Asia/Shanghai, America/New_York
	DSTPolicy            string                 `json:"dst_policy"`   // preserve_wall_clock
	OnceAt               *time.Time             `json:"once_at,omitempty"`
	Hour                 int                    `json:"hour"`
	Minute               int                    `json:"minute"`
	DaysOfWeek           []int                  `json:"days_of_week,omitempty"` // 0=Sun..6=Sat
	DayOfMonth           int                    `json:"day_of_month,omitempty"` // 1..31 (clamped to month end)
	EveryMinutes         int                    `json:"every_minutes,omitempty"`
	Condition            *ConditionMonitorSpec  `json:"condition,omitempty"`
	MissedPolicy         string                 `json:"missed_policy"`      // skip | merge_latest | catchup_once
	ConcurrencyPolicy    string                 `json:"concurrency_policy"` // skip_if_running | single_queue
	GoalTemplate         GoalSpec               `json:"goal_template"`
	ReminderText         string                 `json:"reminder_text,omitempty"`
	RequiredConnectors   []string               `json:"required_connectors,omitempty"`
	ExternalWriteAsDraft bool                   `json:"external_write_as_draft"` // AUTO-06: external sends ALWAYS draft + wait approval!
	Enabled              bool                   `json:"enabled"`
	PausedReason         string                 `json:"paused_reason,omitempty"`
	ValidUntil           *time.Time             `json:"valid_until,omitempty"`
	NextAt               *time.Time             `json:"next_at,omitempty"`
	LastFiredAt          *time.Time             `json:"last_fired_at,omitempty"`
	Occurrences          []AutomationOccurrence `json:"occurrences,omitempty"`
	CreatedAt            time.Time              `json:"created_at"`
	UpdatedAt            time.Time              `json:"updated_at"`
}

// ---------------------------------------------------------------------------
// Versioned Skills, Demo Recording & Scene Templates (SKL-01..05, Sec 41)
// ---------------------------------------------------------------------------

type SkillParamSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // string | number | boolean | date | file_ref
	Required    bool   `json:"required"`
	DefaultVal  string `json:"default_val,omitempty"`
	Description string `json:"description"`
}

type SkillTestCase struct {
	Name           string            `json:"name"`
	Inputs         map[string]string `json:"inputs"`
	ExpectedFormat string            `json:"expected_format"`
	Passed         bool              `json:"passed"`
}

type SkillStepTemplate struct {
	Title            string   `json:"title"`
	Role             string   `json:"role"`
	ToolName         string   `json:"tool_name"`
	RiskLevel        string   `json:"risk_level"`
	PromptTemplate   string   `json:"prompt_template"`
	RequiresApproval bool     `json:"requires_approval,omitempty"`
	DependsOnIdx     []int    `json:"depends_on_idx,omitempty"`
	AllowedDomains   []string `json:"allowed_domains,omitempty"`
}

type SkillVersion struct {
	Version        string              `json:"version"` // e.g. "1.0.0" — immutable once published!
	Description    string              `json:"description"`
	InputSchema    []SkillParamSpec    `json:"input_schema"`
	OutputFormat   string              `json:"output_format"` // docx | xlsx | md | briefing | calendar_event | email_draft
	ToolScope      []string            `json:"tool_scope"`
	MaxBudget      float64             `json:"max_budget"`
	MaxSteps       int                 `json:"max_steps"`
	Steps          []SkillStepTemplate `json:"steps"`
	TestCases      []SkillTestCase     `json:"test_cases,omitempty"`
	TestsPassed    bool                `json:"tests_passed"`
	Published      bool                `json:"published"`
	SourceRunID    string              `json:"source_run_id,omitempty"`
	PublishedAt    time.Time           `json:"published_at"`
}

type SkillRecord struct {
	ID            string         `json:"id"`
	WorkspaceID   string         `json:"workspace_id"`
	Name          string         `json:"name"`
	Category      string         `json:"category"` // research | office | inbox | schedule | data | web_monitor | routine
	Summary       string         `json:"summary"`
	Limitations   string         `json:"limitations"`
	BuiltIn       bool           `json:"built_in"`
	Enabled       bool           `json:"enabled"`
	LatestVersion string         `json:"latest_version"`
	Versions      []SkillVersion `json:"versions"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

type DemoActionNode struct {
	Index          int    `json:"index"`
	IntentKind     string `json:"intent_kind"` // navigate | extract_section | fill_parameter | filter_table | checkpoint_approval
	TargetSemantic string `json:"target_semantic"`
	ParamVariable  string `json:"param_variable,omitempty"`
	RedactedSecret bool   `json:"redacted_secret,omitempty"`
}

type DemoRecordingSession struct {
	ID              string           `json:"id"`
	WorkspaceID     string           `json:"workspace_id"`
	Title           string           `json:"title"`
	Status          string           `json:"status"` // recording | paused_secret | completed | discarded
	Nodes           []DemoActionNode `json:"nodes"`
	SkippedSecrets  int              `json:"skipped_secrets"`
	PendingWrites   []string         `json:"pending_writes,omitempty"`
	GeneratedSkill  string           `json:"generated_skill_id,omitempty"`
	StartedAt       time.Time        `json:"started_at"`
	CompletedAt     *time.Time       `json:"completed_at,omitempty"`
}

type SceneTemplate struct {
	ID                 string   `json:"id"`
	Priority           string   `json:"priority"` // P0 | P1 | P2
	Category           string   `json:"category"`
	Name               string   `json:"name"`
	NameEN             string   `json:"name_en"`
	ExamplePrompt      string   `json:"example_prompt"`
	DeliverableSummary string   `json:"deliverable_summary"`
	BoundaryNotice     string   `json:"boundary_notice"`
	DefaultSkillID     string   `json:"default_skill_id,omitempty"`
	RequiredConnectors []string `json:"required_connectors,omitempty"`
	Available          bool     `json:"available"`
	MissingConnectors  []string `json:"missing_connectors,omitempty"`
}
