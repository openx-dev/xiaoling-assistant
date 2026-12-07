package router

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const ErrCodeBudgetExhausted = "BUDGET_EXHAUSTED"

type BudgetError struct {
	Code        string  `json:"code"`
	HTTPStatus  int     `json:"http_status"`
	Message     string  `json:"display_message"`
	Requested   float64 `json:"requested"`
	Remaining   float64 `json:"remaining"`
	Retryable   bool    `json:"retryable"`
	Remediation string  `json:"remediation"`
}

func (e *BudgetError) Error() string {
	return fmt.Sprintf("%s: %s (requested=%.2f, remaining=%.2f)", e.Code, e.Message, e.Requested, e.Remaining)
}

type LedgerStatus string

const (
	LedgerReserved LedgerStatus = "RESERVED"
	LedgerSettled  LedgerStatus = "SETTLED"
	LedgerReleased LedgerStatus = "RELEASED"
)

// LedgerEntry tracks pre-execution budget reservation and post-execution settlement per run/sub-run (MOD-04, BILL-03..05, AT-07).
type LedgerEntry struct {
	LedgerID         string       `json:"ledger_id"`
	WorkspaceID      string       `json:"workspace_id"`
	RunID            string       `json:"run_id"`
	ParentRunID      string       `json:"parent_run_id,omitempty"`
	StepID           string       `json:"step_id,omitempty"`
	Category         string       `json:"category"` // llm | sandbox | connector
	ModelID          string       `json:"model_id,omitempty"`
	IsBYOKExternal   bool         `json:"is_byok_external,omitempty"`
	ReservedUnits    float64      `json:"reserved_units"`
	SettledUnits     float64      `json:"settled_units"`
	ExternalBYOKCost float64      `json:"external_byok_cost,omitempty"`
	PromptTokens     int          `json:"prompt_tokens,omitempty"`
	CompletionTokens int          `json:"completion_tokens,omitempty"`
	Status           LedgerStatus `json:"status"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
}

// WorkspaceEntitlement represents user/workspace plan & period budget cap (BILL-01..04).
type WorkspaceEntitlement struct {
	WorkspaceID string    `json:"workspace_id"`
	Plan        string    `json:"plan"` // free | personal_pro | pro_plus
	Period      string    `json:"period"`
	PeriodLimit float64   `json:"period_limit"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RunUsageSummary aggregates budget consumption across a Run and all its child SubRuns.
type RunUsageSummary struct {
	RunID             string  `json:"run_id"`
	RootRunID         string  `json:"root_run_id"`
	HardCap           float64 `json:"hard_cap"`
	ActiveReserved    float64 `json:"active_reserved"`
	TotalSettled      float64 `json:"total_settled"`
	TotalCommitted    float64 `json:"total_committed"`
	RemainingCap      float64 `json:"remaining_cap"`
	ExternalBYOKUnits float64 `json:"external_byok_units"`
	PromptTokens      int     `json:"prompt_tokens"`
	CompletionTokens  int     `json:"completion_tokens"`
	EntryCount        int     `json:"entry_count"`
}

type persistedLedger struct {
	Entries      map[string]*LedgerEntry          `json:"entries"`
	RunCaps      map[string]float64               `json:"run_caps"`
	Entitlements map[string]*WorkspaceEntitlement `json:"entitlements"`
}

type BudgetLedger struct {
	mu           sync.RWMutex
	filePath     string
	entries      map[string]*LedgerEntry
	runCaps      map[string]float64
	entitlements map[string]*WorkspaceEntitlement
}

func NewBudgetLedger(dataDir string) (*BudgetLedger, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	bl := &BudgetLedger{
		filePath:     filepath.Join(dataDir, "usage_ledger.json"),
		entries:      make(map[string]*LedgerEntry),
		runCaps:      make(map[string]float64),
		entitlements: make(map[string]*WorkspaceEntitlement),
	}
	bl.load()
	return bl, nil
}

func genLedgerID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func roundUnits(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*10000) / 10000
}

func (bl *BudgetLedger) load() {
	raw, err := os.ReadFile(bl.filePath)
	if err != nil || len(raw) == 0 {
		return
	}
	var pl persistedLedger
	if json.Unmarshal(raw, &pl) != nil {
		backup := fmt.Sprintf("%s.corrupt.%d", bl.filePath, time.Now().Unix())
		_ = os.WriteFile(backup, raw, 0o600)
		return
	}
	if pl.Entries != nil {
		bl.entries = pl.Entries
	}
	if pl.RunCaps != nil {
		bl.runCaps = pl.RunCaps
	}
	if pl.Entitlements != nil {
		bl.entitlements = pl.Entitlements
	}
}

func (bl *BudgetLedger) saveLocked() error {
	pl := persistedLedger{
		Entries:      bl.entries,
		RunCaps:      bl.runCaps,
		Entitlements: bl.entitlements,
	}
	data, err := json.MarshalIndent(pl, "", "  ")
	if err != nil {
		return err
	}
	tmp := bl.filePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, bl.filePath)
}

func (bl *BudgetLedger) ensureEntitlementLocked(workspaceID string) *WorkspaceEntitlement {
	if workspaceID == "" {
		workspaceID = "personal"
	}
	ent, ok := bl.entitlements[workspaceID]
	if !ok || ent == nil {
		ent = &WorkspaceEntitlement{
			WorkspaceID: workspaceID,
			Plan:        "personal_pro",
			Period:      time.Now().Format("2006-01"),
			PeriodLimit: 2000.0,
			UpdatedAt:   time.Now(),
		}
		bl.entitlements[workspaceID] = ent
	}
	return ent
}

// SetWorkspaceEntitlement configures plan & period limit for a workspace (BILL-01, BILL-02).
func (bl *BudgetLedger) SetWorkspaceEntitlement(workspaceID, plan string, periodLimit float64) WorkspaceEntitlement {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	ent := bl.ensureEntitlementLocked(workspaceID)
	if plan != "" {
		ent.Plan = strings.TrimSpace(plan)
	}
	if periodLimit >= 0 {
		ent.PeriodLimit = roundUnits(periodLimit)
	}
	ent.UpdatedAt = time.Now()
	_ = bl.saveLocked()
	return *ent
}

func (bl *BudgetLedger) GetWorkspaceEntitlement(workspaceID string) WorkspaceEntitlement {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	return *bl.ensureEntitlementLocked(workspaceID)
}

// SetRunBudgetCap sets the hard budget ceiling for a Run (shared across the Run and all its SubRuns per AT-07).
func (bl *BudgetLedger) SetRunBudgetCap(runID string, maxUnits float64) {
	runID = strings.TrimSpace(runID)
	if runID == "" || maxUnits <= 0 {
		return
	}
	bl.mu.Lock()
	defer bl.mu.Unlock()
	bl.runCaps[runID] = roundUnits(maxUnits)
	_ = bl.saveLocked()
}

// ReserveReq specifies parameters for atomic pre-execution budget reservation.
type ReserveReq struct {
	WorkspaceID    string
	RunID          string
	ParentRunID    string
	StepID         string
	Category       string // llm | sandbox | connector
	ModelID        string
	Amount         float64
	ParentHardCap  float64 // optional inline parent/root cap
	IsBYOKExternal bool    // BILL-05: BYOK LLM tokens don't consume platform LLM quota, only run cap if set
}

// Reserve atomically checks both the parent/root Run hard cap (AT-07) and workspace entitlement quota
// before allowing a step or parallel SubRun to start!
func (bl *BudgetLedger) Reserve(req ReserveReq) (*LedgerEntry, error) {
	bl.mu.Lock()
	defer bl.mu.Unlock()

	ws := strings.TrimSpace(req.WorkspaceID)
	if ws == "" {
		ws = "personal"
	}
	runID := strings.TrimSpace(req.RunID)
	parentID := strings.TrimSpace(req.ParentRunID)
	rootID := runID
	if parentID != "" {
		rootID = parentID
	}
	if req.ParentHardCap > 0 && rootID != "" {
		if existingCap, ok := bl.runCaps[rootID]; !ok || existingCap <= 0 {
			bl.runCaps[rootID] = roundUnits(req.ParentHardCap)
		}
	}

	amt := roundUnits(req.Amount)
	if amt <= 0 {
		amt = 0.01
	}
	cat := strings.TrimSpace(req.Category)
	if cat == "" {
		cat = "llm"
	}

	// 1. Enforce Root/Parent Run shared hard cap (AT-07: parallel child runs share parent hard ceiling!)
	if rootID != "" {
		if capLimit, hasCap := bl.runCaps[rootID]; hasCap && capLimit > 0 {
			committed := bl.committedForRootRunLocked(rootID)
			remaining := roundUnits(capLimit - committed)
			if committed+amt > capLimit+1e-9 {
				return nil, &BudgetError{
					Code:        ErrCodeBudgetExhausted,
					HTTPStatus:  http.StatusPaymentRequired,
					Message:     fmt.Sprintf("任务预算不足（父任务上限 %.2f，已占用 %.2f，本次需 %.2f）", capLimit, committed, amt),
					Requested:   amt,
					Remaining:   math.Max(0, remaining),
					Retryable:   false,
					Remediation: "请批准增加当前任务预算上限，或切换至低成本/本机离线模型继续运行",
				}
			}
		}
	}
	// Also check specific child run cap if separately registered
	if parentID != "" && runID != "" {
		if childCap, hasChildCap := bl.runCaps[runID]; hasChildCap && childCap > 0 {
			childCommitted := bl.committedForSingleRunLocked(runID)
			if childCommitted+amt > childCap+1e-9 {
				return nil, &BudgetError{
					Code:        ErrCodeBudgetExhausted,
					HTTPStatus:  http.StatusPaymentRequired,
					Message:     fmt.Sprintf("子智能体预算已达上限 (%.2f)", childCap),
					Requested:   amt,
					Remaining:   math.Max(0, roundUnits(childCap-childCommitted)),
					Retryable:   false,
					Remediation: "请提高子任务预算配额",
				}
			}
		}
	}

	// 2. Enforce Workspace Period Quota (BILL-04 & BILL-05: BYOK LLM calls do NOT consume platform LLM quota!)
	chargePlatform := !(req.IsBYOKExternal && cat == "llm")
	if chargePlatform {
		ent := bl.ensureEntitlementLocked(ws)
		wsUsed := bl.committedForWorkspaceLocked(ws)
		if ent.PeriodLimit > 0 && wsUsed+amt > ent.PeriodLimit+1e-9 {
			rem := math.Max(0, roundUnits(ent.PeriodLimit-wsUsed))
			return nil, &BudgetError{
				Code:        ErrCodeBudgetExhausted,
				HTTPStatus:  http.StatusPaymentRequired,
				Message:     fmt.Sprintf("工作空间周期额度不足（套餐上限 %.2f，剩余 %.2f）", ent.PeriodLimit, rem),
				Requested:   amt,
				Remaining:   rem,
				Retryable:   false,
				Remediation: "可切换至自带 API (BYOK) / StepX 本机模型，或升级专业套餐配额",
			}
		}
	}

	now := time.Now()
	entry := &LedgerEntry{
		LedgerID:       genLedgerID("ldg"),
		WorkspaceID:    ws,
		RunID:          runID,
		ParentRunID:    parentID,
		StepID:         strings.TrimSpace(req.StepID),
		Category:       cat,
		ModelID:        strings.TrimSpace(req.ModelID),
		IsBYOKExternal: req.IsBYOKExternal,
		ReservedUnits:  amt,
		Status:         LedgerReserved,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	bl.entries[entry.LedgerID] = entry
	_ = bl.saveLocked()
	cp := *entry
	return &cp, nil
}

// Settle idempotently finalizes a reservation with actual consumed units & token counts, releasing unused headroom (BILL-03, BILL-04).
func (bl *BudgetLedger) Settle(ledgerID string, actualUnits float64, promptTokens, completionTokens int) (*LedgerEntry, error) {
	bl.mu.Lock()
	defer bl.mu.Unlock()

	ent, ok := bl.entries[strings.TrimSpace(ledgerID)]
	if !ok || ent == nil {
		return nil, fmt.Errorf("ledger entry %q not found", ledgerID)
	}
	// Idempotent: settling an already settled entry returns existing record without double-counting!
	if ent.Status == LedgerSettled {
		cp := *ent
		return &cp, nil
	}
	if ent.Status == LedgerReleased {
		cp := *ent
		return &cp, nil
	}

	settled := roundUnits(actualUnits)
	// Never exceed parent hard cap on settlement if capped
	rootID := ent.RunID
	if ent.ParentRunID != "" {
		rootID = ent.ParentRunID
	}
	if rootID != "" {
		if capLimit, hasCap := bl.runCaps[rootID]; hasCap && capLimit > 0 {
			otherCommitted := bl.committedForRootRunLocked(rootID) - ent.ReservedUnits
			if otherCommitted+settled > capLimit {
				settled = math.Max(0, roundUnits(capLimit-otherCommitted))
			}
		}
	}

	if ent.IsBYOKExternal && ent.Category == "llm" {
		ent.ExternalBYOKCost = settled
		ent.SettledUnits = settled
	} else {
		ent.SettledUnits = settled
	}
	ent.PromptTokens = promptTokens
	ent.CompletionTokens = completionTokens
	ent.Status = LedgerSettled
	ent.UpdatedAt = time.Now()
	_ = bl.saveLocked()
	cp := *ent
	return &cp, nil
}

// Release idempotently releases 100% of a reservation (e.g., when a BYOK key fails validation or a step is cancelled before execution, BILL-05).
func (bl *BudgetLedger) Release(ledgerID string) (*LedgerEntry, error) {
	bl.mu.Lock()
	defer bl.mu.Unlock()

	ent, ok := bl.entries[strings.TrimSpace(ledgerID)]
	if !ok || ent == nil {
		return nil, fmt.Errorf("ledger entry %q not found", ledgerID)
	}
	if ent.Status != LedgerReserved {
		cp := *ent
		return &cp, nil
	}
	ent.SettledUnits = 0
	ent.ExternalBYOKCost = 0
	ent.Status = LedgerReleased
	ent.UpdatedAt = time.Now()
	_ = bl.saveLocked()
	cp := *ent
	return &cp, nil
}

func (bl *BudgetLedger) committedForRootRunLocked(rootID string) float64 {
	total := 0.0
	for _, e := range bl.entries {
		if e == nil || e.Status == LedgerReleased {
			continue
		}
		if e.RunID == rootID || e.ParentRunID == rootID {
			if e.Status == LedgerReserved {
				total += e.ReservedUnits
			} else if e.Status == LedgerSettled {
				total += e.SettledUnits
			}
		}
	}
	return roundUnits(total)
}

func (bl *BudgetLedger) committedForSingleRunLocked(runID string) float64 {
	total := 0.0
	for _, e := range bl.entries {
		if e == nil || e.Status == LedgerReleased || e.RunID != runID {
			continue
		}
		if e.Status == LedgerReserved {
			total += e.ReservedUnits
		} else if e.Status == LedgerSettled {
			total += e.SettledUnits
		}
	}
	return roundUnits(total)
}

func (bl *BudgetLedger) committedForWorkspaceLocked(ws string) float64 {
	total := 0.0
	for _, e := range bl.entries {
		if e == nil || e.Status == LedgerReleased || e.WorkspaceID != ws {
			continue
		}
		if e.IsBYOKExternal && e.Category == "llm" {
			continue // External BYOK LLM billed by third-party provider (BILL-05)
		}
		if e.Status == LedgerReserved {
			total += e.ReservedUnits
		} else if e.Status == LedgerSettled {
			total += e.SettledUnits
		}
	}
	return roundUnits(total)
}

// GetRunUsage returns full aggregated usage for a Run (including its child SubRuns if it is a parent).
func (bl *BudgetLedger) GetRunUsage(runID string) RunUsageSummary {
	bl.mu.RLock()
	defer bl.mu.RUnlock()

	runID = strings.TrimSpace(runID)
	rootID := runID
	sum := RunUsageSummary{RunID: runID, RootRunID: rootID}
	for _, e := range bl.entries {
		if e == nil {
			continue
		}
		if e.RunID == runID && e.ParentRunID != "" {
			rootID = e.ParentRunID
			sum.RootRunID = rootID
		}
	}
	if capVal, ok := bl.runCaps[rootID]; ok {
		sum.HardCap = capVal
	}
	for _, e := range bl.entries {
		if e == nil || e.Status == LedgerReleased {
			continue
		}
		if e.RunID == rootID || e.ParentRunID == rootID || e.RunID == runID {
			sum.EntryCount++
			sum.PromptTokens += e.PromptTokens
			sum.CompletionTokens += e.CompletionTokens
			sum.ExternalBYOKUnits = roundUnits(sum.ExternalBYOKUnits + e.ExternalBYOKCost)
			if e.Status == LedgerReserved {
				sum.ActiveReserved = roundUnits(sum.ActiveReserved + e.ReservedUnits)
			} else if e.Status == LedgerSettled {
				sum.TotalSettled = roundUnits(sum.TotalSettled + e.SettledUnits)
			}
		}
	}
	sum.TotalCommitted = roundUnits(sum.ActiveReserved + sum.TotalSettled)
	if sum.HardCap > 0 {
		sum.RemainingCap = math.Max(0, roundUnits(sum.HardCap-sum.TotalCommitted))
	}
	return sum
}

// ListEntries returns ledger entries filtered by workspaceID and optional runID, newest first.
func (bl *BudgetLedger) ListEntries(workspaceID, runID string, limit int) []LedgerEntry {
	bl.mu.RLock()
	defer bl.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []LedgerEntry
	for _, e := range bl.entries {
		if e == nil {
			continue
		}
		if workspaceID != "" && e.WorkspaceID != workspaceID {
			continue
		}
		if runID != "" && e.RunID != runID && e.ParentRunID != runID {
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (bl *BudgetLedger) WipeWorkspace(workspaceID string) error {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	if workspaceID == "" {
		bl.entries = make(map[string]*LedgerEntry)
		bl.runCaps = make(map[string]float64)
		bl.entitlements = make(map[string]*WorkspaceEntitlement)
		_ = os.Remove(bl.filePath)
		return nil
	}
	for id, e := range bl.entries {
		if e != nil && e.WorkspaceID == workspaceID {
			delete(bl.entries, id)
		}
	}
	delete(bl.entitlements, workspaceID)
	return bl.saveLocked()
}
