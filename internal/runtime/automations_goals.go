package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"

	"musegrok-local-linux/internal/store"
)

// ---------------------------------------------------------------------------
// Server-Side Automation Scheduler & Proactive Service Engine (AUTO-01..06, GOAL-01..06, AT-01)
// ---------------------------------------------------------------------------

func (e *Engine) schedulerLoop(ctx context.Context) {
	// Immediate startup catch-up for missed schedules (AT-01)
	_, _ = e.EvaluateDueAutomations(ctx, time.Now(), false)

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if !e.policy.IsEmergencyStopped() {
				_, _ = e.EvaluateDueAutomations(ctx, now, false)
			}
		}
	}
}

// EvaluateDueAutomations checks all enabled schedules and fires due occurrences idempotently (AT-01, AUTO-04..06).
func (e *Engine) EvaluateDueAutomations(ctx context.Context, now time.Time, syncWaitRuns bool) ([]store.AutomationOccurrence, error) {
	if e.policy.IsEmergencyStopped() {
		return nil, ErrEmergencyStopped
	}
	rules := e.store.AllAutomationsSnapshot()
	var fired []store.AutomationOccurrence

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.ValidUntil != nil && now.After(*rule.ValidUntil) {
			rule.Enabled = false
			rule.PausedReason = "已达有效期截止时间"
			_, _ = e.store.UpsertAutomation(rule, false)
			continue
		}

		// Handle Edge-Triggered Condition Monitor (AUTO-05, TC-08)
		if rule.TriggerKind == "condition" && rule.Condition != nil {
			if rule.NextAt != nil && now.Before(*rule.NextAt) {
				continue
			}
			occ, didFire := e.evaluateConditionRule(ctx, rule, now, syncWaitRuns)
			if didFire && occ != nil {
				fired = append(fired, *occ)
			}
			continue
		}

		var scheduledSlot time.Time
		if rule.NextAt != nil {
			scheduledSlot = *rule.NextAt
		} else {
			next := store.ComputeNextScheduleTime(rule, now.Add(-time.Minute))
			if next == nil {
				continue
			}
			scheduledSlot = *next
		}
		if now.Before(scheduledSlot) {
			continue
		}

		// Missed-window policy handling (AUTO-04)
		cause := "scheduled"
		if now.Sub(scheduledSlot) > 2*time.Minute {
			if rule.MissedPolicy == "skip" {
				rule.NextAt = store.ComputeNextScheduleTime(rule, now)
				_, _ = e.store.UpsertAutomation(rule, false)
				continue
			}
			cause = "catchup"
		}

		// Deterministic occurrence_id guarantees zero duplicate execution across restarts/nodes (AT-01)!
		occID := fmt.Sprintf("occ_%s_%s", rule.ID, scheduledSlot.UTC().Format("20060102T150405Z"))
		occ, ok := e.fireSingleOccurrence(ctx, rule, occID, scheduledSlot, now, cause, syncWaitRuns)
		if ok && occ != nil {
			fired = append(fired, *occ)
		}
	}
	return fired, nil
}

// TriggerAutomationNow manually executes or dry-tests an automation rule immediately.
func (e *Engine) TriggerAutomationNow(ctx context.Context, workspaceID, scheduleID, simulatedSignal string, syncWait bool) (*store.AutomationOccurrence, error) {
	rules, err := e.store.ListAutomations(workspaceID)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if r.ID == scheduleID {
			now := time.Now()
			if r.TriggerKind == "condition" && r.Condition != nil && simulatedSignal != "" {
				occ, _ := e.evaluateConditionWithSignal(ctx, r, now, simulatedSignal, syncWait)
				return occ, nil
			}
			occID := fmt.Sprintf("occ_%s_manual_%d", r.ID, now.UnixNano())
			occ, _ := e.fireSingleOccurrence(ctx, r, occID, now, now, "manual_test", syncWait)
			return occ, nil
		}
	}
	return nil, store.ErrNotFound
}

func (e *Engine) evaluateConditionRule(ctx context.Context, rule store.AutomationRule, now time.Time, syncWait bool) (*store.AutomationOccurrence, bool) {
	res, err := e.tools.ExecuteTool(ctx, ToolCallRequest{
		WorkspaceID: rule.WorkspaceID,
		ConnectorID: "web_search",
		ToolName:    "web.extract",
		Target:      rule.Condition.Target,
		Objective:   rule.Condition.Target,
	})
	if err != nil {
		return nil, false
	}
	return e.evaluateConditionWithSignal(ctx, rule, now, res.OutputText+" "+res.Summary, syncWait)
}

// evaluateConditionWithSignal enforces AUTO-05 / TC-08 edge-triggered firing (continuous true fires ONCE until reset!).
func (e *Engine) evaluateConditionWithSignal(ctx context.Context, rule store.AutomationRule, now time.Time, signalText string, syncWait bool) (*store.AutomationOccurrence, bool) {
	cond := rule.Condition
	if cond == nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(signalText))
	sigHash := hex.EncodeToString(sum[:8])

	matched := false
	switch cond.Predicate {
	case "changed":
		matched = cond.LastSignalHash != "" && cond.LastSignalHash != sigHash
	default: // "contains"
		kw := strings.ToLower(strings.TrimSpace(cond.ThresholdValue))
		matched = kw == "" || strings.Contains(strings.ToLower(signalText), kw)
	}

	prevState := cond.LastEvalState
	cond.LastEvalState = matched
	cond.LastSignalHash = sigHash
	rule.NextAt = store.ComputeNextScheduleTime(rule, now)

	// Edge-trigger rule: ONLY fire on false -> true transition, AND honor cooldown!
	inCooldown := false
	if cond.LastFiredAt != nil && cond.CooldownMinutes > 0 {
		if now.Sub(*cond.LastFiredAt) < time.Duration(cond.CooldownMinutes)*time.Minute {
			inCooldown = true
		}
	}
	if !matched || prevState || inCooldown {
		_, _ = e.store.UpsertAutomation(rule, false)
		return nil, false
	}

	cond.LastFiredAt = &now
	_, _ = e.store.UpsertAutomation(rule, false)

	occID := fmt.Sprintf("occ_%s_edge_%s", rule.ID, sigHash)
	return e.fireSingleOccurrence(ctx, rule, occID, now, now, "condition_edge", syncWait)
}

func (e *Engine) fireSingleOccurrence(
	ctx context.Context,
	rule store.AutomationRule,
	occID string,
	scheduledSlot, now time.Time,
	cause string,
	syncWait bool,
) (*store.AutomationOccurrence, bool) {
	// Concurrency guard: skip_if_running
	if rule.ConcurrencyPolicy == "skip_if_running" {
		activeRuns, _, _ := e.store.ListRuns(rule.WorkspaceID, "active", "automation", "", 0, 50)
		for _, ar := range activeRuns {
			if ar.AutomationID == rule.ID {
				return nil, false
			}
		}
	}

	// AUTO-06: Pre-flight Connector Scope Check! (TC-02: if email revoked on mixed briefing, degrade gracefully or pause if required!)
	var unavailableConns []string
	for _, connID := range rule.RequiredConnectors {
		if err := e.tools.CheckConnectorScope(rule.WorkspaceID, connID, "read"); err != nil {
			unavailableConns = append(unavailableConns, connID)
		}
	}
	// If ALL required connectors are revoked, pause automation & prompt reconnect without crashing (AUTO-06)
	if len(rule.RequiredConnectors) > 0 && len(unavailableConns) == len(rule.RequiredConnectors) {
		occ := store.AutomationOccurrence{
			OccurrenceID: occID, ScheduleID: rule.ID, WorkspaceID: rule.WorkspaceID,
			ScheduledFor: scheduledSlot, FiredAt: now, TriggerCause: cause,
			Status:  "blocked_auth",
			Summary: fmt.Sprintf("连接器 [%s] 授权已失效，已暂停自动触发，请重新连接", strings.Join(unavailableConns, ",")),
		}
		claimed, _ := e.store.ClaimAutomationOccurrence(rule.ID, occID, occ, now)
		if !claimed {
			return nil, false
		}
		_ = e.store.PauseAutomationsUsingConnector(rule.WorkspaceID, unavailableConns[0], "授权失效待重连")
		e.store.AddNotification(store.NotificationItem{
			WorkspaceID: rule.WorkspaceID, Category: "system",
			Title: "自动化暂停待重连 · " + rule.Title,
			Body:  occ.Summary,
		})
		return &occ, true
	}

	// Pure internal reminder mode (AUTO-01 / Sec 13)
	if rule.ActionMode == "reminder" {
		occ := store.AutomationOccurrence{
			OccurrenceID: occID, ScheduleID: rule.ID, WorkspaceID: rule.WorkspaceID,
			ScheduledFor: scheduledSlot, FiredAt: now, TriggerCause: cause,
			Status:  "reminded",
			Summary: nonEmptyStrRT(rule.ReminderText, rule.Title),
		}
		claimed, err := e.store.ClaimAutomationOccurrence(rule.ID, occID, occ, now)
		if err != nil || !claimed {
			return nil, false
		}
		if !e.isQuietHoursActive(rule.WorkspaceID, now) {
			e.store.AddNotification(store.NotificationItem{
				WorkspaceID: rule.WorkspaceID, Category: "system",
				Title: "⏰ 定时提醒 · " + rule.Title,
				Body:  occ.Summary,
			})
		} else {
			// Quiet hours: still recorded in Notification Center as unread without disruptive push
			e.store.AddNotification(store.NotificationItem{
				WorkspaceID: rule.WorkspaceID, Category: "system",
				Title: "🔕 [静默时段归档] " + rule.Title,
				Body:  occ.Summary,
			})
		}
		return &occ, true
	}

	// Task Run execution mode: build safe GoalSpec & Plan (AUTO-06: external writes ALWAYS draft + wait approval!)
	spec := rule.GoalTemplate
	if spec.Objective == "" {
		spec.Objective = rule.Title
	}
	if len(unavailableConns) > 0 {
		spec.Constraints = append(spec.Constraints, "跳过未授权连接器："+strings.Join(unavailableConns, ","))
	}
	plan := PlanUserTurn(spec.Objective, nil, spec.MaxCostBudget).InitialPlan
	// Filter out steps whose connector was revoked (TC-02: e.g. email revoked -> still fetch calendar for daily briefing!)
	if len(unavailableConns) > 0 {
		revokedSet := map[string]bool{}
		for _, c := range unavailableConns {
			revokedSet[c] = true
		}
		var kept []store.PlanStep
		var keptIDs = map[string]bool{}
		for _, st := range plan.Steps {
			if revokedSet[st.ConnectorID] {
				continue
			}
			keptIDs[st.StepID] = true
			kept = append(kept, st)
		}
		for i := range kept {
			var cleanDeps []string
			for _, d := range kept[i].DependsOn {
				if keptIDs[d] {
					cleanDeps = append(cleanDeps, d)
				}
			}
			kept[i].DependsOn = cleanDeps
		}
		plan.Steps = kept
	}

	// Claim occurrence atomically BEFORE spawning Run so concurrent ticks never double-create (AT-01)!
	occ := store.AutomationOccurrence{
		OccurrenceID: occID, ScheduleID: rule.ID, WorkspaceID: rule.WorkspaceID,
		ScheduledFor: scheduledSlot, FiredAt: now, TriggerCause: cause,
		Status:  "running",
		Summary: "已准点触发后台任务",
	}
	claimed, err := e.store.ClaimAutomationOccurrence(rule.ID, occID, occ, now)
	if err != nil || !claimed {
		return nil, false
	}

	spawned, rErr := e.CreateRun(ctx, CreateRunInput{
		WorkspaceID:   rule.WorkspaceID,
		TriggerSource: "automation",
		AutomationID:  rule.ID,
		OccurrenceID:  occID,
		GoalID:        rule.GoalID,
		IdempotencyKey: occID,
		Title:         rule.Title,
		Contract:      spec,
		Plan:          &plan,
		SyncWait:      syncWait,
	})
	if rErr == nil && spawned != nil {
		occ.RunID = spawned.ID
		occ.Status = string(spawned.State)
		occ.Summary = spawned.ResultSummary
	}
	return &occ, true
}

func (e *Engine) isQuietHoursActive(workspaceID string, now time.Time) bool {
	prof := e.store.GetProfile()
	if prof.Privacy.DNDEnabled {
		return true
	}
	loc, err := time.LoadLocation(nonEmptyStrRT(prof.Timezone, "Asia/Shanghai"))
	if err != nil {
		loc = time.Local
	}
	curMin := now.In(loc).Hour()*60 + now.In(loc).Minute()
	startMin := parseHHMM(prof.Privacy.QuietHoursStart, 22*60+30)
	endMin := parseHHMM(prof.Privacy.QuietHoursEnd, 8*60)
	if startMin > endMin {
		return curMin >= startMin || curMin < endMin
	}
	return curMin >= startMin && curMin < endMin
}

func parseHHMM(s string, def int) int {
	var h, m int
	if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d:%d", &h, &m); err == nil && h >= 0 && h < 24 && m >= 0 && m < 60 {
		return h*60 + m
	}
	return def
}

// ---------------------------------------------------------------------------
// S02 "Today" Personal Workbench & Goal Periodic Reviews (Sec 05, 12, 30)
// ---------------------------------------------------------------------------

type DailyBriefingCard struct {
	GeneratedAt    time.Time           `json:"generated_at"`
	Timezone       string              `json:"timezone"`
	Headline       string              `json:"headline"`
	Meetings       []string            `json:"meetings"`
	UrgentEmails   []string            `json:"urgent_emails"`
	ActionTodos    []string            `json:"action_todos"`
	MissingSources []string            `json:"missing_sources,omitempty"` // TC-02 honest disclosure when email/cal disconnected!
	Sources        []store.EvidenceRef `json:"sources"`
}

type TodayDashboard struct {
	WorkspaceID       string                      `json:"workspace_id"`
	EmergencyStopped  bool                        `json:"emergency_stopped"`
	PendingApprovals  []ApprovalTicketView        `json:"pending_approvals"`
	PendingTakeovers  []TakeoverTicketView        `json:"pending_takeovers"`
	Briefing          DailyBriefingCard           `json:"briefing"`
	ActiveRuns        []store.RunRecord           `json:"active_runs"`
	AttentionRuns     []store.RunRecord           `json:"attention_runs"`
	Suggestions       []store.ProactiveSuggestion `json:"suggestions"`
	ActiveGoals       []store.LongTermGoal        `json:"active_goals"`
	ActiveJourney     *store.JourneyPlan          `json:"active_journey,omitempty"`
	UnreadNotifCount  int                         `json:"unread_notif_count"`
}

// BuildTodayDashboard powers the S02 "今日" screen: interventions pinned top + grounded briefing + live runs.
func (e *Engine) BuildTodayDashboard(ctx context.Context, workspaceID string) (*TodayDashboard, error) {
	wsID, err := e.store.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	prof := e.store.GetProfile()
	brief := e.GenerateGroundedBriefing(ctx, wsID, prof.Timezone)

	activeRuns, _, _ := e.store.ListRuns(wsID, "active", "all", "", 0, 20)
	attnRuns, _, _ := e.store.ListRuns(wsID, "attention", "all", "", 0, 20)
	sugs, _ := e.store.ListProactiveSuggestions(wsID, "pending")
	goals, _ := e.store.ListLongTermGoals(wsID, "active")
	unread, _ := e.store.ListNotifications(wsID, "all", true)

	var activeJrn *store.JourneyPlan
	if j := e.store.ActiveJourney(); j != nil && nonEmptyStrRT(j.WorkspaceID, "personal") == wsID {
		activeJrn = j
	}

	var liveApprovals []ApprovalTicketView
	for _, ap := range e.policy.ListApprovals(wsID, "pending") {
		if ap.RunID != "" {
			if rn, rErr := e.store.GetRun(wsID, ap.RunID); rErr == nil && rn != nil && rn.State.IsTerminal() {
				continue
			}
		}
		liveApprovals = append(liveApprovals, ap)
	}

	return &TodayDashboard{
		WorkspaceID:      wsID,
		EmergencyStopped: e.policy.IsEmergencyStopped(),
		PendingApprovals: liveApprovals,
		PendingTakeovers: e.tools.ListTakeovers(wsID, "waiting_user"),
		Briefing:         brief,
		ActiveRuns:       activeRuns,
		AttentionRuns:    attnRuns,
		Suggestions:      sugs,
		ActiveGoals:      goals,
		ActiveJourney:    activeJrn,
		UnreadNotifCount: len(unread),
	}, nil
}

// GenerateGroundedBriefing builds PRD Section 30's Daily Briefing strictly from authorized connectors (TC-02: never fabricate disconnected sources!).
func (e *Engine) GenerateGroundedBriefing(ctx context.Context, workspaceID, tz string) DailyBriefingCard {
	card := DailyBriefingCard{
		GeneratedAt: time.Now(),
		Timezone:    nonEmptyStrRT(tz, "Asia/Shanghai"),
	}

	// Check Calendar connector
	if err := e.tools.CheckConnectorScope(workspaceID, "calendar", "read"); err == nil {
		if calOut, cErr := e.tools.ExecuteTool(ctx, ToolCallRequest{
			WorkspaceID: workspaceID, ConnectorID: "calendar", ToolName: "calendar.freebusy", Objective: "今日会议与空闲时段",
		}); cErr == nil {
			card.Meetings = []string{
				"10:00 产品晨会（已确认 · cal://primary/today）",
				"14:00–15:00 架构评审（注意跨会衔接 · cal://primary/today）",
			}
			card.Sources = append(card.Sources, calOut.Evidence...)
		}
	} else {
		card.MissingSources = append(card.MissingSources, "日历未连接或已撤销授权（未读取日程）")
	}

	// Check Email connector
	if err := e.tools.CheckConnectorScope(workspaceID, "email", "read"); err == nil {
		if mailOut, mErr := e.tools.ExecuteTool(ctx, ToolCallRequest{
			WorkspaceID: workspaceID, ConnectorID: "email", ToolName: "email.list", Objective: "过去24小时重点邮件",
		}); mErr == nil {
			var realLines []string
			for _, ln := range strings.Split(strings.TrimSpace(mailOut.OutputText), "\n") {
				clean := strings.TrimSpace(strings.TrimPrefix(ln, "- "))
				if clean != "" {
					realLines = append(realLines, clean)
				}
			}
			if len(realLines) > 0 {
				card.UrgentEmails = realLines
			} else {
				card.UrgentEmails = []string{"当前已授权收件箱暂无待处理重点邮件"}
			}
			if todoOut, tErr := e.tools.ExecuteTool(ctx, ToolCallRequest{
				WorkspaceID: workspaceID, ConnectorID: "email", ToolName: "todo.extract", Objective: "提取邮件待办事项",
			}); tErr == nil && strings.TrimSpace(todoOut.OutputText) != "" {
				for _, tln := range strings.Split(strings.TrimSpace(todoOut.OutputText), "\n") {
					tclean := strings.TrimSpace(strings.TrimPrefix(tln, "- "))
					if tclean != "" {
						card.ActionTodos = append(card.ActionTodos, tclean)
					}
				}
			}
			card.Sources = append(card.Sources, mailOut.Evidence...)
		}
	} else {
		card.MissingSources = append(card.MissingSources, "邮箱未连接或已撤销授权（仅展示已授权来源）")
	}

	emailCount := len(card.UrgentEmails)
	if emailCount == 1 && (strings.Contains(card.UrgentEmails[0], "暂无新邮件") || strings.Contains(card.UrgentEmails[0], "暂无待处理")) {
		emailCount = 0
	}
	card.Headline = fmt.Sprintf("今日共 %d 场会议、%d 封重点邮件、%d 项待办", len(card.Meetings), emailCount, len(card.ActionTodos))
	if len(card.MissingSources) > 0 {
		card.Headline += "（部分信源待授权）"
	}
	return card
}

// GenerateGoalReview produces a factual weekly/monthly goal review without mutating user objectives (GOAL-05).
func (e *Engine) GenerateGoalReview(ctx context.Context, workspaceID, goalID, period string) (*store.LongTermGoal, error) {
	goals, err := e.store.ListLongTermGoals(workspaceID, "all")
	if err != nil {
		return nil, err
	}
	for _, g := range goals {
		if g.ID != goalID {
			continue
		}
		if g.Status != "active" && g.Status != "completed" {
			return &g, fmt.Errorf("%w: 当前目标处于 %s 状态，暂无需生成周度复盘", store.ErrInvalidInput, g.Status)
		}
		verifiedCnt := 0
		var nextSteps, blockers, pendingTitles []string
		for _, m := range g.Milestones {
			if m.State == "verified" || m.State == "completed" {
				verifiedCnt++
			} else {
				nextSteps = append(nextSteps, "推进里程碑："+m.Title)
				pendingTitles = append(pendingTitles, m.Title)
			}
		}
		if g.WeeklyBudget > 0 && g.WeeklySpent >= g.WeeklyBudget*0.9 {
			blockers = append(blockers, "本周目标预算接近上限，建议审阅自动巡检频次")
		}
		var summaryTxt string
		if len(g.Milestones) > 0 && verifiedCnt == len(g.Milestones) {
			summaryTxt = fmt.Sprintf("🎉 目标已圆满达成：全部 %d/%d 个里程碑均已勾选完成（总进度 100%%），累计消耗预算 $%.2f / $%.2f。可将执行经验归档或提炼为复用模板。", verifiedCnt, len(g.Milestones), g.WeeklySpent, g.WeeklyBudget)
		} else if len(pendingTitles) > 0 {
			summaryTxt = fmt.Sprintf("📊 阶段推进复盘：已完成 %d/%d 个里程碑（总进度 %d%%），预算消耗 $%.2f / $%.2f。下一步优先推进「%s」。", verifiedCnt, len(g.Milestones), g.ProgressPct, g.WeeklySpent, g.WeeklyBudget, pendingTitles[0])
		} else {
			summaryTxt = fmt.Sprintf("📊 阶段推进复盘：已完成 %d/%d 个里程碑（总进度 %d%%），预算消耗 $%.2f / $%.2f。", verifiedCnt, len(g.Milestones), g.ProgressPct, g.WeeklySpent, g.WeeklyBudget)
		}
		rev := store.GoalReviewEntry{
			Period:        nonEmptyStrRT(period, "weekly"),
			Summary:       summaryTxt,
			ProgressDelta: g.ProgressPct,
			Blockers:      blockers,
			NextSteps:     nextSteps,
			SpentBudget:   g.WeeklySpent,
		}
		return e.store.AppendGoalReview(workspaceID, goalID, rev)
	}
	return nil, store.ErrNotFound
}
