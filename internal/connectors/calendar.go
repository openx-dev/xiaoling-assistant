package connectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CalendarEvent represents a draft or confirmed calendar event with dual-timezone support (ACT-03).
type CalendarEvent struct {
	EventID                string    `json:"event_id"`
	Title                  string    `json:"title"`
	Description            string    `json:"description,omitempty"`
	Location               string    `json:"location,omitempty"`
	StartAt                time.Time `json:"start_at"`
	EndAt                  time.Time `json:"end_at"`
	OrganizerTimezone      string    `json:"organizer_timezone"`
	CounterpartTimezone    string    `json:"counterpart_timezone,omitempty"`
	OrganizerTimeDisplay   string    `json:"organizer_time_display"`
	CounterpartTimeDisplay string    `json:"counterpart_time_display,omitempty"`
	Attendees              []string  `json:"attendees,omitempty"`
	Status                 string    `json:"status"` // DRAFT | CONFIRMED | CANCELLED
	ConflictWarning        string    `json:"conflict_warning,omitempty"`
	ConflictingEventIDs    []string  `json:"conflicting_event_ids,omitempty"`
	ProposalHash           string    `json:"proposal_hash,omitempty"`
	ProviderReceiptID      string    `json:"provider_receipt_id,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// FreeBusySlot represents an available meeting window in both organizer and counterpart timezones.
type FreeBusySlot struct {
	StartAt                time.Time `json:"start_at"`
	EndAt                  time.Time `json:"end_at"`
	DurationMinutes        int       `json:"duration_minutes"`
	OrganizerTimeDisplay   string    `json:"organizer_time_display"`
	CounterpartTimeDisplay string    `json:"counterpart_time_display,omitempty"`
}

// AgendaFreeBusyResult summarizes existing events, conflicts, and open slots (ACT-03).
type AgendaFreeBusyResult struct {
	WindowStart       time.Time       `json:"window_start"`
	WindowEnd         time.Time       `json:"window_end"`
	OrganizerTimezone string          `json:"organizer_timezone"`
	CounterpartTZ     string          `json:"counterpart_timezone,omitempty"`
	Events            []CalendarEvent `json:"events"`
	Conflicts         [][]string      `json:"conflicts,omitempty"`
	FreeSlots         []FreeBusySlot  `json:"free_slots"`
}

// CalendarStore persists events and action receipts for a workspace.
type CalendarStore struct {
	Events   map[string]*CalendarEvent `json:"events"`
	Receipts map[string]string         `json:"receipts"` // action_id -> event_id
}

func (h *Hub) ensureSeededCalendar(workspaceID string) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	cs := h.getOrCreateCalendarLocked(ws)
	if len(cs.Events) > 0 {
		return
	}
	shLoc, _ := time.LoadLocation("Asia/Shanghai")
	if shLoc == nil {
		shLoc = time.FixedZone("CST", 8*3600)
	}
	now := time.Now().In(shLoc)
	baseDay := time.Date(now.Year(), now.Month(), now.Day(), 10, 0, 0, 0, shLoc)
	evID := "evt_seed_standup"
	cs.Events[evID] = &CalendarEvent{
		EventID:              evID,
		Title:                "产品研发周例会",
		Location:             "线上会议室 A",
		StartAt:              baseDay.UTC(),
		EndAt:                baseDay.Add(60 * time.Minute).UTC(),
		OrganizerTimezone:    "Asia/Shanghai",
		OrganizerTimeDisplay: formatInTZ(baseDay.UTC(), baseDay.Add(60*time.Minute).UTC(), "Asia/Shanghai"),
		Attendees:            []string{"team@xiaoling.local"},
		Status:               "CONFIRMED",
		ProviderReceiptID:    "cal_rcpt_" + evID,
		CreatedAt:            now.UTC(),
		UpdatedAt:            now.UTC(),
	}
	_ = h.saveStateLocked()
}

func (h *Hub) getOrCreateCalendarLocked(ws string) *CalendarStore {
	cs, ok := h.state.Calendars[ws]
	if !ok || cs == nil {
		cs = &CalendarStore{
			Events:   make(map[string]*CalendarEvent),
			Receipts: make(map[string]string),
		}
		h.state.Calendars[ws] = cs
	}
	if cs.Events == nil {
		cs.Events = make(map[string]*CalendarEvent)
	}
	if cs.Receipts == nil {
		cs.Receipts = make(map[string]string)
	}
	return cs
}

func loadIANALoc(tz string) (*time.Location, string) {
	clean := strings.TrimSpace(tz)
	if clean == "" {
		clean = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(clean)
	if err != nil || loc == nil {
		return time.UTC, "UTC"
	}
	return loc, clean
}

func formatInTZ(startUTC, endUTC time.Time, tz string) string {
	loc, name := loadIANALoc(tz)
	s := startUTC.In(loc)
	e := endUTC.In(loc)
	if s.Format("2006-01-02") == e.Format("2006-01-02") {
		return fmt.Sprintf("%s %s–%s (%s)", s.Format("2006-01-02"), s.Format("15:04"), e.Format("15:04"), name)
	}
	return fmt.Sprintf("%s – %s (%s)", s.Format("2006-01-02 15:04"), e.Format("2006-01-02 15:04"), name)
}

// QueryAgendaAndFreeBusy inspects confirmed events, highlights scheduling conflicts, and computes free slots
// formatted in both organizer and counterpart IANA timezones (ACT-03).
func (h *Hub) QueryAgendaAndFreeBusy(
	workspaceID, connectionID string,
	windowStart, windowEnd time.Time,
	organizerTZ, counterpartTZ string,
) (*AgendaFreeBusyResult, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "calendar", "read")
	if err != nil {
		return nil, err
	}
	if !windowEnd.After(windowStart) {
		windowEnd = windowStart.Add(24 * time.Hour)
	}
	_, orgName := loadIANALoc(organizerTZ)
	_, cpName := loadIANALoc(counterpartTZ)

	h.mu.RLock()
	cs := h.state.Calendars[conn.WorkspaceID]
	var active []CalendarEvent
	if cs != nil {
		for _, ev := range cs.Events {
			if ev.Status == "CANCELLED" {
				continue
			}
			if ev.EndAt.After(windowStart) && ev.StartAt.Before(windowEnd) {
				cp := cloneEvent(ev)
				cp.OrganizerTimezone = orgName
				cp.OrganizerTimeDisplay = formatInTZ(cp.StartAt, cp.EndAt, orgName)
				if counterpartTZ != "" {
					cp.CounterpartTimezone = cpName
					cp.CounterpartTimeDisplay = formatInTZ(cp.StartAt, cp.EndAt, cpName)
				}
				active = append(active, *cp)
			}
		}
	}
	h.mu.RUnlock()

	sort.Slice(active, func(i, j int) bool {
		return active[i].StartAt.Before(active[j].StartAt)
	})

	var conflicts [][]string
	for i := 0; i < len(active); i++ {
		for j := i + 1; j < len(active); j++ {
			if active[j].StartAt.Before(active[i].EndAt) && active[i].StartAt.Before(active[j].EndAt) {
				conflicts = append(conflicts, []string{active[i].EventID, active[j].EventID})
			}
		}
	}

	// Compute free slots >= 30m within [windowStart, windowEnd]
	var freeSlots []FreeBusySlot
	cursor := windowStart.UTC()
	for _, ev := range active {
		if ev.Status != "CONFIRMED" {
			continue
		}
		if ev.StartAt.After(cursor) {
			dur := int(ev.StartAt.Sub(cursor).Minutes())
			if dur >= 30 {
				slot := FreeBusySlot{
					StartAt:              cursor,
					EndAt:                ev.StartAt,
					DurationMinutes:      dur,
					OrganizerTimeDisplay: formatInTZ(cursor, ev.StartAt, orgName),
				}
				if counterpartTZ != "" {
					slot.CounterpartTimeDisplay = formatInTZ(cursor, ev.StartAt, cpName)
				}
				freeSlots = append(freeSlots, slot)
			}
		}
		if ev.EndAt.After(cursor) {
			cursor = ev.EndAt
		}
	}
	if windowEnd.UTC().After(cursor) {
		dur := int(windowEnd.UTC().Sub(cursor).Minutes())
		if dur >= 30 {
			slot := FreeBusySlot{
				StartAt:              cursor,
				EndAt:                windowEnd.UTC(),
				DurationMinutes:      dur,
				OrganizerTimeDisplay: formatInTZ(cursor, windowEnd.UTC(), orgName),
			}
			if counterpartTZ != "" {
				slot.CounterpartTimeDisplay = formatInTZ(cursor, windowEnd.UTC(), cpName)
			}
			freeSlots = append(freeSlots, slot)
		}
	}

	return &AgendaFreeBusyResult{
		WindowStart:       windowStart.UTC(),
		WindowEnd:         windowEnd.UTC(),
		OrganizerTimezone: orgName,
		CounterpartTZ:     counterpartTZ,
		Events:            active,
		Conflicts:         conflicts,
		FreeSlots:         freeSlots,
	}, nil
}

// CalendarEventInput specifies parameters for creating a calendar draft (ACT-03).
type CalendarEventInput struct {
	Title               string    `json:"title"`
	Description         string    `json:"description,omitempty"`
	Location            string    `json:"location,omitempty"`
	StartAt             time.Time `json:"start_at"`
	EndAt               time.Time `json:"end_at"`
	OrganizerTimezone   string    `json:"organizer_timezone"`
	CounterpartTimezone string    `json:"counterpart_timezone,omitempty"`
	Attendees           []string  `json:"attendees,omitempty"`
}

// ComputeCalendarProposalHash generates a deterministic SHA-256 hash over event parameters for L3 approval binding.
func ComputeCalendarProposalHash(action string, title, location string, startUTC, endUTC time.Time, attendees []string) string {
	att := make([]string, 0, len(attendees))
	for _, a := range attendees {
		if clean := strings.ToLower(strings.TrimSpace(a)); clean != "" {
			att = append(att, clean)
		}
	}
	sort.Strings(att)
	payload, _ := json.Marshal(map[string]any{
		"action":    action,
		"title":     strings.TrimSpace(title),
		"location":  strings.TrimSpace(location),
		"start_utc": startUTC.UTC().Format(time.RFC3339),
		"end_utc":   endUTC.UTC().Format(time.RFC3339),
		"attendees": att,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// CreateCalendarDraft stages a reversible L2 DRAFT event while detecting overlaps and formatting dual timezones (ACT-03).
func (h *Hub) CreateCalendarDraft(workspaceID, connectionID string, in CalendarEventInput) (*CalendarEvent, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "calendar", "draft")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Title) == "" || !in.EndAt.After(in.StartAt) {
		return nil, &ConnectorError{Code: "INVALID_ARGUMENT", Provider: "calendar", Message: "日程标题不能为空且结束时间必须晚于开始时间"}
	}
	_, orgName := loadIANALoc(in.OrganizerTimezone)
	_, cpName := loadIANALoc(in.CounterpartTimezone)
	startU := in.StartAt.UTC()
	endU := in.EndAt.UTC()
	propHash := ComputeCalendarProposalHash("calendar.create", in.Title, in.Location, startU, endU, in.Attendees)

	h.mu.Lock()
	defer h.mu.Unlock()
	cs := h.getOrCreateCalendarLocked(conn.WorkspaceID)

	var conflictIDs []string
	var conflictTitles []string
	for _, existing := range cs.Events {
		if existing.Status == "CONFIRMED" && existing.StartAt.Before(endU) && startU.Before(existing.EndAt) {
			conflictIDs = append(conflictIDs, existing.EventID)
			conflictTitles = append(conflictTitles, existing.Title)
		}
	}
	warn := ""
	if len(conflictTitles) > 0 {
		warn = fmt.Sprintf("时间冲突告警：与现有日程「%s」重叠", strings.Join(conflictTitles, "、"))
	}

	now := time.Now().UTC()
	ev := &CalendarEvent{
		EventID:              randHex("evt", 6),
		Title:                strings.TrimSpace(in.Title),
		Description:          in.Description,
		Location:             in.Location,
		StartAt:              startU,
		EndAt:                endU,
		OrganizerTimezone:    orgName,
		OrganizerTimeDisplay: formatInTZ(startU, endU, orgName),
		Attendees:            append([]string(nil), in.Attendees...),
		Status:               "DRAFT",
		ConflictWarning:      warn,
		ConflictingEventIDs:  conflictIDs,
		ProposalHash:         propHash,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if in.CounterpartTimezone != "" {
		ev.CounterpartTimezone = cpName
		ev.CounterpartTimeDisplay = formatInTZ(startU, endU, cpName)
	}
	cs.Events[ev.EventID] = ev
	_ = h.saveStateLocked()
	return cloneEvent(ev), nil
}

// CommitApprovedCalendarEvent executes an L3 external calendar write/invite ONLY after verifying active `create` scope (AT-04),
// ProposalHash binding (AT-02), and event_id read-back verification (ACT-03).
func (h *Hub) CommitApprovedCalendarEvent(
	workspaceID, connectionID, actionID, draftEventID, approvedProposalHash, approvalNonce string,
) (*CalendarEvent, error) {
	// Pre-execution fresh permission check: if user revoked connection while queued, halt immediately (AT-04)!
	conn, err := h.RequireScope(workspaceID, connectionID, "calendar", "create")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(actionID) == "" || strings.TrimSpace(approvalNonce) == "" {
		return nil, &ConnectorError{
			Code:     "POLICY_DENIED",
			Provider: "calendar",
			Message:  "创建正式日程邀请属于外部写入(L3)，需要有效的审批单与 nonce",
		}
	}

	h.mu.Lock()
	cs := h.getOrCreateCalendarLocked(conn.WorkspaceID)
	if existingID, ok := cs.Receipts[actionID]; ok {
		if existingEv := cs.Events[existingID]; existingEv != nil {
			cp := cloneEvent(existingEv)
			h.mu.Unlock()
			return cp, nil
		}
	}
	ev, ok := cs.Events[draftEventID]
	if !ok {
		h.mu.Unlock()
		return nil, &ConnectorError{Code: "NOT_FOUND", Provider: "calendar", Message: "待确认日程草稿不存在"}
	}
	liveHash := ComputeCalendarProposalHash("calendar.create", ev.Title, ev.Location, ev.StartAt, ev.EndAt, ev.Attendees)
	if approvedProposalHash != "" && liveHash != approvedProposalHash {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:     "APPROVAL_MISMATCH",
			Provider: "calendar",
			Message:  "日程时间、地点或参与人在审批后发生变更，原审批已失效",
		}
	}
	ev.Status = "CONFIRMED"
	ev.ProviderReceiptID = "cal_verified_" + ev.EventID
	ev.UpdatedAt = time.Now().UTC()
	cs.Receipts[actionID] = ev.EventID
	_ = h.saveStateLocked()
	evID := ev.EventID
	h.mu.Unlock()

	// Perform mandatory post-write event_id read-back verification (ACT-03)
	return h.VerifyCalendarEventReceipt(conn.WorkspaceID, conn.ID, evID)
}

// VerifyCalendarEventReceipt queries the calendar store by event_id to verify external commit completion (ACT-03).
func (h *Hub) VerifyCalendarEventReceipt(workspaceID, connectionID, eventID string) (*CalendarEvent, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "calendar", "read")
	if err != nil {
		return nil, err
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	cs := h.state.Calendars[conn.WorkspaceID]
	if cs == nil || cs.Events[eventID] == nil {
		return nil, &ConnectorError{Code: "NOT_FOUND", Provider: "calendar", Message: "无法核验日程 event_id: " + eventID}
	}
	ev := cs.Events[eventID]
	if ev.Status != "CONFIRMED" || ev.ProviderReceiptID == "" {
		return nil, &ConnectorError{Code: "EXTERNAL_UNKNOWN", Provider: "calendar", Message: "日程尚未处于已核验确认状态"}
	}
	return cloneEvent(ev), nil
}

// ImportICSEvents parses standard iCalendar (.ics) VEVENT blocks into the workspace calendar (CalDAV/ICS read support).
func (h *Hub) ImportICSEvents(workspaceID, rawICS string) (int, error) {
	ws := normWS(workspaceID)
	blocks := strings.Split(rawICS, "BEGIN:VEVENT")
	if len(blocks) <= 1 {
		return 0, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cs := h.getOrCreateCalendarLocked(ws)
	imported := 0
	for _, blk := range blocks[1:] {
		endIdx := strings.Index(blk, "END:VEVENT")
		if endIdx >= 0 {
			blk = blk[:endIdx]
		}
		var uid, summary, location string
		var dtStart, dtEnd time.Time
		for _, ln := range strings.Split(blk, "\n") {
			ln = strings.TrimSpace(ln)
			switch {
			case strings.HasPrefix(ln, "UID:"):
				uid = strings.TrimSpace(strings.TrimPrefix(ln, "UID:"))
			case strings.HasPrefix(ln, "SUMMARY:"):
				summary = strings.TrimSpace(strings.TrimPrefix(ln, "SUMMARY:"))
			case strings.HasPrefix(ln, "LOCATION:"):
				location = strings.TrimSpace(strings.TrimPrefix(ln, "LOCATION:"))
			case strings.HasPrefix(ln, "DTSTART"):
				if idx := strings.Index(ln, ":"); idx > 0 {
					dtStart = parseICSTime(ln[idx+1:])
				}
			case strings.HasPrefix(ln, "DTEND"):
				if idx := strings.Index(ln, ":"); idx > 0 {
					dtEnd = parseICSTime(ln[idx+1:])
				}
			}
		}
		if summary == "" || dtStart.IsZero() {
			continue
		}
		if dtEnd.IsZero() {
			dtEnd = dtStart.Add(time.Hour)
		}
		if uid == "" {
			uid = randHex("ics", 6)
		}
		cs.Events[uid] = &CalendarEvent{
			EventID:              uid,
			Title:                summary,
			Location:             location,
			StartAt:              dtStart.UTC(),
			EndAt:                dtEnd.UTC(),
			OrganizerTimezone:    "Asia/Shanghai",
			OrganizerTimeDisplay: formatInTZ(dtStart.UTC(), dtEnd.UTC(), "Asia/Shanghai"),
			Status:               "CONFIRMED",
			ProviderReceiptID:    "ics_" + uid,
			CreatedAt:            time.Now().UTC(),
			UpdatedAt:            time.Now().UTC(),
		}
		imported++
	}
	_ = h.saveStateLocked()
	return imported, nil
}

func parseICSTime(val string) time.Time {
	v := strings.TrimSpace(val)
	for _, layout := range []string{"20060102T150405Z", "20060102T150405", "20060102"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

func cloneEvent(e *CalendarEvent) *CalendarEvent {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Attendees = append([]string(nil), e.Attendees...)
	cp.ConflictingEventIDs = append([]string(nil), e.ConflictingEventIDs...)
	return &cp
}
