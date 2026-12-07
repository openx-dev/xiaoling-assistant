package store

import (
	"strings"
	"time"
)

type ChecklistItem struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Category string `json:"category,omitempty"` // 证件票务 | 衣物天气 | 数码常备 | 专属偏好
	Done     bool   `json:"done"`
}

type DayServiceAction struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // open_map | set_alarm | add_calendar | amoo_sheet | replan_day | daily_briefing
	Label       string `json:"label"`
	Payload     string `json:"payload"`
	Location    string `json:"location,omitempty"`
	StartAtISO  string `json:"start_at_iso,omitempty"`
	DurationMin int    `json:"duration_min,omitempty"`
	Hour        int    `json:"hour,omitempty"`
	Minute      int    `json:"minute,omitempty"`
}

type ExpenseEntry struct {
	ID        string    `json:"id"`
	DayIndex  int       `json:"day_index"`
	Title     string    `json:"title"`
	Amount    float64   `json:"amount"`
	Currency  string    `json:"currency"`
	Category  string    `json:"category,omitempty"` // 交通 | 住宿 | 餐饮 | 门票购物 | 其他
	CreatedAt time.Time `json:"created_at"`
}

type JourneyDayPlan struct {
	DayIndex            int                `json:"day_index"` // 1..N
	Date                string             `json:"date"`      // YYYY-MM-DD
	StageRole           string             `json:"stage_role,omitempty"`
	Title               string             `json:"title"`
	FocusArea           string             `json:"focus_area,omitempty"`
	HighlightPOI        string             `json:"highlight_poi,omitempty"`
	Morning             string             `json:"morning"`
	Afternoon           string             `json:"afternoon"`
	Evening             string             `json:"evening"`
	DiningPicks         []string           `json:"dining_picks,omitempty"`
	LocalTips           []string           `json:"local_tips,omitempty"`
	PlanB               string             `json:"plan_b,omitempty"`
	Services            []DayServiceAction `json:"services,omitempty"`
	WeatherSummary      string             `json:"weather_summary,omitempty"`
	LatestBriefing      string             `json:"latest_briefing,omitempty"`
	BriefingGeneratedAt *time.Time         `json:"briefing_generated_at,omitempty"`
	Completed           bool               `json:"completed"`
}

type JourneyPlan struct {
	ID                  string           `json:"id"`
	WorkspaceID         string           `json:"workspace_id,omitempty"`
	LinkedGoalID        string           `json:"linked_goal_id,omitempty"`
	Title               string           `json:"title"`
	Kind                string           `json:"kind"` // travel | business_trip | goal_habit | event_plan
	Destination         string           `json:"destination,omitempty"`
	StartDate           string           `json:"start_date"` // YYYY-MM-DD
	TotalDays           int              `json:"total_days"`
	CurrentDay          int              `json:"current_day"` // 0 = 行前准备, 1..N = 第 N 天
	Companions          string           `json:"companions,omitempty"`
	Preferences         string           `json:"preferences,omitempty"`
	BudgetLimit         float64          `json:"budget_limit,omitempty"`
	Currency            string           `json:"currency,omitempty"`
	Status              string           `json:"status"` // active | paused | completed
	MorningFollowUpHour int              `json:"morning_followup_hour"`
	EveningFollowUpHour int              `json:"evening_followup_hour"`
	LastFollowUpKey     string           `json:"last_followup_key,omitempty"`
	PrepChecklist       []ChecklistItem  `json:"prep_checklist,omitempty"`
	Days                []JourneyDayPlan `json:"days"`
	Expenses            []ExpenseEntry   `json:"expenses,omitempty"`
	ThreadID            string           `json:"thread_id,omitempty"`
	DeliverablePath     string           `json:"deliverable_path,omitempty"`
	OverviewSummary     string           `json:"overview_summary,omitempty"`
	CreatedAt           time.Time        `json:"created_at"`
	UpdatedAt           time.Time        `json:"updated_at"`
}

func cloneJourneyDay(d JourneyDayPlan) JourneyDayPlan {
	cp := d
	if d.DiningPicks != nil {
		cp.DiningPicks = append([]string(nil), d.DiningPicks...)
	}
	if d.LocalTips != nil {
		cp.LocalTips = append([]string(nil), d.LocalTips...)
	}
	if d.Services != nil {
		cp.Services = append([]DayServiceAction(nil), d.Services...)
	}
	if d.BriefingGeneratedAt != nil {
		t := *d.BriefingGeneratedAt
		cp.BriefingGeneratedAt = &t
	}
	return cp
}

func cloneJourneyPlan(p JourneyPlan) JourneyPlan {
	cp := p
	if p.PrepChecklist != nil {
		cp.PrepChecklist = append([]ChecklistItem(nil), p.PrepChecklist...)
	}
	if p.Days != nil {
		cp.Days = make([]JourneyDayPlan, len(p.Days))
		for i, d := range p.Days {
			cp.Days[i] = cloneJourneyDay(d)
		}
	}
	if p.Expenses != nil {
		cp.Expenses = append([]ExpenseEntry(nil), p.Expenses...)
	}
	return cp
}

func (e *Engine) UpsertJourney(plan JourneyPlan) (JourneyPlan, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	if plan.ID == "" {
		plan.ID = genID("jrn")
	}
	if plan.WorkspaceID == "" {
		plan.WorkspaceID = e.activeWorkspaceIDLocked()
	}
	if plan.Status == "" {
		plan.Status = "active"
	}
	if plan.Currency == "" {
		plan.Currency = "CNY"
	}
	if plan.MorningFollowUpHour <= 0 || plan.MorningFollowUpHour > 23 {
		plan.MorningFollowUpHour = 8
	}
	if plan.EveningFollowUpHour <= 0 || plan.EveningFollowUpHour > 23 {
		plan.EveningFollowUpHour = 20
	}
	if plan.TotalDays <= 0 {
		plan.TotalDays = len(plan.Days)
		if plan.TotalDays <= 0 {
			plan.TotalDays = 3
		}
	}
	for i := range plan.PrepChecklist {
		if plan.PrepChecklist[i].ID == "" {
			plan.PrepChecklist[i].ID = genID("chk")
		}
	}
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = now
	}
	plan.UpdatedAt = now

	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == plan.ID {
			e.state.Journeys[i] = cloneJourneyPlan(plan)
			err := e.saveLocked()
			return cloneJourneyPlan(e.state.Journeys[i]), err
		}
	}
	e.state.Journeys = append([]JourneyPlan{cloneJourneyPlan(plan)}, e.state.Journeys...)
	err := e.saveLocked()
	return cloneJourneyPlan(plan), err
}

func (e *Engine) ListJourneys() []JourneyPlan {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]JourneyPlan, len(e.state.Journeys))
	for i, p := range e.state.Journeys {
		out[i] = cloneJourneyPlan(p)
	}
	return out
}

func (e *Engine) GetJourney(id string) *JourneyPlan {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, p := range e.state.Journeys {
		if p.ID == id {
			cp := cloneJourneyPlan(p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) ActiveJourney() *JourneyPlan {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, p := range e.state.Journeys {
		if p.Status == "active" {
			cp := cloneJourneyPlan(p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) SetJourneyDay(id string, currentDay int) *JourneyPlan {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			if currentDay < 0 {
				currentDay = 0
			}
			if currentDay > p.TotalDays {
				currentDay = p.TotalDays
			}
			p.CurrentDay = currentDay
			for dIdx := range p.Days {
				p.Days[dIdx].Completed = p.Days[dIdx].DayIndex < currentDay
			}
			p.UpdatedAt = time.Now()
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) ToggleJourneyChecklist(id, itemID string, done bool) *JourneyPlan {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			for k := range p.PrepChecklist {
				if p.PrepChecklist[k].ID == itemID {
					p.PrepChecklist[k].Done = done
					break
				}
			}
			p.UpdatedAt = time.Now()
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) AddJourneyChecklistItem(id, text, category string) *JourneyPlan {
	text = strings.TrimSpace(text)
	if text == "" {
		return e.GetJourney(id)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			if category == "" {
				category = "专属补充"
			}
			p.PrepChecklist = append(p.PrepChecklist, ChecklistItem{
				ID:       genID("chk"),
				Text:     text,
				Category: category,
				Done:     false,
			})
			p.UpdatedAt = time.Now()
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) AddJourneyExpense(id string, entry ExpenseEntry) *JourneyPlan {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			if entry.ID == "" {
				entry.ID = genID("exp")
			}
			if entry.Currency == "" {
				entry.Currency = p.Currency
				if entry.Currency == "" {
					entry.Currency = "CNY"
				}
			}
			if entry.DayIndex <= 0 {
				entry.DayIndex = p.CurrentDay
			}
			if entry.CreatedAt.IsZero() {
				entry.CreatedAt = time.Now()
			}
			p.Expenses = append([]ExpenseEntry{entry}, p.Expenses...)
			p.UpdatedAt = time.Now()
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) SaveJourneyDayBriefing(id string, dayIndex int, briefing, weatherSummary, followUpKey string) *JourneyPlan {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			if dayIndex == 0 {
				p.OverviewSummary = briefing
			} else {
				for dIdx := range p.Days {
					if p.Days[dIdx].DayIndex == dayIndex {
						p.Days[dIdx].LatestBriefing = briefing
						if weatherSummary != "" {
							p.Days[dIdx].WeatherSummary = weatherSummary
						}
						p.Days[dIdx].BriefingGeneratedAt = &now
						break
					}
				}
			}
			if followUpKey != "" {
				p.LastFollowUpKey = followUpKey
			}
			p.UpdatedAt = now
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) UpdateJourneyDayPlan(id string, updatedDay JourneyDayPlan) *JourneyPlan {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			p := &e.state.Journeys[i]
			for dIdx := range p.Days {
				if p.Days[dIdx].DayIndex == updatedDay.DayIndex {
					p.Days[dIdx] = cloneJourneyDay(updatedDay)
					break
				}
			}
			p.UpdatedAt = now
			_ = e.saveLocked()
			cp := cloneJourneyPlan(*p)
			return &cp
		}
	}
	return nil
}

func (e *Engine) SetJourneyStatus(id, status string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			e.state.Journeys[i].Status = status
			e.state.Journeys[i].UpdatedAt = time.Now()
			_ = e.saveLocked()
			return true
		}
	}
	return false
}

func (e *Engine) DeleteJourney(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Journeys {
		if e.state.Journeys[i].ID == id {
			e.state.Journeys = append(e.state.Journeys[:i], e.state.Journeys[i+1:]...)
			_ = e.saveLocked()
			return true
		}
	}
	return false
}
