package web

import (
	"net/http"
	"strings"

	"musegrok-local-linux/internal/agent"
	"musegrok-local-linux/internal/store"
)

func (c *Console) handleJourneys(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		setLocalCORS(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch r.Method {
	case http.MethodGet:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id != "" {
			j := c.store.GetJourney(id)
			if j == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "随行计划不存在"})
				return
			}
			writeJSON(w, r, http.StatusOK, j)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"items":          c.store.ListJourneys(),
			"active_journey": c.store.ActiveJourney(),
		})

	case http.MethodPost:
		var body struct {
			Action      string  `json:"action"` // create | set_day | set_status
			ID          string  `json:"id"`
			CurrentDay  int     `json:"current_day"`
			Status      string  `json:"status"`
			Prompt      string  `json:"prompt"`
			Destination string  `json:"destination"`
			Kind        string  `json:"kind"`
			TotalDays   int     `json:"total_days"`
			StartDate   string  `json:"start_date"`
			Companions  string  `json:"companions"`
			Preferences string  `json:"preferences"`
			BudgetLimit float64 `json:"budget_limit"`
			ThreadID    string  `json:"thread_id"`
		}
		if err := decodeBodyLimit(r, &body, 256*1024); err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		switch body.Action {
		case "set_day":
			updated := c.store.SetJourneyDay(body.ID, body.CurrentDay)
			if updated == nil {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "计划不存在"})
				return
			}
			writeJSON(w, r, http.StatusOK, updated)
			return
		case "set_status":
			ok := c.store.SetJourneyStatus(body.ID, body.Status)
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok, "journey": c.store.GetJourney(body.ID)})
			return
		}

		prompt := strings.TrimSpace(body.Prompt)
		if prompt == "" && body.Destination != "" {
			prompt = body.Destination + "随行跟进计划"
		}
		plan, wx, _, err := c.orchestrator.CreateAndBootstrapJourney(r.Context(), agent.CreateJourneyInput{
			Prompt:      prompt,
			Destination: strings.TrimSpace(body.Destination),
			Kind:        body.Kind,
			TotalDays:   body.TotalDays,
			StartDate:   body.StartDate,
			Companions:  body.Companions,
			Preferences: body.Preferences,
			BudgetLimit: body.BudgetLimit,
			ThreadID:    body.ThreadID,
		}, nil)
		if err != nil {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{
			"ok":      true,
			"journey": plan,
			"weather": wx,
		})

	case http.MethodDelete:
		ok := c.store.DeleteJourney(r.URL.Query().Get("id"))
		writeJSON(w, r, http.StatusOK, map[string]any{"deleted": ok})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *Console) handleJourneyFollowUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID         string `json:"id"`
		DayIndex   int    `json:"day_index"`
		Slot       string `json:"slot"` // morning | evening | on_demand
		PushNotify bool   `json:"push_notify"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Slot == "" {
		body.Slot = "on_demand"
	}
	plan, briefing, err := c.orchestrator.GenerateJourneyDailyFollowUp(r.Context(), body.ID, body.DayIndex, body.Slot, body.PushNotify)
	if err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":       true,
		"journey":  plan,
		"briefing": briefing,
	})
}

func (c *Console) handleJourneyReplan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID            string `json:"id"`
		DayIndex      int    `json:"day_index"`
		ChangeRequest string `json:"change_request"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	plan, explainMD, err := c.orchestrator.ReplanJourneyDay(r.Context(), body.ID, body.DayIndex, body.ChangeRequest)
	if err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":         true,
		"journey":    plan,
		"explain_md": explainMD,
	})
}

func (c *Console) handleJourneyChecklist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID       string `json:"id"`
		ItemID   string `json:"item_id"`
		CheckID  string `json:"check_id"`
		Done     bool   `json:"done"`
		AddText  string `json:"add_text"`
		Category string `json:"category"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var updated *store.JourneyPlan
	if strings.TrimSpace(body.AddText) != "" {
		updated = c.store.AddJourneyChecklistItem(body.ID, body.AddText, body.Category)
	} else {
		updated = c.store.ToggleJourneyChecklist(body.ID, nonEmptyV1(body.ItemID, body.CheckID), body.Done)
	}
	if updated == nil {
		writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "计划不存在"})
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (c *Console) handleJourneyExpense(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID       string  `json:"id"`
		DayIndex int     `json:"day_index"`
		Title    string  `json:"title"`
		Amount   float64 `json:"amount"`
		Currency string  `json:"currency"`
		Category string  `json:"category"`
	}
	if err := decodeBodyLimit(r, &body, 64*1024); err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	updated := c.store.AddJourneyExpense(body.ID, store.ExpenseEntry{
		DayIndex: body.DayIndex,
		Title:    strings.TrimSpace(body.Title),
		Amount:   body.Amount,
		Currency: body.Currency,
		Category: body.Category,
	})
	if updated == nil {
		writeJSON(w, r, http.StatusNotFound, map[string]any{"error": "计划不存在"})
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}
