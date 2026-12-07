package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreDeepCopyConcurrencyAndCorruptBackup(t *testing.T) {
	tmp := t.TempDir()
	eng, err := NewEngine(tmp)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Verify 4 personas including sharp_critic exist
	ps := eng.GetPersonaState()
	if len(ps.Presets) < 4 || ps.Presets["sharp_critic"].ID != "sharp_critic" {
		t.Fatalf("expected 4 personas including sharp_critic, got %+v", ps.Presets)
	}

	// Concurrent readers + writers under -race must never trigger slice/map data races
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				_, _ = eng.AppendSideChat("main", "主对话", fmt.Sprintf("msg-%d-%d", id, i), "reply", "topic", "")
				_, _ = eng.UpsertMemory("user_profile", "interest", "AI", fmt.Sprintf("关注大模型-%d", i), []string{"ai"}, 4, "")
				job, _ := eng.UpsertGoalJobWithSpec(GoalUpsertSpec{
					Title:         "AI 大模型",
					Category:      "topic",
					Target:        "AI 大模型",
					SourceScope:   "all",
					FetchLimit:    24,
					TranslateToZH: true,
					EveryMinutes:  30,
					Enabled:       true,
				})
				_ = eng.SaveTrackerInspection(job.ID, "topic", "AI 大模型", "AI LLM", "ok", "sum", "digest", []TrackedFeedItem{
					{URL: "https://example.com/1", Title: "标题", Region: "global", Source: "Reuters", KeyPoints: []string{"kp1"}},
				}, nil, TrackerRunLog{Status: "ok", TotalItems: 1, NewItems: 1}, []string{"k1"})
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				chats := eng.ListSideChats()
				if len(chats) > 0 && len(chats[0].Messages) > 0 {
					chats[0].Messages[0].Content = "mutated_caller_copy"
				}
				goals := eng.ListGoals()
				if len(goals) > 0 && len(goals[0].LatestItems) > 0 {
					goals[0].LatestItems[0].Title = "mutated_goal_copy"
				}
				_ = eng.CountUserMemories()
				_ = eng.SearchMemoriesReadOnly("AI", "", 10)
			}
		}()
	}
	wg.Wait()

	// Verify corrupt JSON creates a .corrupt.* backup rather than silently losing data
	corruptDir := filepath.Join(tmp, "corrupt_case")
	_ = os.MkdirAll(corruptDir, 0o700)
	stateFile := filepath.Join(corruptDir, "musegrok_state.json")
	_ = os.WriteFile(stateFile, []byte("{broken_json_payload"), 0o600)

	_, err = NewEngine(corruptDir)
	if err != nil {
		t.Fatalf("NewEngine recovery failed: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(corruptDir, "musegrok_state.json.corrupt.*"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 .corrupt backup file, got %v", matches)
	}
}


func TestV7SovereignMemoryConflictTimezoneAndBranching(t *testing.T) {
	tmp := t.TempDir()
	eng, err := NewEngine(tmp)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. MEM-02: Reject passwords, OTPs, API keys
	if _, _, err := eng.UpsertSovereignMemory(SovereignMemoryInput{
		WorkspaceID: "personal", Title: "邮箱密码", Content: "我的密码是 998877abc", Confidence: "confirmed",
	}); err == nil {
		t.Fatalf("MEM-02 expected password memory rejected")
	}

	// 2. MEM-04: Confirmed fact vs Inferred candidate (inferred MUST NOT overwrite confirmed!)
	mHome, _, err := eng.UpsertSovereignMemory(SovereignMemoryInput{
		WorkspaceID:     "personal",
		Kind:            "fact",
		FieldKey:        "permanent_residence",
		Title:           "常住城市",
		Content:         "我现居新加坡",
		Scope:           "global",
		SourceMessageID: "msg_1",
		Confidence:      "confirmed",
	})
	if err != nil || mHome.Content != "我现居新加坡" {
		t.Fatalf("UpsertSovereignMemory confirmed failed: %v", err)
	}

	afterInfer, prop, err := eng.UpsertSovereignMemory(SovereignMemoryInput{
		WorkspaceID:     "personal",
		Kind:            "fact",
		FieldKey:        "permanent_residence",
		Title:           "常住城市",
		Content:         "目前在东京旅行",
		Scope:           "global",
		SourceMessageID: "msg_2",
		Confidence:      "inferred",
	})
	if err != nil || afterInfer.Content != "我现居新加坡" || prop == nil {
		t.Fatalf("MEM-04 expected confirmed '我现居新加坡' preserved and conflict routed to proposal, got mem=%+v prop=%+v", afterInfer, prop)
	}

	// Rejecting proposal puts it in 14-day cooldown (MEM-05: repeat proposal suppressed!)
	_, _ = eng.DecideMemoryProposal("personal", prop.ID, "reject", "")
	suppressed, _ := eng.ProposeMemoryCandidate(MemoryProposal{
		WorkspaceID:    "personal",
		Title:          prop.Title,
		Content:        prop.Content,
		SuggestedScope: prop.SuggestedScope,
	})
	if suppressed != nil {
		t.Fatalf("MEM-05 expected rejected proposal suppressed during cooldown")
	}

	// Explicit confirmed update increments Version and archives Revision history!
	updatedHome, _, err := eng.UpsertSovereignMemory(SovereignMemoryInput{
		WorkspaceID: "personal", Kind: "fact", FieldKey: "permanent_residence",
		Title: "常住城市", Content: "我已搬回上海定居", Scope: "global", Confidence: "confirmed",
	})
	if err != nil || updatedHome.Version != 2 || len(updatedHome.Revisions) != 1 || updatedHome.Revisions[0].Content != "我现居新加坡" {
		t.Fatalf("MEM-04 expected version=2 with revision history, got %+v", updatedHome)
	}

	// Export CSV & JSON (MEM-06)
	csvBytes, mime, err := eng.ExportMemories("personal", "csv")
	if err != nil || mime != "text/csv; charset=utf-8" || len(csvBytes) < 30 {
		t.Fatalf("MEM-06 ExportMemories CSV failed: err=%v", err)
	}

	// 3. CHAT-02: Topic Branching & Safe Deletion
	m1, _, _, _ := eng.PostMessageIdempotent(PostMessageInput{
		WorkspaceID: "personal", ThreadID: "main", ClientUUID: "c1", Role: "user", Content: "主线程第一条消息",
	})
	branch, err := eng.BranchThreadFromMessage("personal", "main", m1.ID, "半导体子课题", "prj_semi")
	if err != nil || len(branch.Messages) != 1 || branch.ParentThreadID != "main" {
		t.Fatalf("CHAT-02 BranchThreadFromMessage failed: %+v err=%v", branch, err)
	}
	if !eng.DeleteSideChat(branch.ID) || eng.GetSideChat("main") == nil || len(eng.GetSideChat("main").Messages) != 1 {
		t.Fatalf("CHAT-02 deleting branch thread must NOT affect parent thread!")
	}

	// 4. AUTO-02 & ACC-03: Month-end clamping (Jan 31 -> Feb 28) & Timezone change impact preview
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("tzdata America/New_York load failed: %v", err)
	}
	jan31 := time.Date(2026, 1, 31, 10, 0, 0, 0, nyLoc)
	febNext := ComputeNextScheduleTime(AutomationRule{
		Enabled: true, TriggerKind: "monthly", Timezone: "America/New_York", DayOfMonth: 31, Hour: 9, Minute: 0,
	}, jan31)
	if febNext == nil || febNext.Month() != time.February || febNext.Day() != 28 {
		t.Fatalf("AUTO-02 expected Jan 31 monthly schedule to clamp to Feb 28 in 2026, got %v", febNext)
	}

	_, _ = eng.UpsertAutomation(AutomationRule{
		WorkspaceID: "personal", Title: "每日早报", TriggerKind: "daily", Timezone: "Asia/Shanghai", Hour: 8, Minute: 30, Enabled: true,
	}, false)
	_, impacts, err := eng.UpdateProfileAndTimezone(UserProfile{Timezone: "America/New_York"})
	if err != nil || len(impacts) != 1 {
		t.Fatalf("ACC-03 expected 1 timezone shift impact preview, got %+v err=%v", impacts, err)
	}
}
