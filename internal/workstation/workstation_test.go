package workstation

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"musegrok-local-linux/internal/artifacts"
	"musegrok-local-linux/internal/connectors"
	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
)

func TestWorkstationIsolatedRunStageAndACT05CheckpointedSaga(t *testing.T) {
	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "workspace")
	dataDir := filepath.Join(tmp, "data")

	st, err := store.NewEngine(dataDir)
	if err != nil {
		t.Fatalf("store.NewEngine failed: %v", err)
	}
	gk := sentinel.NewGatekeeper(wsDir)
	in := intel.NewEngineWithDataDir(dataDir)
	mgr, err := NewManager(wsDir, gk, st, in)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// 1. ExecInRunStage writes strictly inside isolated run stage, NOT root workspace (VM-01)
	ex, err := mgr.ExecInRunStage(context.Background(), "personal", "run_iso_1", "echo hello_stage > isolated_out.txt", "")
	if err != nil || ex.ExitCode != 0 {
		t.Fatalf("ExecInRunStage failed: ex=%+v err=%v", ex, err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "isolated_out.txt")); !os.IsNotExist(err) {
		t.Fatal("VM-01 violation: command leaked file into shared root workspaceDir!")
	}

	// 2. ACT-05 Checkpointed Multi-App Saga: Email Attachment -> Vault -> Calendar Draft
	hub := mgr.ConnectorHub()
	mailConn, _ := hub.ConnectDirect("personal", "email", "me@xiaoling.local", []string{"read"}, "cred_m")
	// Deliberately omit calendar connection first so Step 3 fails after Step 2 commits to Vault!
	xlsxBytes, err := artifacts.BuildXLSX(artifacts.WorkbookSpec{
		Title: "Q4_Scope",
		Sheets: []artifacts.SheetSpec{{
			Name:    "Scope",
			Headers: []string{"Module", "Hours"},
			Rows:    [][]any{{"AgentRuntime", 40}, {"Connectors", 32}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	evStart := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	evInput := &connectors.CalendarEventInput{
		Title:             "Q4 交付评审会",
		StartAt:           evStart,
		EndAt:             evStart.Add(time.Hour),
		OrganizerTimezone: "Asia/Shanghai",
	}

	res1, err := mgr.RunEmailAttachmentSaga(
		context.Background(),
		"personal",
		"run_saga_01",
		mailConn.ID,
		"",
		"",
		"Q4_Scope.xlsx",
		xlsxBytes,
		evInput,
	)
	if err == nil || res1 == nil || res1.Artifact == nil || res1.CompensationNote == "" {
		t.Fatalf("expected partial failure at calendar step while preserving Vault artifact, got res=%+v err=%v", res1, err)
	}
	firstArtID := res1.Artifact.ID

	// Now grant Calendar draft scope and resume the SAME RunID: must reuse existing Artifact Version 1 (not duplicate!) and finish Step 3!
	calConn, _ := hub.ConnectDirect("personal", "calendar", "me-cal@xiaoling.local", []string{"read", "draft"}, "cred_c")
	res2, err := mgr.RunEmailAttachmentSaga(
		context.Background(),
		"personal",
		"run_saga_01",
		mailConn.ID,
		"",
		calConn.ID,
		"Q4_Scope.xlsx",
		xlsxBytes,
		evInput,
	)
	if err != nil || res2.Artifact.ID != firstArtID || res2.Artifact.LatestVersion != 1 || res2.CalendarDraft == nil {
		t.Fatalf("ACT-05 checkpoint resume failed or duplicated artifact: res2=%+v err=%v", res2, err)
	}
}
