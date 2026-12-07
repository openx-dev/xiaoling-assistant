package sentinel

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSentinelSymlinkEscapeAndTargetBoundApproval(t *testing.T) {
	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "workspace")
	outsideDir := filepath.Join(tmp, "outside_secret")
	_ = os.MkdirAll(wsDir, 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)
	secretFile := filepath.Join(outsideDir, "token.txt")
	_ = os.WriteFile(secretFile, []byte("top-secret"), 0o600)

	// Create symlink inside workspace pointing outside
	escapeLink := filepath.Join(wsDir, "leak.md")
	if err := os.Symlink(secretFile, escapeLink); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	gk := NewGatekeeper(wsDir)
	if _, err := gk.ValidateWorkspacePath("leak.md"); err == nil {
		t.Fatal("expected symlink escape outside workspace to be rejected!")
	}
	if _, err := gk.ValidateWorkspacePath("../outside_secret/token.txt"); err == nil {
		t.Fatal("expected .. traversal to be rejected!")
	}
	if _, err := gk.ValidateWorkspacePath("notes/valid.md"); err != nil {
		t.Fatalf("expected valid subpath inside workspace to pass, got %v", err)
	}

	// Verify target-bound one-time approval consumption
	dec, _, ticket := gk.EvaluateAmooDelegation("帮忙下单买一杯美式咖啡", "")
	if dec != DecisionRequireApproval || ticket == nil {
		t.Fatalf("expected DecisionRequireApproval ticket for payment/order action, got dec=%v ticket=%+v", dec, ticket)
	}
	if _, err := gk.ResolveTicket(ticket.ID, true, "ok"); err != nil {
		t.Fatalf("ResolveTicket failed: %v", err)
	}
	// Attempting to consume ticket for a DIFFERENT target must fail!
	if ok, _ := gk.ConsumeApproval(ticket.ID, "amoo_delegate", "转账 5000 元给陌生人"); ok {
		t.Fatal("ticket must NOT be consumable for a different target payload!")
	}
	// Consuming for the exact approved target must succeed once, then fail on replay
	if ok, reason := gk.ConsumeApproval(ticket.ID, "amoo_delegate", "帮忙下单买一杯美式咖啡"); !ok {
		t.Fatalf("expected exact target ConsumeApproval to succeed once, got reason=%s", reason)
	}
	if ok, _ := gk.ConsumeApproval(ticket.ID, "amoo_delegate", "帮忙下单买一杯美式咖啡"); ok {
		t.Fatal("expected second replay of consumed ticket to be rejected")
	}
}
