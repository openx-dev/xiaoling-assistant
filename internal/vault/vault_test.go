package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVaultEncryptionLeaseRevokeFreezeAndWipe(t *testing.T) {
	dir := t.TempDir()
	vm, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	rawSecret := "sk-live-super-secret-9988776655443322"
	meta, err := vm.PutCredential("conn_gmail_1", "personal", "gmail", "user@example.com", rawSecret, []string{"read", "draft", "send"}, map[string]string{"refresh_token": "rt_secret_123456789"})
	if err != nil {
		t.Fatalf("PutCredential failed: %v", err)
	}
	if meta.Revoked || meta.Fingerprint == "" || strings.Contains(meta.Fingerprint, rawSecret) {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	// Verify disk file is encrypted (plaintext secret MUST NOT appear on disk!)
	diskBytes, err := os.ReadFile(filepath.Join(dir, "credentials.enc"))
	if err != nil {
		t.Fatalf("ReadFile credentials.enc failed: %v", err)
	}
	if bytes.Contains(diskBytes, []byte(rawSecret)) || bytes.Contains(diskBytes, []byte("rt_secret_123456789")) {
		t.Fatal("plaintext secret leaked into credentials.enc on disk!")
	}

	// Verify reload from disk works with persistent master key
	vm2, err := NewManager(dir)
	if err != nil {
		t.Fatalf("reload NewManager failed: %v", err)
	}
	lease, err := vm2.IssueLease("conn_gmail_1", "read", 2*time.Minute)
	if err != nil {
		t.Fatalf("IssueLease failed: %v", err)
	}
	if !strings.HasPrefix(lease.Handle, "cred_") {
		t.Fatalf("unexpected handle format: %s", lease.Handle)
	}

	// Scope enforcement: lease issued for "read" cannot resolve for "send"
	if _, err := vm2.ResolveLease(lease.Handle, "send"); err == nil {
		t.Fatal("expected ResolveLease with unauthorized scope 'send' to fail")
	}
	res, err := vm2.ResolveLease(lease.Handle, "read")
	if err != nil || res.Secret != rawSecret {
		t.Fatalf("ResolveLease('read') failed: res=%+v err=%v", res, err)
	}

	// Scrubbing check
	scrubbed := vm2.ScrubKnownSecrets("Authorization: Bearer " + rawSecret)
	if strings.Contains(scrubbed, rawSecret) || !strings.Contains(scrubbed, "[VAULT_REDACTED]") {
		t.Fatalf("ScrubKnownSecrets failed: %s", scrubbed)
	}

	// Emergency Stop freeze check (PERM-05 / AT-10)
	vm2.FreezeAllLeases()
	if _, err := vm2.ResolveLease(lease.Handle, "read"); err != ErrLeaseFrozen {
		t.Fatalf("expected ErrLeaseFrozen during emergency freeze, got %v", err)
	}
	if _, err := vm2.IssueLease("conn_gmail_1", "read", time.Minute); err != ErrLeaseFrozen {
		t.Fatalf("expected IssueLease to fail during freeze, got %v", err)
	}
	vm2.UnfreezeLeases()
	// Previously frozen/revoked lease stays invalid even after unfreeze
	if _, err := vm2.ResolveLease(lease.Handle, "read"); err == nil {
		t.Fatal("expected revoked lease during freeze to stay invalid after unfreeze")
	}

	// New lease works until RevokeByConnection (AT-04)
	lease2, err := vm2.IssueLease("conn_gmail_1", "send", time.Minute)
	if err != nil {
		t.Fatalf("IssueLease after unfreeze failed: %v", err)
	}
	if _, err := vm2.RevokeByConnection("conn_gmail_1"); err != nil {
		t.Fatalf("RevokeByConnection failed: %v", err)
	}
	if _, err := vm2.ResolveLease(lease2.Handle, "send"); err == nil {
		t.Fatal("expected ResolveLease to fail immediately after RevokeByConnection")
	}

	// WipeAll check (SEC-05)
	if err := vm2.WipeAll(); err != nil {
		t.Fatalf("WipeAll failed: %v", err)
	}
	if len(vm2.ListMetadata("")) != 0 {
		t.Fatal("expected 0 credentials after WipeAll")
	}
}
