package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrCredentialNotFound = errors.New("credential not found")
	ErrCredentialRevoked  = errors.New("credential has been revoked")
	ErrLeaseInvalid       = errors.New("credential lease not found or invalid")
	ErrLeaseExpired       = errors.New("credential lease expired")
	ErrLeaseFrozen        = errors.New("all credential leases are frozen by Emergency Stop")
	ErrScopeDenied        = errors.New("requested scope is not permitted by credential")
)

// CredentialMeta exposes safe, non-secret metadata to UI/API/Prompts (SEC-02).
// Plaintext secrets NEVER leave Vault except via trusted ResolveLease(handle).
type CredentialMeta struct {
	ConnectionID string    `json:"connection_id"`
	WorkspaceID  string    `json:"workspace_id"`
	Provider     string    `json:"provider"`
	AccountLabel string    `json:"account_label"`
	Scopes       []string  `json:"scopes"`
	Fingerprint  string    `json:"fingerprint"`
	Revoked      bool      `json:"revoked"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type storedRecord struct {
	Meta       CredentialMeta    `json:"meta"`
	SecretText string            `json:"secret_text"`
	Extra      map[string]string `json:"extra,omitempty"`
}

type persistedVault struct {
	Version int                      `json:"version"`
	Records map[string]*storedRecord `json:"records"`
}

// Lease is an opaque, short-lived, scope-restricted credential handle issued to the execution proxy.
type Lease struct {
	Handle       string    `json:"handle"`
	ConnectionID string    `json:"connection_id"`
	WorkspaceID  string    `json:"workspace_id"`
	Provider     string    `json:"provider"`
	Scopes       []string  `json:"scopes"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Revoked      bool      `json:"revoked"`
}

// ResolvedSecret is returned ONLY inside trusted execution connectors/routers, never serialized to logs or prompts.
type ResolvedSecret struct {
	ConnectionID string
	WorkspaceID  string
	Provider     string
	Secret       string
	Extra        map[string]string
	Scopes       []string
}

type Manager struct {
	mu          sync.RWMutex
	dataDir     string
	keyFile     string
	encFile     string
	masterKey   []byte
	records     map[string]*storedRecord
	leases      map[string]*Lease
	frozen      bool
	knownValues map[string]struct{} // fingerprints/substrings for DLP scrubbing if needed
}

func NewManager(dataDir string) (*Manager, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault dir: %w", err)
	}
	m := &Manager{
		dataDir:     dataDir,
		keyFile:     filepath.Join(dataDir, "vault_master.key"),
		encFile:     filepath.Join(dataDir, "credentials.enc"),
		records:     make(map[string]*storedRecord),
		leases:      make(map[string]*Lease),
		knownValues: make(map[string]struct{}),
	}
	if err := m.loadOrCreateKey(); err != nil {
		return nil, err
	}
	if err := m.loadEncryptedStore(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) loadOrCreateKey() error {
	if raw, err := os.ReadFile(m.keyFile); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if decoded, decErr := hex.DecodeString(trimmed); decErr == nil && len(decoded) == 32 {
			m.masterKey = decoded
			return nil
		}
		if len(raw) == 32 {
			m.masterKey = append([]byte(nil), raw...)
			return nil
		}
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return fmt.Errorf("generate vault master key: %w", err)
	}
	m.masterKey = key
	tmp := m.keyFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		return fmt.Errorf("write vault master key: %w", err)
	}
	return os.Rename(tmp, m.keyFile)
}

func (m *Manager) loadEncryptedStore() error {
	raw, err := os.ReadFile(m.encFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	plain, err := decryptAESGCM(m.masterKey, raw)
	if err != nil {
		// Preserve unreadable file for forensics rather than crashing boot
		backup := fmt.Sprintf("%s.corrupt.%d", m.encFile, time.Now().Unix())
		_ = os.WriteFile(backup, raw, 0o600)
		return nil
	}
	var pv persistedVault
	if err := json.Unmarshal(plain, &pv); err != nil {
		return nil
	}
	if pv.Records != nil {
		m.records = pv.Records
		m.rebuildKnownValuesLocked()
	}
	return nil
}

func (m *Manager) saveLocked() error {
	pv := persistedVault{
		Version: 1,
		Records: m.records,
	}
	plain, err := json.Marshal(pv)
	if err != nil {
		return err
	}
	cipherBytes, err := encryptAESGCM(m.masterKey, plain)
	if err != nil {
		return err
	}
	tmp := m.encFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(cipherBytes); err != nil {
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
	return os.Rename(tmp, m.encFile)
}

func encryptAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

func secretFingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

func normalizeScopes(scopes []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, sc := range scopes {
		s := strings.ToLower(strings.TrimSpace(sc))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Manager) rebuildKnownValuesLocked() {
	m.knownValues = make(map[string]struct{}, len(m.records)*2)
	for _, r := range m.records {
		if r == nil {
			continue
		}
		if len(r.SecretText) >= 8 {
			m.knownValues[r.SecretText] = struct{}{}
		}
		for _, v := range r.Extra {
			if len(v) >= 8 {
				m.knownValues[v] = struct{}{}
			}
		}
	}
}

// PutCredential stores or updates an encrypted credential and returns ONLY its non-secret metadata.
func (m *Manager) PutCredential(connID, workspaceID, provider, accountLabel, secret string, scopes []string, extra map[string]string) (CredentialMeta, error) {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return CredentialMeta{}, errors.New("connection_id is required")
	}
	if workspaceID == "" {
		workspaceID = "personal"
	}
	now := time.Now()
	normScopes := normalizeScopes(scopes)
	if len(normScopes) == 0 {
		normScopes = []string{"read"}
	}
	extraCopy := make(map[string]string, len(extra))
	for k, v := range extra {
		extraCopy[k] = v
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	created := now
	if old, ok := m.records[connID]; ok && old != nil {
		created = old.Meta.CreatedAt
	}
	meta := CredentialMeta{
		ConnectionID: connID,
		WorkspaceID:  workspaceID,
		Provider:     strings.TrimSpace(provider),
		AccountLabel: strings.TrimSpace(accountLabel),
		Scopes:       normScopes,
		Fingerprint:  secretFingerprint(secret),
		Revoked:      false,
		CreatedAt:    created,
		UpdatedAt:    now,
	}
	m.records[connID] = &storedRecord{
		Meta:       meta,
		SecretText: secret,
		Extra:      extraCopy,
	}
	m.rebuildKnownValuesLocked()
	if err := m.saveLocked(); err != nil {
		return CredentialMeta{}, err
	}
	return cloneMeta(meta), nil
}

// GetMetadata returns safe credential metadata without exposing the secret.
func (m *Manager) GetMetadata(connID string) (CredentialMeta, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[strings.TrimSpace(connID)]
	if !ok || rec == nil {
		return CredentialMeta{}, false
	}
	return cloneMeta(rec.Meta), true
}

// ListMetadata lists safe metadata optionally filtered by workspaceID (empty = all).
func (m *Manager) ListMetadata(workspaceID string) []CredentialMeta {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CredentialMeta, 0, len(m.records))
	for _, rec := range m.records {
		if rec == nil {
			continue
		}
		if workspaceID != "" && rec.Meta.WorkspaceID != workspaceID {
			continue
		}
		out = append(out, cloneMeta(rec.Meta))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// IssueLease mints a short-lived opaque credential handle (`cred_...`) restricted to requestedScope.
func (m *Manager) IssueLease(connID string, requestedScope string, ttl time.Duration) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.frozen {
		return Lease{}, ErrLeaseFrozen
	}
	rec, ok := m.records[strings.TrimSpace(connID)]
	if !ok || rec == nil {
		return Lease{}, ErrCredentialNotFound
	}
	if rec.Meta.Revoked {
		return Lease{}, ErrCredentialRevoked
	}

	reqScope := strings.ToLower(strings.TrimSpace(requestedScope))
	var granted []string
	if reqScope == "" || reqScope == "*" {
		granted = append([]string(nil), rec.Meta.Scopes...)
	} else {
		allowed := false
		for _, sc := range rec.Meta.Scopes {
			if sc == reqScope || sc == "*" || sc == "all" {
				allowed = true
				break
			}
		}
		if !allowed {
			return Lease{}, fmt.Errorf("%w: connection %s lacks scope %q", ErrScopeDenied, connID, reqScope)
		}
		granted = []string{reqScope}
	}

	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}

	now := time.Now()
	// Opportunistic expired lease GC
	if len(m.leases) > 256 {
		for h, l := range m.leases {
			if l.Revoked || now.After(l.ExpiresAt) {
				delete(m.leases, h)
			}
		}
	}

	rnd := make([]byte, 16)
	_, _ = rand.Read(rnd)
	handle := "cred_" + hex.EncodeToString(rnd)
	lease := &Lease{
		Handle:       handle,
		ConnectionID: rec.Meta.ConnectionID,
		WorkspaceID:  rec.Meta.WorkspaceID,
		Provider:     rec.Meta.Provider,
		Scopes:       granted,
		IssuedAt:     now,
		ExpiresAt:    now.Add(ttl),
	}
	m.leases[handle] = lease
	return cloneLease(*lease), nil
}

// ResolveLease resolves an active handle into plaintext secret strictly for trusted execution proxy calls.
func (m *Manager) ResolveLease(handle string, requiredScope string) (ResolvedSecret, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.frozen {
		return ResolvedSecret{}, ErrLeaseFrozen
	}
	l, ok := m.leases[strings.TrimSpace(handle)]
	if !ok || l == nil || l.Revoked {
		return ResolvedSecret{}, ErrLeaseInvalid
	}
	if time.Now().After(l.ExpiresAt) {
		return ResolvedSecret{}, ErrLeaseExpired
	}
	reqScope := strings.ToLower(strings.TrimSpace(requiredScope))
	if reqScope != "" {
		allowed := false
		for _, sc := range l.Scopes {
			if sc == reqScope || sc == "*" || sc == "all" {
				allowed = true
				break
			}
		}
		if !allowed {
			return ResolvedSecret{}, fmt.Errorf("%w: lease lacks scope %q", ErrScopeDenied, reqScope)
		}
	}
	rec, ok := m.records[l.ConnectionID]
	if !ok || rec == nil {
		return ResolvedSecret{}, ErrCredentialNotFound
	}
	if rec.Meta.Revoked {
		return ResolvedSecret{}, ErrCredentialRevoked
	}
	extraCp := make(map[string]string, len(rec.Extra))
	for k, v := range rec.Extra {
		extraCp[k] = v
	}
	return ResolvedSecret{
		ConnectionID: rec.Meta.ConnectionID,
		WorkspaceID:  rec.Meta.WorkspaceID,
		Provider:     rec.Meta.Provider,
		Secret:       rec.SecretText,
		Extra:        extraCp,
		Scopes:       append([]string(nil), l.Scopes...),
	}, nil
}

// RevokeByConnection immediately marks a connection credential revoked, clears its secret, and invalidates all active leases (CON-04, AT-04).
func (m *Manager) RevokeByConnection(connID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	connID = strings.TrimSpace(connID)
	rec, ok := m.records[connID]
	if ok && rec != nil {
		rec.Meta.Revoked = true
		rec.Meta.UpdatedAt = time.Now()
		rec.SecretText = ""
		rec.Extra = nil
	}
	revokedLeases := 0
	for _, l := range m.leases {
		if l.ConnectionID == connID && !l.Revoked {
			l.Revoked = true
			revokedLeases++
		}
	}
	m.rebuildKnownValuesLocked()
	err := m.saveLocked()
	return revokedLeases, err
}

// FreezeAllLeases immediately freezes all existing and future credential leases for Global Emergency Stop (PERM-05, AT-10).
func (m *Manager) FreezeAllLeases() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.frozen = true
	count := 0
	for _, l := range m.leases {
		if !l.Revoked {
			l.Revoked = true
			count++
		}
	}
	return count
}

// UnfreezeLeases lifts the global lease freeze after user explicitly resumes operations (existing revoked leases remain revoked).
func (m *Manager) UnfreezeLeases() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.frozen = false
}

func (m *Manager) IsFrozen() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.frozen
}

// ScrubKnownSecrets replaces any stored plaintext secret >= 8 chars appearing in text with [VAULT_REDACTED].
func (m *Manager) ScrubKnownSecrets(text string) string {
	if text == "" {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := text
	for sec := range m.knownValues {
		if sec != "" && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "[VAULT_REDACTED]")
		}
	}
	return out
}

// WipeAll cryptographically wipes all credentials, leases, and rotates the master key on disk (SEC-05).
func (m *Manager) WipeAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = make(map[string]*storedRecord)
	m.leases = make(map[string]*Lease)
	m.knownValues = make(map[string]struct{})
	m.frozen = false
	_ = os.Remove(m.encFile)
	_ = os.Remove(m.keyFile)
	return m.loadOrCreateKey()
}

func cloneMeta(in CredentialMeta) CredentialMeta {
	cp := in
	if in.Scopes != nil {
		cp.Scopes = append([]string(nil), in.Scopes...)
	}
	return cp
}

func cloneLease(in Lease) Lease {
	cp := in
	if in.Scopes != nil {
		cp.Scopes = append([]string(nil), in.Scopes...)
	}
	return cp
}
