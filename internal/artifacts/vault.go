package artifacts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrForbiddenWorkspace = errors.New("FORBIDDEN_WORKSPACE: cross-workspace artifact access denied")
	ErrArtifactNotFound   = errors.New("ARTIFACT_NOT_FOUND: requested artifact or version does not exist")
	ErrTicketExpired      = errors.New("TICKET_EXPIRED_OR_INVALID: download or share ticket is invalid, expired, or revoked")
	ErrStageQuotaExceeded = errors.New("STAGE_QUOTA_EXCEEDED: per-run isolated workspace quota exceeded")
)

// ArtifactValidationError represents an AT-09 quality gate failure blocking broken artifact delivery.
type ArtifactValidationError struct {
	Code        string   `json:"code"`
	Format      string   `json:"format"`
	Message     string   `json:"message"`
	Issues      []string `json:"issues"`
	Remediation string   `json:"remediation"`
}

func (e *ArtifactValidationError) Error() string {
	return fmt.Sprintf("%s (%s): %s [%s]", e.Code, e.Format, e.Message, strings.Join(e.Issues, "; "))
}

// ValidationReport records structural and numerical verification results for a deliverable (ART-04, AT-09).
type ValidationReport struct {
	Valid         bool               `json:"valid"`
	Format        string             `json:"format"`
	CheckedAt     time.Time          `json:"checked_at"`
	SheetCount    int                `json:"sheet_count,omitempty"`
	TableCount    int                `json:"table_count,omitempty"`
	RowCount      int                `json:"row_count,omitempty"`
	ComputedSums  map[string]float64 `json:"computed_sums,omitempty"`
	FormulaChecks int                `json:"formula_checks,omitempty"`
	Issues        []string           `json:"issues,omitempty"`
}

// ArtifactVersion holds immutable metadata for one committed version of an artifact.
type ArtifactVersion struct {
	Version          int               `json:"version"`
	RunID            string            `json:"run_id,omitempty"`
	Filename         string            `json:"filename"`
	MIME             string            `json:"mime"`
	Format           string            `json:"format"`
	Size             int64             `json:"size"`
	SHA256           string            `json:"sha256"`
	StorageRelPath   string            `json:"storage_rel_path"`
	SourceRefs       []string          `json:"source_refs,omitempty"`
	ChangeNote       string            `json:"change_note,omitempty"`
	Verified         bool              `json:"verified"`
	ValidationReport *ValidationReport `json:"validation_report,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
}

// ArtifactRecord represents a logical deliverable in the user's File Space (ART-04, ART-05, Sec 28).
type ArtifactRecord struct {
	ID             string            `json:"artifact_id"`
	LogicalKey     string            `json:"logical_key"`
	WorkspaceID    string            `json:"workspace_id"`
	ProjectID      string            `json:"project_id,omitempty"`
	RunID          string            `json:"run_id,omitempty"`
	Filename       string            `json:"filename"`
	Title          string            `json:"title"`
	MIME           string            `json:"mime"`
	Format         string            `json:"format"` // xlsx | docx | pptx | pdf | html | csv | md | txt
	LatestVersion  int               `json:"version"`
	Size           int64             `json:"size"`
	SHA256         string            `json:"sha256"`
	SourceRefs     []string          `json:"source_refs,omitempty"`
	Verified       bool              `json:"verified"`
	Deleted        bool              `json:"deleted"`
	DeletedAt      *time.Time        `json:"deleted_at,omitempty"`
	AuditPreserved bool              `json:"audit_preserved"`
	Versions       []ArtifactVersion `json:"versions"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// DownloadTicket is a short-lived, workspace-scoped ticket for downloading an artifact version (Sec 29).
type DownloadTicket struct {
	Token       string    `json:"token"`
	ArtifactID  string    `json:"artifact_id"`
	WorkspaceID string    `json:"workspace_id"`
	Version     int       `json:"version"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// ShareLink is a revocable external/cross-device read link for an artifact (ART-05).
type ShareLink struct {
	ShareID     string     `json:"share_id"`
	Token       string     `json:"token"`
	ArtifactID  string     `json:"artifact_id"`
	WorkspaceID string     `json:"workspace_id"`
	Version     int        `json:"version"`
	Revoked     bool       `json:"revoked"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// RunCheckpoint stores non-secret execution checkpoint state for VM/daemon recovery (VM-04).
type RunCheckpoint struct {
	RunID       string         `json:"run_id"`
	WorkspaceID string         `json:"workspace_id"`
	EventSeq    int64          `json:"event_seq"`
	StepID      string         `json:"step_id"`
	State       map[string]any `json:"state"`
	SavedAt     time.Time      `json:"saved_at"`
}

// AuditHook allows external audit loggers (such as policy/store) to observe ACL violations & lifecycle events.
type AuditHook func(workspaceID, eventType, targetID, detail string)

type vaultDiskState struct {
	Records map[string]*ArtifactRecord `json:"records"`
	Shares  map[string]*ShareLink      `json:"shares"`
}

// Vault manages isolated per-run staging directories, deliverable quality gates, versioned storage, and tickets.
type Vault struct {
	mu               sync.RWMutex
	rootDir          string
	runsDir          string
	blobsDir         string
	indexFile        string
	hmacSecret       []byte
	maxRunBytes      int64
	maxRunFiles      int
	tickets          map[string]DownloadTicket
	state            vaultDiskState
	auditHook        AuditHook
}

// NewVault initializes the isolated ArtifactVault and per-run sandbox root inside baseDir.
func NewVault(baseDir string) (*Vault, error) {
	absRoot, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, err
	}
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}
	runsDir := filepath.Join(absRoot, "runs")
	blobsDir := filepath.Join(absRoot, "vault_blobs")
	for _, d := range []string{runsDir, blobsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	keyPath := filepath.Join(absRoot, "vault_ticket.key")
	if existing, err := os.ReadFile(keyPath); err == nil && len(existing) == 32 {
		copy(secret, existing)
	} else {
		_ = os.WriteFile(keyPath, secret, 0o600)
	}

	v := &Vault{
		rootDir:     absRoot,
		runsDir:     runsDir,
		blobsDir:    blobsDir,
		indexFile:   filepath.Join(absRoot, "vault_index.json"),
		hmacSecret:  secret,
		maxRunBytes: 64 * 1024 * 1024, // 64 MB per-run staging quota
		maxRunFiles: 64,
		tickets:     make(map[string]DownloadTicket),
		state: vaultDiskState{
			Records: make(map[string]*ArtifactRecord),
			Shares:  make(map[string]*ShareLink),
		},
	}
	v.loadIndex()
	return v, nil
}

func (v *Vault) SetAuditHook(fn AuditHook) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.auditHook = fn
}

func (v *Vault) SetRunQuota(maxBytes int64, maxFiles int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if maxBytes > 0 {
		v.maxRunBytes = maxBytes
	}
	if maxFiles > 0 {
		v.maxRunFiles = maxFiles
	}
}

func (v *Vault) emitAudit(wsID, ev, target, detail string) {
	v.mu.RLock()
	fn := v.auditHook
	v.mu.RUnlock()
	if fn != nil {
		fn(wsID, ev, target, detail)
	}
}

func genToken(prefix string, byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	if prefix == "" {
		return hex.EncodeToString(b)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func sanitizeSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	var out strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			out.WriteRune(r)
		} else {
			out.WriteRune('_')
		}
	}
	res := strings.Trim(out.String(), ".")
	if res == "" {
		return "default"
	}
	return res
}

func normalizeWorkspace(wsID string) string {
	w := strings.TrimSpace(wsID)
	if w == "" {
		return "personal"
	}
	return w
}

// RunStage provides an isolated staging directory for a single Run (VM-01, VM-04).
type RunStage struct {
	vault       *Vault
	WorkspaceID string
	RunID       string
	StageDir    string
	metaFile    string
}

// OpenRunStage creates or opens `<root>/runs/<ws>_<runID>/stage/` with symlink & traversal isolation.
func (v *Vault) OpenRunStage(workspaceID, runID string) (*RunStage, error) {
	ws := normalizeWorkspace(workspaceID)
	rid := sanitizeSegment(runID)
	if rid == "" || rid == "default" {
		rid = genToken("run", 5)
	}
	runRoot := filepath.Join(v.runsDir, sanitizeSegment(ws)+"__"+rid)
	stageDir := filepath.Join(runRoot, "stage")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, err
	}
	return &RunStage{
		vault:       v,
		WorkspaceID: ws,
		RunID:       runID,
		StageDir:    stageDir,
		metaFile:    filepath.Join(runRoot, "checkpoint.json"),
	}, nil
}

func (s *RunStage) resolveSafeStagePath(relName string) (string, error) {
	clean := strings.TrimPrefix(filepath.Clean(strings.TrimSpace(relName)), string(filepath.Separator))
	if clean == "" || clean == "." || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("invalid stage relative path %q", relName)
	}
	target := filepath.Join(s.StageDir, clean)
	prefix := s.StageDir + string(filepath.Separator)
	if !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("stage path %q escapes sandbox", relName)
	}
	probe := target
	for {
		if resolved, err := filepath.EvalSymlinks(probe); err == nil {
			if resolved != s.StageDir && !strings.HasPrefix(resolved, prefix) {
				return "", fmt.Errorf("symlink escape detected in stage path %q", relName)
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return target, nil
}

// WriteFile writes bytes into the run's isolated stage directory while enforcing disk and file count quotas.
func (s *RunStage) WriteFile(relName string, data []byte) (string, error) {
	target, err := s.resolveSafeStagePath(relName)
	if err != nil {
		return "", err
	}
	s.vault.mu.RLock()
	maxB := s.vault.maxRunBytes
	maxF := s.vault.maxRunFiles
	s.vault.mu.RUnlock()

	var curBytes int64
	var curFiles int
	_ = filepath.Walk(s.StageDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && info != nil && !info.IsDir() && path != target {
			curFiles++
			curBytes += info.Size()
		}
		return nil
	})
	if curFiles+1 > maxF || curBytes+int64(len(data)) > maxB {
		return "", ErrStageQuotaExceeded
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", err
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", err
	}
	return target, nil
}

func (s *RunStage) ReadFile(relName string) ([]byte, error) {
	target, err := s.resolveSafeStagePath(relName)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(target)
}

// SaveCheckpoint atomically persists non-secret step recovery metadata (VM-04).
func (s *RunStage) SaveCheckpoint(eventSeq int64, stepID string, state map[string]any) error {
	cp := RunCheckpoint{
		RunID:       s.RunID,
		WorkspaceID: s.WorkspaceID,
		EventSeq:    eventSeq,
		StepID:      stepID,
		State:       state,
		SavedAt:     time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.metaFile, raw, 0o600)
}

func (s *RunStage) LoadCheckpoint() (*RunCheckpoint, error) {
	raw, err := os.ReadFile(s.metaFile)
	if err != nil {
		return nil, err
	}
	var cp RunCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

// Cleanup removes temporary run staging files while committed Vault artifacts remain intact.
func (s *RunStage) Cleanup() error {
	return os.RemoveAll(filepath.Dir(s.StageDir))
}

// CleanupExpiredStages purges temporary run directories older than maxAge (default 24h per PRD Sec 28).
func (v *Vault) CleanupExpiredStages(maxAge time.Duration) int {
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	entries, err := os.ReadDir(v.runsDir)
	if err != nil {
		return 0
	}
	removed := 0
	cutoff := time.Now().Add(-maxAge)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			if os.RemoveAll(filepath.Join(v.runsDir, ent.Name())) == nil {
				removed++
			}
		}
	}
	return removed
}

// CommitRequest specifies a deliverable to validate and atomically commit into the ArtifactVault.
type CommitRequest struct {
	WorkspaceID  string
	ProjectID    string
	RunID        string
	ArtifactID   string // Optional: update existing artifact with a new version
	LogicalKey   string // Optional: logical key within workspace for automatic versioning
	Title        string
	Filename     string
	Format       string // xlsx | docx | pptx | pdf | html | csv | md | txt
	Data         []byte
	SourceRefs   []string
	ChangeNote   string
	ExpectedSums map[string]float64
}

// CommitDeliverable runs the AT-09 structural & numerical verifier first, then atomically commits
// the verified blob into the versioned ArtifactVault. Invalid deliverables NEVER produce records or links!
func (v *Vault) CommitDeliverable(req CommitRequest) (*ArtifactRecord, *DownloadTicket, error) {
	ws := normalizeWorkspace(req.WorkspaceID)
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(req.Filename)), ".")
		format = ext
	}
	if format == "" {
		format = "md"
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "deliverable." + format
	}
	if !strings.HasSuffix(strings.ToLower(filename), "."+format) {
		filename = filename + "." + format
	}

	// Hard Gate AT-09: Verify format structure, non-empty content, XML schema, and expected numeric sums!
	valReport, valErr := VerifyDeliverable(format, req.Data, req.ExpectedSums)
	if valErr != nil {
		v.emitAudit(ws, "artifact.validation_failed", filename, valErr.Error())
		return nil, nil, valErr
	}

	sum := sha256.Sum256(req.Data)
	shaHex := hex.EncodeToString(sum[:])
	mime := mimeForFormat(format)
	now := time.Now().UTC()

	v.mu.Lock()
	var rec *ArtifactRecord
	if req.ArtifactID != "" {
		existing, ok := v.state.Records[req.ArtifactID]
		if !ok {
			v.mu.Unlock()
			return nil, nil, ErrArtifactNotFound
		}
		if existing.WorkspaceID != ws {
			v.mu.Unlock()
			v.emitAudit(ws, "artifact.idor_blocked", req.ArtifactID, "cross-workspace commit blocked")
			return nil, nil, ErrForbiddenWorkspace
		}
		rec = existing
	} else if req.LogicalKey != "" {
		for _, candidate := range v.state.Records {
			if candidate.WorkspaceID == ws && !candidate.Deleted && candidate.LogicalKey == req.LogicalKey {
				rec = candidate
				break
			}
		}
	}

	nextVer := 1
	artID := req.ArtifactID
	if rec != nil {
		artID = rec.ID
		nextVer = rec.LatestVersion + 1
	} else {
		artID = genToken("art", 6)
	}

	blobRel := filepath.Join(sanitizeSegment(ws), artID, fmt.Sprintf("v%d_%s", nextVer, sanitizeSegment(filename)))
	blobAbs := filepath.Join(v.blobsDir, blobRel)
	if err := os.MkdirAll(filepath.Dir(blobAbs), 0o700); err != nil {
		v.mu.Unlock()
		return nil, nil, err
	}
	if err := atomicWriteFile(blobAbs, req.Data, 0o600); err != nil {
		v.mu.Unlock()
		return nil, nil, err
	}

	verEntry := ArtifactVersion{
		Version:          nextVer,
		RunID:            req.RunID,
		Filename:         filename,
		MIME:             mime,
		Format:           format,
		Size:             int64(len(req.Data)),
		SHA256:           shaHex,
		StorageRelPath:   filepath.ToSlash(blobRel),
		SourceRefs:       append([]string(nil), req.SourceRefs...),
		ChangeNote:       req.ChangeNote,
		Verified:         true,
		ValidationReport: valReport,
		CreatedAt:        now,
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = filename
	}
	logicalKey := strings.TrimSpace(req.LogicalKey)
	if logicalKey == "" {
		logicalKey = filename
	}

	if rec == nil {
		rec = &ArtifactRecord{
			ID:             artID,
			LogicalKey:     logicalKey,
			WorkspaceID:    ws,
			ProjectID:      req.ProjectID,
			RunID:          req.RunID,
			Filename:       filename,
			Title:          title,
			MIME:           mime,
			Format:         format,
			LatestVersion:  1,
			Size:           verEntry.Size,
			SHA256:         shaHex,
			SourceRefs:     append([]string(nil), req.SourceRefs...),
			Verified:       true,
			AuditPreserved: true,
			Versions:       []ArtifactVersion{verEntry},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		v.state.Records[artID] = rec
	} else {
		rec.RunID = req.RunID
		rec.Filename = filename
		if req.Title != "" {
			rec.Title = title
		}
		rec.MIME = mime
		rec.Format = format
		rec.LatestVersion = nextVer
		rec.Size = verEntry.Size
		rec.SHA256 = shaHex
		if len(req.SourceRefs) > 0 {
			rec.SourceRefs = append([]string(nil), req.SourceRefs...)
		}
		rec.Verified = true
		rec.Versions = append(rec.Versions, verEntry)
		rec.UpdatedAt = now
	}

	_ = v.saveIndexLocked()
	cpRec := cloneRecord(rec)
	ticket := v.issueTicketLocked(ws, artID, nextVer, 30*time.Minute)
	v.mu.Unlock()

	v.emitAudit(ws, "artifact.committed", artID, fmt.Sprintf("v%d %s (%d bytes, sha256=%s)", nextVer, filename, len(req.Data), shaHex[:12]))
	return cpRec, &ticket, nil
}

// GetRecord retrieves an artifact's metadata after enforcing strict Workspace ACL (AT-05).
func (v *Vault) GetRecord(workspaceID, artifactID string) (*ArtifactRecord, error) {
	ws := normalizeWorkspace(workspaceID)
	v.mu.RLock()
	rec, ok := v.state.Records[artifactID]
	if !ok {
		v.mu.RUnlock()
		return nil, ErrArtifactNotFound
	}
	if rec.WorkspaceID != ws {
		v.mu.RUnlock()
		v.emitAudit(ws, "artifact.idor_blocked", artifactID, "unauthorized workspace read blocked")
		return nil, ErrForbiddenWorkspace
	}
	cp := cloneRecord(rec)
	v.mu.RUnlock()
	if cp.Deleted {
		return nil, ErrArtifactNotFound
	}
	return cp, nil
}

// ReadBytes reads the verified raw bytes for a specific version (0 = latest) with SHA-256 integrity verification.
func (v *Vault) ReadBytes(workspaceID, artifactID string, version int) (*ArtifactRecord, []byte, error) {
	rec, err := v.GetRecord(workspaceID, artifactID)
	if err != nil {
		return nil, nil, err
	}
	if version <= 0 {
		version = rec.LatestVersion
	}
	var targetVer *ArtifactVersion
	for i := range rec.Versions {
		if rec.Versions[i].Version == version {
			targetVer = &rec.Versions[i]
			break
		}
	}
	if targetVer == nil {
		return nil, nil, ErrArtifactNotFound
	}
	raw, err := os.ReadFile(filepath.Join(v.blobsDir, filepath.FromSlash(targetVer.StorageRelPath)))
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != targetVer.SHA256 {
		return nil, nil, fmt.Errorf("artifact integrity check failed for %s v%d", artifactID, version)
	}
	return rec, raw, nil
}

// ListRecords returns active artifacts in the workspace sorted newest first, filtered by optional query or projectID.
func (v *Vault) ListRecords(workspaceID, query, projectID string) []*ArtifactRecord {
	ws := normalizeWorkspace(workspaceID)
	q := strings.ToLower(strings.TrimSpace(query))
	v.mu.RLock()
	defer v.mu.RUnlock()
	var out []*ArtifactRecord
	for _, r := range v.state.Records {
		if r.WorkspaceID != ws || r.Deleted {
			continue
		}
		if projectID != "" && r.ProjectID != projectID {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Title+" "+r.Filename+" "+r.Format), q) {
			continue
		}
		out = append(out, cloneRecord(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// DeleteRecord soft-deletes an artifact in File Space, revoking active shares while preserving audit metadata (ART-05).
func (v *Vault) DeleteRecord(workspaceID, artifactID string) error {
	ws := normalizeWorkspace(workspaceID)
	v.mu.Lock()
	rec, ok := v.state.Records[artifactID]
	if !ok {
		v.mu.Unlock()
		return ErrArtifactNotFound
	}
	if rec.WorkspaceID != ws {
		v.mu.Unlock()
		v.emitAudit(ws, "artifact.idor_blocked", artifactID, "unauthorized workspace delete blocked")
		return ErrForbiddenWorkspace
	}
	now := time.Now().UTC()
	rec.Deleted = true
	rec.DeletedAt = &now
	rec.AuditPreserved = true
	for _, sh := range v.state.Shares {
		if sh.ArtifactID == artifactID && !sh.Revoked {
			sh.Revoked = true
			sh.RevokedAt = &now
		}
	}
	_ = v.saveIndexLocked()
	v.mu.Unlock()
	v.emitAudit(ws, "artifact.deleted", artifactID, "soft-deleted with shares revoked and audit preserved")
	return nil
}

// IssueDownloadTicket mints a short-lived signed download ticket (Sec 29: GET /v1/artifacts/{id}).
func (v *Vault) IssueDownloadTicket(workspaceID, artifactID string, version int, ttl time.Duration) (*DownloadTicket, error) {
	ws := normalizeWorkspace(workspaceID)
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rec, ok := v.state.Records[artifactID]
	if !ok || rec.Deleted {
		return nil, ErrArtifactNotFound
	}
	if rec.WorkspaceID != ws {
		v.emitAudit(ws, "artifact.idor_blocked", artifactID, "unauthorized ticket request blocked")
		return nil, ErrForbiddenWorkspace
	}
	if version <= 0 {
		version = rec.LatestVersion
	}
	tk := v.issueTicketLocked(ws, artifactID, version, ttl)
	return &tk, nil
}

func (v *Vault) issueTicketLocked(ws, artifactID string, version int, ttl time.Duration) DownloadTicket {
	exp := time.Now().UTC().Add(ttl)
	nonce := genToken("", 8)
	payload := fmt.Sprintf("%s|%s|%d|%d|%s", ws, artifactID, version, exp.Unix(), nonce)
	mac := hmac.New(sha256.New, v.hmacSecret)
	mac.Write([]byte(payload))
	tok := "dl_" + nonce + "_" + hex.EncodeToString(mac.Sum(nil)[:16])

	if len(v.tickets) > 512 {
		now := time.Now().UTC()
		for k, t := range v.tickets {
			if now.After(t.ExpiresAt) {
				delete(v.tickets, k)
			}
		}
	}
	tk := DownloadTicket{
		Token:       tok,
		ArtifactID:  artifactID,
		WorkspaceID: ws,
		Version:     version,
		ExpiresAt:   exp,
	}
	v.tickets[tok] = tk
	return tk
}

// ResolveDownloadTicket validates a short-lived download ticket and returns the artifact metadata + bytes.
func (v *Vault) ResolveDownloadTicket(token string) (*ArtifactRecord, *ArtifactVersion, []byte, error) {
	v.mu.RLock()
	tk, ok := v.tickets[strings.TrimSpace(token)]
	v.mu.RUnlock()
	if !ok || time.Now().UTC().After(tk.ExpiresAt) {
		return nil, nil, nil, ErrTicketExpired
	}
	rec, data, err := v.ReadBytes(tk.WorkspaceID, tk.ArtifactID, tk.Version)
	if err != nil {
		return nil, nil, nil, err
	}
	var ver *ArtifactVersion
	for i := range rec.Versions {
		if rec.Versions[i].Version == tk.Version {
			ver = &rec.Versions[i]
			break
		}
	}
	return rec, ver, data, nil
}

// CreateShareLink creates a revocable share link for a specific version of an artifact (ART-05).
func (v *Vault) CreateShareLink(workspaceID, artifactID string, version int, ttl time.Duration) (*ShareLink, error) {
	ws := normalizeWorkspace(workspaceID)
	if ttl <= 0 {
		ttl = 72 * time.Hour
	}
	v.mu.Lock()
	rec, ok := v.state.Records[artifactID]
	if !ok || rec.Deleted {
		v.mu.Unlock()
		return nil, ErrArtifactNotFound
	}
	if rec.WorkspaceID != ws {
		v.mu.Unlock()
		return nil, ErrForbiddenWorkspace
	}
	if version <= 0 {
		version = rec.LatestVersion
	}
	now := time.Now().UTC()
	sh := &ShareLink{
		ShareID:     genToken("shr", 6),
		Token:       genToken("st", 16),
		ArtifactID:  artifactID,
		WorkspaceID: ws,
		Version:     version,
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}
	v.state.Shares[sh.ShareID] = sh
	_ = v.saveIndexLocked()
	cp := *sh
	v.mu.Unlock()
	return &cp, nil
}

// RevokeShareLink immediately invalidates an issued share link (ART-05).
func (v *Vault) RevokeShareLink(workspaceID, shareID string) error {
	ws := normalizeWorkspace(workspaceID)
	v.mu.Lock()
	sh, ok := v.state.Shares[shareID]
	if !ok {
		v.mu.Unlock()
		return ErrTicketExpired
	}
	if sh.WorkspaceID != ws {
		v.mu.Unlock()
		return ErrForbiddenWorkspace
	}
	now := time.Now().UTC()
	sh.Revoked = true
	sh.RevokedAt = &now
	_ = v.saveIndexLocked()
	v.mu.Unlock()
	return nil
}

// ResolveShareToken resolves an unrevoked, non-expired share token to the underlying bytes.
func (v *Vault) ResolveShareToken(shareToken string) (*ArtifactRecord, []byte, error) {
	tok := strings.TrimSpace(shareToken)
	v.mu.RLock()
	var matched *ShareLink
	for _, sh := range v.state.Shares {
		if sh.Token == tok {
			cp := *sh
			matched = &cp
			break
		}
	}
	v.mu.RUnlock()
	if matched == nil || matched.Revoked || time.Now().UTC().After(matched.ExpiresAt) {
		return nil, nil, ErrTicketExpired
	}
	return v.ReadBytes(matched.WorkspaceID, matched.ArtifactID, matched.Version)
}

// WipeWorkspace destroys all active blobs, stages, and share links for a workspace (SEC-05).
func (v *Vault) WipeWorkspace(workspaceID string) error {
	ws := normalizeWorkspace(workspaceID)
	v.mu.Lock()
	for id, rec := range v.state.Records {
		if rec.WorkspaceID == ws {
			delete(v.state.Records, id)
		}
	}
	for sid, sh := range v.state.Shares {
		if sh.WorkspaceID == ws {
			delete(v.state.Shares, sid)
		}
	}
	for tok, tk := range v.tickets {
		if tk.WorkspaceID == ws {
			delete(v.tickets, tok)
		}
	}
	_ = os.RemoveAll(filepath.Join(v.blobsDir, sanitizeSegment(ws)))
	_ = v.saveIndexLocked()
	v.mu.Unlock()
	return nil
}

func (v *Vault) loadIndex() {
	raw, err := os.ReadFile(v.indexFile)
	if err != nil || len(raw) == 0 {
		return
	}
	var st vaultDiskState
	if json.Unmarshal(raw, &st) == nil {
		if st.Records != nil {
			v.state.Records = st.Records
		}
		if st.Shares != nil {
			v.state.Shares = st.Shares
		}
	}
}

func (v *Vault) saveIndexLocked() error {
	raw, err := json.MarshalIndent(v.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(v.indexFile, raw, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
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
	return os.Rename(tmp, path)
}

func cloneRecord(r *ArtifactRecord) *ArtifactRecord {
	if r == nil {
		return nil
	}
	cp := *r
	if r.DeletedAt != nil {
		dt := *r.DeletedAt
		cp.DeletedAt = &dt
	}
	if r.SourceRefs != nil {
		cp.SourceRefs = append([]string(nil), r.SourceRefs...)
	}
	if r.Versions != nil {
		cp.Versions = make([]ArtifactVersion, len(r.Versions))
		for i, vr := range r.Versions {
			vcp := vr
			if vr.SourceRefs != nil {
				vcp.SourceRefs = append([]string(nil), vr.SourceRefs...)
			}
			if vr.ValidationReport != nil {
				repCp := *vr.ValidationReport
				if vr.ValidationReport.ComputedSums != nil {
					repCp.ComputedSums = make(map[string]float64, len(vr.ValidationReport.ComputedSums))
					for k, val := range vr.ValidationReport.ComputedSums {
						repCp.ComputedSums[k] = val
					}
				}
				if vr.ValidationReport.Issues != nil {
					repCp.Issues = append([]string(nil), vr.ValidationReport.Issues...)
				}
				vcp.ValidationReport = &repCp
			}
			cp.Versions[i] = vcp
		}
	}
	return &cp
}

func mimeForFormat(format string) string {
	switch strings.ToLower(format) {
	case "xlsx":
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	case "docx":
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case "pptx":
		return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	case "pdf":
		return "application/pdf"
	case "csv":
		return "text/csv; charset=utf-8"
	case "html":
		return "text/html; charset=utf-8"
	case "md", "markdown":
		return "text/markdown; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}
