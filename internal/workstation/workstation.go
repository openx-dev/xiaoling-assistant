package workstation

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/artifacts"
	"musegrok-local-linux/internal/connectors"
	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/knowledge"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
)

type FileInfoItem struct {
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	IsDir     bool      `json:"is_dir"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ExecResult struct {
	Command    string                   `json:"command"`
	Decision   sentinel.Decision        `json:"decision"`
	ExitCode   int                      `json:"exit_code"`
	Stdout     string                   `json:"stdout"`
	Stderr     string                   `json:"stderr"`
	DurationMs int64                    `json:"duration_ms"`
	Ticket     *sentinel.ApprovalTicket `json:"approval_ticket,omitempty"`
}

type AmooDispatchResult struct {
	ActionMode   string                   `json:"action_mode"`
	PreparedText string                   `json:"prepared_text"`
	IntentURI    string                   `json:"intent_uri"`
	ShellCommand string                   `json:"shell_command"`
	Decision     sentinel.Decision        `json:"decision"`
	Dispatched   bool                     `json:"dispatched"`
	DispatchNote string                   `json:"dispatch_note"`
	Ticket       *sentinel.ApprovalTicket `json:"approval_ticket,omitempty"`
}

type Manager struct {
	workspaceDir string
	gatekeeper   *sentinel.Gatekeeper
	storeEngine  *store.Engine
	intelEngine  *intel.Engine
	kb           *knowledge.Client
	vault        *artifacts.Vault
	connHub      *connectors.Hub
	onGoalAlert  func(title, summary string)
	runDueMu     sync.Mutex
}

func NewManager(workspaceDir string, gk *sentinel.Gatekeeper, st *store.Engine, in *intel.Engine) (*Manager, error) {
	if absWs, err := filepath.Abs(workspaceDir); err == nil {
		workspaceDir = absWs
	}
	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		return nil, err
	}
	// Resolve symlinks (e.g. Android /data/user/0/<pkg> -> /data/data/<pkg>) so filepath.Rel matches Gatekeeper.ValidateWorkspacePath!
	if realWs, err := filepath.EvalSymlinks(workspaceDir); err == nil {
		workspaceDir = realWs
	}
	for _, sub := range []string{"artifacts", "notes", "snapshots", "scripts"} {
		if err := os.MkdirAll(filepath.Join(workspaceDir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	readmePath := filepath.Join(workspaceDir, "README.md")
	if _, err := os.Stat(readmePath); os.IsNotExist(err) {
		_ = os.WriteFile(readmePath, []byte("# 小灵助理 本地数字工作台\n\n- `artifacts/`：深度研究报告、新闻深度解读与追踪汇编\n- `snapshots/`：精读原文存档\n- `notes/`：个人结构化笔记\n"), 0o644)
	}
	vault, err := artifacts.NewVault(workspaceDir)
	if err != nil {
		return nil, err
	}
	connDir := workspaceDir
	if st != nil && st.DataDir() != "" {
		connDir = st.DataDir()
	}
	connHub, err := connectors.NewHub(connDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		workspaceDir: workspaceDir,
		gatekeeper:   gk,
		storeEngine:  st,
		intelEngine:  in,
		kb:           knowledge.NewClient(),
		vault:        vault,
		connHub:      connHub,
	}, nil
}

func (m *Manager) ArtifactVault() *artifacts.Vault {
	return m.vault
}

func (m *Manager) ConnectorHub() *connectors.Hub {
	return m.connHub
}

func (m *Manager) WorkspaceDir() string {
	return m.workspaceDir
}

func (m *Manager) SetGoalAlertHandler(fn func(title, summary string)) {
	m.onGoalAlert = fn
}

func (m *Manager) ListFiles(relDir string) ([]FileInfoItem, error) {
	rootAbs, err := m.gatekeeper.ValidateWorkspacePath("")
	if err != nil {
		rootAbs = m.workspaceDir
	}
	absDir, err := m.gatekeeper.ValidateWorkspacePath(relDir)
	if err != nil {
		return nil, err
	}
	var items []FileInfoItem
	err = filepath.Walk(absDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || path == absDir {
			return nil
		}
		rel, err := filepath.Rel(rootAbs, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel, err = filepath.Rel(absDir, path)
			if err != nil || strings.HasPrefix(rel, "..") {
				return nil
			}
		}
		items = append(items, FileInfoItem{
			Path:      filepath.ToSlash(rel),
			Size:      info.Size(),
			IsDir:     info.IsDir(),
			UpdatedAt: info.ModTime(),
		})
		return nil
	})
	return items, err
}

func (m *Manager) ReadFile(relPath string) (string, error) {
	absPath, err := m.gatekeeper.ValidateWorkspacePath(relPath)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return "", err
	}
	if len(data) > 512*1024 {
		data = data[:512*1024]
	}
	return string(data), nil
}

func (m *Manager) WriteFile(relPath string, content string, appendMode bool) (FileInfoItem, error) {
	absPath, err := m.gatekeeper.ValidateWorkspacePath(relPath)
	if err != nil {
		return FileInfoItem{}, err
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return FileInfoItem{}, err
	}
	flag := os.O_CREATE | os.O_WRONLY
	if appendMode {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
	}
	f, err := os.OpenFile(absPath, flag, 0o644)
	if err != nil {
		return FileInfoItem{}, err
	}
	_, writeErr := f.WriteString(content)
	closeErr := f.Close()
	if writeErr != nil {
		return FileInfoItem{}, writeErr
	}
	if closeErr != nil {
		return FileInfoItem{}, closeErr
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return FileInfoItem{}, err
	}
	rel, err := filepath.Rel(m.workspaceDir, absPath)
	if err != nil {
		rel = filepath.Base(absPath)
	}
	return FileInfoItem{
		Path:      filepath.ToSlash(rel),
		Size:      info.Size(),
		IsDir:     info.IsDir(),
		UpdatedAt: info.ModTime(),
	}, nil
}

func (m *Manager) ExecInWorkspace(ctx context.Context, command string, approvalTicketID string) ExecResult {
	return m.execCommandInDir(ctx, m.workspaceDir, filepath.Join(m.workspaceDir, "scripts"), command, approvalTicketID)
}

// ExecInRunStage executes a Sentinel-checked shell command strictly inside the isolated per-run stage directory (VM-01).
func (m *Manager) ExecInRunStage(ctx context.Context, workspaceID, runID, command, approvalTicketID string) (ExecResult, error) {
	stage, err := m.vault.OpenRunStage(workspaceID, runID)
	if err != nil {
		return ExecResult{Command: command, Decision: sentinel.DecisionBlock, ExitCode: -1, Stderr: err.Error()}, err
	}
	return m.execCommandInDir(ctx, stage.StageDir, stage.StageDir, command, approvalTicketID), nil
}

func (m *Manager) execCommandInDir(ctx context.Context, workDir, tmpDir, command, approvalTicketID string) ExecResult {
	dec, reason, ticket := m.gatekeeper.EvaluateCommand(command, approvalTicketID)
	if dec != sentinel.DecisionAllow {
		return ExecResult{Command: command, Decision: dec, ExitCode: -1, Stderr: reason, Ticket: ticket}
	}
	execCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	shellBin := "/system/bin/sh"
	if _, err := os.Stat(shellBin); err != nil {
		shellBin = "/bin/sh"
	}
	t0 := time.Now()
	cmd := exec.CommandContext(execCtx, shellBin, "-c", command)
	cmd.Dir = workDir
	cmd.Env = []string{
		"PATH=/system/bin:/system/xbin:/usr/bin:/bin",
		"HOME=" + workDir,
		"TMPDIR=" + tmpDir,
		"LANG=C.UTF-8",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
			stderr.WriteString("\n" + err.Error())
		}
	}
	outStr := stdout.String()
	if len(outStr) > 64*1024 {
		outStr = outStr[:64*1024] + "\n...[truncated]"
	}
	errStr := stderr.String()
	if len(errStr) > 32*1024 {
		errStr = errStr[:32*1024] + "\n...[truncated]"
	}
	return ExecResult{
		Command:    command,
		Decision:   sentinel.DecisionAllow,
		ExitCode:   exitCode,
		Stdout:     outStr,
		Stderr:     errStr,
		DurationMs: time.Since(t0).Milliseconds(),
	}
}

// AttachmentSagaResult captures the checkpointed outcome of a multi-app workflow:
// Email Attachment -> Artifact Vault -> Todo / Calendar Draft (ACT-05).
type AttachmentSagaResult struct {
	RunID            string                    `json:"run_id"`
	CompletedSteps   []string                  `json:"completed_steps"`
	Artifact         *artifacts.ArtifactRecord `json:"artifact,omitempty"`
	ParsedSummary    string                    `json:"parsed_summary,omitempty"`
	CalendarDraft    *connectors.CalendarEvent `json:"calendar_draft,omitempty"`
	PartialFailure   string                    `json:"partial_failure,omitempty"`
	CompensationNote string                    `json:"compensation_note,omitempty"`
}

// RunEmailAttachmentSaga executes a checkpointed multi-app pipeline (ACT-05). If a downstream step fails
// (e.g. calendar scope missing), upstream Vault artifacts are NOT lost, fake attachment links are NEVER sent,
// and re-invoking resumes strictly from the first incomplete step!
func (m *Manager) RunEmailAttachmentSaga(
	ctx context.Context,
	workspaceID, runID, emailConnID, filesConnID, calConnID string,
	attachmentFilename string,
	attachmentBytes []byte,
	followUpEvent *connectors.CalendarEventInput,
) (*AttachmentSagaResult, error) {
	stage, err := m.vault.OpenRunStage(workspaceID, runID)
	if err != nil {
		return nil, err
	}
	state := map[string]any{}
	if cp, err := stage.LoadCheckpoint(); err == nil && cp != nil && cp.State != nil {
		state = cp.State
	}

	res := &AttachmentSagaResult{RunID: runID}

	// Step 1: Verify Email read scope & parse attachment safely
	if _, err := m.connHub.RequireScope(workspaceID, emailConnID, "email", "read"); err != nil {
		res.PartialFailure = err.Error()
		res.CompensationNote = "邮箱读取授权缺失，未读取附件，重新授权邮箱后可继续"
		return res, err
	}
	parsed, err := artifacts.ParseAttachment(attachmentFilename, "", attachmentBytes)
	if err != nil {
		res.PartialFailure = err.Error()
		res.CompensationNote = "附件安全解析未通过，已阻断入库与后续步骤"
		return res, err
	}
	res.ParsedSummary = parsed.ExtractedText
	res.CompletedSteps = append(res.CompletedSteps, "email_attachment_parsed")

	// Step 2: Commit to ArtifactVault (idempotent via checkpoint artifact_id!)
	var artRec *artifacts.ArtifactRecord
	if savedArtID, ok := state["artifact_id"].(string); ok && savedArtID != "" {
		artRec, _ = m.vault.GetRecord(workspaceID, savedArtID)
	}
	if artRec == nil {
		if _, err := m.connHub.RequireScope(workspaceID, filesConnID, "workspace_files", "create"); err != nil {
			res.PartialFailure = err.Error()
			res.CompensationNote = "文件库写入权限不足，未生成任何外部附件链接；授权后可从 Step 2 续跑"
			return res, err
		}
		artRec, _, err = m.vault.CommitDeliverable(artifacts.CommitRequest{
			WorkspaceID: workspaceID,
			RunID:       runID,
			LogicalKey:  attachmentFilename,
			Title:       attachmentFilename,
			Filename:    attachmentFilename,
			Format:      parsed.Format,
			Data:        attachmentBytes,
		})
		if err != nil {
			res.PartialFailure = err.Error()
			res.CompensationNote = "文件库校验或入库失败，未产生虚假下载链接"
			return res, err
		}
		state["artifact_id"] = artRec.ID
		_ = stage.SaveCheckpoint(2, "vault_committed", state)
	}
	res.Artifact = artRec
	res.CompletedSteps = append(res.CompletedSteps, "vault_committed")

	// Step 3: Optional Calendar Draft follow-up (resumable from Step 3 without re-uploading attachment!)
	if followUpEvent != nil {
		if savedEvID, ok := state["calendar_draft_id"].(string); ok && savedEvID != "" {
			res.CompletedSteps = append(res.CompletedSteps, "calendar_draft_staged")
			return res, nil
		}
		calEv, err := m.connHub.CreateCalendarDraft(workspaceID, calConnID, *followUpEvent)
		if err != nil {
			res.PartialFailure = err.Error()
			res.CompensationNote = "文件已安全存入文件库 (" + artRec.ID + ")，但日历草稿因权限缺失暂停；补充日历 draft 权限后将仅续跑日历步骤"
			return res, err
		}
		state["calendar_draft_id"] = calEv.EventID
		_ = stage.SaveCheckpoint(3, "calendar_draft_staged", state)
		res.CalendarDraft = calEv
		res.CompletedSteps = append(res.CompletedSteps, "calendar_draft_staged")
	}

	return res, nil
}

func (m *Manager) BuildAndDispatchAmooAction(ctx context.Context, taskPrompt string, actionMode string, executeNow bool, approvalTicketID string) AmooDispatchResult {
	if actionMode == "" {
		actionMode = "OPEN_CHAT_SHEET"
	}
	dec, reason, ticket := m.gatekeeper.EvaluateAmooDelegation(taskPrompt, approvalTicketID)
	escaped := strings.ReplaceAll(taskPrompt, "'", "'\\''")

	var androidAction, component string
	switch strings.ToUpper(actionMode) {
	case "OPEN_CHAT":
		androidAction = "com.stepos.ailauncher.action.OPEN_CHAT"
		component = "com.stepos.ailauncher/.chat.activity.ChatMainActivity"
	case "OPEN_CHAT_SHEET":
		androidAction = "com.stepos.ailauncher.action.OPEN_CHAT_SHEET"
		component = "com.stepos.ailauncher/.chat.activity.ExternalChatSheetActivity"
	case "SHARE_TEXT":
		androidAction = "android.intent.action.SEND"
		component = "com.stepos.ailauncher/.chat.activity.ShareActivity"
	default:
		actionMode = "STEP_ASSISTANT"
		androidAction = "com.stepos.ailauncher.action.STEP_ASSISTANT"
		component = "com.stepos.ailauncher/.chat.activity.StepAssistantActivity"
	}

	intentURI := fmt.Sprintf("intent:#Intent;action=%s;package=com.stepos.ailauncher;S.android.intent.extra.TEXT=%s;S.query=%s;end",
		androidAction, url.QueryEscape(taskPrompt), url.QueryEscape(taskPrompt))
	shellCmd := fmt.Sprintf("/system/bin/am start -a %s -n %s --es android.intent.extra.TEXT '%s' --es query '%s'",
		androidAction, component, escaped, escaped)

	if dec != sentinel.DecisionAllow {
		return AmooDispatchResult{
			ActionMode: actionMode, PreparedText: taskPrompt, IntentURI: intentURI,
			ShellCommand: shellCmd, Decision: dec, Dispatched: false, DispatchNote: reason, Ticket: ticket,
		}
	}

	return AmooDispatchResult{
		ActionMode:   actionMode,
		PreparedText: taskPrompt,
		IntentURI:    intentURI,
		ShellCommand: shellCmd,
		Decision:     sentinel.DecisionAllow,
		Dispatched:   false,
		DispatchNote: "指令已通过安全校验，可在手机界面一键拉起本机助理执行",
	}
}

func (m *Manager) InspectTracker(ctx context.Context, job store.GoalWatchJob, notifyOnChange bool) (*store.GoalWatchJob, bool) {
	return m.InspectTrackerWithPage(ctx, job, 1, notifyOnChange)
}

// InspectTrackerWithPage runs a multi-source Global + Domestic inspection for a Tracker job,
// supporting 24~60 items, Load-More pagination (page >= 2), automatic EN->ZH batch translation,
// and full-text key point extraction.
func (m *Manager) InspectTrackerWithPage(ctx context.Context, job store.GoalWatchJob, page int, notifyOnChange bool) (*store.GoalWatchJob, bool) {
	t0 := time.Now()
	ictx, cancel := context.WithTimeout(ctx, 38*time.Second)
	defer cancel()

	if page < 1 {
		page = 1
	}
	limit := job.FetchLimit
	if limit < 15 {
		limit = 24
	}
	if limit > 60 {
		limit = 60
	}

	var (
		rawItems []knowledge.Item
		spec     knowledge.TrackerSpec
		quoteObj *store.TrackerQuote
		category = job.Category
		wg       sync.WaitGroup
	)
	if category == "" {
		category = "topic"
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		rawItems, spec = m.kb.GlobalUnifiedSearch(ictx, job.Target, job.SourceScope, page, limit)
	}()
	go func() {
		defer wg.Done()
		probeTopic := knowledge.CoreTopic(job.Target)
		if probeTopic == "" || knowledge.HasNonFinanceIntent(job.Target) {
			return
		}
		sec, _ := m.kb.ResolveSecurity(ictx, probeTopic)
		if sec == nil {
			return
		}
		if !(strings.HasPrefix(strings.ToLower(sec.Name), strings.ToLower(probeTopic)) ||
			strings.Contains(strings.ToLower(probeTopic), strings.ToLower(sec.Name)) ||
			strings.EqualFold(sec.Code, probeTopic)) {
			return
		}
		if q, err := m.kb.GetQuote(ictx, sec.Symbol); err == nil && q != nil {
			category = "market"
			quoteObj = &store.TrackerQuote{
				Name:      sec.Name,
				Code:      sec.Code,
				Market:    sec.TypeName,
				Price:     q.Price,
				ChangePct: q.ChangePct,
				Currency:  q.Currency,
				Time:      q.Time,
			}
		}
	}()
	wg.Wait()

	seenSet := map[string]bool{}
	for _, sk := range job.SeenKeys {
		seenSet[strings.ToLower(sk)] = true
	}
	isFirstRun := len(job.SeenKeys) == 0 && job.RunCount == 0
	newCount := 0
	var newSeenKeys []string

	enriched := make([]store.TrackedFeedItem, 0, len(rawItems))
	for _, it := range rawItems {
		key := strings.ToLower(strings.TrimSpace(it.URL))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(it.Title))
		}
		if key == "" {
			continue
		}
		newSeenKeys = append(newSeenKeys, key)
		isNew := false
		if !isFirstRun && !seenSet[key] && page == 1 {
			isNew = true
			newCount++
		}
		enriched = append(enriched, store.TrackedFeedItem{
			Title:         it.Title,
			OriginalTitle: it.OriginalTitle,
			Summary:       it.Snippet,
			Source:        it.Source,
			Region:        it.Region,
			Lang:          it.Lang,
			URL:           it.URL,
			PublishedAt:   it.Date,
			IsNew:         isNew,
		})
	}

	// Deep-read top 3 fresh items concurrently before translation so summaries have rich facts
	maxDeep := 3
	if len(enriched) < maxDeep {
		maxDeep = len(enriched)
	}
	var dwg sync.WaitGroup
	for idx := 0; idx < maxDeep; idx++ {
		u := enriched[idx].URL
		if u == "" || strings.Contains(u, "news.google.com/rss/articles") {
			continue
		}
		dwg.Add(1)
		go func(slot int, targetURL string) {
			defer dwg.Done()
			rctx, rcancel := context.WithTimeout(ictx, 4200*time.Millisecond)
			defer rcancel()
			art, err := m.kb.ReadArticle(rctx, targetURL)
			if err != nil || art == nil {
				return
			}
			if len([]rune(art.Summary)) > len([]rune(enriched[slot].Summary)) {
				enriched[slot].Summary = art.Summary
			}
			if len(art.KeyPoints) > 0 {
				enriched[slot].KeyPoints = art.KeyPoints
			}
			if enriched[slot].PublishedAt == "" && art.PublishedAt != "" {
				enriched[slot].PublishedAt = art.PublishedAt
			}
		}(idx, u)
	}
	dwg.Wait()

	// Translate international English items into fluent Chinese automatically!
	if job.TranslateToZH || spec.TranslateToZH {
		enriched = m.intelEngine.TranslateFeedItemsToZH(ictx, enriched, m.storeEngine.GetLLMConfig())
	}

	// If pagination (page > 1), append newly discovered unique items onto existing LatestItems!
	if page > 1 && len(job.LatestItems) > 0 {
		existingMap := map[string]bool{}
		merged := make([]store.TrackedFeedItem, 0, len(job.LatestItems)+len(enriched))
		for _, oldIt := range job.LatestItems {
			k := strings.ToLower(strings.TrimSpace(oldIt.URL))
			if k == "" {
				k = strings.ToLower(strings.TrimSpace(oldIt.Title))
			}
			existingMap[k] = true
			merged = append(merged, oldIt)
		}
		for _, newIt := range enriched {
			k := strings.ToLower(strings.TrimSpace(newIt.URL))
			if k == "" {
				k = strings.ToLower(strings.TrimSpace(newIt.Title))
			}
			if !existingMap[k] {
				existingMap[k] = true
				merged = append(merged, newIt)
			}
			if len(merged) >= 65 {
				break
			}
		}
		enriched = merged
	}

	seenUnion := map[string]bool{}
	var finalSeen []string
	for _, k := range append(newSeenKeys, job.SeenKeys...) {
		kl := strings.ToLower(k)
		if kl != "" && !seenUnion[kl] {
			seenUnion[kl] = true
			finalSeen = append(finalSeen, kl)
		}
	}

	durMs := time.Since(t0).Milliseconds()
	if len(enriched) == 0 && quoteObj == nil {
		summary := "网络波动或暂无新增报道（已保留历史情报）"
		digest := "本次扫描暂未拉取到新条目，系统将在下一周期或网络恢复时自动重试。"
		runLog := store.TrackerRunLog{
			RunAt:      time.Now(),
			Status:     "RETRY",
			TotalItems: len(job.LatestItems),
			NewItems:   0,
			Headline:   summary,
			DurationMs: durMs,
		}
		updated := m.storeEngine.SaveTrackerInspection(job.ID, category, spec.CleanTopic, spec.QueryEN, "RETRY", summary, digest, nil, nil, runLog, finalSeen)
		return updated, false
	}

	globalCnt, cnCnt := 0, 0
	for _, it := range enriched {
		if it.Region == "global" || it.Region == "paper" {
			globalCnt++
		} else {
			cnCnt++
		}
	}

	var digestLines []string
	if quoteObj != nil {
		sign := ""
		if quoteObj.ChangePct > 0 {
			sign = "+"
		}
		digestLines = append(digestLines, fmt.Sprintf("• 实时行情：%s（%s）最新 %.2f %s（%s%.2f%% · %s）",
			quoteObj.Name, quoteObj.Code, quoteObj.Price, quoteObj.Currency, sign, quoteObj.ChangePct, quoteObj.Time))
	}
	if isFirstRun {
		digestLines = append(digestLines, fmt.Sprintf("• 全球双擎建档：共聚合 %d 条动态（🌐 国际外媒/论文 %d 条 + 🇨🇳 国内权威 %d 条），外媒报道已自动翻译为中文。",
			len(enriched), globalCnt, cnCnt))
	} else if newCount > 0 {
		digestLines = append(digestLines, fmt.Sprintf("• 增量异动：新发现 %d 条最新报道（当前共 %d 条：🌐 国际 %d 条 / 🇨🇳 国内 %d 条）。",
			newCount, len(enriched), globalCnt, cnCnt))
	} else {
		digestLines = append(digestLines, fmt.Sprintf("• 持续监控中：已同步 %d 条全球+国内情报（🌐 国际 %d 条 / 🇨🇳 国内 %d 条），点击任一条目可调用「✨ AI 深度解读」。",
			len(enriched), globalCnt, cnCnt))
	}

	factAdded := 0
	for _, it := range enriched {
		if factAdded >= 2 {
			break
		}
		if len(it.KeyPoints) > 0 {
			digestLines = append(digestLines, "• 要点提炼："+truncateStr(it.KeyPoints[0], 90))
			factAdded++
		} else if it.Summary != "" && !strings.HasPrefix(it.Summary, "硅谷极客") {
			digestLines = append(digestLines, fmt.Sprintf("• [%s] %s", it.Source, truncateStr(it.Title, 64)))
			factAdded++
		}
	}

	headline := ""
	if len(enriched) > 0 {
		headline = fmt.Sprintf("%s · %s（共 %d 条：🌐%d / 🇨🇳%d）", enriched[0].Title, enriched[0].Source, len(enriched), globalCnt, cnCnt)
	} else if quoteObj != nil {
		headline = fmt.Sprintf("%s %.2f %s (%+.2f%%)", quoteObj.Name, quoteObj.Price, quoteObj.Currency, quoteObj.ChangePct)
	}

	runLog := store.TrackerRunLog{
		RunAt:       time.Now(),
		Status:      "OK",
		TotalItems:  len(enriched),
		GlobalItems: globalCnt,
		CNItems:     cnCnt,
		NewItems:    newCount,
		Headline:    headline,
		DurationMs:  durMs,
	}
	updated := m.storeEngine.SaveTrackerInspection(
		job.ID,
		category,
		spec.CleanTopic,
		spec.QueryEN,
		"OK",
		headline,
		strings.Join(digestLines, "\n"),
		enriched,
		quoteObj,
		runLog,
		finalSeen,
	)

	displayTopic := job.Title
	if spec.DisplayTitle != "" && len([]rune(job.Title)) > 20 {
		displayTopic = spec.DisplayTitle
	}
	if notifyOnChange && newCount > 0 && m.onGoalAlert != nil {
		m.onGoalAlert(
			fmt.Sprintf("追踪更新 · %s（+%d 条全球/国内新动态）", displayTopic, newCount),
			enriched[0].Title,
		)
	}
	return updated, newCount > 0 || isFirstRun
}

func (m *Manager) RunSingleGoalJob(ctx context.Context, job store.GoalWatchJob) (bool, string) {
	switch job.WatchType {
	case "url_contains":
		res, err := m.intelEngine.ExtractWebPage(ctx, job.Target, 3000)
		if err != nil {
			m.storeEngine.UpdateGoalRunResult(job.ID, false, "ERROR", err.Error())
			return false, err.Error()
		}
		hit := job.MatchKeyword == "" || strings.Contains(strings.ToLower(res.Markdown+" "+res.Title), strings.ToLower(job.MatchKeyword))
		summary := fmt.Sprintf("抓取《%s》(%d bytes)，命中=%v", res.Title, res.ByteLength, hit)
		m.storeEngine.UpdateGoalRunResult(job.ID, hit, "OK", summary)
		return hit, summary

	case "workspace_cmd":
		ex := m.ExecInWorkspace(ctx, job.Target, "")
		if ex.Decision != sentinel.DecisionAllow {
			m.storeEngine.UpdateGoalRunResult(job.ID, false, string(ex.Decision), ex.Stderr)
			return false, ex.Stderr
		}
		out := strings.TrimSpace(ex.Stdout + " " + ex.Stderr)
		status := "OK"
		if ex.ExitCode != 0 {
			status = "ERROR"
		}
		hit := ex.ExitCode == 0 && (job.MatchKeyword == "" || strings.Contains(strings.ToLower(out), strings.ToLower(job.MatchKeyword)))
		summary := fmt.Sprintf("exit=%d | %s", ex.ExitCode, truncateStr(out, 180))
		m.storeEngine.UpdateGoalRunResult(job.ID, hit, status, summary)
		return hit, summary

	default:
		updated, hit := m.InspectTracker(ctx, job, true)
		if updated != nil {
			return hit, updated.LastSummary
		}
		return false, "未找到追踪任务"
	}
}

// RunDueGoals checks all enabled trackers and executes any job that is overdue (or all if force=true).
// Safe for concurrent invocation from background ticker, Android Doze AlarmManager, NetworkCallback, and UI resume.
func (m *Manager) RunDueGoals(ctx context.Context, force bool) (ran int, hits int) {
	if !m.runDueMu.TryLock() {
		return 0, 0
	}
	defer m.runDueMu.Unlock()

	jobs := m.storeEngine.ListGoals()
	now := time.Now()
	for _, j := range jobs {
		if !j.Enabled {
			continue
		}
		interval := time.Duration(j.EveryMinutes) * time.Minute
		if interval < time.Minute {
			interval = 15 * time.Minute
		}
		// Allow a 45-second grace margin so 30-min Android AlarmManager wakeups always match 30-min intervals!
		due := force || j.LastRunAt == nil || now.Sub(*j.LastRunAt)+45*time.Second >= interval
		if due {
			runCtx, cancel := context.WithTimeout(ctx, 28*time.Second)
			hit, _ := m.RunSingleGoalJob(runCtx, j)
			cancel()
			ran++
			if hit {
				hits++
			}
		}
	}
	return ran, hits
}

func (m *Manager) StartGoalScheduler(ctx context.Context) {
	// Run an immediate catch-up check shortly after boot so overdue trackers never wait 30s
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
			m.RunDueGoals(ctx, false)
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.RunDueGoals(ctx, false)
			}
		}
	}()
}

func truncateStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
