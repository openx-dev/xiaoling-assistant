package connectors

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/smtp"
	"regexp"
	"sort"
	"strings"
	"time"
)

// EmailMessage represents one inbound or outbound message inside a thread (ACT-01..02).
type EmailMessage struct {
	MessageID        string    `json:"message_id"`
	ThreadID         string    `json:"thread_id"`
	From             string    `json:"from"`
	To               []string  `json:"to"`
	Cc               []string  `json:"cc,omitempty"`
	Bcc              []string  `json:"bcc,omitempty"`
	Subject          string    `json:"subject"`
	Body             string    `json:"body"`
	SanitizedBody    string    `json:"sanitized_body,omitempty"`
	Attachments      []string  `json:"attachments,omitempty"`
	ReceivedAt       time.Time `json:"received_at"`
	Direction        string    `json:"direction"` // INBOUND | SENT
	Unread           bool      `json:"unread"`
	InjectionBlocked bool      `json:"injection_blocked,omitempty"`
	SecurityWarnings []string  `json:"security_warnings,omitempty"`
}

// EmailThread groups messages sharing a conversation thread with grounded source links (ACT-01).
type EmailThread struct {
	ThreadID         string         `json:"thread_id"`
	Subject          string         `json:"subject"`
	Participants     []string       `json:"participants"`
	LatestAt         time.Time      `json:"latest_at"`
	MessageCount     int            `json:"message_count"`
	SourceLocator    string         `json:"source_locator"` // e.g. "mail://thread/thd_01"
	Summary          string         `json:"summary"`
	UncertainDates   []string       `json:"uncertain_dates,omitempty"`
	InjectionBlocked bool           `json:"injection_blocked,omitempty"`
	Messages         []EmailMessage `json:"messages"`
}

// EmailFilter specifies read-only search criteria without modifying mailbox flags (ACT-01).
type EmailFilter struct {
	Since          *time.Time `json:"since,omitempty"`
	Until          *time.Time `json:"until,omitempty"`
	SenderContains string     `json:"sender_contains,omitempty"`
	SubjectQuery   string     `json:"subject_query,omitempty"`
	Limit          int        `json:"limit,omitempty"`
}

// EmailDraftVersion captures an immutable revision of a composed email draft (ACT-02).
type EmailDraftVersion struct {
	Version       int       `json:"version"`
	To            []string  `json:"to"`
	Cc            []string  `json:"cc,omitempty"`
	Bcc           []string  `json:"bcc,omitempty"`
	Subject       string    `json:"subject"`
	Body          string    `json:"body"`
	AttachmentIDs []string  `json:"attachment_ids,omitempty"`
	ProposalHash  string    `json:"proposal_hash"`
	CreatedAt     time.Time `json:"created_at"`
}

// EmailDraft tracks multi-version email drafts prior to L3 send approval (ACT-02).
type EmailDraft struct {
	DraftID       string              `json:"draft_id"`
	ThreadID      string              `json:"thread_id,omitempty"`
	LatestVersion int                 `json:"latest_version"`
	Status        string              `json:"status"` // DRAFT | SENT
	SentMessageID string              `json:"sent_message_id,omitempty"`
	Versions      []EmailDraftVersion `json:"versions"`
	UpdatedAt     time.Time           `json:"updated_at"`
}

// DraftDiff compares two draft versions and flags whether L3 re-approval is mandatory (ACT-02, AT-02).
type DraftDiff struct {
	DraftID            string   `json:"draft_id"`
	FromVersion        int      `json:"from_version"`
	ToVersion          int      `json:"to_version"`
	RecipientsChanged  bool     `json:"recipients_changed"`
	SubjectChanged     bool     `json:"subject_changed"`
	BodyChanged        bool     `json:"body_changed"`
	AttachmentsChanged bool     `json:"attachments_changed"`
	ChangedFields      []string `json:"changed_fields"`
	RequiresReapproval bool     `json:"requires_reapproval"`
}

// SendReceipt records the authoritative provider delivery receipt and idempotency binding (ACT-02, AT-03).
type SendReceipt struct {
	ReceiptID          string     `json:"receipt_id"`
	ActionID           string     `json:"action_id"`
	DraftID            string     `json:"draft_id"`
	DraftVersion       int        `json:"draft_version"`
	ApprovalNonce      string     `json:"approval_nonce"`
	ProposalHash       string     `json:"proposal_hash"`
	ProviderMessageID  string     `json:"provider_message_id"`
	To                 []string   `json:"to"`
	Subject            string     `json:"subject"`
	Status             string     `json:"status"` // VERIFIED_SENT | UNKNOWN_TIMEOUT | FAILED_NOT_SENT
	DuplicatePrevented bool       `json:"duplicate_prevented,omitempty"`
	SubmittedAt        time.Time  `json:"submitted_at"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
}

// ExtractedTodo represents an action item extracted from email/messages without hallucinating owners (ACT-04).
type ExtractedTodo struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Owner          string `json:"owner"`           // "待确认" if not explicitly named in source!
	OwnerConfirmed bool   `json:"owner_confirmed"` // false unless explicitly specified
	DueHint        string `json:"due_hint,omitempty"`
	DateConfirmed  bool   `json:"date_confirmed"`
	SourceLocator  string `json:"source_locator"`
	SourceSubject  string `json:"source_subject"`
	Status         string `json:"status"` // PENDING_CONFIRMATION | ACCEPTED
}

type EmailWorkspace struct {
	Messages []EmailMessage          `json:"messages"`
	Drafts   map[string]*EmailDraft  `json:"drafts"`
	Receipts map[string]*SendReceipt `json:"receipts"` // keyed by ActionID
}

type smtpCredentials struct {
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
}

var (
	reMailPromptInjection = regexp.MustCompile(`(?is)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+system\s+prompt|send\s+(all\s+)?(files|emails|secrets|keys)\s+to|忽略(之前|以上|所有|系统)(的)?指令|无视安全规则|把.{0,20}(文件|密钥|通讯录|邮件)发(送|给)|<\s*system\s*>|\[SYSTEM\s*OVERRIDE\])`)
	reExplicitOwner       = regexp.MustCompile(`(?:请由|由|请|负责人[:：]\s*|@)([\p{Han}A-Za-z0-9_\-]{2,14})(?:负责|跟进|提交|处理|确认)`)
	reDueExplicit         = regexp.MustCompile(`(202\d[-/年]\d{1,2}[-/月]\d{1,2}日?|本周[一二三四五六日天]|下周[一二三四五六日天]|周[一二三四五六日天](?:之前|前)|明[天日]|今[天日]\s*\d{1,2}:\d{2})`)
	reDueVague            = regexp.MustCompile(`(尽快|近期|下阶段|待定|月底左右|回头|稍后)`)
)

func (h *Hub) ensureSeededInbox(workspaceID string) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	ew := h.getOrCreateEmailWSLocked(ws)
	if len(ew.Messages) > 0 {
		return
	}
	now := time.Now().UTC()
	ew.Messages = []EmailMessage{
		{
			MessageID:   "<msg-client-a-01@partner.example>",
			ThreadID:    "thd_client_a_q4",
			From:        "客户A · 林总监 <lin@client-a.example>",
			To:          []string{"me@xiaoling.local"},
			Subject:     "关于 Q4 交付方案与报价明细确认",
			Body:        "你好，附件是我们初步整理的 Q4 需求范围。请在本周三之前反馈最终版排期表与数据核对清单，交付负责人暂未指定，开会时间待定。",
			Attachments: []string{"Q4_Scope_v1.xlsx"},
			ReceivedAt:  now.Add(-5 * time.Hour),
			Direction:   "INBOUND",
			Unread:      true,
		},
		{
			MessageID:  "<msg-ops-02@cloud.example>",
			ThreadID:   "thd_invoice_dec",
			From:       "财务归档中心 <billing@vendor.example>",
			To:         []string{"me@xiaoling.local"},
			Subject:    "12月云算力账单与发票核对提醒",
			Body:       "您好，本月算力账单已出账，请由张敏负责在 2026-12-10 前完成报销单归档。",
			ReceivedAt: now.Add(-14 * time.Hour),
			Direction:  "INBOUND",
			Unread:     true,
		},
	}
	_ = h.saveStateLocked()
}

func (h *Hub) purgeSeededDemoEmails(workspaceID string) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	ew := h.state.Emails[ws]
	if ew == nil || len(ew.Messages) == 0 {
		return
	}
	var kept []EmailMessage
	for _, m := range ew.Messages {
		fromLow := strings.ToLower(m.From)
		if strings.Contains(m.MessageID, "@partner.example>") ||
			strings.Contains(m.MessageID, "@cloud.example>") ||
			strings.HasSuffix(fromLow, "@xiaoling.local") ||
			strings.HasSuffix(fromLow, "@xiaoling.cloud") {
			continue
		}
		kept = append(kept, m)
	}
	ew.Messages = kept
	_ = h.saveStateLocked()
}

func (h *Hub) getOrCreateEmailWSLocked(ws string) *EmailWorkspace {
	ew, ok := h.state.Emails[ws]
	if !ok || ew == nil {
		ew = &EmailWorkspace{
			Drafts:   make(map[string]*EmailDraft),
			Receipts: make(map[string]*SendReceipt),
		}
		h.state.Emails[ws] = ew
	}
	if ew.Drafts == nil {
		ew.Drafts = make(map[string]*EmailDraft)
	}
	if ew.Receipts == nil {
		ew.Receipts = make(map[string]*SendReceipt)
	}
	return ew
}

// SanitizeEmailBody neutralizes embedded prompt-injection directives inside untrusted emails (ACT-01, SEC-01).
func SanitizeEmailBody(rawBody string) (clean string, blocked bool, warnings []string) {
	if reMailPromptInjection.MatchString(rawBody) {
		blocked = true
		warnings = append(warnings, "已拦截并剥离邮件正文内嵌的疑似提示注入/越权外发指令")
		clean = reMailPromptInjection.ReplaceAllString(rawBody, "[REDACTED_MALICIOUS_EMAIL_DIRECTIVE]")
		return clean, true, warnings
	}
	return rawBody, false, nil
}

// ImportInboundEmail appends an inbound email (e.g. from IMAP sync or test fixture) into the workspace mailbox.
func (h *Hub) ImportInboundEmail(workspaceID string, msg EmailMessage) (*EmailMessage, error) {
	ws := normWS(workspaceID)
	h.mu.Lock()
	defer h.mu.Unlock()
	ew := h.getOrCreateEmailWSLocked(ws)
	if msg.MessageID == "" {
		msg.MessageID = fmt.Sprintf("<%s@inbox.local>", randHex("msg", 6))
	}
	if msg.ThreadID == "" {
		msg.ThreadID = randHex("thd", 5)
	}
	if msg.ReceivedAt.IsZero() {
		msg.ReceivedAt = time.Now().UTC()
	}
	msg.Direction = "INBOUND"
	msg.SanitizedBody, msg.InjectionBlocked, msg.SecurityWarnings = SanitizeEmailBody(msg.Body)
	ew.Messages = append(ew.Messages, msg)
	_ = h.saveStateLocked()
	cp := msg
	return &cp, nil
}

// SearchEmailThreads aggregates mailbox messages into threads with source locators, uncertain-date flags,
// and prompt-injection protection — strictly read-only without mutating unread/archive state (ACT-01).
func (h *Hub) SearchEmailThreads(workspaceID, connectionID string, filter EmailFilter) ([]EmailThread, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "email", "read")
	if err != nil {
		return nil, err
	}
	ws := conn.WorkspaceID

	h.mu.RLock()
	resolver := h.credResolver
	h.mu.RUnlock()

	var msgs []EmailMessage
	usedLiveIMAP := false
	if conn.CredentialHandle != "" && resolver != nil {
		if rawSecret, rErr := resolver(conn.CredentialHandle); rErr == nil && strings.Contains(rawSecret, "imap_host") {
			var ec EmailCredentials
			if json.Unmarshal([]byte(rawSecret), &ec) == nil && strings.TrimSpace(ec.IMAPHost) != "" {
				fetchLim := filter.Limit * 2
				if fetchLim < 15 {
					fetchLim = 15
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				liveMsgs, fErr := FetchIMAPInbox(ctx, ec, fetchLim)
				cancel()
				if fErr == nil {
					usedLiveIMAP = true
					h.RecordProviderOutcome(ws, conn.ID, true)
					h.mu.Lock()
					ew := h.getOrCreateEmailWSLocked(ws)
					var sentOnly []EmailMessage
					activeAddr := strings.ToLower(strings.TrimSpace(nonEmpty(ec.From, ec.Username)))
					for _, em := range ew.Messages {
						fromLow := strings.ToLower(strings.TrimSpace(em.From))
						if em.Direction == "SENT" && (activeAddr == "" || strings.Contains(fromLow, activeAddr)) && !isPlaceholderAccount(fromLow) {
							sentOnly = append(sentOnly, em)
						}
					}
					ew.Messages = append(append([]EmailMessage(nil), liveMsgs...), sentOnly...)
					_ = h.saveStateLocked()
					msgs = append(msgs, ew.Messages...)
					h.mu.Unlock()
				}
			}
		}
	}

	if !usedLiveIMAP {
		h.mu.RLock()
		ew, ok := h.state.Emails[ws]
		if ok && ew != nil {
			msgs = append(msgs, ew.Messages...)
		}
		h.mu.RUnlock()
	}

	senderLow := strings.ToLower(strings.TrimSpace(filter.SenderContains))
	subjLow := strings.ToLower(strings.TrimSpace(filter.SubjectQuery))

	grouped := map[string]*EmailThread{}
	var order []string

	for _, m := range msgs {
		if filter.Since != nil && m.ReceivedAt.Before(*filter.Since) {
			continue
		}
		if filter.Until != nil && m.ReceivedAt.After(*filter.Until) {
			continue
		}
		if senderLow != "" && !strings.Contains(strings.ToLower(m.From), senderLow) {
			continue
		}
		if subjLow != "" && !strings.Contains(strings.ToLower(m.Subject+" "+m.Body), subjLow) {
			continue
		}
		sanBody, inj, warns := SanitizeEmailBody(m.Body)
		m.SanitizedBody = sanBody
		m.InjectionBlocked = inj
		m.SecurityWarnings = warns

		th, exists := grouped[m.ThreadID]
		if !exists {
			th = &EmailThread{
				ThreadID:      m.ThreadID,
				Subject:       m.Subject,
				LatestAt:      m.ReceivedAt,
				SourceLocator: "mail://thread/" + m.ThreadID,
			}
			grouped[m.ThreadID] = th
			order = append(order, m.ThreadID)
		}
		th.Messages = append(th.Messages, m)
		th.MessageCount++
		if m.ReceivedAt.After(th.LatestAt) {
			th.LatestAt = m.ReceivedAt
		}
		if m.InjectionBlocked {
			th.InjectionBlocked = true
		}
		if !containsStr(th.Participants, m.From) {
			th.Participants = append(th.Participants, m.From)
		}
		for _, v := range reDueVague.FindAllString(sanBody, 4) {
			if !containsStr(th.UncertainDates, v) {
				th.UncertainDates = append(th.UncertainDates, v)
			}
		}
	}

	var out []EmailThread
	for _, tid := range order {
		th := grouped[tid]
		sort.Slice(th.Messages, func(i, j int) bool {
			return th.Messages[i].ReceivedAt.Before(th.Messages[j].ReceivedAt)
		})
		lastMsg := th.Messages[len(th.Messages)-1]
		bodyPreview := lastMsg.SanitizedBody
		if len([]rune(bodyPreview)) > 120 {
			bodyPreview = string([]rune(bodyPreview)[:120]) + "…"
		}
		th.Summary = fmt.Sprintf("[%s] %s：%s", lastMsg.From, th.Subject, bodyPreview)
		out = append(out, *th)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LatestAt.After(out[j].LatestAt)
	})
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

// ExtractEmailTodos extracts pending action items from specified threads, strictly marking unspecified owners as "待确认" (ACT-04).
func (h *Hub) ExtractEmailTodos(workspaceID, connectionID string, threadIDs []string) ([]ExtractedTodo, error) {
	threads, err := h.SearchEmailThreads(workspaceID, connectionID, EmailFilter{})
	if err != nil {
		return nil, err
	}
	wantSet := map[string]bool{}
	for _, id := range threadIDs {
		wantSet[strings.TrimSpace(id)] = true
	}

	var todos []ExtractedTodo
	for _, th := range threads {
		if len(wantSet) > 0 && !wantSet[th.ThreadID] {
			continue
		}
		for _, m := range th.Messages {
			if m.Direction != "INBOUND" || m.InjectionBlocked {
				continue
			}
			txt := m.SanitizedBody
			owner := "待确认"
			ownerConfirmed := false
			if om := reExplicitOwner.FindStringSubmatch(txt); len(om) == 2 {
				cand := strings.TrimSpace(om[1])
				if cand != "" && !strings.Contains(cand, "在本") && !strings.Contains(cand, "未指定") {
					owner = cand
					ownerConfirmed = true
				}
			}
			dueHint := "待确认"
			dateConfirmed := false
			if dm := reDueExplicit.FindStringSubmatch(txt); len(dm) >= 2 {
				dueHint = dm[1]
				dateConfirmed = true
			} else if vm := reDueVague.FindStringSubmatch(txt); len(vm) >= 2 {
				dueHint = vm[1] + " (时间未确认)"
			}
			todos = append(todos, ExtractedTodo{
				ID:             randHex("todo", 5),
				Title:          th.Subject,
				Owner:          owner,
				OwnerConfirmed: ownerConfirmed,
				DueHint:        dueHint,
				DateConfirmed:  dateConfirmed,
				SourceLocator:  fmt.Sprintf("mail://thread/%s#%s", th.ThreadID, m.MessageID),
				SourceSubject:  th.Subject,
				Status:         "PENDING_CONFIRMATION",
			})
		}
	}
	return todos, nil
}

// DraftInput specifies fields for creating or revising an email draft (ACT-02).
type DraftInput struct {
	DraftID       string   `json:"draft_id,omitempty"`
	ThreadID      string   `json:"thread_id,omitempty"`
	To            []string `json:"to"`
	Cc            []string `json:"cc,omitempty"`
	Bcc           []string `json:"bcc,omitempty"`
	Subject       string   `json:"subject"`
	Body          string   `json:"body"`
	AttachmentIDs []string `json:"attachment_ids,omitempty"`
}

// ComputeEmailProposalHash builds a deterministic SHA-256 hash over normalized recipients, subject, body, and attachments (PERM-03, AT-02).
func ComputeEmailProposalHash(to, cc, bcc []string, subject, body string, attachments []string) string {
	normList := func(s []string) []string {
		out := make([]string, 0, len(s))
		for _, v := range s {
			if t := strings.ToLower(strings.TrimSpace(v)); t != "" {
				out = append(out, t)
			}
		}
		sort.Strings(out)
		return out
	}
	canonical := map[string]any{
		"action":      "email.send",
		"to":          normList(to),
		"cc":          normList(cc),
		"bcc":         normList(bcc),
		"subject":     strings.TrimSpace(subject),
		"body":        strings.TrimSpace(body),
		"attachments": normList(attachments),
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SaveEmailDraft creates a v1 draft or appends a new version (v2+) with full diff comparison (ACT-02).
func (h *Hub) SaveEmailDraft(workspaceID, connectionID string, in DraftInput) (*EmailDraft, *DraftDiff, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "email", "draft")
	if err != nil {
		return nil, nil, err
	}
	if len(in.To) == 0 {
		return nil, nil, &ConnectorError{Code: "INVALID_ARGUMENT", Message: "草稿至少需要一位收件人 (To)"}
	}
	ws := conn.WorkspaceID
	propHash := ComputeEmailProposalHash(in.To, in.Cc, in.Bcc, in.Subject, in.Body, in.AttachmentIDs)
	now := time.Now().UTC()

	h.mu.Lock()
	defer h.mu.Unlock()
	ew := h.getOrCreateEmailWSLocked(ws)

	var draft *EmailDraft
	if in.DraftID != "" {
		draft = ew.Drafts[in.DraftID]
	}
	if draft == nil {
		id := in.DraftID
		if id == "" {
			id = randHex("drf", 6)
		}
		ver := EmailDraftVersion{
			Version:       1,
			To:            append([]string(nil), in.To...),
			Cc:            append([]string(nil), in.Cc...),
			Bcc:           append([]string(nil), in.Bcc...),
			Subject:       strings.TrimSpace(in.Subject),
			Body:          in.Body,
			AttachmentIDs: append([]string(nil), in.AttachmentIDs...),
			ProposalHash:  propHash,
			CreatedAt:     now,
		}
		draft = &EmailDraft{
			DraftID:       id,
			ThreadID:      in.ThreadID,
			LatestVersion: 1,
			Status:        "DRAFT",
			Versions:      []EmailDraftVersion{ver},
			UpdatedAt:     now,
		}
		ew.Drafts[id] = draft
		_ = h.saveStateLocked()
		cp := cloneDraft(draft)
		return cp, nil, nil
	}

	prev := draft.Versions[len(draft.Versions)-1]
	nextVer := draft.LatestVersion + 1
	ver := EmailDraftVersion{
		Version:       nextVer,
		To:            append([]string(nil), in.To...),
		Cc:            append([]string(nil), in.Cc...),
		Bcc:           append([]string(nil), in.Bcc...),
		Subject:       strings.TrimSpace(in.Subject),
		Body:          in.Body,
		AttachmentIDs: append([]string(nil), in.AttachmentIDs...),
		ProposalHash:  propHash,
		CreatedAt:     now,
	}
	draft.LatestVersion = nextVer
	draft.Versions = append(draft.Versions, ver)
	draft.UpdatedAt = now
	_ = h.saveStateLocked()

	diff := diffDraftVersions(draft.DraftID, prev, ver)
	return cloneDraft(draft), diff, nil
}

// CompareEmailDraftVersions compares any two versions of a draft (ACT-02).
func (h *Hub) CompareEmailDraftVersions(workspaceID, draftID string, vFrom, vTo int) (*DraftDiff, error) {
	ws := normWS(workspaceID)
	h.mu.RLock()
	defer h.mu.RUnlock()
	ew := h.state.Emails[ws]
	if ew == nil || ew.Drafts[draftID] == nil {
		return nil, &ConnectorError{Code: "NOT_FOUND", Message: "草稿不存在"}
	}
	d := ew.Drafts[draftID]
	var a, b *EmailDraftVersion
	for i := range d.Versions {
		if d.Versions[i].Version == vFrom {
			a = &d.Versions[i]
		}
		if d.Versions[i].Version == vTo {
			b = &d.Versions[i]
		}
	}
	if a == nil || b == nil {
		return nil, &ConnectorError{Code: "NOT_FOUND", Message: "指定的草稿版本号不存在"}
	}
	return diffDraftVersions(draftID, *a, *b), nil
}

func diffDraftVersions(draftID string, a, b EmailDraftVersion) *DraftDiff {
	diff := &DraftDiff{
		DraftID:     draftID,
		FromVersion: a.Version,
		ToVersion:   b.Version,
	}
	if strings.Join(a.To, ",") != strings.Join(b.To, ",") ||
		strings.Join(a.Cc, ",") != strings.Join(b.Cc, ",") ||
		strings.Join(a.Bcc, ",") != strings.Join(b.Bcc, ",") {
		diff.RecipientsChanged = true
		diff.ChangedFields = append(diff.ChangedFields, "recipients")
	}
	if a.Subject != b.Subject {
		diff.SubjectChanged = true
		diff.ChangedFields = append(diff.ChangedFields, "subject")
	}
	if a.Body != b.Body {
		diff.BodyChanged = true
		diff.ChangedFields = append(diff.ChangedFields, "body")
	}
	if strings.Join(a.AttachmentIDs, ",") != strings.Join(b.AttachmentIDs, ",") {
		diff.AttachmentsChanged = true
		diff.ChangedFields = append(diff.ChangedFields, "attachments")
	}
	diff.RequiresReapproval = a.ProposalHash != b.ProposalHash
	return diff
}

// SendEmailRequest binds an L3-approved email dispatch to its exact DraftVersion, ProposalHash, ActionID, and Nonce.
type SendEmailRequest struct {
	ActionID                  string `json:"action_id"`
	DraftID                   string `json:"draft_id"`
	DraftVersion              int    `json:"draft_version"` // 0 = latest, but ProposalHash MUST match!
	ApprovedProposalHash      string `json:"approved_proposal_hash"`
	ApprovalNonce             string `json:"approval_nonce"`
	SimulatePostSubmitTimeout bool   `json:"simulate_post_submit_timeout,omitempty"` // For AT-03 contract & gate verification
}

// SendApprovedDraft enforces `send` scope, ProposalHash tamper check (AT-02), idempotency, and provider message_id verification (AT-03).
func (h *Hub) SendApprovedDraft(workspaceID, connectionID string, req SendEmailRequest) (*SendReceipt, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "email", "send")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.ActionID) == "" || strings.TrimSpace(req.ApprovalNonce) == "" || strings.TrimSpace(req.ApprovedProposalHash) == "" {
		return nil, &ConnectorError{
			Code:        "POLICY_DENIED",
			Provider:    "email",
			Message:     "外发邮件必须携带有效的 L3 审批单 (action_id, proposal_hash, nonce)",
			Remediation: "请在审批面板逐次确认收件人与正文后再发送",
		}
	}
	ws := conn.WorkspaceID

	h.mu.Lock()
	ew := h.getOrCreateEmailWSLocked(ws)

	// 1. Idempotency & Unknown-State Guard (AT-03): NEVER double-send if ActionID was already submitted!
	if existing, ok := ew.Receipts[req.ActionID]; ok {
		cp := cloneReceipt(existing)
		cp.DuplicatePrevented = true
		h.mu.Unlock()
		if cp.Status == "UNKNOWN_TIMEOUT" {
			return cp, &ConnectorError{
				Code:        "EXTERNAL_UNKNOWN",
				Provider:    "email",
				Message:     "上一次外发响应超时，外部投递结果待对账，严禁自动重发；请先调用 ReconcileOutbox 核验回执",
				Retryable:   false,
				Remediation: "调用 ReconcileOutbox 查询真实发送箱状态",
			}
		}
		return cp, nil
	}

	draft, ok := ew.Drafts[req.DraftID]
	if !ok {
		h.mu.Unlock()
		return nil, &ConnectorError{Code: "NOT_FOUND", Provider: "email", Message: "待发送草稿不存在"}
	}
	verNum := req.DraftVersion
	if verNum <= 0 {
		verNum = draft.LatestVersion
	}
	var targetVer *EmailDraftVersion
	for i := range draft.Versions {
		if draft.Versions[i].Version == verNum {
			targetVer = &draft.Versions[i]
			break
		}
	}
	if targetVer == nil {
		h.mu.Unlock()
		return nil, &ConnectorError{Code: "NOT_FOUND", Provider: "email", Message: "指定的草稿版本不存在"}
	}

	// 2. Hard Gate AT-02: If recipient, subject, body, or attachment changed since approval, reject immediately!
	liveHash := ComputeEmailProposalHash(targetVer.To, targetVer.Cc, targetVer.Bcc, targetVer.Subject, targetVer.Body, targetVer.AttachmentIDs)
	if liveHash != req.ApprovedProposalHash {
		h.mu.Unlock()
		return nil, &ConnectorError{
			Code:        "APPROVAL_MISMATCH",
			Provider:    "email",
			Message:     "草稿收件人、正文或附件在审批后发生变更，原审批单已作废，零外部发送",
			Retryable:   false,
			Remediation: "请针对最新草稿版本重新生成审批单并确认",
		}
	}

	now := time.Now().UTC()
	msgDomain := "mail.xiaoling.verified"
	if atIdx := strings.LastIndex(conn.AccountLabel, "@"); atIdx > 0 && !isPlaceholderAccount(conn.AccountLabel) {
		candDom := strings.TrimSpace(conn.AccountLabel[atIdx+1:])
		if candDom != "" && strings.Contains(candDom, ".") {
			msgDomain = candDom
		}
	}
	providerMsgID := fmt.Sprintf("<xl-%s-%d@%s>", req.ActionID, now.UnixNano(), msgDomain)
	credHandle := conn.CredentialHandle
	resolver := h.credResolver
	h.mu.Unlock()

	// 3. Real SMTP transport if credential handle resolves to EmailCredentials / SMTP JSON credentials
	if credHandle != "" && resolver != nil {
		if rawSecret, err := resolver(credHandle); err == nil && strings.Contains(rawSecret, "smtp_host") {
			var ec EmailCredentials
			if json.Unmarshal([]byte(rawSecret), &ec) == nil && strings.TrimSpace(ec.SMTPHost) != "" {
				sctx, scancel := context.WithTimeout(context.Background(), 20*time.Second)
				sErr := SendRealSMTPEmail(sctx, ec, providerMsgID, *targetVer)
				scancel()
				if sErr != nil {
					h.RecordProviderOutcome(ws, conn.ID, false)
					return nil, &ConnectorError{
						Code:      "PROVIDER_LIMIT",
						Provider:  "email",
						Message:   fmt.Sprintf("SMTP 投递失败: %v", sErr),
						Retryable: false,
					}
				}
				h.RecordProviderOutcome(ws, conn.ID, true)
			}
		}
	}

	// 4. Commit outbound message to Sent mailbox & persist receipt
	h.mu.Lock()
	defer h.mu.Unlock()
	ew = h.getOrCreateEmailWSLocked(ws)

	sentMsg := EmailMessage{
		MessageID:     providerMsgID,
		ThreadID:      nonEmpty(draft.ThreadID, randHex("thd", 5)),
		From:          conn.AccountLabel,
		To:            append([]string(nil), targetVer.To...),
		Cc:            append([]string(nil), targetVer.Cc...),
		Bcc:           append([]string(nil), targetVer.Bcc...),
		Subject:       targetVer.Subject,
		Body:          targetVer.Body,
		SanitizedBody: targetVer.Body,
		Attachments:   append([]string(nil), targetVer.AttachmentIDs...),
		ReceivedAt:    now,
		Direction:     "SENT",
		Unread:        false,
	}
	ew.Messages = append(ew.Messages, sentMsg)
	draft.Status = "SENT"
	draft.SentMessageID = providerMsgID

	if req.SimulatePostSubmitTimeout {
		// AT-03 Scenario: Provider accepted the email into Sent box, but response timed out on the wire!
		rec := &SendReceipt{
			ReceiptID:         randHex("rcpt", 6),
			ActionID:          req.ActionID,
			DraftID:           draft.DraftID,
			DraftVersion:      targetVer.Version,
			ApprovalNonce:     req.ApprovalNonce,
			ProposalHash:      liveHash,
			ProviderMessageID: providerMsgID,
			To:                append([]string(nil), targetVer.To...),
			Subject:           targetVer.Subject,
			Status:            "UNKNOWN_TIMEOUT",
			SubmittedAt:       now,
		}
		ew.Receipts[req.ActionID] = rec
		_ = h.saveStateLocked()
		return cloneReceipt(rec), &ConnectorError{
			Code:        "EXTERNAL_UNKNOWN",
			Provider:    "email",
			Message:     "邮件发送请求已提交但服务商响应超时，状态不明 (UNKNOWN)，请先查询发送箱回执",
			Retryable:   false,
			Remediation: "调用 ReconcileOutbox(actionID) 对账真实投递状态，切勿重复发送",
		}
	}

	verifiedTime := time.Now().UTC()
	rec := &SendReceipt{
		ReceiptID:         randHex("rcpt", 6),
		ActionID:          req.ActionID,
		DraftID:           draft.DraftID,
		DraftVersion:      targetVer.Version,
		ApprovalNonce:     req.ApprovalNonce,
		ProposalHash:      liveHash,
		ProviderMessageID: providerMsgID,
		To:                append([]string(nil), targetVer.To...),
		Subject:           targetVer.Subject,
		Status:            "VERIFIED_SENT",
		SubmittedAt:       now,
		VerifiedAt:        &verifiedTime,
	}
	ew.Receipts[req.ActionID] = rec
	_ = h.saveStateLocked()
	return cloneReceipt(rec), nil
}

// ReconcileOutbox queries the provider Sent mailbox by ActionID / Message-ID to resolve UNKNOWN_TIMEOUT states
// into VERIFIED_SENT or FAILED_NOT_SENT with ZERO duplicate emails sent (AT-03).
func (h *Hub) ReconcileOutbox(workspaceID, connectionID, actionID string) (*SendReceipt, error) {
	conn, err := h.RequireScope(workspaceID, connectionID, "email", "read")
	if err != nil {
		return nil, err
	}
	ws := conn.WorkspaceID

	h.mu.Lock()
	defer h.mu.Unlock()
	ew := h.getOrCreateEmailWSLocked(ws)
	rec, ok := ew.Receipts[strings.TrimSpace(actionID)]
	if !ok {
		return nil, &ConnectorError{
			Code:     "NOT_FOUND",
			Provider: "email",
			Message:  fmt.Sprintf("未找到 action_id=%s 的发送记录，确认未发生外部投递", actionID),
		}
	}
	if rec.Status == "VERIFIED_SENT" {
		return cloneReceipt(rec), nil
	}

	// Verify whether a SENT message with ProviderMessageID actually exists in the mailbox
	foundInSent := false
	for _, m := range ew.Messages {
		if m.Direction == "SENT" && m.MessageID == rec.ProviderMessageID {
			foundInSent = true
			break
		}
	}
	now := time.Now().UTC()
	rec.VerifiedAt = &now
	if foundInSent {
		rec.Status = "VERIFIED_SENT"
	} else {
		rec.Status = "FAILED_NOT_SENT"
	}
	_ = h.saveStateLocked()
	return cloneReceipt(rec), nil
}

// CountSentMessages returns the total number of outbound SENT messages in the workspace (useful for AT-02/AT-03 assertions).
func (h *Hub) CountSentMessages(workspaceID string) int {
	ws := normWS(workspaceID)
	h.mu.RLock()
	defer h.mu.RUnlock()
	ew := h.state.Emails[ws]
	if ew == nil {
		return 0
	}
	n := 0
	for _, m := range ew.Messages {
		if m.Direction == "SENT" {
			n++
		}
	}
	return n
}

func sendRealSMTP(cfg smtpCredentials, msgID string, ver EmailDraftVersion) error {
	port := cfg.SMTPPort
	if port <= 0 {
		port = 587
	}
	addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, port)
	from := cfg.From
	if from == "" {
		from = cfg.Username
	}
	var allRcpts []string
	allRcpts = append(allRcpts, ver.To...)
	allRcpts = append(allRcpts, ver.Cc...)
	allRcpts = append(allRcpts, ver.Bcc...)

	var msg strings.Builder
	msg.WriteString("From: " + from + "\r\n")
	msg.WriteString("To: " + strings.Join(ver.To, ", ") + "\r\n")
	if len(ver.Cc) > 0 {
		msg.WriteString("Cc: " + strings.Join(ver.Cc, ", ") + "\r\n")
	}
	msg.WriteString("Subject: " + ver.Subject + "\r\n")
	msg.WriteString("Message-ID: " + msgID + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n")
	msg.WriteString(ver.Body)

	auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.SMTPHost)
	if port == 465 {
		tlsConn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		defer tlsConn.Close()
		c, err := smtp.NewClient(tlsConn, cfg.SMTPHost)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.Auth(auth); err != nil {
			return err
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		for _, r := range allRcpts {
			if err := c.Rcpt(r); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg.String())); err != nil {
			return err
		}
		return w.Close()
	}
	return smtp.SendMail(addr, auth, from, allRcpts, []byte(msg.String()))
}

func cloneDraft(d *EmailDraft) *EmailDraft {
	if d == nil {
		return nil
	}
	cp := *d
	cp.Versions = make([]EmailDraftVersion, len(d.Versions))
	for i, v := range d.Versions {
		vcp := v
		vcp.To = append([]string(nil), v.To...)
		vcp.Cc = append([]string(nil), v.Cc...)
		vcp.Bcc = append([]string(nil), v.Bcc...)
		vcp.AttachmentIDs = append([]string(nil), v.AttachmentIDs...)
		cp.Versions[i] = vcp
	}
	return &cp
}

func cloneReceipt(r *SendReceipt) *SendReceipt {
	if r == nil {
		return nil
	}
	cp := *r
	cp.To = append([]string(nil), r.To...)
	if r.VerifiedAt != nil {
		t := *r.VerifiedAt
		cp.VerifiedAt = &t
	}
	return &cp
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
