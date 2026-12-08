package connectors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"

	"musegrok-local-linux/internal/netfix"
)

// EmailCredentials stores structured IMAP/SMTP login configuration inside the AES-256-GCM Vault (SEC-02).
type EmailCredentials struct {
	IMAPHost string `json:"imap_host"`
	IMAPPort int    `json:"imap_port"`
	IMAPSSL  bool   `json:"imap_ssl"`
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	SMTPSSL  bool   `json:"smtp_ssl"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
}

// EmailProbeResult reports real-time IMAP & SMTP authentication and mailbox status.
type EmailProbeResult struct {
	OK             bool     `json:"ok"`
	Account        string   `json:"account"`
	IMAPOK         bool     `json:"imap_ok"`
	SMTPOK         bool     `json:"smtp_ok"`
	IMAPHost       string   `json:"imap_host"`
	IMAPPort       int      `json:"imap_port"`
	SMTPHost       string   `json:"smtp_host"`
	SMTPPort       int      `json:"smtp_port"`
	InboxTotal     int      `json:"inbox_total"`
	InboxUnseen    int      `json:"inbox_unseen"`
	LatencyMs      int64    `json:"latency_ms"`
	SampleSubjects []string `json:"sample_subjects,omitempty"`
}

var (
	reIMAPExists  = regexp.MustCompile(`^\*\s+(\d+)\s+EXISTS\b`)
	reIMAPUnseen  = regexp.MustCompile(`(?i)\bUNSEEN\s+(\d+)\b`)
	reIMAPLiteral = regexp.MustCompile(`\{(\d+)\}\r?\n$`)
	reHTMLTags    = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
)

func normalizeEmailCreds(cfg EmailCredentials) EmailCredentials {
	cfg.IMAPHost = strings.TrimSpace(cfg.IMAPHost)
	cfg.SMTPHost = strings.TrimSpace(cfg.SMTPHost)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.From = strings.TrimSpace(cfg.From)
	if cfg.From == "" {
		cfg.From = cfg.Username
	}
	if cfg.IMAPPort <= 0 {
		cfg.IMAPPort = 993
	}
	if cfg.SMTPPort <= 0 {
		cfg.SMTPPort = 465
	}
	if cfg.IMAPPort == 993 {
		cfg.IMAPSSL = true
	}
	if cfg.SMTPPort == 465 {
		cfg.SMTPSSL = true
	}
	return cfg
}

// ProbeEmailCredentials verifies both IMAP read-only login (EXAMINE INBOX) and SMTP authentication
// without sending any outbound message or mutating mailbox unread flags.
func ProbeEmailCredentials(ctx context.Context, rawCfg EmailCredentials) (*EmailProbeResult, error) {
	cfg := normalizeEmailCreds(rawCfg)
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("邮箱账号与 IMAP/SMTP 专用密码不能为空")
	}
	if cfg.IMAPHost == "" && cfg.SMTPHost == "" {
		return nil, fmt.Errorf("请填写 IMAP 与 SMTP 服务器地址")
	}
	t0 := time.Now()
	res := &EmailProbeResult{
		Account:  cfg.Username,
		IMAPHost: cfg.IMAPHost,
		IMAPPort: cfg.IMAPPort,
		SMTPHost: cfg.SMTPHost,
		SMTPPort: cfg.SMTPPort,
	}

	if cfg.IMAPHost != "" {
		total, unseen, subjects, err := probeAndPeekIMAP(ctx, cfg, 3)
		if err != nil {
			return res, fmt.Errorf("IMAP 登录或收件箱校验失败 (%s:%d): %w", cfg.IMAPHost, cfg.IMAPPort, err)
		}
		res.IMAPOK = true
		res.InboxTotal = total
		res.InboxUnseen = unseen
		res.SampleSubjects = subjects
	}

	if cfg.SMTPHost != "" {
		if err := probeSMTPAuth(ctx, cfg); err != nil {
			return res, fmt.Errorf("SMTP 发信鉴权失败 (%s:%d): %w", cfg.SMTPHost, cfg.SMTPPort, err)
		}
		res.SMTPOK = true
	}

	res.OK = (cfg.IMAPHost == "" || res.IMAPOK) && (cfg.SMTPHost == "" || res.SMTPOK)
	res.LatencyMs = time.Since(t0).Milliseconds()
	return res, nil
}

type imapClientConn struct {
	conn net.Conn
	br   *bufio.Reader
	seq  int
}

func dialIMAP(ctx context.Context, cfg EmailCredentials) (*imapClientConn, error) {
	cfg = normalizeEmailCreds(cfg)
	var conn net.Conn
	var err error
	if cfg.IMAPSSL || cfg.IMAPPort == 993 {
		conn, err = netfix.DialSafeExternalTLS(ctx, cfg.IMAPHost, cfg.IMAPPort, 12*time.Second)
	} else {
		conn, err = netfix.DialSafeExternalTCP(ctx, cfg.IMAPHost, cfg.IMAPPort, 12*time.Second)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	ic := &imapClientConn{conn: conn, br: bufio.NewReaderSize(conn, 64*1024)}
	greet, err := ic.br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("读取 IMAP 欢迎头失败: %w", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(greet), "* OK") {
		_ = conn.Close()
		return nil, fmt.Errorf("IMAP 服务异常响应: %s", strings.TrimSpace(greet))
	}
	return ic, nil
}

func (ic *imapClientConn) close() {
	if ic != nil && ic.conn != nil {
		_, _ = ic.conn.Write([]byte("ZZZZ LOGOUT\r\n"))
		_ = ic.conn.Close()
	}
}

func imapQuote(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func (ic *imapClientConn) cmdSimple(cmd string) ([]string, error) {
	ic.seq++
	tag := fmt.Sprintf("A%03d", ic.seq)
	_ = ic.conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(ic.conn, "%s %s\r\n", tag, cmd); err != nil {
		return nil, err
	}
	var untagged []string
	for {
		line, err := ic.br.ReadString('\n')
		if err != nil {
			return untagged, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, tag+" ") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, tag+" "))
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return untagged, nil
			}
			return untagged, errors.New(rest)
		}
		untagged = append(untagged, trimmed)
	}
}

func (ic *imapClientConn) loginAndExamineInbox(cfg EmailCredentials) (total int, unseen int, err error) {
	// Send IMAP ID before/after login if supported (harmless if unsupported; required by some CN providers like 163)
	if _, err := ic.cmdSimple(fmt.Sprintf("LOGIN %s %s", imapQuote(cfg.Username), imapQuote(cfg.Password))); err != nil {
		return 0, 0, err
	}
	_, _ = ic.cmdSimple(`ID ("name" "XiaoLingAssistant" "version" "7.1.0" "vendor" "XiaoLingOS")`)
	lines, err := ic.cmdSimple("EXAMINE INBOX")
	if err != nil {
		return 0, 0, err
	}
	for _, ln := range lines {
		if m := reIMAPExists.FindStringSubmatch(ln); len(m) == 2 {
			total, _ = strconv.Atoi(m[1])
		}
		if um := reIMAPUnseen.FindStringSubmatch(ln); len(um) == 2 {
			unseen, _ = strconv.Atoi(um[1])
		}
	}
	// Query SEARCH UNSEEN for accurate unread count when mailbox is non-empty
	if total > 0 {
		if sLines, sErr := ic.cmdSimple("SEARCH UNSEEN"); sErr == nil {
			for _, sl := range sLines {
				if strings.HasPrefix(sl, "* SEARCH") {
					fields := strings.Fields(strings.TrimPrefix(sl, "* SEARCH"))
					unseen = len(fields)
				}
			}
		}
	}
	return total, unseen, nil
}

type rawFetchedMail struct {
	flags []string
	raw   []byte
}

func (ic *imapClientConn) fetchRawMessages(startSeq, endSeq int, peekExpr string) ([]rawFetchedMail, error) {
	ic.seq++
	tag := fmt.Sprintf("A%03d", ic.seq)
	_ = ic.conn.SetDeadline(time.Now().Add(20 * time.Second))
	cmd := fmt.Sprintf("%s FETCH %d:%d (FLAGS %s)\r\n", tag, startSeq, endSeq, peekExpr)
	if _, err := io.WriteString(ic.conn, cmd); err != nil {
		return nil, err
	}
	var out []rawFetchedMail
	for {
		line, err := ic.br.ReadString('\n')
		if err != nil {
			return out, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, tag+" ") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, tag+" "))
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return out, nil
			}
			return out, errors.New(rest)
		}
		if lm := reIMAPLiteral.FindStringSubmatch(line); len(lm) == 2 {
			litLen, _ := strconv.Atoi(lm[1])
			if litLen >= 0 && litLen <= 8*1024*1024 {
				buf := make([]byte, litLen)
				if _, err := io.ReadFull(ic.br, buf); err != nil {
					return out, err
				}
				var flags []string
				if idx := strings.Index(strings.ToUpper(trimmed), "FLAGS ("); idx >= 0 {
					sub := trimmed[idx+7:]
					if end := strings.Index(sub, ")"); end >= 0 {
						flags = strings.Fields(sub[:end])
					}
				}
				out = append(out, rawFetchedMail{flags: flags, raw: buf})
				// Consume trailing closing paren line of FETCH response
				_, _ = ic.br.ReadString('\n')
			}
		}
	}
}

func probeAndPeekIMAP(ctx context.Context, cfg EmailCredentials, sampleCount int) (int, int, []string, error) {
	ic, err := dialIMAP(ctx, cfg)
	if err != nil {
		return 0, 0, nil, err
	}
	defer ic.close()

	total, unseen, err := ic.loginAndExamineInbox(cfg)
	if err != nil {
		return 0, 0, nil, err
	}
	if total == 0 || sampleCount <= 0 {
		return total, unseen, nil, nil
	}
	start := total - sampleCount + 1
	if start < 1 {
		start = 1
	}
	raws, err := ic.fetchRawMessages(start, total, "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)]")
	if err != nil {
		return total, unseen, nil, nil
	}
	var subjects []string
	for i := len(raws) - 1; i >= 0; i-- {
		if msg, mErr := mail.ReadMessage(bytes.NewReader(raws[i].raw)); mErr == nil {
			subj := decodeMIMEHeader(msg.Header.Get("Subject"))
			if subj == "" {
				subj = "(无主题)"
			}
			subjects = append(subjects, subj)
		}
	}
	return total, unseen, subjects, nil
}

// FetchIMAPInbox connects read-only (EXAMINE + BODY.PEEK) to the user's real IMAP mailbox and returns recent messages.
func FetchIMAPInbox(ctx context.Context, cfg EmailCredentials, limit int) ([]EmailMessage, error) {
	cfg = normalizeEmailCreds(cfg)
	if limit <= 0 {
		limit = 12
	}
	if limit > 25 {
		limit = 25
	}
	ic, err := dialIMAP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer ic.close()

	total, _, err := ic.loginAndExamineInbox(cfg)
	if err != nil {
		return nil, err
	}
	if total == 0 {
		return []EmailMessage{}, nil
	}
	start := total - limit + 1
	if start < 1 {
		start = 1
	}
	// Limit each fetched message peek to first 64KB so large attachments never stall mobile sync!
	raws, err := ic.fetchRawMessages(start, total, "BODY.PEEK[]<0.65536>")
	if err != nil {
		return nil, err
	}
	out := make([]EmailMessage, 0, len(raws))
	for _, item := range raws {
		em := parseRawRFC822Email(item.raw, item.flags, cfg.Username)
		out = append(out, em)
	}
	return out, nil
}

func decodeMIMEHeader(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	dec := &mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			// Pass-through unknown charsets cleanly instead of failing the entire header decode
			return input, nil
		},
	}
	if decoded, err := dec.DecodeHeader(raw); err == nil {
		return strings.TrimSpace(decoded)
	}
	return raw
}

func parseRawRFC822Email(raw []byte, flags []string, selfAddr string) EmailMessage {
	seen := false
	for _, f := range flags {
		if strings.EqualFold(f, `\Seen`) {
			seen = true
			break
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		sum := sha256.Sum256(raw)
		idHex := hex.EncodeToString(sum[:6])
		clean, inj, warns := SanitizeEmailBody(truncateMailText(string(raw), 1500))
		return EmailMessage{
			MessageID:        "<imap-" + idHex + "@raw>",
			ThreadID:         "thd_" + idHex,
			From:             "未知发件人",
			To:               []string{selfAddr},
			Subject:          "(邮件解析摘要)",
			Body:             clean,
			SanitizedBody:    clean,
			ReceivedAt:       time.Now().UTC(),
			Direction:        "INBOUND",
			Unread:           !seen,
			InjectionBlocked: inj,
			SecurityWarnings: warns,
		}
	}

	msgID := strings.TrimSpace(msg.Header.Get("Message-ID"))
	if msgID == "" {
		sum := sha256.Sum256(raw)
		msgID = "<imap-" + hex.EncodeToString(sum[:6]) + "@mail>"
	}
	from := decodeMIMEHeader(msg.Header.Get("From"))
	subj := decodeMIMEHeader(msg.Header.Get("Subject"))
	if subj == "" {
		subj = "(无主题)"
	}
	var toList []string
	if rawTo := decodeMIMEHeader(msg.Header.Get("To")); rawTo != "" {
		toList = []string{rawTo}
	} else if selfAddr != "" {
		toList = []string{selfAddr}
	}
	recvAt := time.Now().UTC()
	if dt, dErr := msg.Header.Date(); dErr == nil && !dt.IsZero() {
		recvAt = dt.UTC()
	}

	// Derive stable thread ID from In-Reply-To / References / normalized Subject
	refBasis := strings.TrimSpace(msg.Header.Get("In-Reply-To"))
	if refBasis == "" {
		if refs := strings.Fields(msg.Header.Get("References")); len(refs) > 0 {
			refBasis = refs[0]
		}
	}
	if refBasis == "" {
		normSubj := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(subj), "re:"), "回复:"))
		normSubj = strings.TrimSpace(strings.TrimPrefix(normSubj, "回复："))
		if normSubj != "" {
			refBasis = "subj:" + normSubj
		} else {
			refBasis = msgID
		}
	}
	thSum := sha256.Sum256([]byte(refBasis))
	threadID := "thd_" + hex.EncodeToString(thSum[:5])

	bodyText, attNames := extractMIMEBodyAndAttachments(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body)
	bodyText = truncateMailText(strings.TrimSpace(bodyText), 2000)
	sanBody, inj, warns := SanitizeEmailBody(bodyText)

	return EmailMessage{
		MessageID:        msgID,
		ThreadID:         threadID,
		From:             nonEmpty(from, "未知发件人"),
		To:               toList,
		Subject:          subj,
		Body:             sanBody,
		SanitizedBody:    sanBody,
		Attachments:      attNames,
		ReceivedAt:       recvAt,
		Direction:        "INBOUND",
		Unread:           !seen,
		InjectionBlocked: inj,
		SecurityWarnings: warns,
	}
}

func extractMIMEBodyAndAttachments(contentType, transferEnc string, r io.Reader) (string, []string) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
	}
	mediaLow := strings.ToLower(mediaType)

	if strings.HasPrefix(mediaLow, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(r, params["boundary"])
		var plainParts, htmlParts, atts []string
		for i := 0; i < 16; i++ {
			part, pErr := mr.NextPart()
			if pErr != nil {
				break
			}
			disp := part.Header.Get("Content-Disposition")
			fname := decodeMIMEHeader(part.FileName())
			if fname != "" || strings.HasPrefix(strings.ToLower(disp), "attachment") {
				if fname != "" {
					atts = append(atts, fname)
				}
				_ = part.Close()
				continue
			}
			subText, subAtts := extractMIMEBodyAndAttachments(part.Header.Get("Content-Type"), part.Header.Get("Content-Transfer-Encoding"), part)
			atts = append(atts, subAtts...)
			pMedia, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if strings.HasPrefix(strings.ToLower(pMedia), "text/html") {
				if subText != "" {
					htmlParts = append(htmlParts, subText)
				}
			} else if subText != "" {
				plainParts = append(plainParts, subText)
			}
			_ = part.Close()
		}
		if len(plainParts) > 0 {
			return strings.Join(plainParts, "\n"), atts
		}
		return strings.Join(htmlParts, "\n"), atts
	}

	decodedReader := wrapTransferDecoder(transferEnc, r)
	rawBytes, _ := io.ReadAll(io.LimitReader(decodedReader, 128*1024))
	txt := string(rawBytes)
	if strings.HasPrefix(mediaLow, "text/html") {
		txt = reHTMLTags.ReplaceAllString(txt, " ")
		txt = strings.Join(strings.Fields(txt), " ")
	}
	return txt, nil
}

func wrapTransferDecoder(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &stripWhitespaceReader{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

type stripWhitespaceReader struct {
	r io.Reader
}

func (s *stripWhitespaceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	w := 0
	for i := 0; i < n; i++ {
		c := p[i]
		if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			p[w] = c
			w++
		}
	}
	if w == 0 && err == nil {
		return s.Read(p)
	}
	return w, err
}

func truncateMailText(s string, maxRunes int) string {
	rs := []rune(s)
	if len(rs) <= maxRunes {
		return s
	}
	return string(rs[:maxRunes]) + "…"
}

type smtpLoginAuth struct {
	username, password string
}

func (a *smtpLoginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", []byte(a.username), nil
}

func (a *smtpLoginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	if strings.Contains(prompt, "user") {
		return []byte(a.username), nil
	}
	if strings.Contains(prompt, "pass") {
		return []byte(a.password), nil
	}
	return []byte(a.password), nil
}

func connectAndAuthSMTP(ctx context.Context, cfg EmailCredentials) (*smtp.Client, error) {
	cfg = normalizeEmailCreds(cfg)
	var client *smtp.Client
	if cfg.SMTPSSL || cfg.SMTPPort == 465 {
		tlsConn, err := netfix.DialSafeExternalTLS(ctx, cfg.SMTPHost, cfg.SMTPPort, 12*time.Second)
		if err != nil {
			return nil, err
		}
		_ = tlsConn.SetDeadline(time.Now().Add(20 * time.Second))
		c, err := smtp.NewClient(tlsConn, cfg.SMTPHost)
		if err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		client = c
	} else {
		tcpConn, err := netfix.DialSafeExternalTCP(ctx, cfg.SMTPHost, cfg.SMTPPort, 12*time.Second)
		if err != nil {
			return nil, err
		}
		_ = tcpConn.SetDeadline(time.Now().Add(20 * time.Second))
		c, err := smtp.NewClient(tcpConn, cfg.SMTPHost)
		if err != nil {
			_ = tcpConn.Close()
			return nil, err
		}
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(netfix.NewTLSConfig(cfg.SMTPHost)); err != nil {
				_ = c.Close()
				return nil, err
			}
		}
		client = c
	}

	plainErr := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.SMTPHost))
	if plainErr != nil {
		// Fallback to AUTH LOGIN for enterprise mail servers that only advertise LOGIN
		if loginErr := client.Auth(&smtpLoginAuth{username: cfg.Username, password: cfg.Password}); loginErr != nil {
			_ = client.Close()
			return nil, plainErr
		}
	}
	return client, nil
}

func probeSMTPAuth(ctx context.Context, cfg EmailCredentials) error {
	c, err := connectAndAuthSMTP(ctx, cfg)
	if err != nil {
		return err
	}
	_ = c.Quit()
	return nil
}

// SendRealSMTPEmail dispatches an L3-approved email over verified SSL/STARTTLS SMTP with RFC 2047 UTF-8 headers.
func SendRealSMTPEmail(ctx context.Context, cfg EmailCredentials, msgID string, ver EmailDraftVersion) error {
	cfg = normalizeEmailCreds(cfg)
	c, err := connectAndAuthSMTP(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.Close()

	from := nonEmpty(cfg.From, cfg.Username)
	var allRcpts []string
	allRcpts = append(allRcpts, ver.To...)
	allRcpts = append(allRcpts, ver.Cc...)
	allRcpts = append(allRcpts, ver.Bcc...)

	encodedSubj := mime.BEncoding.Encode("UTF-8", ver.Subject)
	var msg strings.Builder
	msg.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("From: " + from + "\r\n")
	msg.WriteString("To: " + strings.Join(ver.To, ", ") + "\r\n")
	if len(ver.Cc) > 0 {
		msg.WriteString("Cc: " + strings.Join(ver.Cc, ", ") + "\r\n")
	}
	msg.WriteString("Subject: " + encodedSubj + "\r\n")
	msg.WriteString("Message-ID: " + msgID + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	normBody := strings.ReplaceAll(strings.ReplaceAll(ver.Body, "\r\n", "\n"), "\n", "\r\n")
	b64Body := base64.StdEncoding.EncodeToString([]byte(normBody))
	for i := 0; i < len(b64Body); i += 76 {
		end := i + 76
		if end > len(b64Body) {
			end = len(b64Body)
		}
		msg.WriteString(b64Body[i:end] + "\r\n")
	}

	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range allRcpts {
		rClean := strings.TrimSpace(r)
		if addr, aErr := mail.ParseAddress(rClean); aErr == nil {
			rClean = addr.Address
		}
		if rClean == "" {
			continue
		}
		if err := c.Rcpt(rClean); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(msg.String())); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = c.Quit()
	return nil
}
