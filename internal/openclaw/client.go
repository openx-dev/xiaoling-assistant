package openclaw

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Client speaks the verified StepX NEO OpenClaw Gateway WebSocket RPC Protocol v3 (ws://127.0.0.1:18789).
type Client struct {
	mu      sync.Mutex
	keyPath string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	devID   string
}

type storedKey struct {
	PublicHex  string `json:"public_hex"`
	PrivateHex string `json:"private_hex"`
}

func DeriveGatewayToken(androidID string) string {
	aid := strings.TrimSpace(androidID)
	if aid == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte("stepclaw-gateway-token-salt-v1"))
	mac.Write([]byte("stepclaw-gateway-v1|" + aid))
	return hex.EncodeToString(mac.Sum(nil))
}

func NewClient(dataDir string) *Client {
	c := &Client{
		keyPath: filepath.Join(dataDir, "openclaw_client_ed25519.json"),
	}
	c.loadOrCreateIdentity()
	return c
}

func (c *Client) loadOrCreateIdentity() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if raw, err := os.ReadFile(c.keyPath); err == nil {
		var sk storedKey
		if json.Unmarshal(raw, &sk) == nil {
			pubBytes, e1 := hex.DecodeString(sk.PublicHex)
			privBytes, e2 := hex.DecodeString(sk.PrivateHex)
			if e1 == nil && e2 == nil && len(pubBytes) == ed25519.PublicKeySize && len(privBytes) == ed25519.PrivateKeySize {
				c.pub = ed25519.PublicKey(pubBytes)
				c.priv = ed25519.PrivateKey(privBytes)
				sum := sha256.Sum256(c.pub)
				c.devID = hex.EncodeToString(sum[:])
				return
			}
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	c.pub, c.priv = pub, priv
	sum := sha256.Sum256(pub)
	c.devID = hex.EncodeToString(sum[:])
	_ = os.MkdirAll(filepath.Dir(c.keyPath), 0o700)
	raw, _ := json.Marshal(storedKey{
		PublicHex:  hex.EncodeToString(pub),
		PrivateHex: hex.EncodeToString(priv),
	})
	_ = os.WriteFile(c.keyPath, raw, 0o600)
}

type wsConn struct {
	conn net.Conn
	buf  []byte
}

func dialGatewayWS(ctx context.Context, gatewayURL string, timeout time.Duration) (*wsConn, error) {
	u := strings.TrimSpace(gatewayURL)
	if u == "" {
		u = "ws://127.0.0.1:18789"
	}
	if strings.HasPrefix(u, "http://") {
		u = "ws://" + strings.TrimPrefix(u, "http://")
	} else if strings.HasPrefix(u, "https://") {
		u = "wss://" + strings.TrimPrefix(u, "https://")
	} else if !strings.Contains(u, "://") {
		u = "ws://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	hostPort := parsed.Host
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		if parsed.Scheme == "wss" {
			hostPort = net.JoinHostPort(parsed.Hostname(), "443")
		} else {
			hostPort = net.JoinHostPort(parsed.Hostname(), "18789")
		}
	}
	path := parsed.RequestURI()
	if path == "" {
		path = "/"
	}

	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if parsed.Scheme == "wss" {
		conn, err = tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{
			ServerName: parsed.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		return nil, fmt.Errorf("无法连接 OpenClaw 网关 (%s): %w", hostPort, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	originScheme := "http"
	if parsed.Scheme == "wss" {
		originScheme = "https"
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nOrigin: %s://%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, parsed.Host, originScheme, parsed.Host, wsKey,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}

	var hdr []byte
	tmp := make([]byte, 4096)
	for !strings.Contains(string(hdr), "\r\n\r\n") {
		n, err := conn.Read(tmp)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("网关握手读取失败: %w", err)
		}
		hdr = append(hdr, tmp[:n]...)
		if len(hdr) > 32768 {
			conn.Close()
			return nil, fmt.Errorf("网关响应头过大")
		}
	}
	headStr := string(hdr)
	idx := strings.Index(headStr, "\r\n\r\n")
	firstLine := strings.SplitN(headStr, "\r\n", 2)[0]
	if !strings.Contains(firstLine, "101") {
		conn.Close()
		return nil, fmt.Errorf("网关未接受 WebSocket 升级: %s", firstLine)
	}
	rem := append([]byte(nil), hdr[idx+4:]...)
	return &wsConn{conn: conn, buf: rem}, nil
}

func (w *wsConn) close() {
	if w != nil && w.conn != nil {
		_ = w.conn.Close()
	}
}

func writeMaskedFrame(conn net.Conn, opcode byte, payload []byte) error {
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	var header []byte
	header = append(header, 0x80|(opcode&0x0f))
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(0x80|n))
	case n <= 65535:
		header = append(header, 0x80|126, byte(n>>8), byte(n&0xff))
	default:
		header = append(header, 0x80|127,
			byte(uint64(n)>>56), byte(uint64(n)>>48), byte(uint64(n)>>40), byte(uint64(n)>>32),
			byte(uint64(n)>>24), byte(uint64(n)>>16), byte(uint64(n)>>8), byte(uint64(n)))
	}
	header = append(header, mask...)
	masked := make([]byte, n)
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	_, err := conn.Write(append(header, masked...))
	return err
}

func (w *wsConn) sendJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeMaskedFrame(w.conn, 0x1, raw)
}

// readFrame supports RFC 6455 multi-frame message fragmentation (FIN=0 + opcode=0x0 continuation)
// and compacts internal buffer memory after reading.
func (w *wsConn) readFrame() (string, error) {
	tmp := make([]byte, 16384)
	var messageBuf []byte
	inFragment := false

	for {
		for len(w.buf) < 2 {
			n, err := w.conn.Read(tmp)
			if err != nil {
				return "", err
			}
			w.buf = append(w.buf, tmp[:n]...)
		}
		fin := (w.buf[0] & 0x80) != 0
		opcode := w.buf[0] & 0x0f
		masked := (w.buf[1] & 0x80) != 0
		ln64 := uint64(w.buf[1] & 0x7f)
		idx := 2
		if ln64 == 126 {
			for len(w.buf) < 4 {
				n, err := w.conn.Read(tmp)
				if err != nil {
					return "", err
				}
				w.buf = append(w.buf, tmp[:n]...)
			}
			ln64 = uint64(w.buf[2])<<8 | uint64(w.buf[3])
			idx = 4
		} else if ln64 == 127 {
			for len(w.buf) < 10 {
				n, err := w.conn.Read(tmp)
				if err != nil {
					return "", err
				}
				w.buf = append(w.buf, tmp[:n]...)
			}
			ln64 = uint64(w.buf[2])<<56 | uint64(w.buf[3])<<48 | uint64(w.buf[4])<<40 | uint64(w.buf[5])<<32 |
				uint64(w.buf[6])<<24 | uint64(w.buf[7])<<16 | uint64(w.buf[8])<<8 | uint64(w.buf[9])
			idx = 10
		}
		if ln64 > 16*1024*1024 {
			return "", fmt.Errorf("websocket frame exceeds 16MB limit")
		}
		ln := int(ln64)
		maskLen := 0
		if masked {
			maskLen = 4
		}
		total := idx + maskLen + ln
		for len(w.buf) < total {
			n, err := w.conn.Read(tmp)
			if err != nil {
				return "", err
			}
			w.buf = append(w.buf, tmp[:n]...)
		}
		payload := make([]byte, ln)
		copy(payload, w.buf[idx+maskLen:total])
		if masked {
			mkey := w.buf[idx : idx+4]
			for i := range payload {
				payload[i] ^= mkey[i%4]
			}
		}
		if total == len(w.buf) {
			w.buf = w.buf[:0]
		} else {
			w.buf = append([]byte(nil), w.buf[total:]...)
		}

		switch opcode {
		case 0x8: // Close
			return "", fmt.Errorf("网关连接已关闭")
		case 0x9: // Ping -> Pong
			_ = writeMaskedFrame(w.conn, 0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x0: // Continuation
			if inFragment {
				messageBuf = append(messageBuf, payload...)
				if fin {
					return string(messageBuf), nil
				}
			}
		case 0x1, 0x2: // Text / Binary
			if fin && !inFragment {
				return string(payload), nil
			}
			inFragment = true
			messageBuf = append(messageBuf[:0], payload...)
			if fin {
				return string(messageBuf), nil
			}
		}
	}
}

func (c *Client) handshake(w *wsConn, gatewayToken string, scopes []string) error {
	if len(scopes) == 0 {
		scopes = []string{"operator.read", "operator.write"}
	}
	frame1, err := w.readFrame()
	if err != nil {
		return fmt.Errorf("未收到 OpenClaw 握手挑战帧: %w", err)
	}
	var ch struct {
		Type    string `json:"type"`
		Event   string `json:"event"`
		Payload struct {
			Nonce string `json:"nonce"`
			TS    int64  `json:"ts"`
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(frame1), &ch); err != nil || ch.Event != "connect.challenge" {
		return fmt.Errorf("非预期的网关握手帧: %s", frame1)
	}

	signedAt := ch.Payload.TS
	if signedAt <= 0 {
		signedAt = time.Now().UnixMilli()
	}
	tok := strings.TrimSpace(gatewayToken)
	scopesCSV := strings.Join(scopes, ",")

	// Exact StepX NEO OpenClaw Protocol v3 11-field Ed25519 signature payload
	payloadStr := fmt.Sprintf("v3|%s|openclaw-macos|ui|operator|%s|%d|%s|%s|macos|mac",
		c.devID, scopesCSV, signedAt, tok, ch.Payload.Nonce)
	sig := ed25519.Sign(c.priv, []byte(payloadStr))

	params := map[string]any{
		"minProtocol": 3,
		"maxProtocol": 3,
		"client": map[string]any{
			"id":           "openclaw-macos",
			"displayName":  "Xiaoling Assistant",
			"version":      "5.0.0",
			"platform":     "macos",
			"deviceFamily": "Mac",
			"mode":         "ui",
		},
		"role":   "operator",
		"scopes": scopes,
		"locale": "zh-CN",
		"device": map[string]any{
			"id":        c.devID,
			"publicKey": base64.RawURLEncoding.EncodeToString(c.pub),
			"signature": base64.RawURLEncoding.EncodeToString(sig),
			"signedAt":  signedAt,
			"nonce":     ch.Payload.Nonce,
		},
	}
	if tok != "" {
		params["auth"] = map[string]any{"token": tok}
	}

	if err := w.sendJSON(map[string]any{
		"type":   "req",
		"id":     "init-1",
		"method": "connect",
		"params": params,
	}); err != nil {
		return err
	}

	for {
		resRaw, err := w.readFrame()
		if err != nil {
			return err
		}
		var res struct {
			Type  string `json:"type"`
			ID    string `json:"id"`
			OK    bool   `json:"ok"`
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				Details struct {
					Code      string `json:"code"`
					RequestID string `json:"requestId"`
				} `json:"details"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(resRaw), &res) != nil || res.Type != "res" || res.ID != "init-1" {
			continue
		}
		if !res.OK {
			code := ""
			msg := "连接被拒绝"
			if res.Error != nil {
				code = res.Error.Details.Code
				if code == "" {
					code = res.Error.Code
				}
				msg = res.Error.Message
			}
			if code == "AUTH_TOKEN_MISSING" || strings.Contains(strings.ToLower(msg), "gateway token") {
				return fmt.Errorf("本机 OpenClaw 网关需要 Gateway Token (%s)", code)
			}
			return fmt.Errorf("OpenClaw 网关鉴权未通过 (%s): %s", code, msg)
		}
		return nil
	}
}

func (c *Client) Ping(ctx context.Context, gatewayURL, gatewayToken, model string) (string, int64, error) {
	t0 := time.Now()
	w, err := dialGatewayWS(ctx, gatewayURL, 6*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer w.close()
	if err := c.handshake(w, gatewayToken, []string{"operator.read", "operator.write"}); err != nil {
		return "", time.Since(t0).Milliseconds(), err
	}
	if model == "" {
		model = "deepseek-v4.1-flash-adaptive"
	}
	return "openclaw:" + model, time.Since(t0).Milliseconds(), nil
}

// RunContainerCommand executes a command inside StepX NEO's native Ubuntu 24.04.3 LTS container via stepclaw.system.run.
func (c *Client) RunContainerCommand(ctx context.Context, gatewayURL, gatewayToken, shellCmd string, timeoutMs int) (string, int, error) {
	if timeoutMs <= 0 {
		timeoutMs = 15000
	}
	w, err := dialGatewayWS(ctx, gatewayURL, time.Duration(timeoutMs+5000)*time.Millisecond)
	if err != nil {
		return "", -1, err
	}
	defer w.close()
	if err := c.handshake(w, gatewayToken, []string{"operator.admin", "operator.read", "operator.write"}); err != nil {
		return "", -1, err
	}
	reqID := fmt.Sprintf("exec-%d", time.Now().UnixNano())
	if err := w.sendJSON(map[string]any{
		"type":   "req",
		"id":     reqID,
		"method": "stepclaw.system.run",
		"params": map[string]any{
			"command":   []string{"sh", "-c", shellCmd},
			"timeoutMs": timeoutMs,
		},
	}); err != nil {
		return "", -1, err
	}
	for {
		raw, err := w.readFrame()
		if err != nil {
			return "", -1, err
		}
		var frame struct {
			Type    string `json:"type"`
			ID      string `json:"id"`
			OK      bool   `json:"ok"`
			Payload struct {
				ExitCode int    `json:"exitCode"`
				Stdout   string `json:"stdout"`
				Stderr   string `json:"stderr"`
			} `json:"payload"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(raw), &frame) != nil || frame.Type != "res" || frame.ID != reqID {
			continue
		}
		if !frame.OK {
			errMsg := "container exec failed"
			if frame.Error != nil {
				errMsg = frame.Error.Message
			}
			return "", -1, fmt.Errorf("%s", errMsg)
		}
		out := frame.Payload.Stdout
		if frame.Payload.Stderr != "" {
			if out != "" {
				out += "\n"
			}
			out += frame.Payload.Stderr
		}
		return out, frame.Payload.ExitCode, nil
	}
}

func randomIdempotencyKey() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return fmt.Sprintf("xl-%d-%s", time.Now().UnixMilli(), hex.EncodeToString(b))
}

func (c *Client) StreamChat(
	ctx context.Context,
	gatewayURL, gatewayToken, model, sessionKey, prompt string,
	onDelta func(reasoningDelta, contentDelta string),
) (string, string, error) {
	w, err := dialGatewayWS(ctx, gatewayURL, 45*time.Second)
	if err != nil {
		return "", "", err
	}
	defer w.close()

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			w.close()
		case <-doneWatch:
		}
	}()

	if err := c.handshake(w, gatewayToken, []string{"operator.read", "operator.write"}); err != nil {
		return "", "", err
	}
	if sessionKey == "" {
		sessionKey = "agent:main:main"
	}
	idemKey := randomIdempotencyKey()
	params := map[string]any{
		"sessionKey":     sessionKey,
		"message":        prompt,
		"idempotencyKey": idemKey,
	}
	if model != "" {
		params["model"] = model
	}
	if err := w.sendJSON(map[string]any{
		"type":   "req",
		"id":     "chat-1",
		"method": "chat.send",
		"params": params,
	}); err != nil {
		return "", "", err
	}

	var contentBuf, reasonBuf strings.Builder
	var lastErr string
	_ = w.conn.SetDeadline(time.Now().Add(70 * time.Second))

	for {
		raw, err := w.readFrame()
		if err != nil {
			break
		}
		var frame struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			OK      bool            `json:"ok"`
			Event   string          `json:"event"`
			Payload json.RawMessage `json:"payload"`
			Error   *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(raw), &frame) != nil {
			continue
		}
		if frame.Type == "res" && frame.ID == "chat-1" {
			if !frame.OK && frame.Error != nil {
				return "", "", fmt.Errorf("OpenClaw 执行异常: %s", frame.Error.Message)
			}
			var resPay struct {
				Text    string `json:"text"`
				Content string `json:"content"`
				Status  string `json:"status"`
			}
			_ = json.Unmarshal(frame.Payload, &resPay)
			txt := strings.TrimSpace(resPay.Text + resPay.Content)
			if txt != "" && contentBuf.Len() == 0 {
				contentBuf.WriteString(txt)
				if onDelta != nil {
					onDelta("", txt)
				}
				break
			}
			if resPay.Status != "started" && resPay.Status != "streaming" && resPay.Status != "accepted" && contentBuf.Len() > 0 {
				break
			}
		}
		if frame.Type == "event" && (frame.Event == "chat" || frame.Event == "agent") {
			var ev struct {
				State        string `json:"state"`
				Stream       string `json:"stream"`
				Delta        string `json:"delta"`
				Text         string `json:"text"`
				Reasoning    string `json:"reasoning"`
				ErrorMessage string `json:"errorMessage"`
				Data         struct {
					Phase   string `json:"phase"`
					Delta   string `json:"delta"`
					Text    string `json:"text"`
					Error   string `json:"error"`
					Message string `json:"message"`
				} `json:"data"`
				Message struct {
					Content any    `json:"content"`
					Text    string `json:"text"`
				} `json:"message"`
			}
			if json.Unmarshal(frame.Payload, &ev) == nil {
				if ev.Stream == "lifecycle" && ev.Data.Phase == "error" {
					if ev.Data.Error != "" {
						lastErr = ev.Data.Error
					} else if ev.Data.Message != "" {
						lastErr = ev.Data.Message
					}
					if contentBuf.Len() == 0 {
						break
					}
				}
				if ev.Reasoning != "" {
					reasonBuf.WriteString(ev.Reasoning)
					if onDelta != nil {
						onDelta(ev.Reasoning, "")
					}
				}
				chunk := ev.Delta
				if chunk == "" && ev.Data.Delta != "" {
					chunk = ev.Data.Delta
				}
				if chunk == "" && ev.State != "final" && ev.Text != "" {
					chunk = ev.Text
				}
				if chunk != "" {
					contentBuf.WriteString(chunk)
					if onDelta != nil {
						onDelta("", chunk)
					}
				}
				if ev.State == "final" || ev.State == "done" || ev.State == "completed" {
					if contentBuf.Len() == 0 {
						finalTxt := strings.TrimSpace(ev.Text + ev.Message.Text + extractMsgContent(ev.Message.Content))
						contentBuf.WriteString(finalTxt)
					}
					break
				}
				if ev.State == "error" || ev.Stream == "error" {
					if ev.ErrorMessage != "" {
						lastErr = ev.ErrorMessage
					}
					break
				}
			}
		}
	}
	ans := strings.TrimSpace(contentBuf.String())
	if ans == "" && lastErr != "" {
		return "", "", fmt.Errorf("OpenClaw 网关上游异常: %s", lastErr)
	}
	return ans, strings.TrimSpace(reasonBuf.String()), nil
}

func extractMsgContent(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case []any:
		var parts []string
		for _, elem := range tv {
			if m, ok := elem.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}
