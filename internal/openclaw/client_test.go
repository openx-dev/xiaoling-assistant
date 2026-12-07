package openclaw

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenClawProtocolV3FragmentedFramesAndTokenDerivation(t *testing.T) {
	tok := DeriveGatewayToken("abc123androidid")
	if len(tok) != 64 {
		t.Fatalf("expected 64-hex HMAC-SHA256 token, got %q", tok)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("no hijacker")
		}
		wsKey := r.Header.Get("Sec-WebSocket-Key")
		h := sha1.New()
		h.Write([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()

		writeServerFrame := func(fin bool, opcode byte, raw []byte) {
			var frame []byte
			b0 := opcode
			if fin {
				b0 |= 0x80
			}
			frame = append(frame, b0)
			if len(raw) < 126 {
				frame = append(frame, byte(len(raw)))
			} else {
				frame = append(frame, 126, byte(len(raw)>>8), byte(len(raw)&0xff))
			}
			_, _ = conn.Write(append(frame, raw...))
		}
		writeJSON := func(obj any) {
			raw, _ := json.Marshal(obj)
			writeServerFrame(true, 0x01, raw)
		}

		readClientFrame := func(c net.Conn) map[string]any {
			hdr := make([]byte, 2)
			if _, err := c.Read(hdr); err != nil {
				return nil
			}
			ln := int(hdr[1] & 0x7f)
			if ln == 126 {
				ext := make([]byte, 2)
				_, _ = c.Read(ext)
				ln = int(ext[0])<<8 | int(ext[1])
			}
			mask := make([]byte, 4)
			_, _ = c.Read(mask)
			data := make([]byte, ln)
			read := 0
			for read < ln {
				n, err := c.Read(data[read:])
				if err != nil {
					break
				}
				read += n
			}
			for i := range data {
				data[i] ^= mask[i%4]
			}
			var out map[string]any
			_ = json.Unmarshal(data, &out)
			return out
		}

		// 1. Send connect.challenge
		writeJSON(map[string]any{
			"type":    "event",
			"event":   "connect.challenge",
			"payload": map[string]any{"nonce": "test-nonce-v3", "ts": 1795797000000},
		})

		// 2. Verify Protocol v3 connect request
		req1 := readClientFrame(conn)
		if req1 == nil || req1["method"] != "connect" {
			t.Errorf("expected connect method, got %v", req1)
			return
		}
		p1, _ := req1["params"].(map[string]any)
		if int(p1["minProtocol"].(float64)) != 3 || int(p1["maxProtocol"].(float64)) != 3 {
			t.Errorf("expected Protocol v3, got %v", p1)
		}
		writeJSON(map[string]any{
			"type":    "res",
			"id":      req1["id"],
			"ok":      true,
			"payload": map[string]any{"type": "hello-ok", "protocol": 3},
		})

		// 3. Receive chat.send with idempotencyKey
		req2 := readClientFrame(conn)
		if req2 == nil || req2["method"] != "chat.send" {
			return
		}
		params, _ := req2["params"].(map[string]any)
		if params["idempotencyKey"] == nil || params["idempotencyKey"] == "" {
			t.Errorf("expected non-empty idempotencyKey in chat.send, got %v", params)
		}
		writeJSON(map[string]any{
			"type":    "res",
			"id":      req2["id"],
			"ok":      true,
			"payload": map[string]any{"status": "started"},
		})

		// 4. Send fragmented RFC 6455 delta frame (FIN=0 text + FIN=1 continuation)
		evRaw, _ := json.Marshal(map[string]any{
			"type":  "event",
			"event": "chat",
			"payload": map[string]any{
				"state":     "delta",
				"reasoning": "通过 OpenClaw v3 协议推演；",
				"delta":     "分片帧重组成功：你好小灵 V5！",
			},
		})
		mid := len(evRaw) / 2
		writeServerFrame(false, 0x01, evRaw[:mid])
		writeServerFrame(true, 0x00, evRaw[mid:])

		writeJSON(map[string]any{
			"type":    "event",
			"event":   "chat",
			"payload": map[string]any{"state": "final"},
		})
		_ = rand.Reader
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	c := NewClient(t.TempDir())
	ctx := context.Background()

	modelEcho, _, err := c.Ping(ctx, wsURL, tok, "deepseek-v4.1-flash-adaptive")
	if err != nil || modelEcho != "openclaw:deepseek-v4.1-flash-adaptive" {
		t.Fatalf("Ping failed: model=%q err=%v", modelEcho, err)
	}

	reply, reasoning, err := c.StreamChat(ctx, wsURL, tok, "deepseek-v4.1-flash-adaptive", "agent:main:main", "测试", nil)
	if err != nil {
		t.Fatalf("StreamChat failed: %v", err)
	}
	if !strings.Contains(reply, "分片帧重组成功") || !strings.Contains(reasoning, "v3 协议") {
		t.Fatalf("unexpected reply=%q reasoning=%q", reply, reasoning)
	}
}
