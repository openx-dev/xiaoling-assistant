// Package knowledge provides grounded global (international) and domestic data sources:
// Google News Global/CN RSS, HackerNews Algolia API, The Verge, Ars Technica, ArXiv papers,
// GitHub repositories, Eastmoney time-sorted finance/tech dispatches, 36Kr, ITHome, Sina Tech,
// Wikipedia (EN + ZH), global securities (A/HK/US quotes + K-lines), and Open-Meteo weather.
package knowledge

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"musegrok-local-linux/internal/netfix"
)

const mobileUA = "Mozilla/5.0 (Linux; Android 16; PZ261A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Mobile Safari/537.36"

// Item is one grounded piece of domestic or international evidence.
type Item struct {
	SourceID      string  `json:"source_id,omitempty"`
	Source        string  `json:"source"`
	Region        string  `json:"region,omitempty"` // global | cn | paper
	Lang          string  `json:"lang,omitempty"`   // zh | en
	Title         string  `json:"title"`
	OriginalTitle string  `json:"original_title,omitempty"`
	URL           string  `json:"url"`
	Snippet       string  `json:"snippet"`
	Date          string  `json:"date,omitempty"`
	FetchedAt     string  `json:"fetched_at,omitempty"`
	ClaimKind     string  `json:"claim_kind,omitempty"` // fact | inference | recommendation | unverified
	Confidence    float64 `json:"confidence,omitempty"`
}

type Client struct {
	http     *http.Client
	safeHTTP *http.Client
}

func NewClient() *Client {
	safe := netfix.NewSafeExternalHTTPClient(9 * time.Second)
	safe.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 6 {
			return fmt.Errorf("too many redirects")
		}
		return ValidateExternalURL(req.URL.String())
	}
	return &Client{
		http:     netfix.NewHTTPClient(9 * time.Second),
		safeHTTP: safe,
	}
}

// ValidateExternalURL enforces strict SSRF prevention on user/web-supplied URLs,
// blocking loopback, RFC1918 private, link-local (169.254.169.254), CGNAT (100.64.0.0/10 / 100.100.100.200),
// benchmarking (198.18.0.0/15), and non-HTTP(S) schemes.
func ValidateExternalURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("embedded URL credentials are prohibited")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("missing URL hostname")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("blocked local/internal hostname %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsDisallowedExternalIP(ip) {
			return fmt.Errorf("blocked internal/reserved IP %s", ip.String())
		}
	}
	return nil
}

var (
	cidrCGNAT     = mustCIDR("100.64.0.0/10")
	cidrBenchmark = mustCIDR("198.18.0.0/15")
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// IsDisallowedExternalIP returns true for loopback, private, link-local, CGNAT/cloud-metadata,
// multicast, unspecified, and benchmarking IP ranges.
func IsDisallowedExternalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if cidrCGNAT.Contains(v4) || cidrBenchmark.Contains(v4) {
			return true
		}
	}
	return false
}

func (c *Client) get(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	return c.getWithClient(ctx, c.http, url, headers)
}

func (c *Client) getSafeExternal(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	if err := ValidateExternalURL(url); err != nil {
		return nil, err
	}
	return c.getWithClient(ctx, c.safeHTTP, url, headers)
}

func (c *Client) getWithClient(ctx context.Context, hc *http.Client, targetURL string, headers map[string]string) ([]byte, error) {
	if !strings.HasPrefix(strings.ToLower(targetURL), "http://") && !strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		return nil, fmt.Errorf("unsupported URL scheme")
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		b, err, retry := c.getOnce(ctx, hc, targetURL, headers)
		if err == nil {
			return b, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil, lastErr
}

func (c *Client) getOnce(ctx context.Context, hc *http.Client, targetURL string, headers map[string]string) ([]byte, error, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err, false
	}
	req.Header.Set("User-Agent", mobileUA)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err, true
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode), true
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode), false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return b, err, err != nil
}

var reMetaCharset = regexp.MustCompile(`(?i)charset\s*=\s*["']?\s*([a-zA-Z0-9_\-]+)`)

// DecodeTextBytes decodes UTF-8 (with or without BOM), UTF-16LE/BE, ISO-8859-1, and GBK/GB18030
// HTML/text payloads into clean valid UTF-8.
func DecodeTextBytes(raw []byte, contentTypeHeader string) string {
	if len(raw) == 0 {
		return ""
	}
	// Strip UTF-8 BOM
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		raw = raw[3:]
	}
	// Handle UTF-16LE / UTF-16BE BOM
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16(raw[2:], binary.LittleEndian)
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return decodeUTF16(raw[2:], binary.BigEndian)
	}
	if utf8.Valid(raw) {
		return string(raw)
	}

	charset := strings.ToLower(strings.TrimSpace(contentTypeHeader))
	headProbe := string(raw[:min(len(raw), 2048)])
	if m := reMetaCharset.FindStringSubmatch(contentTypeHeader + " " + headProbe); len(m) == 2 {
		charset = strings.ToLower(m[1])
	}
	if strings.Contains(charset, "latin1") || strings.Contains(charset, "iso-8859-1") {
		var b strings.Builder
		b.Grow(len(raw))
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return b.String()
	}
	// Attempt system iconv for GB18030 / GBK / GB2312 / Big5 when available, bounded to 400ms
	enc := "GB18030"
	if strings.Contains(charset, "big5") {
		enc = "BIG5"
	}
	if converted, ok := tryIconvUTF8(raw, enc); ok {
		return converted
	}
	return strings.ToValidUTF8(string(raw), "")
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func tryIconvUTF8(raw []byte, fromEncoding string) (string, bool) {
	iconvPath, err := exec.LookPath("iconv")
	if err != nil || iconvPath == "" {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, iconvPath, "-c", "-f", fromEncoding, "-t", "UTF-8")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 || !utf8.Valid(out) {
		return "", false
	}
	return string(out), true
}

// SanitizeUTF8 converts invalid/GBK-garbled byte sequences into clean valid UTF-8 text.
func SanitizeUTF8(raw []byte) string {
	return DecodeTextBytes(raw, "")
}

// StableSourceID computes a deterministic short citation ID for an item URL or title.
func StableSourceID(urlOrTitle string) string {
	sum := sha1.Sum([]byte(strings.ToLower(strings.TrimSpace(urlOrTitle))))
	return "src_" + hex.EncodeToString(sum[:4])
}
