package netfix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type dnsCandidate struct {
	proto string // "udp" or "tcp"
	addr  string // host:port
}

var (
	initOnce        sync.Once
	dnsMu           sync.RWMutex
	dnsServers      []string
	dnsCandidates   []dnsCandidate
	preferredDNSIdx atomic.Uint64
	lastRotateUnix  atomic.Int64
	rootPool        *x509.CertPool
	sharedTransport *http.Transport
	safeTransport   *http.Transport
)

func rotateDNSOncePerWindow() {
	nowMs := time.Now().UnixMilli()
	prev := lastRotateUnix.Load()
	// Debounce parallel A + AAAA failures within 250ms so we advance by 1 slot instead of skipping candidates
	if nowMs-prev >= 250 && lastRotateUnix.CompareAndSwap(prev, nowMs) {
		preferredDNSIdx.Add(1)
	}
}

// failTrackingPacketConn preserves Go's net.PacketConn interface (critical because Go's
// net/dnsclient_unix.go checks `_, ok := c.(net.PacketConn)` to choose UDP vs 2-byte-prefixed TCP framing!)
// while enforcing a fast 1.3s UDP timeout and rotating DNS on failure.
type failTrackingPacketConn struct {
	net.Conn
	pc      net.PacketConn
	rotated atomic.Bool
}

func (c *failTrackingPacketConn) SetDeadline(t time.Time) error {
	maxWait := time.Now().Add(1300 * time.Millisecond)
	if t.IsZero() || t.After(maxWait) {
		t = maxWait
	}
	return c.Conn.SetDeadline(t)
}

func (c *failTrackingPacketConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, err
}

func (c *failTrackingPacketConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, err
}

func (c *failTrackingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.pc.ReadFrom(p)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, addr, err
}

func (c *failTrackingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.pc.WriteTo(p, addr)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, err
}

// failTrackingStreamConn wraps a TCP DNS connection (intentionally NOT implementing net.PacketConn
// so Go's net.Resolver automatically uses RFC 1035 2-byte length-prefixed dnsStreamRoundTrip!).
type failTrackingStreamConn struct {
	net.Conn
	rotated atomic.Bool
}

func (c *failTrackingStreamConn) SetDeadline(t time.Time) error {
	maxWait := time.Now().Add(2200 * time.Millisecond)
	if t.IsZero() || t.After(maxWait) {
		t = maxWait
	}
	return c.Conn.SetDeadline(t)
}

func (c *failTrackingStreamConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, err
}

func (c *failTrackingStreamConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil && c.rotated.CompareAndSwap(false, true) {
		rotateDNSOncePerWindow()
	}
	return n, err
}

// InitAndroidLinuxNetworking configures pure-Go resilient DNS resolution (UDP + TCP fallback,
// IPv4 + IPv6, fast 1.3s dead-router rotation) and Android Conscrypt X.509 root CA loading.
func InitAndroidLinuxNetworking() {
	initOnce.Do(func() {
		servers, cands := buildDNSListAndCandidates(os.Getenv("MUSEGROK_DNS"))
		dnsMu.Lock()
		dnsServers = servers
		dnsCandidates = cands
		dnsMu.Unlock()

		dialer := &net.Dialer{Timeout: 1800 * time.Millisecond, KeepAlive: 15 * time.Second}

		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				dnsMu.RLock()
				cands := append([]dnsCandidate(nil), dnsCandidates...)
				dnsMu.RUnlock()
				if len(cands) == 0 {
					return dialer.DialContext(ctx, network, address)
				}
				forceTCP := strings.HasPrefix(network, "tcp")
				start := int(preferredDNSIdx.Load() % uint64(len(cands)))
				var lastErr error
				for offset := 0; offset < len(cands); offset++ {
					cand := cands[(start+offset)%len(cands)]
					proto := cand.proto
					if forceTCP {
						proto = "tcp"
					}
					conn, err := dialer.DialContext(ctx, proto, cand.addr)
					if err != nil {
						lastErr = err
						rotateDNSOncePerWindow()
						continue
					}
					if proto == "udp" {
						if pc, ok := conn.(net.PacketConn); ok {
							return &failTrackingPacketConn{Conn: conn, pc: pc}, nil
						}
					}
					return &failTrackingStreamConn{Conn: conn}, nil
				}
				if lastErr != nil {
					return nil, lastErr
				}
				return dialer.DialContext(ctx, network, address)
			},
		}

		rootPool = loadAndroidAndLinuxRootCAs()
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if rootPool != nil {
			tlsCfg.RootCAs = rootPool
		}

		baseDialer := &net.Dialer{
			Timeout:   7 * time.Second,
			KeepAlive: 30 * time.Second,
			Resolver:  net.DefaultResolver,
		}

		sharedTransport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       tlsCfg,
			DialContext:           baseDialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          96,
			MaxIdleConnsPerHost:   24,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   6 * time.Second,
			ResponseHeaderTimeout: 45 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}

		safeTransport = sharedTransport.Clone()
		safeTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var allowedIP string
			for _, ipAddr := range ips {
				if !isBlockedInternalIP(ipAddr.IP) {
					allowedIP = ipAddr.IP.String()
					break
				}
			}
			if allowedIP == "" {
				return nil, fmt.Errorf("blocked internal or private network address for host %q", host)
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(allowedIP, port))
		}

		// Warm up DNS immediately so any dead primary router/SLIRP DNS rotates before user traffic arrives
		go warmUpDNS()
	})
}

func warmUpDNS() {
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		addrs, err := net.DefaultResolver.LookupHost(ctx, "www.baidu.com")
		cancel()
		if err == nil && len(addrs) > 0 {
			return
		}
	}
}

var (
	cgnatNet     = mustParseCIDR("100.64.0.0/10")
	benchmarkNet = mustParseCIDR("198.18.0.0/15")
	testNet1     = mustParseCIDR("192.0.2.0/24")
	testNet2     = mustParseCIDR("198.51.100.0/24")
	testNet3     = mustParseCIDR("203.0.113.0/24")
	ulaIPv6Net   = mustParseCIDR("fc00::/7")
)

func mustParseCIDR(cidr string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return ipNet
}

// IsBlockedInternalIP blocks loopback, RFC1918 private, link-local, unspecified, multicast,
// CGNAT 100.64.0.0/10 (including cloud metadata 100.100.100.200), benchmark 198.18.0.0/15, and IPv6 ULA.
func IsBlockedInternalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if cgnatNet.Contains(ip) || benchmarkNet.Contains(ip) || ulaIPv6Net.Contains(ip) ||
		testNet1.Contains(ip) || testNet2.Contains(ip) || testNet3.Contains(ip) {
		return true
	}
	return false
}

func isBlockedInternalIP(ip net.IP) bool {
	return IsBlockedInternalIP(ip)
}

// ValidateExternalEndpointURL validates a user-supplied URL (such as BYOK BaseURL or custom MCP endpoint)
// against SSRF rules. Loopback/private hosts are rejected unless allowLocalRunner is explicitly true.
func ValidateExternalEndpointURL(ctx context.Context, rawURL string, allowLocalRunner bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("empty endpoint URL")
	}
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") &&
		!strings.HasPrefix(lower, "ws://") && !strings.HasPrefix(lower, "wss://") {
		return fmt.Errorf("unsupported endpoint URL scheme in %q", rawURL)
	}
	rest := trimmed[strings.Index(trimmed, "://")+3:]
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		rest = rest[:slash]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		return fmt.Errorf("embedded credentials in endpoint URL are prohibited")
	}
	host := rest
	if h, _, err := net.SplitHostPort(rest); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return fmt.Errorf("missing host in endpoint URL")
	}
	if ip := net.ParseIP(host); ip != nil {
		if allowLocalRunner && (ip.IsLoopback() || ip.IsPrivate()) && !cgnatNet.Contains(ip) && !ip.IsLinkLocalUnicast() {
			return nil
		}
		if IsBlockedInternalIP(ip) {
			return fmt.Errorf("endpoint IP %s is blocked by SSRF policy", ip.String())
		}
		return nil
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".internal") {
		if allowLocalRunner && strings.EqualFold(host, "localhost") {
			return nil
		}
		return fmt.Errorf("internal hostname %q is blocked by SSRF policy", host)
	}
	InitAndroidLinuxNetworking()
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(rctx, host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses resolved for %q", host)
	}
	for _, ia := range ips {
		if allowLocalRunner && (ia.IP.IsLoopback() || ia.IP.IsPrivate()) && !cgnatNet.Contains(ia.IP) && !ia.IP.IsLinkLocalUnicast() {
			continue
		}
		if IsBlockedInternalIP(ia.IP) {
			return fmt.Errorf("resolved IP %s for host %q is blocked by SSRF policy", ia.IP.String(), host)
		}
	}
	return nil
}

// UpdateDNSServers dynamically refreshes active link DNS servers when Android switches between
// Wi-Fi and 5G cellular networks, then probes immediately to lock onto a responsive upstream.
func UpdateDNSServers(rawCSV string) []string {
	InitAndroidLinuxNetworking()
	servers, cands := buildDNSListAndCandidates(rawCSV)
	dnsMu.Lock()
	dnsServers = servers
	dnsCandidates = cands
	dnsMu.Unlock()
	preferredDNSIdx.Store(0)
	go warmUpDNS()
	return servers
}

func NewHTTPClient(timeout time.Duration) *http.Client {
	InitAndroidLinuxNetworking()
	return &http.Client{
		Timeout:   timeout,
		Transport: sharedTransport,
	}
}

func NewSafeExternalHTTPClient(timeout time.Duration) *http.Client {
	InitAndroidLinuxNetworking()
	return &http.Client{
		Timeout:   timeout,
		Transport: safeTransport,
	}
}

func normalizeDNSEntry(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && port != "" {
			return net.JoinHostPort(ip.String(), port)
		}
		return ""
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	return ""
}

func buildDNSListAndCandidates(primaryCSV string) ([]string, []dnsCandidate) {
	var list []string
	add := func(raw string) {
		norm := normalizeDNSEntry(raw)
		if norm == "" {
			return
		}
		for _, existing := range list {
			if existing == norm {
				return
			}
		}
		list = append(list, norm)
	}

	if primaryCSV != "" {
		for _, p := range strings.Split(primaryCSV, ",") {
			add(p)
		}
	}

	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					add(fields[1])
				}
			}
		}
	}

	add("223.5.5.5:53")
	add("119.29.29.29:53")
	add("8.8.8.8:53")
	add("1.1.1.1:53")
	add("[2400:3200::1]:53")

	// Build interleaved UDP + TCP candidates (for both IPv4 and IPv6) so environments blocking UDP:53 seamlessly fall back to TCP:53!
	var cands []dnsCandidate
	for _, srv := range list {
		cands = append(cands, dnsCandidate{proto: "udp", addr: srv})
		cands = append(cands, dnsCandidate{proto: "tcp", addr: srv})
	}
	return list, cands
}

func loadAndroidAndLinuxRootCAs() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	dirs := []string{
		"/apex/com.android.conscrypt/cacerts",
		"/system/etc/security/cacerts",
		"/etc/ssl/certs",
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			raw, err := os.ReadFile(full)
			if err != nil || len(raw) == 0 {
				continue
			}
			if pool.AppendCertsFromPEM(raw) {
				continue
			}
			rest := raw
			parsedAny := false
			for len(rest) > 0 {
				var block *pem.Block
				block, rest = pem.Decode(rest)
				if block == nil {
					break
				}
				if block.Type == "CERTIFICATE" {
					if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
						pool.AddCert(cert)
						parsedAny = true
					}
				}
			}
			if !parsedAny {
				if cert, err := x509.ParseCertificate(raw); err == nil {
					pool.AddCert(cert)
				}
			}
		}
	}
	return pool
}

func ActiveDNSServers() []string {
	InitAndroidLinuxNetworking()
	dnsMu.RLock()
	defer dnsMu.RUnlock()
	return append([]string(nil), dnsServers...)
}

// NewTLSConfig returns a TLS 1.2+ config backed by Android/Linux/System Root CAs loaded by netfix.
func NewTLSConfig(serverName string) *tls.Config {
	InitAndroidLinuxNetworking()
	return &tls.Config{
		ServerName: strings.TrimSpace(serverName),
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootPool,
	}
}

// DialSafeExternalTLS resolves host via netfix DNS failover, enforces SSRF non-private IP checks,
// and establishes a verified TLS connection (essential for IMAP:993 and SMTP:465 on Android Linux).
func DialSafeExternalTLS(ctx context.Context, host string, port int, timeout time.Duration) (*tls.Conn, error) {
	InitAndroidLinuxNetworking()
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid mail server endpoint %q:%d", host, port)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(dctx, cleanHost)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("DNS lookup failed for %q: %w", cleanHost, err)
	}
	var targetIP string
	for _, ia := range ips {
		if !IsBlockedInternalIP(ia.IP) {
			targetIP = ia.IP.String()
			break
		}
	}
	if targetIP == "" {
		return nil, fmt.Errorf("mail host %q resolved to blocked internal/private IP", cleanHost)
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 20 * time.Second}
	rawConn, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(targetIP, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(rawConn, NewTLSConfig(cleanHost))
	if err := tlsConn.HandshakeContext(dctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// DialSafeExternalTCP resolves host via netfix DNS failover, enforces SSRF checks, and dials plain TCP (for STARTTLS 587/143).
func DialSafeExternalTCP(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	InitAndroidLinuxNetworking()
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid mail server endpoint %q:%d", host, port)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(dctx, cleanHost)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("DNS lookup failed for %q: %w", cleanHost, err)
	}
	var targetIP string
	for _, ia := range ips {
		if !IsBlockedInternalIP(ia.IP) {
			targetIP = ia.IP.String()
			break
		}
	}
	if targetIP == "" {
		return nil, fmt.Errorf("mail host %q resolved to blocked internal/private IP", cleanHost)
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 20 * time.Second}
	return dialer.DialContext(dctx, "tcp", net.JoinHostPort(targetIP, fmt.Sprintf("%d", port)))
}
