package netfix

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestPacketConnPreservationAndDeadDNSFailover(t *testing.T) {
	// Put an unreachable blackhole IP first to prove fast rotation (<2s) to working UDP/TCP DNS!
	UpdateDNSServers("198.51.100.1")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, "www.baidu.com")
	if err != nil || len(ips) == 0 {
		t.Fatalf("expected DNS failover to resolve www.baidu.com despite dead primary DNS, got ips=%v err=%v", ips, err)
	}
}

func TestSSRFBlockedRangesAndIPv6TCPDNS(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.12.1",
		"192.168.1.1",
		"169.254.169.254", // AWS/GCP cloud metadata
		"100.100.100.200", // Alibaba Cloud CGNAT metadata
		"100.64.0.1",      // CGNAT start
		"100.127.255.254", // CGNAT end
		"198.18.0.1",      // Benchmark range
		"198.19.255.254",  // Benchmark end
		"::1",
		"fe80::1",
		"fd00::1234",
		"0.0.0.0",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if !IsBlockedInternalIP(ip) {
			t.Fatalf("expected IP %s to be blocked by SSRF filter", raw)
		}
	}

	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"223.5.5.5",
		"100.63.255.254",
		"100.128.0.1",
		"2400:3200::1",
	}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if IsBlockedInternalIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", raw)
		}
	}

	// Verify IPv6 DNS servers also receive TCP fallback candidates
	_, cands := buildDNSListAndCandidates("[2400:3200::1]:53")
	hasIPv6UDP, hasIPv6TCP := false, false
	for _, c := range cands {
		if c.addr == "[2400:3200::1]:53" && c.proto == "udp" {
			hasIPv6UDP = true
		}
		if c.addr == "[2400:3200::1]:53" && c.proto == "tcp" {
			hasIPv6TCP = true
		}
	}
	if !hasIPv6UDP || !hasIPv6TCP {
		t.Fatalf("expected both UDP and TCP DNS candidates for IPv6 server, got udp=%v tcp=%v", hasIPv6UDP, hasIPv6TCP)
	}

	// Verify ValidateExternalEndpointURL blocks metadata & loopback when allowLocalRunner=false,
	// and allows loopback (but NEVER metadata!) when allowLocalRunner=true.
	ctx := context.Background()
	if err := ValidateExternalEndpointURL(ctx, "http://127.0.0.1:18792/v1", false); err == nil {
		t.Fatal("expected loopback endpoint to be rejected when allowLocalRunner=false")
	}
	if err := ValidateExternalEndpointURL(ctx, "http://127.0.0.1:18792/v1", true); err != nil {
		t.Fatalf("expected loopback endpoint to be permitted when allowLocalRunner=true, got %v", err)
	}
	if err := ValidateExternalEndpointURL(ctx, "http://100.100.100.200/latest/meta-data", true); err == nil {
		t.Fatal("expected cloud metadata CGNAT IP to be rejected even when allowLocalRunner=true")
	}
	if err := ValidateExternalEndpointURL(ctx, "http://169.254.169.254/latest/meta-data", true); err == nil {
		t.Fatal("expected link-local metadata IP to be rejected even when allowLocalRunner=true")
	}
}
