package checker

import (
	"testing"

	"network-fixer/internal/model"
)

func TestIsFakeIP(t *testing.T) {
	if !IsFakeIP("198.18.0.1") || !IsFakeIP("198.19.255.254") {
		t.Fatal("expected 198.18.0.0/15 to be FakeIP")
	}
	if IsFakeIP("142.251.214.110") || IsFakeIP("223.5.5.5") {
		t.Fatal("unexpected FakeIP match")
	}
}

func TestIsKnownPoisonIP(t *testing.T) {
	if !IsKnownPoisonIP("google.com", "31.13.73.1") {
		t.Fatal("expected Meta CIDR for google.com to be flagged as poison")
	}
	if !IsKnownPoisonIP("github.com", "127.0.0.1") {
		t.Fatal("expected loopback for public domain to be flagged as poison")
	}
	if !IsKnownPoisonIP("x.com", "59.24.3.173") {
		t.Fatal("expected classic blackhole IP to be flagged as poison")
	}
	if IsKnownPoisonIP("google.com", "142.251.214.110") {
		t.Fatal("real Google IP should not be flagged as poison")
	}
}

func TestEvaluateDomainProbe(t *testing.T) {
	// 1. FakeIP residual when TUN is off
	p := model.DomainProbe{
		Domain:    "google.com",
		IsForeign: true,
		SystemIPs: []string{"198.18.0.42"},
		HasFakeIP: true,
	}
	EvaluateDomainProbe(&p, false)
	if p.Verdict != "fake_ip" {
		t.Fatalf("expected fake_ip verdict, got %q", p.Verdict)
	}

	// 2. FakeIP OK when TUN is active
	EvaluateDomainProbe(&p, true)
	if p.Verdict != "ok" {
		t.Fatalf("expected ok verdict when TUN active, got %q", p.Verdict)
	}

	// 3. Cache poisoned: system has poison IP, direct UDP is clean
	p2 := model.DomainProbe{
		Domain:       "google.com",
		IsForeign:    true,
		SystemIPs:    []string{"31.13.73.1"},
		DirectUDPIPs: []string{"142.251.214.110"},
	}
	EvaluateDomainProbe(&p2, true)
	if p2.Verdict != "cache_poisoned" {
		t.Fatalf("expected cache_poisoned, got %q", p2.Verdict)
	}

	// 4. TLS hostname mismatch -> polluted
	verified := false
	p3 := model.DomainProbe{
		Domain:      "github.com",
		IsForeign:   true,
		SystemIPs:   []string{"203.0.113.5"},
		TLSVerified: &verified,
		TLSError:    "x509: certificate is valid for facebook.com, not github.com",
	}
	EvaluateDomainProbe(&p3, true)
	if p3.Verdict != "polluted" {
		t.Fatalf("expected polluted on TLS mismatch, got %q", p3.Verdict)
	}
}

func TestDiagnoseDeadVPSUnderTUNDoesNotBlameLocalDNS(t *testing.T) {
	rep := model.Report{
		Connectivity: model.ConnectivityCheck{
			DefaultInterface: "en0",
			ActiveService:    "Wi-Fi",
			DirectChinaIPOK:  true,
		},
		Proxy: model.ProxyCheck{
			ProxyTunDetected:  true,
			ProxyGlobalHTTPOK: false,
		},
		DNS: model.DNSCheck{
			ServiceDNSServers: []string{"223.5.5.5", "119.29.29.29"},
			Probes: []model.DomainProbe{
				{Domain: "www.google.com", IsForeign: true, Verdict: "failed"},
				{Domain: "baidu.com", IsForeign: false, SystemIPs: []string{"110.242.74.102"}, Verdict: "ok"},
			},
		},
	}
	findings := diagnose(rep)
	if len(findings) != 1 || findings[0].Code != model.IssueProxyNodeBroken {
		t.Fatalf("expected single PROXY_NODE_BROKEN finding, got %+v", findings)
	}
}

func TestDiagnoseTunWithDeadSystemProxyShowsConflictHint(t *testing.T) {
	rep := model.Report{
		Connectivity: model.ConnectivityCheck{
			DefaultInterface: "WLAN",
			DirectChinaIPOK:  true,
		},
		Proxy: model.ProxyCheck{
			SystemProxy: model.SystemProxyState{
				HTTPEnable: true,
				HTTPProxy:  "127.0.0.1",
				HTTPPort:   10808,
			},
			LocalProxyEndpoint:  "http://127.0.0.1:10808",
			LocalProxyReachable: false,
			ProxyTunDetected:    true,
			ProxyGlobalHTTPOK:   true,
		},
	}

	findings := diagnose(rep)
	if len(findings) != 1 || findings[0].Code != model.IssueZombieSystemProxy {
		t.Fatalf("expected 1 IssueZombieSystemProxy finding, got %+v", findings)
	}
	if len(findings[0].FixActions) != 1 || findings[0].FixActions[0] != model.ActionDisableSysProxy {
		t.Fatalf("expected only ActionDisableSysProxy when TUN works, got %+v", findings[0].FixActions)
	}
}
