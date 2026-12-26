package checker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"network-fixer/internal/model"
	"network-fixer/internal/platform"
)

var plainForeignDNSList = map[string]bool{
	"8.8.8.8":         true,
	"8.8.4.4":         true,
	"1.1.1.1":         true,
	"1.0.0.1":         true,
	"9.9.9.9":         true,
	"208.67.222.222":  true,
	"208.67.220.220":  true,
	"149.112.112.112": true,
}

// Well-known GFW DNS poisoning IP ranges / blackhole IPs when returned for unrelated domains.
var knownPoisonExactIPs = map[string]bool{
	"59.24.3.173":    true,
	"93.46.8.89":     true,
	"243.185.187.39": true,
	"46.82.174.68":   true,
	"8.7.198.45":     true,
	"37.61.54.158":   true,
	"159.106.121.75": true,
	"203.98.7.65":    true,
	"78.16.49.15":    true,
	"128.121.126.139": true,
}

// Foreign domains frequently poisoned with Meta/Twitter/Dropbox/unrelated IPs.
var metaPoisonCIDRs = mustParseCIDRs([]string{
	"31.13.64.0/18",
	"157.240.0.0/16",
	"69.171.224.0/19",
	"173.252.64.0/18",
	"199.59.148.0/22",
	"199.16.156.0/22",
	"108.160.160.0/20",
	"104.244.42.0/24",
})

var fakeIPNet = mustParseCIDR("198.18.0.0/15")

// Authoritative Google IPv4 prefixes (used so google.com / www.google.com poisoning is caught even if DoH times out).
var googleValidCIDRs = mustParseCIDRs([]string{
	"142.250.0.0/15",
	"172.217.0.0/16",
	"216.58.192.0/19",
	"74.125.0.0/16",
	"64.233.160.0/19",
	"173.194.0.0/16",
	"209.85.128.0/17",
	"216.239.32.0/19",
	"108.177.0.0/17",
	"172.253.0.0/16",
})

func isGoogleValidIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, cidr := range googleValidCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func mustParseCIDRs(list []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		out = append(out, mustParseCIDR(s))
	}
	return out
}

// IsFakeIP returns true if ip is in 198.18.0.0/15 (RFC 2544 FakeIP pool).
func IsFakeIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	return ip != nil && fakeIPNet.Contains(ip)
}

// IsBogusPublicIP returns true if a public domain resolved to loopback/unspecified/private/link-local IP.
func IsBogusPublicIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// IsKnownPoisonIP checks whether ipStr is a classic GFW poisoned IP for the given domain.
func IsKnownPoisonIP(domain, ipStr string) bool {
	if knownPoisonExactIPs[ipStr] {
		return true
	}
	if IsBogusPublicIP(ipStr) {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	// If querying google.com / www.google.com and getting an IP outside Google's known IPv4 ranges -> poisoned!
	lower := strings.ToLower(domain)
	if lower == "google.com" || lower == "www.google.com" {
		if !isGoogleValidIP(ipStr) {
			return true
		}
	}
	// If querying github.com and getting Meta/Twitter/Dropbox CIDRs -> classic GFW pollution.
	if strings.Contains(lower, "github.") {
		for _, cidr := range metaPoisonCIDRs {
			if cidr.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func checkDNS(ctx context.Context, activeService string, proxyInfo model.ProxyCheck) model.DNSCheck {
	var res model.DNSCheck

	var cfgWg sync.WaitGroup
	cfgWg.Add(1)
	go func() {
		defer cfgWg.Done()
		if servers, isDHCP, err := platform.GetServiceDNS(ctx, activeService); err == nil {
			res.ServiceDNSServers = servers
			res.IsDHCPDNS = isDHCP
		}
	}()

	// Only probe foreign domains via the OS system resolver when TUN mode is active.
	// In System-Proxy-only mode (no TUN) or pure direct mode, the OS resolver is NOT hijacked
	// by the proxy (browsers resolve foreign domains remotely via the HTTP/SOCKS proxy), so querying
	// google.com via OS DNS in Mainland China would inevitably hit GFW poisoning and cannot be "fixed" locally.
	var targets []struct {
		domain    string
		isForeign bool
	}
	if proxyInfo.ProxyTunDetected {
		targets = []struct {
			domain    string
			isForeign bool
		}{
			{"www.google.com", true},
			{"google.com", true},
			{"baidu.com", false},
		}
	} else {
		targets = []struct {
			domain    string
			isForeign bool
		}{
			{"baidu.com", false},
			{"qq.com", false},
		}
	}

	res.Probes = make([]model.DomainProbe, len(targets))
	var probeWg sync.WaitGroup
	for i, t := range targets {
		probeWg.Add(1)
		go func(idx int, domain string, isForeign bool) {
			defer probeWg.Done()
			res.Probes[idx] = probeDomain(ctx, domain, isForeign, "223.5.5.5:53", proxyInfo)
		}(i, t.domain, t.isForeign)
	}

	cfgWg.Wait()
	seen := make(map[string]bool)
	for _, s := range res.ServiceDNSServers {
		if plainForeignDNSList[s] && !seen[s] {
			seen[s] = true
			res.PlainForeignDNS = append(res.PlainForeignDNS, s)
		}
	}

	probeWg.Wait()
	return res
}

func probeDomain(ctx context.Context, domain string, isForeign bool, udpServer string, proxyInfo model.ProxyCheck) model.DomainProbe {
	p := model.DomainProbe{
		Domain:    domain,
		IsForeign: isForeign,
	}

	var wg sync.WaitGroup
	wg.Add(1)

	// 1. System resolution (reflects OS DNS cache + resolver)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 2000*time.Millisecond)
		defer cancel()
		ips, err := platform.SystemResolveHost(cctx, domain)
		if err != nil {
			p.SystemErr = err.Error()
		} else {
			p.SystemIPs = ips
		}
	}()

	// 2. Trusted DoH reference (only needed for foreign domains; domestic domains only need valid non-FakeIP check
	// and many domestic ISPs block IPv4 DoH port 443 to 223.5.5.5 / 1.12.12.12).
	if isForeign {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			ips, err := resolveTrustedDoH(cctx, domain, isForeign, proxyInfo)
			if err != nil {
				p.TrustedErr = err.Error()
			} else {
				p.TrustedIPs = ips
			}
		}()
	}

	wg.Wait()

	// Check for FakeIP
	for _, ip := range p.SystemIPs {
		if IsFakeIP(ip) {
			p.HasFakeIP = true
			break
		}
	}

	// Only run extra direct UDP check if system returned a known poison IP (to distinguish cache poisoning vs upstream pollution)
	if len(p.SystemIPs) > 0 && IsKnownPoisonIP(domain, p.SystemIPs[0]) {
		cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		if ips, err := resolveDirectUDP(cctx, domain, udpServer); err == nil {
			p.DirectUDPIPs = ips
		}
		cancel()
	}

	// Only run TLS check when foreign domain IP differs from DoH /8 prefix (to distinguish CDN GeoDNS vs real pollution)
	if isForeign && len(p.SystemIPs) > 0 && !p.HasFakeIP && !IsKnownPoisonIP(domain, p.SystemIPs[0]) &&
		len(p.TrustedIPs) > 0 && !sharesPrefix16Or8(p.SystemIPs, p.TrustedIPs) && proxyInfo.ProxyTunDetected {
		verified, tlsErr := verifyTLSForIP(ctx, p.SystemIPs[0], domain)
		p.TLSVerified = &verified
		p.TLSError = tlsErr
	}

	EvaluateDomainProbe(&p, proxyInfo.ProxyTunDetected)
	return p
}

// EvaluateDomainProbe computes the verdict for a DomainProbe based on all collected signals.
func EvaluateDomainProbe(p *model.DomainProbe, proxyTunActive bool) {
	if len(p.SystemIPs) == 0 {
		p.Verdict = "failed"
		if p.SystemErr != "" {
			p.Detail = "系统 DNS 解析失败: " + p.SystemErr
		} else {
			p.Detail = "系统 DNS 未返回任何 IPv4 记录"
		}
		return
	}

	if p.HasFakeIP {
		if !proxyTunActive {
			p.Verdict = "fake_ip"
			p.Detail = fmt.Sprintf("解析到 FakeIP (%s)，但当前未检测到活跃的代理 TUN，疑似 FakeIP 缓存残留", strings.Join(p.SystemIPs, ", "))
			return
		}
		p.Verdict = "ok"
		p.Detail = fmt.Sprintf("FakeIP 模式正常工作 (%s)", strings.Join(p.SystemIPs, ", "))
		return
	}

	// Check known poison IPs in system result
	sysPoisoned := false
	for _, ip := range p.SystemIPs {
		if IsKnownPoisonIP(p.Domain, ip) {
			sysPoisoned = true
			break
		}
	}

	// Check if TLS explicitly failed with hostname mismatch (strongest pollution proof)
	if p.TLSVerified != nil && !*p.TLSVerified && strings.Contains(strings.ToLower(p.TLSError), "certificate is valid for") {
		p.Verdict = "polluted"
		p.Detail = fmt.Sprintf("TLS 证书与域名不匹配 (%s -> %s): %s", p.Domain, p.SystemIPs[0], p.TLSError)
		return
	}

	if sysPoisoned {
		// Check if direct UDP or trusted DoH is clean -> then it's specifically cache poisoning
		udpClean := len(p.DirectUDPIPs) > 0 && !anyPoisonIP(p.Domain, p.DirectUDPIPs)
		if udpClean {
			p.Verdict = "cache_poisoned"
			p.Detail = fmt.Sprintf("系统缓存返回污染 IP (%s)，但上游解析已恢复 (%s)", strings.Join(p.SystemIPs, ", "), strings.Join(p.DirectUDPIPs, ", "))
		} else {
			p.Verdict = "polluted"
			p.Detail = fmt.Sprintf("检测到经典 DNS 污染特征 IP (%s)", strings.Join(p.SystemIPs, ", "))
		}
		return
	}

	// Cross-check with Trusted DoH when available (for foreign domains)
	if p.IsForeign && len(p.TrustedIPs) > 0 {
		if !sharesPrefix16Or8(p.SystemIPs, p.TrustedIPs) {
			// If TLS verified OK, then it's just different CDN edge (not polluted!)
			if p.TLSVerified != nil && *p.TLSVerified {
				p.Verdict = "ok"
				p.Detail = fmt.Sprintf("解析正常并通过 TLS 证书校验 (%s)", p.SystemIPs[0])
				return
			}
			// If TLS verification explicitly failed (e.g., reset/EOF/timeout on a poisoned domestic IP), confirm DNS pollution!
			if p.TLSVerified != nil && !*p.TLSVerified {
				p.Verdict = "polluted"
				p.Detail = fmt.Sprintf("系统解析 (%s) 与 DoH (%s) 不符且 TLS 连接失败，确认为 DNS 污染/缓存毒化", p.SystemIPs[0], p.TrustedIPs[0])
				return
			}
			p.Verdict = "mismatch"
			p.Detail = fmt.Sprintf("系统解析 (%s) 与可信 DoH (%s) 网段不一致，存在污染风险", p.SystemIPs[0], p.TrustedIPs[0])
			return
		}
	}

	p.Verdict = "ok"
	p.Detail = fmt.Sprintf("解析正常 (%s)", p.SystemIPs[0])
}

func anyPoisonIP(domain string, ips []string) bool {
	for _, ip := range ips {
		if IsKnownPoisonIP(domain, ip) || IsFakeIP(ip) {
			return true
		}
	}
	return false
}

func sharesPrefix16Or8(a, b []string) bool {
	for _, sa := range a {
		ipa := net.ParseIP(sa).To4()
		if ipa == nil {
			continue
		}
		for _, sb := range b {
			ipb := net.ParseIP(sb).To4()
			if ipb == nil {
				continue
			}
			// Same /8 is generous enough to allow global CDN GeoDNS differences while catching totally unrelated networks
			if ipa[0] == ipb[0] {
				return true
			}
		}
	}
	return false
}

func resolveDirectUDP(ctx context.Context, domain, serverAddr string) ([]string, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "udp", serverAddr)
		},
	}
	addrs, err := r.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	return out, nil
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func resolveTrustedDoH(ctx context.Context, domain string, isForeign bool, proxyInfo model.ProxyCheck) ([]string, error) {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	var endpoint string

	if !isForeign {
		// Domestic domain: Alibaba DoH directly
		endpoint = fmt.Sprintf("https://dns.alidns.com/resolve?name=%s&type=A", url.QueryEscape(domain))
	} else {
		endpoint = fmt.Sprintf("https://cloudflare-dns.com/dns-query?name=%s&type=A", url.QueryEscape(domain))
		if proxyInfo.LocalProxyReachable && strings.HasPrefix(proxyInfo.LocalProxyEndpoint, "http://") {
			if u, err := url.Parse(proxyInfo.LocalProxyEndpoint); err == nil {
				transport.Proxy = http.ProxyURL(u)
			}
		}
	}

	client := &http.Client{
		Timeout:   1500 * time.Millisecond,
		Transport: transport,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}

	var dr dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		return nil, err
	}
	var ips []string
	for _, ans := range dr.Answer {
		if ans.Type == 1 && net.ParseIP(ans.Data) != nil {
			ips = append(ips, ans.Data)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("DoH 未返回 A 记录")
	}
	return ips, nil
}

func verifyTLSForIP(ctx context.Context, ip, serverName string) (bool, string) {
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	rawConn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return false, err.Error()
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if err := tlsConn.Handshake(); err != nil {
		return false, err.Error()
	}
	return true, ""
}
