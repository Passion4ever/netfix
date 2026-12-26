package checker

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"network-fixer/internal/model"
	"network-fixer/internal/platform"
)

// Run executes a fast, highly concurrent layered network diagnostic.
func Run(ctx context.Context) model.Report {
	start := time.Now()
	report := model.Report{
		OS:        platform.OSName(),
		Timestamp: start,
	}

	// Phase 1: Fast local OS state reads in parallel (~20-40ms total).
	var (
		iface    string
		gw       string
		services []model.NetworkService
		sysProxy model.SystemProxyState
		tuns     []model.TunInterface
	)
	var p1 sync.WaitGroup
	p1.Add(4)

	go func() {
		defer p1.Done()
		iface, gw, _ = platform.GetDefaultRoute(ctx)
	}()
	go func() {
		defer p1.Done()
		services, _ = platform.ListNetworkServices(ctx)
	}()
	go func() {
		defer p1.Done()
		sysProxy, _ = platform.GetSystemProxy(ctx)
	}()
	go func() {
		defer p1.Done()
		tuns, _ = platform.ListActiveTuns(ctx)
	}()
	p1.Wait()

	activeService := platform.ResolveActiveService(services, iface)

	conn := model.ConnectivityCheck{
		DefaultInterface: iface,
		DefaultGateway:   gw,
		ActiveService:    activeService,
	}
	if iface == "" {
		conn.Notes = append(conn.Notes, "未检测到默认路由")
	}

	proxyInfo := model.ProxyCheck{
		SystemProxy: sysProxy,
		ActiveTuns:  tuns,
	}
	for _, t := range tuns {
		if isLikelyProxyTun(t) {
			proxyInfo.ProxyTunDetected = true
			break
		}
	}

	// Collect env proxy variables (instant in-memory)
	envMap := make(map[string]string)
	for _, k := range []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			envMap[k] = v
		}
	}
	if len(envMap) > 0 {
		proxyInfo.EnvProxies = envMap
	}

	// Local proxy port probe with brief retry to avoid false "zombie proxy" during v2rayN core restart.
	scheme, host, port := sysProxy.PrimaryEndpoint()
	if host != "" && port > 0 {
		endpoint := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		proxyInfo.LocalProxyEndpoint = fmt.Sprintf("%s://%s", scheme, endpoint)
		if probeLocalProxyWithRetry(ctx, host, port) {
			proxyInfo.LocalProxyReachable = true
		}
	}

	// Phase 2: All network, IP geolocation & DNS probes run concurrently in a single parallel wave.
	var dnsInfo model.DNSCheck
	var p2 sync.WaitGroup
	p2.Add(6)

	// 2a. Pure IP connectivity (use port 53 instead of 443 because some campus ISPs drop DoH 443 to 223.5.5.5)
	go func() {
		defer p2.Done()
		if ok, rtt := tcpProbeAny(ctx, []string{"223.5.5.5:53", "119.29.29.29:53"}, 1200*time.Millisecond); ok {
			conn.DirectChinaIPOK = true
			conn.DirectChinaRTTMs = rtt.Milliseconds()
		}
	}()

	// 2b. Direct China HTTP
	go func() {
		defer p2.Done()
		tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Timeout:   1800 * time.Millisecond,
			Transport: tr,
		}
		t0 := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://connect.rom.miui.com/generate_204", nil)
		resp, err := client.Do(req)
		if err != nil {
			proxyInfo.DirectChinaHTTPError = err.Error()
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			proxyInfo.DirectChinaHTTPOK = true
			proxyInfo.DirectChinaHTTPRTTMs = time.Since(t0).Milliseconds()
		} else {
			proxyInfo.DirectChinaHTTPError = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
	}()

	// 2c. Global HTTP (through local proxy if reachable, else TUN/direct)
	go func() {
		defer p2.Done()
		// If neither system proxy nor TUN is active, skip probing google.com to avoid poisoning OS DNS cache and wasting 2.5s.
		if !sysProxy.AnyEnabled() && !proxyInfo.ProxyTunDetected {
			proxyInfo.ProxyGlobalHTTPError = "未开启代理或 TUN"
			return
		}
		// If system proxy is enabled but dead (zombie) and TUN is off, browser/system proxy traffic cannot reach global.
		if sysProxy.AnyEnabled() && !proxyInfo.LocalProxyReachable && !proxyInfo.ProxyTunDetected {
			proxyInfo.ProxyGlobalHTTPError = "本地代理端口无响应"
			return
		}
		transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		if proxyInfo.LocalProxyReachable && scheme == "http" {
			if u, err := url.Parse(proxyInfo.LocalProxyEndpoint); err == nil {
				transport.Proxy = http.ProxyURL(u)
			}
		}
		client := &http.Client{
			Timeout:   2500 * time.Millisecond,
			Transport: transport,
		}
		// Retry once on transient error (e.g., right after toggling system proxy while TUN stays on)
		maxAttempts := 1
		if proxyInfo.LocalProxyReachable || proxyInfo.ProxyTunDetected {
			maxAttempts = 2
		}
		var lastErr string
		for attempt := 0; attempt < maxAttempts; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
			t0 := time.Now()
			// Use www.google.com/generate_204 (never served from Mainland China CDN, unlike www.gstatic.com)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.google.com/generate_204", nil)
			resp, err := client.Do(req)
			if err != nil {
				lastErr = err.Error()
				continue
			}
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				proxyInfo.ProxyGlobalHTTPOK = true
				proxyInfo.ProxyGlobalHTTPRTTMs = time.Since(t0).Milliseconds()
				return
			}
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		proxyInfo.ProxyGlobalHTTPError = lastErr
	}()

	// 2d. DNS config & fast pollution/FakeIP check
	go func() {
		defer p2.Done()
		dnsInfo = checkDNS(ctx, activeService, proxyInfo)
	}()

	// 2e. Direct China IP & location (forced IPv4, bypass proxy)
	go func() {
		defer p2.Done()
		ip, loc := fetchChinaIP(ctx)
		conn.DirectIP = ip
		conn.DirectLocation = loc
	}()

	// 2f. Global exit IP & region (only when proxy or TUN is active)
	var globalIPRTTMs int64
	go func() {
		defer p2.Done()
		if !proxyInfo.LocalProxyReachable && !proxyInfo.ProxyTunDetected {
			return
		}
		var proxyURL *url.URL
		if proxyInfo.LocalProxyReachable && scheme == "http" {
			proxyURL, _ = url.Parse(proxyInfo.LocalProxyEndpoint)
		}
		ip, loc, rtt := fetchGlobalIP(ctx, proxyURL)
		proxyInfo.GlobalIP = ip
		proxyInfo.GlobalLocation = loc
		globalIPRTTMs = rtt
	}()

	p2.Wait()

	// If www.google.com failed due to poisoned DNS cache, but ipinfo.io clearly succeeded through a foreign exit IP
	// while a proxy or TUN is active, mark global connectivity as reachable (L3 will flag the DNS cache pollution).
	if !proxyInfo.ProxyGlobalHTTPOK && (proxyInfo.ProxyTunDetected || proxyInfo.LocalProxyReachable) &&
		proxyInfo.GlobalIP != "" && !strings.HasPrefix(proxyInfo.GlobalLocation, "中国") {
		proxyInfo.ProxyGlobalHTTPOK = true
		proxyInfo.ProxyGlobalHTTPRTTMs = globalIPRTTMs
	}

	// If global access is genuinely unreachable, do not report a misleading domestic IP as the global exit IP.
	if !proxyInfo.ProxyGlobalHTTPOK {
		proxyInfo.GlobalIP = ""
		proxyInfo.GlobalLocation = ""
	}

	// Consistency reconciliation: if proxy core finished starting during Phase 2,
	// re-verify local proxy port and TUN state so we never display contradictory results
	// (e.g., "zombie proxy + TUN off" alongside "global HTTP OK").
	if (sysProxy.AnyEnabled() && !proxyInfo.LocalProxyReachable) || (!proxyInfo.ProxyTunDetected && proxyInfo.ProxyGlobalHTTPOK) {
		if host != "" && port > 0 && !proxyInfo.LocalProxyReachable {
			if ok, _ := tcpProbeAny(ctx, localDialTargets(host, port), 300*time.Millisecond); ok {
				proxyInfo.LocalProxyReachable = true
			}
		}
		if !proxyInfo.ProxyTunDetected {
			if freshTuns, err := platform.ListActiveTuns(ctx); err == nil {
				proxyInfo.ActiveTuns = freshTuns
				for _, t := range freshTuns {
					if isLikelyProxyTun(t) {
						proxyInfo.ProxyTunDetected = true
						break
					}
				}
			}
		}
	}

	report.Connectivity = conn
	report.Proxy = proxyInfo
	report.DNS = dnsInfo
	report.Findings = diagnose(report)
	report.Status, report.Summary = summarize(report)
	report.DurationMs = time.Since(start).Milliseconds()
	return report
}

func diagnose(r model.Report) []model.Finding {
	var findings []model.Finding

	// 1. L1 No network at all
	if r.Connectivity.DefaultInterface == "" || (!r.Connectivity.DirectChinaIPOK && !r.Connectivity.DirectGlobalIPOK) {
		findings = append(findings, model.Finding{
			Code:       model.IssueNoNetwork,
			Severity:   model.SeverityCritical,
			Title:      "基础网络不通",
			Detail:     "未检测到可用默认路由或外网直连失败，请检查 Wi-Fi / 路由器。",
			Suggestion: "可尝试「恢复直连」并勾选重启网卡。",
			FixActions: []model.FixActionType{model.ActionBounceWiFi},
		})
	}

	// 2. Zombie System Proxy (system proxy enabled, but local port unreachable)
	if r.Proxy.SystemProxy.AnyEnabled() && r.Proxy.LocalProxyEndpoint != "" && !r.Proxy.LocalProxyReachable {
		if r.Proxy.ProxyTunDetected && r.Proxy.ProxyGlobalHTTPOK {
			findings = append(findings, model.Finding{
				Code:       model.IssueZombieSystemProxy,
				Severity:   model.SeverityCritical,
				Title:      "系统代理端口无响应（与 TUN 冲突）",
				Detail:     fmt.Sprintf("TUN 已正常工作，但系统代理仍指向无响应的 %s（如 v2rayN 未开启「额外监听端口」），会导致部分软件打不开网页。", r.Proxy.LocalProxyEndpoint),
				Suggestion: "点「一键修复」关闭冗余系统代理，或在代理软件 TUN 设置中开启「额外监听端口」。",
				FixActions: []model.FixActionType{model.ActionDisableSysProxy},
			})
		} else {
			findings = append(findings, model.Finding{
				Code:       model.IssueZombieSystemProxy,
				Severity:   model.SeverityCritical,
				Title:      "僵尸系统代理（端口无响应）",
				Detail:     fmt.Sprintf("系统代理仍指向 %s，但本地端口未监听，会导致网页打不开。", r.Proxy.LocalProxyEndpoint),
				Suggestion: "点「一键修复」自动关闭僵尸代理，或重新启动代理软件。",
				FixActions: []model.FixActionType{model.ActionDisableSysProxy, model.ActionFlushDNSCache},
			})
		}
	}

	// 3. Proxy/TUN alive locally, but upstream VPS/node fails (covers BOTH System Proxy and TUN-only modes!)
	proxyNodeBroken := (r.Proxy.LocalProxyReachable || r.Proxy.ProxyTunDetected) && !r.Proxy.ProxyGlobalHTTPOK && r.Connectivity.DirectChinaIPOK
	if proxyNodeBroken {
		findings = append(findings, model.Finding{
			Code:       model.IssueProxyNodeBroken,
			Severity:   model.SeverityError,
			Title:      "代理节点不可用或超时",
			Detail:     "本机代理/TUN 正常，但无法通过节点访问海外（通常是 VPS 断网、节点宕机或 IP 被封）。",
			Suggestion: "请在代理软件中检查或切换节点；急需仅上国内网可点「恢复直连」。",
		})
	}

	// 4. DNS Probes analysis: FakeIP residual, Cache Poisoned, Polluted, Failed
	var fakeIPDomains, cachePoisonDomains, pollutedDomains, failedDomains []string
	for _, p := range r.DNS.Probes {
		switch p.Verdict {
		case "fake_ip":
			fakeIPDomains = append(fakeIPDomains, fmt.Sprintf("%s(%s)", p.Domain, strings.Join(p.SystemIPs, ",")))
		case "cache_poisoned":
			cachePoisonDomains = append(cachePoisonDomains, fmt.Sprintf("%s(%s)", p.Domain, strings.Join(p.SystemIPs, ",")))
		case "polluted", "mismatch":
			pollutedDomains = append(pollutedDomains, fmt.Sprintf("%s(%s)", p.Domain, strings.Join(p.SystemIPs, ",")))
		case "failed":
			failedDomains = append(failedDomains, p.Domain)
		}
	}

	if len(fakeIPDomains) > 0 {
		findings = append(findings, model.Finding{
			Code:       model.IssueFakeIPResidual,
			Severity:   model.SeverityCritical,
			Title:      "FakeIP 缓存残留",
			Detail:     fmt.Sprintf("%s 仍解析到 198.18.x.x，但当前 TUN 未开启。", strings.Join(fakeIPDomains, "、")),
			Suggestion: "点「刷 DNS 缓存」或「一键修复」即可恢复。",
			FixActions: []model.FixActionType{model.ActionFlushDNSCache},
		})
	}

	if len(cachePoisonDomains) > 0 {
		actions := []model.FixActionType{model.ActionFlushDNSCache}
		detail := fmt.Sprintf("系统缓存中残留污染记录：%s。", strings.Join(cachePoisonDomains, "、"))
		suggestion := "点「刷 DNS 缓存」或「一键修复」即可清除。"
		if r.DNS.IsDHCPDNS && r.Proxy.ProxyTunDetected {
			actions = []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache}
			detail = fmt.Sprintf("当前使用路由器 DHCP DNS（局域网地址会绕过 TUN 劫持），导致 %s 反复被污染。", strings.Join(cachePoisonDomains, "、"))
			suggestion = "点「一键修复」改为 223.5.5.5 / 119.29.29.29 并刷新缓存即可根治。"
		} else if len(r.DNS.PlainForeignDNS) > 0 {
			actions = []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache}
		}
		findings = append(findings, model.Finding{
			Code:       model.IssueDNSCachePoisoned,
			Severity:   model.SeverityError,
			Title:      "系统 DNS 被污染",
			Detail:     detail,
			Suggestion: suggestion,
			FixActions: actions,
		})
	}

	if len(pollutedDomains) > 0 {
		actions := []model.FixActionType{model.ActionFlushDNSCache}
		if len(r.DNS.PlainForeignDNS) > 0 || (r.DNS.IsDHCPDNS && r.Proxy.ProxyTunDetected) {
			actions = append([]model.FixActionType{model.ActionSetCleanDNS}, actions...)
		}
		findings = append(findings, model.Finding{
			Code:       model.IssueDNSPolluted,
			Severity:   model.SeverityError,
			Title:      "检测到 DNS 污染",
			Detail:     fmt.Sprintf("解析异常：%s。", strings.Join(pollutedDomains, "、")),
			Suggestion: "点「一键修复」优化系统 DNS 并刷新缓存。",
			FixActions: actions,
		})
	}

	if len(failedDomains) > 0 {
		// Detect whether domestic DNS itself failed vs only foreign domains failed due to broken upstream proxy node
		domesticFailed := false
		for _, p := range r.DNS.Probes {
			if !p.IsForeign && p.Verdict == "failed" {
				domesticFailed = true
				break
			}
		}
		// If upstream proxy node is broken and domestic DNS is fine, foreign DNS timeouts are just a symptom of the dead VPS —
		// do NOT falsely blame local DNS or tell the user to run "一键修复".
		if proxyNodeBroken && !domesticFailed {
			// Already reported as IssueProxyNodeBroken above.
		} else if domesticFailed && r.Connectivity.DirectChinaIPOK && r.Proxy.ProxyTunDetected {
			findings = append(findings, model.Finding{
				Code:       model.IssueDNSResolutionFailed,
				Severity:   model.SeverityError,
				Title:      "国内 DNS 解析超时（可能网络封锁 DoH）",
				Detail:     fmt.Sprintf("物理网络畅通但国内域名 %s 解析超时，请检查代理软件中的国内/直连 DNS（建议改为 223.5.5.5）。", strings.Join(failedDomains, "、")),
				Suggestion: "请将代理软件（v2rayN/Clash）里的国内直连 DNS 改为 223.5.5.5 并重启服务。",
				FixActions: []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache},
			})
		} else {
			findings = append(findings, model.Finding{
				Code:       model.IssueDNSResolutionFailed,
				Severity:   model.SeverityError,
				Title:      "DNS 解析失败",
				Detail:     fmt.Sprintf("无法解析：%s。", strings.Join(failedDomains, "、")),
				Suggestion: "点「一键修复」切换国内纯净 DNS 并刷新缓存。",
				FixActions: []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache},
			})
		}
	}

	// 5. Plaintext foreign DNS configured on system
	if len(r.DNS.PlainForeignDNS) > 0 {
		findings = append(findings, model.Finding{
			Code:       model.IssuePlainForeignDNS,
			Severity:   model.SeverityWarn,
			Title:      fmt.Sprintf("DNS 含明文海外地址 (%s)", strings.Join(r.DNS.PlainForeignDNS, ", ")),
			Detail:     "休眠唤醒或关闭 TUN 时容易触发明文 UDP 53 污染并毒化缓存。",
			Suggestion: "点「一键修复」换为国内纯净 DNS（不影响 v2rayN 代理分流）。",
			FixActions: []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache},
		})
	}

	return findings
}

func summarize(r model.Report) (model.OverallStatus, string) {
	var topTitles []string
	hasCritical := false
	hasError := false
	hasWarn := false

	for _, f := range r.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			hasCritical = true
			topTitles = append(topTitles, f.Title)
		case model.SeverityError:
			hasError = true
			topTitles = append(topTitles, f.Title)
		case model.SeverityWarn:
			hasWarn = true
			topTitles = append(topTitles, f.Title)
		}
	}

	switch {
	case hasCritical || hasError:
		return model.StatusBroken, "发现异常：" + strings.Join(topTitles, "；")
	case hasWarn:
		return model.StatusDegraded, "存在隐患：" + strings.Join(topTitles, "；")
	default:
		if !r.Proxy.ProxyTunDetected && !r.Proxy.LocalProxyReachable {
			return model.StatusHealthy, "当前未开启代理，国内直连与 DNS 一切正常。"
		}
		return model.StatusHealthy, "网络、代理与 DNS 一切正常。"
	}
}
