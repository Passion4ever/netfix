package ui

import (
	"fmt"
	"io"
	"strings"

	"network-fixer/internal/fixer"
	"network-fixer/internal/model"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiBlue   = "\033[34m"
	ansiCyan   = "\033[36m"
)

// Renderer formats CLI output with optional ANSI colors.
type Renderer struct {
	Out     io.Writer
	Color   bool
	Verbose bool
}

func (r Renderer) c(code, s string) string {
	if !r.Color {
		return s
	}
	return code + s + ansiReset
}

func (r Renderer) badge(status model.OverallStatus) string {
	switch status {
	case model.StatusHealthy:
		return r.c(ansiBold+ansiGreen, "● HEALTHY")
	case model.StatusDegraded:
		return r.c(ansiBold+ansiYellow, "▲ DEGRADED")
	default:
		return r.c(ansiBold+ansiRed, "✖ BROKEN")
	}
}

func (r Renderer) boolIcon(ok bool) string {
	if ok {
		return r.c(ansiGreen, "✓")
	}
	return r.c(ansiRed, "✖")
}

// RenderReport prints a human-readable diagnostic report.
func (r Renderer) RenderReport(rep model.Report) {
	fmt.Fprintf(r.Out, "\n%s  %s  %s\n",
		r.c(ansiBold+ansiCyan, "netfix 网络诊断报告"),
		r.badge(rep.Status),
		r.c(ansiDim, fmt.Sprintf("(%dms)", rep.DurationMs)),
	)
	fmt.Fprintf(r.Out, "%s\n\n", r.c(ansiBold, rep.Summary))

	// L1: Connectivity
	fmt.Fprintln(r.Out, r.c(ansiBold+ansiBlue, "[L1] 基础网络与物理连通"))
	iface := rep.Connectivity.DefaultInterface
	if iface == "" {
		iface = "无"
	}
	gw := rep.Connectivity.DefaultGateway
	if gw == "" {
		gw = "无"
	}
	fmt.Fprintf(r.Out, "  活跃服务: %s  (网卡: %s, 网关: %s)\n", rep.Connectivity.ActiveService, iface, gw)
	fmt.Fprintf(r.Out, "  国内纯IP直连 (223.5.5.5): %s %s\n",
		r.boolIcon(rep.Connectivity.DirectChinaIPOK),
		formatRTT(rep.Connectivity.DirectChinaIPOK, rep.Connectivity.DirectChinaRTTMs),
	)
	fmt.Fprintf(r.Out, "  海外纯IP直连 (1.1.1.1)  : %s %s\n",
		r.boolIcon(rep.Connectivity.DirectGlobalIPOK),
		formatRTT(rep.Connectivity.DirectGlobalIPOK, rep.Connectivity.DirectGlobalRTT),
	)
	fmt.Fprintln(r.Out)

	// L2/L3: Proxy & Routing
	fmt.Fprintln(r.Out, r.c(ansiBold+ansiBlue, "[L2/L3] 代理模式、端口与链路"))
	if rep.Proxy.SystemProxy.AnyEnabled() {
		status := r.c(ansiGreen, "端口可达")
		if !rep.Proxy.LocalProxyReachable {
			status = r.c(ansiRed, "端口不可达 (僵尸代理!)")
		}
		fmt.Fprintf(r.Out, "  系统代理: 已开启 -> %s [%s]\n", rep.Proxy.LocalProxyEndpoint, status)
	} else {
		fmt.Fprintf(r.Out, "  系统代理: %s\n", r.c(ansiDim, "未开启"))
	}

	if len(rep.Proxy.ActiveTuns) > 0 {
		var parts []string
		for _, t := range rep.Proxy.ActiveTuns {
			parts = append(parts, fmt.Sprintf("%s(%s, mtu %d)", t.Name, t.IPv4, t.MTU))
		}
		label := "活跃 TUN"
		if rep.Proxy.ProxyTunDetected {
			label = "代理 TUN"
		}
		fmt.Fprintf(r.Out, "  %s: %s\n", label, strings.Join(parts, ", "))
	} else {
		fmt.Fprintf(r.Out, "  代理 TUN: %s\n", r.c(ansiDim, "未检测到"))
	}

	if len(rep.Proxy.Processes) > 0 {
		var names []string
		seen := make(map[string]bool)
		for _, p := range rep.Proxy.Processes {
			if !seen[p.Name] {
				seen[p.Name] = true
				names = append(names, fmt.Sprintf("%s(pid %d)", p.Name, p.PID))
			}
		}
		fmt.Fprintf(r.Out, "  代理进程: %s\n", strings.Join(names, ", "))
	} else {
		fmt.Fprintf(r.Out, "  代理进程: %s\n", r.c(ansiDim, "未发现运行中的常见代理进程"))
	}

	if len(rep.Proxy.EnvProxies) > 0 {
		var envs []string
		for k, v := range rep.Proxy.EnvProxies {
			envs = append(envs, fmt.Sprintf("%s=%s", k, v))
		}
		fmt.Fprintf(r.Out, "  终端代理: %s\n", strings.Join(envs, " "))
	}

	fmt.Fprintf(r.Out, "  国内 HTTP 直连: %s %s\n",
		r.boolIcon(rep.Proxy.DirectChinaHTTPOK),
		formatHTTPOK(rep.Proxy.DirectChinaHTTPOK, rep.Proxy.DirectChinaHTTPRTTMs, rep.Proxy.DirectChinaHTTPError),
	)
	fmt.Fprintf(r.Out, "  海外 HTTP 链路: %s %s\n",
		r.boolIcon(rep.Proxy.ProxyGlobalHTTPOK),
		formatHTTPOK(rep.Proxy.ProxyGlobalHTTPOK, rep.Proxy.ProxyGlobalHTTPRTTMs, rep.Proxy.ProxyGlobalHTTPError),
	)
	fmt.Fprintln(r.Out)

	// L4: DNS Health & Pollution Probes
	fmt.Fprintln(r.Out, r.c(ansiBold+ansiBlue, "[L4] DNS 配置与污染/FakeIP 体检"))
	if rep.DNS.IsDHCPDNS {
		fmt.Fprintf(r.Out, "  网卡 DNS: %s\n", "DHCP 自动获取")
	} else {
		fmt.Fprintf(r.Out, "  网卡 DNS: %s\n", strings.Join(rep.DNS.ServiceDNSServers, ", "))
	}
	if len(rep.DNS.ResolverServers) > 0 {
		fmt.Fprintf(r.Out, "  系统解析器 (#1): %s\n", strings.Join(rep.DNS.ResolverServers, ", "))
	}
	if len(rep.DNS.PlainForeignDNS) > 0 {
		fmt.Fprintf(r.Out, "  %s 包含明文海外 DNS: %s\n", r.c(ansiYellow, "⚠"), strings.Join(rep.DNS.PlainForeignDNS, ", "))
	}

	fmt.Fprintln(r.Out, "  域名探测:")
	for _, p := range rep.DNS.Probes {
		icon := r.c(ansiGreen, "✓")
		verdictTag := r.c(ansiGreen, "正常")
		switch p.Verdict {
		case "fake_ip":
			icon = r.c(ansiRed, "✖")
			verdictTag = r.c(ansiRed, "FakeIP 残留")
		case "cache_poisoned":
			icon = r.c(ansiRed, "✖")
			verdictTag = r.c(ansiRed, "缓存毒化")
		case "polluted":
			icon = r.c(ansiRed, "✖")
			verdictTag = r.c(ansiRed, "DNS 污染")
		case "mismatch":
			icon = r.c(ansiYellow, "▲")
			verdictTag = r.c(ansiYellow, "网段异常")
		case "failed":
			icon = r.c(ansiRed, "✖")
			verdictTag = r.c(ansiRed, "解析失败")
		}
		sysIP := "-"
		if len(p.SystemIPs) > 0 {
			sysIP = p.SystemIPs[0]
		}
		dohIP := "-"
		if len(p.TrustedIPs) > 0 {
			dohIP = p.TrustedIPs[0]
		}
		tlsInfo := ""
		if p.TLSVerified != nil {
			if *p.TLSVerified {
				tlsInfo = r.c(ansiDim, " [TLS✓]")
			} else {
				tlsInfo = r.c(ansiYellow, " [TLS✖]")
			}
		}
		fmt.Fprintf(r.Out, "    %s %-11s 系统=%-16s DoH=%-16s -> %s%s\n",
			icon, p.Domain, sysIP, dohIP, verdictTag, tlsInfo)
		if r.Verbose && p.Detail != "" {
			fmt.Fprintf(r.Out, "      %s\n", r.c(ansiDim, p.Detail))
		}
	}
	fmt.Fprintln(r.Out)

	// Findings & Recommendations
	if len(rep.Findings) == 0 {
		fmt.Fprintf(r.Out, "%s\n\n", r.c(ansiGreen, "未发现异常项，当前网络配置良好。"))
		return
	}

	fmt.Fprintln(r.Out, r.c(ansiBold+ansiBlue, "[诊断结论与建议]"))
	for i, f := range rep.Findings {
		prefix := r.severityTag(f.Severity)
		fmt.Fprintf(r.Out, "  %d. %s %s\n", i+1, prefix, r.c(ansiBold, f.Title))
		fmt.Fprintf(r.Out, "     原因: %s\n", f.Detail)
		fmt.Fprintf(r.Out, "     建议: %s\n", r.c(ansiCyan, f.Suggestion))
	}
	fmt.Fprintln(r.Out)
}

func (r Renderer) severityTag(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return r.c(ansiBold+ansiRed, "[严重]")
	case model.SeverityError:
		return r.c(ansiRed, "[错误]")
	case model.SeverityWarn:
		return r.c(ansiYellow, "[风险]")
	default:
		return r.c(ansiDim, "[提示]")
	}
}

// RenderPlan prints planned fix steps before confirmation.
func (r Renderer) RenderPlan(steps []fixer.PlannedStep) {
	fmt.Fprintln(r.Out, r.c(ansiBold+ansiBlue, "拟执行修复步骤:"))
	for i, s := range steps {
		fmt.Fprintf(r.Out, "  %d. %s\n     %s\n", i+1, r.c(ansiBold, s.Title), r.c(ansiDim, s.Detail))
	}
	fmt.Fprintln(r.Out)
}

// RenderFixResult prints the execution outcome of fix/panic/rollback.
func (r Renderer) RenderFixResult(res model.FixResult) {
	if res.SnapshotID != "" {
		fmt.Fprintf(r.Out, "%s 快照已保存: %s (随时可用 `netfix rollback` 恢复)\n\n",
			r.c(ansiCyan, "ℹ"), r.c(ansiBold, res.SnapshotID))
	}
	for i, st := range res.Steps {
		var tag string
		switch {
		case st.DryRun:
			tag = r.c(ansiYellow, "[DRY-RUN]")
		case st.Error != "":
			tag = r.c(ansiRed, "[失败]")
		case st.Applied:
			tag = r.c(ansiGreen, "[完成]")
		default:
			tag = r.c(ansiDim, "[跳过]")
		}
		fmt.Fprintf(r.Out, "  %d. %s %s\n", i+1, tag, st.Title)
		if st.Detail != "" {
			fmt.Fprintf(r.Out, "     %s\n", r.c(ansiDim, st.Detail))
		}
		if st.Error != "" {
			fmt.Fprintf(r.Out, "     %s\n", r.c(ansiRed, st.Error))
		}
	}
	fmt.Fprintln(r.Out)
}

func formatRTT(ok bool, rttMs int64) string {
	if !ok {
		return "不可达"
	}
	return fmt.Sprintf("通 (%dms)", rttMs)
}

func formatHTTPOK(ok bool, rttMs int64, errMsg string) string {
	if ok {
		return fmt.Sprintf("通 (%dms)", rttMs)
	}
	if errMsg != "" {
		return "失败: " + errMsg
	}
	return "失败"
}
