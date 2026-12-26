package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"network-fixer/internal/checker"
	"network-fixer/internal/fixer"
	"network-fixer/internal/platform"
	"network-fixer/internal/ui"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		runCheck(nil)
		return
	}

	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "check", "status", "doctor":
		runCheck(args)
	case "fix":
		runFix(args)
	case "panic", "escape", "reset":
		runPanic(args)
	case "rollback", "restore":
		runRollback(args)
	case "flush":
		runFlush(args)
	case "version", "-v", "--version":
		fmt.Printf("netfix %s\n", version)
	case "help", "-h", "--help":
		printHelp()
	default:
		// If user passed flags directly (e.g., `netfix --json`), treat as check
		if strings.HasPrefix(sub, "-") {
			runCheck(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", sub)
		printHelp()
		os.Exit(2)
	}
}

func printHelp() {
	fmt.Print(`netfix - macOS 代理与 DNS 问题快速诊断/修复工具

用法:
  netfix [check]    分层诊断网络、代理、TUN 与 DNS 污染/FakeIP 状态 (默认命令)
  netfix fix        根据诊断结果自动规划并修复问题 (修复前自动保存快照)
  netfix panic      一键纯净直连逃生模式 (关闭系统代理 + 恢复干净 DNS + 刷缓存)
  netfix rollback   从历史快照恢复修复前的代理与 DNS 配置
  netfix flush      快捷刷新 macOS DNS 缓存 (dscacheutil + mDNSResponder)
  netfix version    显示版本信息

常用示例:
  netfix                          # 快速体检
  netfix check --verbose          # 查看详细探测过程
  netfix check --json             # 输出结构化 JSON (方便菜单栏/脚本集成)
  netfix fix --dry-run            # 预览修复计划，不实际修改系统
  netfix fix -y                   # 自动执行推荐修复
  netfix fix --dns dhcp -y        # 修复并将 DNS 切回 DHCP 自动获取
  netfix panic -y                 # 一键切回纯净国内直连
  netfix panic --bounce-wifi -y   # 逃生并重启 Wi-Fi 网卡
  netfix rollback --list          # 查看历史快照
  netfix rollback                 # 回滚到最近一次快照
`)
}

func isColorEnabled(noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "以 JSON 格式输出诊断报告")
	verbose := fs.Bool("verbose", false, "显示更详细的域名探测说明")
	noColor := fs.Bool("no-color", false, "禁用彩色输出")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report := checker.Run(ctx)
	if *jsonOut {
		printJSON(report)
		return
	}

	r := ui.Renderer{
		Out:     os.Stdout,
		Color:   isColorEnabled(*noColor),
		Verbose: *verbose,
	}
	r.RenderReport(report)
}

func runFix(args []string) {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "仅预览将要执行的修复动作，不修改系统")
	yes := fs.Bool("yes", false, "跳过确认直接执行")
	fs.BoolVar(yes, "y", false, "跳过确认直接执行")
	dnsPolicy := fs.String("dns", "clean", "DNS 修复策略: clean (223.5.5.5,119.29.29.29) | dhcp | keep")
	bounceWiFi := fs.Bool("bounce-wifi", false, "附加重启 Wi-Fi 网卡")
	jsonOut := fs.Bool("json", false, "以 JSON 格式输出结果")
	noColor := fs.Bool("no-color", false, "禁用彩色输出")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	r := ui.Renderer{Out: os.Stdout, Color: isColorEnabled(*noColor)}

	report := checker.Run(ctx)
	opts := fixer.Options{
		DryRun:     *dryRun,
		DNSPolicy:  *dnsPolicy,
		BounceWiFi: *bounceWiFi,
	}
	plan := fixer.BuildPlan(report, opts)

	if len(plan) == 0 {
		if *jsonOut {
			printJSON(map[string]any{"message": "无需修复", "report": report})
		} else {
			r.RenderReport(report)
			fmt.Println("当前未检测到需要自动修复的系统配置问题。如需强制刷新缓存请运行 `netfix flush`。")
		}
		return
	}

	if !*jsonOut {
		r.RenderReport(report)
		if !*dryRun {
			r.RenderPlan(plan)
		}
	}

	if !*dryRun && !*yes && !*jsonOut {
		if !confirm("确认执行以上修复步骤？(系统会先自动保存快照以便回滚) [y/N]: ") {
			fmt.Println("已取消修复。")
			return
		}
	}

	res := fixer.ExecutePlan(ctx, report.Connectivity.ActiveService, report.Connectivity.DefaultInterface, plan, "auto-fix", opts)
	if *jsonOut {
		printJSON(res)
		return
	}
	r.RenderFixResult(res)
	if !*dryRun && res.Success {
		fmt.Println("修复完成！建议运行 `netfix check` 复测网络状态。")
	}
}

func runPanic(args []string) {
	fs := flag.NewFlagSet("panic", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "仅预览逃生动作，不修改系统")
	yes := fs.Bool("yes", false, "跳过确认直接执行")
	fs.BoolVar(yes, "y", false, "跳过确认直接执行")
	dnsPolicy := fs.String("dns", "dhcp", "逃生 DNS 策略: dhcp | clean")
	bounceWiFi := fs.Bool("bounce-wifi", false, "同时重启 Wi-Fi 网卡")
	stopProxy := fs.Bool("stop-proxy", true, "同时退出 v2rayN 并关闭 TUN 网卡")
	jsonOut := fs.Bool("json", false, "以 JSON 格式输出结果")
	noColor := fs.Bool("no-color", false, "禁用彩色输出")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	iface, _, _ := platform.GetDefaultRoute(ctx)
	services, _ := platform.ListNetworkServices(ctx)
	service := platform.ResolveActiveService(services, iface)

	opts := fixer.Options{
		DryRun:     *dryRun,
		DNSPolicy:  *dnsPolicy,
		BounceWiFi: *bounceWiFi,
		StopProxy:  *stopProxy,
	}

	if !*dryRun && !*yes && !*jsonOut {
		prompt := fmt.Sprintf("即将对 %q 执行纯净直连逃生（关闭所有系统代理 + 恢复 %s DNS + 刷新缓存），确认继续？[y/N]: ", service, *dnsPolicy)
		if !confirm(prompt) {
			fmt.Println("已取消。")
			return
		}
	}

	res := fixer.Panic(ctx, service, iface, opts)
	if *jsonOut {
		printJSON(res)
		return
	}
	r := ui.Renderer{Out: os.Stdout, Color: isColorEnabled(*noColor)}
	r.RenderFixResult(res)
	if !*dryRun && res.Success {
		fmt.Println("已切换至纯净直连模式！可随时运行 `netfix rollback` 恢复原设置。")
	}
}

func runRollback(args []string) {
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	list := fs.Bool("list", false, "列出所有已保存的历史快照")
	id := fs.String("id", "latest", "指定要恢复的快照 ID (默认 latest)")
	dryRun := fs.Bool("dry-run", false, "仅预览恢复内容，不修改系统")
	jsonOut := fs.Bool("json", false, "以 JSON 格式输出")
	noColor := fs.Bool("no-color", false, "禁用彩色输出")
	_ = fs.Parse(args)

	if *list {
		snaps, err := fixer.ListSnapshots("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取快照失败: %v\n", err)
			os.Exit(1)
		}
		if *jsonOut {
			printJSON(snaps)
			return
		}
		if len(snaps) == 0 {
			fmt.Println("暂无历史快照。")
			return
		}
		fmt.Println("历史网络快照 (按时间倒序):")
		for _, s := range snaps {
			dns := "DHCP"
			if !s.IsDHCPDNS && len(s.DNSServers) > 0 {
				dns = strings.Join(s.DNSServers, ",")
			}
			proxy := "关"
			if s.SystemProxy.AnyEnabled() {
				sc, h, p := s.SystemProxy.PrimaryEndpoint()
				proxy = fmt.Sprintf("%s://%s:%d", sc, h, p)
			}
			fmt.Printf("  %s  [%s] 服务=%s  DNS=%s  代理=%s\n", s.ID, s.Reason, s.ServiceName, dns, proxy)
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	snap, res, err := fixer.Rollback(ctx, "", *id, *dryRun)
	if err != nil {
		fmt.Fprintf(os.Stderr, "回滚失败: %v\n", err)
		os.Exit(1)
	}
	if *jsonOut {
		printJSON(map[string]any{"snapshot": snap, "result": res})
		return
	}
	r := ui.Renderer{Out: os.Stdout, Color: isColorEnabled(*noColor)}
	fmt.Printf("正在从快照 %s (%s) 恢复 %s 设置...\n\n", snap.ID, snap.Reason, snap.ServiceName)
	r.RenderFixResult(res)
}

func runFlush(args []string) {
	fs := flag.NewFlagSet("flush", flag.ExitOnError)
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := platform.FlushDNSCache(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "刷新 DNS 缓存失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("✓ 已刷新 %s DNS 缓存。\n", platform.OSName())
}

func confirm(prompt string) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}
