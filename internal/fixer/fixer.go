package fixer

import (
	"context"
	"fmt"
	"strings"

	"network-fixer/internal/model"
	"network-fixer/internal/platform"
)

// CleanChinaDNSServers are reliable domestic public DNS servers that avoid plaintext UDP 53 GFW pollution.
var CleanChinaDNSServers = []string{"223.5.5.5", "119.29.29.29"}

// Options controls fix / panic behavior.
type Options struct {
	DryRun      bool
	DNSPolicy   string // "clean" (223.5.5.5, 119.29.29.29), "dhcp", "keep"
	BounceWiFi  bool
	StopProxy   bool
	SnapshotDir string
}

// PlannedStep represents a single proposed remediation step.
type PlannedStep struct {
	Action model.FixActionType
	Title  string
	Detail string
}

// BuildPlan generates a deduplicated, ordered remediation plan from a diagnostic Report.
func BuildPlan(report model.Report, opts Options) []PlannedStep {
	needed := make(map[model.FixActionType]bool)
	for _, f := range report.Findings {
		for _, act := range f.FixActions {
			needed[act] = true
		}
	}

	policy := strings.ToLower(strings.TrimSpace(opts.DNSPolicy))
	if policy == "" {
		policy = "clean"
	}

	var plan []PlannedStep
	service := report.Connectivity.ActiveService
	if service == "" {
		service = "Wi-Fi"
	}

	// Order matters: disable zombie proxy -> fix DNS -> flush DNS cache -> bounce Wi-Fi (last resort)
	if needed[model.ActionDisableSysProxy] {
		plan = append(plan, PlannedStep{
			Action: model.ActionDisableSysProxy,
			Title:  fmt.Sprintf("关闭 %s 上的僵尸系统代理", service),
			Detail: "关闭 HTTP / HTTPS / SOCKS / PAC 系统代理开关",
		})
	}

	if needed[model.ActionSetCleanDNS] || needed[model.ActionSetDHCPDNS] {
		switch policy {
		case "dhcp":
			plan = append(plan, PlannedStep{
				Action: model.ActionSetDHCPDNS,
				Title:  fmt.Sprintf("将 %s DNS 恢复为 DHCP 自动获取", service),
				Detail: "清除手动明文海外 DNS，交由路由器/DHCP 分配",
			})
		case "keep":
			// User explicitly asked not to modify DNS
		default:
			plan = append(plan, PlannedStep{
				Action: model.ActionSetCleanDNS,
				Title:  fmt.Sprintf("优化 %s DNS 为国内纯净 DNS", service),
				Detail: fmt.Sprintf("设置为 %s（避免明文 UDP 53 查 8.8.8.8 被污染，海外解析交由 v2rayN 处理）", strings.Join(CleanChinaDNSServers, ", ")),
			})
		}
	}

	if needed[model.ActionFlushDNSCache] || len(plan) > 0 {
		plan = append(plan, PlannedStep{
			Action: model.ActionFlushDNSCache,
			Title:  "刷新系统 DNS 缓存",
			Detail: "清理本地系统解析缓存与残留污染记录",
		})
	}

	if opts.BounceWiFi || needed[model.ActionBounceWiFi] {
		plan = append(plan, PlannedStep{
			Action: model.ActionBounceWiFi,
			Title:  "重启网络接口",
			Detail: fmt.Sprintf("断开并重新打开 %s 以重置底层网络状态", report.Connectivity.ActiveService),
		})
	}

	return plan
}

// ExecutePlan applies a PlannedStep list, capturing a snapshot first unless DryRun is true.
func ExecutePlan(ctx context.Context, service, device string, plan []PlannedStep, reason string, opts Options) model.FixResult {
	res := model.FixResult{
		DryRun:  opts.DryRun,
		Success: true,
	}
	if len(plan) == 0 {
		return res
	}

	if !opts.DryRun {
		snap, err := CaptureSnapshot(ctx, opts.SnapshotDir, service, reason)
		if err == nil {
			res.SnapshotID = snap.ID
		}
	}

	if opts.DryRun {
		for _, step := range plan {
			res.Steps = append(res.Steps, model.FixStepResult{
				Action: step.Action,
				Title:  step.Title,
				Detail: step.Detail,
				DryRun: true,
			})
		}
		return res
	}

	// In GUI mode, stop proxy core first (if requested), then combine privileged steps into a single elevation prompt.
	if platform.IsGUIMode() {
		var stopProxy, disableProxy, flushDNS, bounce bool
		var setDNS *[]string
		for _, step := range plan {
			switch step.Action {
			case model.ActionStopProxyCore:
				stopProxy = true
			case model.ActionDisableSysProxy:
				disableProxy = true
			case model.ActionSetCleanDNS:
				s := append([]string{}, CleanChinaDNSServers...)
				setDNS = &s
			case model.ActionSetDHCPDNS:
				s := []string{}
				setDNS = &s
			case model.ActionFlushDNSCache:
				flushDNS = true
			case model.ActionBounceWiFi:
				bounce = true
			}
		}
		var stopErr error
		if stopProxy {
			stopErr = platform.StopProxyCore(ctx)
		}
		batchErr := platform.ApplyFixBatch(ctx, service, device, disableProxy, setDNS, flushDNS, bounce)
		for _, step := range plan {
			sr := model.FixStepResult{
				Action: step.Action,
				Title:  step.Title,
				Detail: step.Detail,
			}
			err := batchErr
			if step.Action == model.ActionStopProxyCore {
				err = stopErr
			}
			if err != nil {
				sr.Error = err.Error()
				res.Success = false
			} else {
				sr.Applied = true
			}
			res.Steps = append(res.Steps, sr)
		}
		return res
	}

	for _, step := range plan {
		sr := model.FixStepResult{
			Action: step.Action,
			Title:  step.Title,
			Detail: step.Detail,
		}
		var err error
		switch step.Action {
		case model.ActionStopProxyCore:
			err = platform.StopProxyCore(ctx)
		case model.ActionDisableSysProxy:
			err = platform.DisableSystemProxy(ctx, service)
		case model.ActionSetCleanDNS:
			err = platform.SetServiceDNS(ctx, service, CleanChinaDNSServers)
		case model.ActionSetDHCPDNS:
			err = platform.SetServiceDNS(ctx, service, nil)
		case model.ActionFlushDNSCache:
			err = platform.FlushDNSCache(ctx)
		case model.ActionBounceWiFi:
			err = platform.BounceInterface(ctx, service, device)
		default:
			err = fmt.Errorf("未知修复动作: %s", step.Action)
		}

		if err != nil {
			sr.Error = err.Error()
			res.Success = false
		} else {
			sr.Applied = true
		}
		res.Steps = append(res.Steps, sr)
	}

	return res
}

// Panic runs emergency escape mode: restore clean direct internet access immediately.
func Panic(ctx context.Context, service, device string, opts Options) model.FixResult {
	if service == "" {
		service = "Wi-Fi"
	}
	policy := strings.ToLower(strings.TrimSpace(opts.DNSPolicy))
	if policy == "" {
		policy = "dhcp"
	}

	var plan []PlannedStep
	if opts.StopProxy {
		plan = append(plan, PlannedStep{
			Action: model.ActionStopProxyCore,
			Title:  "退出代理客户端并关闭 TUN",
			Detail: "优雅关闭 v2rayN 及其 sing-box / xray 虚拟网卡进程",
		})
	}
	plan = append(plan, PlannedStep{
		Action: model.ActionDisableSysProxy,
		Title:  fmt.Sprintf("关闭 %s 的所有系统代理", service),
		Detail: "解除 HTTP / HTTPS / SOCKS / AutoProxy 代理接管",
	})

	if policy == "clean" {
		plan = append(plan, PlannedStep{
			Action: model.ActionSetCleanDNS,
			Title:  fmt.Sprintf("将 %s DNS 设为国内纯净 DNS", service),
			Detail: strings.Join(CleanChinaDNSServers, ", "),
		})
	} else {
		plan = append(plan, PlannedStep{
			Action: model.ActionSetDHCPDNS,
			Title:  fmt.Sprintf("将 %s DNS 恢复为 DHCP 自动获取", service),
			Detail: "移除全部手动 DNS 配置",
		})
	}

	plan = append(plan, PlannedStep{
		Action: model.ActionFlushDNSCache,
		Title:  "刷新 macOS DNS 缓存",
		Detail: "清理残留 FakeIP 与污染记录",
	})

	if opts.BounceWiFi {
		plan = append(plan, PlannedStep{
			Action: model.ActionBounceWiFi,
			Title:  "重启 Wi-Fi 网卡",
			Detail: "断开并重连 Wi-Fi 以刷新路由与 DHCP",
		})
	}

	return ExecutePlan(ctx, service, device, plan, "panic-escape", opts)
}

// Rollback restores network configuration from a saved snapshot.
func Rollback(ctx context.Context, dir, snapshotID string, dryRun bool) (model.Snapshot, model.FixResult, error) {
	snap, err := LoadSnapshot(dir, snapshotID)
	if err != nil {
		return model.Snapshot{}, model.FixResult{}, err
	}

	res := model.FixResult{
		SnapshotID: snap.ID,
		DryRun:     dryRun,
		Success:    true,
	}

	dnsDesc := "DHCP 自动获取"
	if !snap.IsDHCPDNS && len(snap.DNSServers) > 0 {
		dnsDesc = strings.Join(snap.DNSServers, ", ")
	}
	proxyDesc := "全部关闭"
	if snap.SystemProxy.AnyEnabled() {
		s, h, p := snap.SystemProxy.PrimaryEndpoint()
		if h != "" && p > 0 {
			proxyDesc = fmt.Sprintf("恢复开启 (%s://%s:%d)", s, h, p)
		} else {
			proxyDesc = "恢复原代理状态"
		}
	}

	steps := []struct {
		action model.FixActionType
		title  string
		detail string
		fn     func() error
	}{
		{
			action: model.ActionDisableSysProxy,
			title:  fmt.Sprintf("恢复 %s 系统代理设置", snap.ServiceName),
			detail: proxyDesc,
			fn: func() error {
				return platform.RestoreSystemProxy(ctx, snap.ServiceName, snap.SystemProxy)
			},
		},
		{
			action: model.ActionSetCleanDNS,
			title:  fmt.Sprintf("恢复 %s DNS 设置", snap.ServiceName),
			detail: dnsDesc,
			fn: func() error {
				if snap.IsDHCPDNS {
					return platform.SetServiceDNS(ctx, snap.ServiceName, nil)
				}
				return platform.SetServiceDNS(ctx, snap.ServiceName, snap.DNSServers)
			},
		},
		{
			action: model.ActionFlushDNSCache,
			title:  "刷新系统 DNS 缓存",
			detail: "使恢复后的 DNS 配置立即生效",
			fn: func() error {
				return platform.FlushDNSCache(ctx)
			},
		},
	}

	if !dryRun && platform.IsGUIMode() {
		err := platform.ApplyRollbackBatch(ctx, snap)
		for _, st := range steps {
			sr := model.FixStepResult{
				Action: st.action,
				Title:  st.title,
				Detail: st.detail,
			}
			if err != nil {
				sr.Error = err.Error()
				res.Success = false
			} else {
				sr.Applied = true
			}
			res.Steps = append(res.Steps, sr)
		}
		return snap, res, nil
	}

	for _, st := range steps {
		sr := model.FixStepResult{
			Action: st.action,
			Title:  st.title,
			Detail: st.detail,
			DryRun: dryRun,
		}
		if !dryRun {
			if err := st.fn(); err != nil {
				sr.Error = err.Error()
				res.Success = false
			} else {
				sr.Applied = true
			}
		}
		res.Steps = append(res.Steps, sr)
	}

	return snap, res, nil
}
