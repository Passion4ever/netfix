package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"network-fixer/internal/checker"
	"network-fixer/internal/fixer"
	"network-fixer/internal/model"
	"network-fixer/internal/platform"
)

// Overridden at build time via -ldflags "-X main.appVersion=... -X main.githubRepo=owner/repo"
var (
	appVersion = "1.0.3"
	githubRepo = "Passion4ever/netfix"
)

// AppInfo holds static environment metadata for the GUI.
type AppInfo struct {
	Version              string `json:"version"`
	OS                   string `json:"os"`
	SnapshotDir          string `json:"snapshot_dir"`
	Passwordless         bool   `json:"passwordless"`
	SupportsPasswordless bool   `json:"supports_passwordless"`
}

// ActionResponse returns both the fix execution result and a freshly re-checked report.
type ActionResponse struct {
	Success   bool            `json:"success"`
	Message   string          `json:"message"`
	Error     string          `json:"error,omitempty"`
	FixResult model.FixResult `json:"fix_result"`
	Report    model.Report    `json:"report"`
}

// App is bound to the Wails frontend.
type App struct {
	ctx                          context.Context
	pauseWatcher                 atomic.Bool
	restoreCleanDNSOnProxyResume atomic.Bool
	updating                     atomic.Bool
	activeService                atomic.Value
	mu                           sync.Mutex
	lastReport                   *model.Report
	lastUpdate                   *UpdateInfo
}

// NewApp creates a new App instance.
func NewApp() *App {
	return &App{}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	platform.SetGUIMode(true)
	go cleanupOldUpdateArtifacts()
	go a.watchNetworkChanges(ctx)
}

// watchNetworkChanges polls local-only OS state every 2s (zero external network traffic, <5ms)
// so toggling v2rayN proxy/TUN or changing DNS automatically refreshes the NetFix UI.
func (a *App) watchNetworkChanges(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	lastSig := a.localStateSignature(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if a.pauseWatcher.Load() {
				continue
			}
			sig := a.localStateSignature(ctx)
			if sig != "" && lastSig != "" && sig != lastSig {
				lastSig = sig
				// Brief settle delay so macOS network config & proxy core finish transitioning before full check runs
				select {
				case <-ctx.Done():
					return
				case <-time.After(1000 * time.Millisecond):
				}
				if a.pauseWatcher.Load() {
					continue
				}
				// Auto-close the loop: if user previously used "恢复直连" (which switched DNS to DHCP for portal compatibility)
				// and has now turned proxy/TUN back on, silently restore clean public DNS + flush cache when passwordless is enabled.
				if a.restoreCleanDNSOnProxyResume.Load() && a.isProxyNowActive(ctx) && platform.IsPasswordlessEnabled() {
					svc, _ := a.activeService.Load().(string)
					if svc == "" {
						iface, _, _ := platform.GetDefaultRoute(ctx)
						services, _ := platform.ListNetworkServices(ctx)
						svc = platform.ResolveActiveService(services, iface)
					}
					cleanDNS := append([]string{}, fixer.CleanChinaDNSServers...)
					a.pauseWatcher.Store(true)
					err := platform.ApplyFixBatch(ctx, svc, "", false, &cleanDNS, true, false)
					a.pauseWatcher.Store(false)
					if err == nil {
						a.restoreCleanDNSOnProxyResume.Store(false)
						lastSig = a.localStateSignature(ctx)
						select {
						case <-ctx.Done():
							return
						case <-time.After(400 * time.Millisecond):
						}
					}
				}
				if !a.pauseWatcher.Load() {
					runtime.EventsEmit(ctx, "network:changed", sig)
				}
			} else if sig != "" {
				lastSig = sig
			}
		}
	}
}

func (a *App) localStateSignature(ctx context.Context) string {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	st, err := platform.GetSystemProxy(cctx)
	if err != nil {
		return ""
	}
	portAlive := false
	_, host, port := st.PrimaryEndpoint()
	if host != "" && port > 0 {
		d := net.Dialer{Timeout: 200 * time.Millisecond}
		if conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port))); err == nil {
			portAlive = true
			_ = conn.Close()
		}
	}

	tuns, _ := platform.ListActiveTuns(cctx)
	var tunNames []string
	for _, t := range tuns {
		tunNames = append(tunNames, t.Name+":"+t.IPv4)
	}

	svc, _ := a.activeService.Load().(string)
	var dnsPart string
	if svc != "" {
		servers, isDHCP, _ := platform.GetServiceDNS(cctx, svc)
		if isDHCP {
			dnsPart = "dhcp"
		} else {
			dnsPart = strings.Join(servers, ",")
		}
	}

	return fmt.Sprintf("proxy=%v:%s:%d:alive=%v|tun=%s|dns=%s",
		st.AnyEnabled(), host, port, portAlive, strings.Join(tunNames, ","), dnsPart)
}

func (a *App) isProxyNowActive(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	if tuns, err := platform.ListActiveTuns(cctx); err == nil {
		for _, t := range tuns {
			if strings.HasPrefix(t.IPv4, "172.18.") || strings.HasPrefix(t.IPv4, "172.19.") || strings.HasPrefix(t.IPv4, "198.18.") || t.MTU >= 9000 {
				return true
			}
		}
	}
	if st, err := platform.GetSystemProxy(cctx); err == nil && st.AnyEnabled() {
		_, host, port := st.PrimaryEndpoint()
		if host != "" && port > 0 {
			d := net.Dialer{Timeout: 250 * time.Millisecond}
			if conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port))); err == nil {
				_ = conn.Close()
				return true
			}
		}
	}
	return false
}

// GetAppInfo returns version, OS, and passwordless auth status.
func (a *App) GetAppInfo() AppInfo {
	dir, _ := fixer.DefaultSnapshotDir()
	osName := platform.OSName()
	return AppInfo{
		Version:              appVersion,
		OS:                   osName,
		SnapshotDir:          dir,
		Passwordless:         platform.IsPasswordlessEnabled(),
		SupportsPasswordless: osName == "macOS",
	}
}

// EnablePasswordless prompts once for OS admin privileges to install minimal sudoers rules.
func (a *App) EnablePasswordless() ActionResponse {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := platform.EnablePasswordless(ctx); err != nil {
		return ActionResponse{
			Success: false,
			Message: "开启免密授权失败。",
			Error:   err.Error(),
		}
	}
	return ActionResponse{
		Success: true,
		Message: "已开启免密授权！之后刷 DNS、一键修复和恢复直连都不再需要输入密码。",
	}
}

// DisablePasswordless removes the passwordless sudoers rule.
func (a *App) DisablePasswordless() ActionResponse {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := platform.DisablePasswordless(ctx); err != nil {
		return ActionResponse{
			Success: false,
			Message: "关闭免密授权失败。",
			Error:   err.Error(),
		}
	}
	return ActionResponse{
		Success: true,
		Message: "已关闭免密授权，恢复为每次操作弹出系统授权。",
	}
}

// RunCheck always runs a fresh layered network diagnostic.
func (a *App) RunCheck() model.Report {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rep := checker.Run(ctx)
	if rep.Connectivity.ActiveService != "" {
		a.activeService.Store(rep.Connectivity.ActiveService)
	}
	a.mu.Lock()
	copyRep := rep
	a.lastReport = &copyRep
	a.mu.Unlock()
	return rep
}

// PreviewFix computes the ordered fix steps instantly from the latest shown report
// so clicking "一键修复" opens the confirmation dialog with zero lag.
func (a *App) PreviewFix(dnsPolicy string, bounceWiFi bool) []fixer.PlannedStep {
	a.mu.Lock()
	var rep model.Report
	hasLast := a.lastReport != nil
	if hasLast {
		rep = *a.lastReport
	}
	a.mu.Unlock()

	if !hasLast {
		rep = a.RunCheck()
	}
	return fixer.BuildPlan(rep, fixer.Options{
		DryRun:     true,
		DNSPolicy:  dnsPolicy,
		BounceWiFi: bounceWiFi,
	})
}

// ApplyFix re-checks live state, applies fixes (capturing a snapshot first), and re-checks the network.
func (a *App) ApplyFix(dnsPolicy string, bounceWiFi bool) ActionResponse {
	a.pauseWatcher.Store(true)
	defer a.pauseWatcher.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// Always run a fresh check right before modifying system settings so we never act on stale zombie-proxy state.
	rep := a.RunCheck()
	opts := fixer.Options{
		DryRun:     false,
		DNSPolicy:  dnsPolicy,
		BounceWiFi: bounceWiFi,
	}
	plan := fixer.BuildPlan(rep, opts)
	if len(plan) == 0 {
		return ActionResponse{
			Success: true,
			Message: "实时复检显示当前配置已恢复正常，无需修改。",
			Report:  rep,
		}
	}

	res := fixer.ExecutePlan(ctx, rep.Connectivity.ActiveService, rep.Connectivity.DefaultInterface, plan, "gui-auto-fix", opts)
	time.Sleep(500 * time.Millisecond)
	fresh := a.RunCheck()

	if !res.Success {
		return ActionResponse{
			Success:   false,
			Message:   "部分修复步骤未完成，请查看详情。",
			Error:     firstStepError(res),
			FixResult: res,
			Report:    fresh,
		}
	}
	msg := "修复完成并已重新体检！"
	if res.SnapshotID != "" {
		msg = fmt.Sprintf("修复完成（已保存快照 %s），并已完成复测。", res.SnapshotID)
	}
	return ActionResponse{
		Success:   true,
		Message:   msg,
		FixResult: res,
		Report:    fresh,
	}
}

// RunPanic executes emergency direct-internet recovery (optionally stopping v2rayN/TUN + disable system proxy + reset DNS + flush cache).
func (a *App) RunPanic(dnsPolicy string, bounceWiFi bool, stopProxy bool) ActionResponse {
	a.pauseWatcher.Store(true)
	defer a.pauseWatcher.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	iface, _, _ := platform.GetDefaultRoute(ctx)
	services, _ := platform.ListNetworkServices(ctx)
	service := platform.ResolveActiveService(services, iface)

	opts := fixer.Options{
		DryRun:     false,
		DNSPolicy:  dnsPolicy,
		BounceWiFi: bounceWiFi,
		StopProxy:  stopProxy,
	}
	res := fixer.Panic(ctx, service, iface, opts)
	if res.Success && strings.EqualFold(dnsPolicy, "dhcp") {
		a.restoreCleanDNSOnProxyResume.Store(true)
	}
	time.Sleep(500 * time.Millisecond)
	fresh := a.RunCheck()

	if !res.Success {
		return ActionResponse{
			Success:   false,
			Message:   "恢复直连未能完全执行。",
			Error:     firstStepError(res),
			FixResult: res,
			Report:    fresh,
		}
	}
	return ActionResponse{
		Success:   true,
		Message:   fmt.Sprintf("已恢复直连（快照 %s 已保存），随时可回滚。", res.SnapshotID),
		FixResult: res,
		Report:    fresh,
	}
}

// FlushDNSCache flushes the OS DNS cache and re-checks the network.
func (a *App) FlushDNSCache() ActionResponse {
	a.pauseWatcher.Store(true)
	defer a.pauseWatcher.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	err := platform.FlushDNSCache(ctx)
	time.Sleep(350 * time.Millisecond)
	fresh := a.RunCheck()
	if err != nil {
		return ActionResponse{
			Success: false,
			Message: "刷新 DNS 缓存失败。",
			Error:   err.Error(),
			Report:  fresh,
		}
	}
	return ActionResponse{
		Success: true,
		Message: fmt.Sprintf("已刷新 %s 系统 DNS 缓存并完成复测。", platform.OSName()),
		Report:  fresh,
	}
}

// ListSnapshots returns all saved network snapshots, newest first.
func (a *App) ListSnapshots() ([]model.Snapshot, error) {
	snaps, err := fixer.ListSnapshots("")
	if err != nil {
		return nil, err
	}
	if snaps == nil {
		return []model.Snapshot{}, nil
	}
	return snaps, nil
}

// RollbackSnapshot restores network settings from the specified snapshot ID.
func (a *App) RollbackSnapshot(id string) ActionResponse {
	a.pauseWatcher.Store(true)
	defer a.pauseWatcher.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	snap, res, err := fixer.Rollback(ctx, "", id, false)
	time.Sleep(500 * time.Millisecond)
	fresh := a.RunCheck()
	if err != nil {
		return ActionResponse{
			Success: false,
			Message: "回滚快照失败。",
			Error:   err.Error(),
			Report:  fresh,
		}
	}
	if !res.Success {
		return ActionResponse{
			Success:   false,
			Message:   fmt.Sprintf("回滚快照 %s 时发生错误。", snap.ID),
			Error:     firstStepError(res),
			FixResult: res,
			Report:    fresh,
		}
	}
	return ActionResponse{
		Success:   true,
		Message:   fmt.Sprintf("已从快照 %s 恢复 %s 的代理与 DNS 配置。", snap.ID, snap.ServiceName),
		FixResult: res,
		Report:    fresh,
	}
}

func firstStepError(res model.FixResult) string {
	for _, s := range res.Steps {
		if s.Error != "" {
			return s.Error
		}
	}
	return ""
}
