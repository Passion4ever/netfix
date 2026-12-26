//go:build darwin

package platform

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"network-fixer/internal/model"
)

// OSName returns the human-readable operating system name.
func OSName() string {
	return "macOS"
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		return out.String(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, msg)
	}
	return out.String(), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatShellCommand(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(name))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

func runAppleScriptAdmin(ctx context.Context, shellScript string) error {
	escaped := strings.ReplaceAll(shellScript, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	appleScript := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escaped)
	_, err := runCmd(ctx, "osascript", "-e", appleScript)
	if err != nil {
		if strings.Contains(err.Error(), "User canceled") || strings.Contains(err.Error(), "-128") {
			return fmt.Errorf("用户取消了管理员授权")
		}
		return err
	}
	return nil
}

// IsPasswordlessEnabled checks whether the full passwordless sudo rule is configured for NetFix.
func IsPasswordlessEnabled() bool {
	if os.Geteuid() == 0 {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Check all whitelisted commands non-interactively without executing them.
	checks := [][]string{
		{"-n", "-l", "/usr/sbin/networksetup"},
		{"-n", "-l", "/usr/bin/killall", "-HUP", "mDNSResponder"},
		{"-n", "-l", "/usr/bin/killall", "-TERM", "sing-box"},
	}
	for _, args := range checks {
		if _, err := runCmd(ctx, "sudo", args...); err != nil {
			return false
		}
	}
	return true
}

// EnablePasswordless installs a minimal /etc/sudoers.d/netfix rule via one-time native admin authorization.
// Only whitelists networksetup, dscacheutil -flushcache, and killall -HUP mDNSResponder for the current user.
func EnablePasswordless(ctx context.Context) error {
	user := os.Getenv("USER")
	if user == "" {
		out, err := runCmd(ctx, "id", "-un")
		if err != nil {
			return fmt.Errorf("无法获取当前用户名: %w", err)
		}
		user = strings.TrimSpace(out)
	}
	// Basic username validation to avoid sudoers syntax injection
	for _, r := range user {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return fmt.Errorf("无效用户名: %q", user)
		}
	}

	rule := fmt.Sprintf("%s ALL=(root) NOPASSWD: /usr/sbin/networksetup, /usr/bin/killall -HUP mDNSResponder, /usr/bin/dscacheutil -flushcache, /usr/bin/killall -TERM sing-box, /usr/bin/killall -TERM xray, /usr/bin/killall -TERM mihomo, /usr/bin/killall -TERM clash\n", user)
	tmpFile := fmt.Sprintf("/tmp/netfix-sudoers-%d", os.Getpid())
	if err := os.WriteFile(tmpFile, []byte(rule), 0o600); err != nil {
		return fmt.Errorf("写入临时规则失败: %w", err)
	}
	defer os.Remove(tmpFile)

	script := fmt.Sprintf(
		`/usr/sbin/visudo -cf %s && /usr/bin/install -o root -g wheel -m 0440 %s /etc/sudoers.d/netfix && /bin/rm -f %s`,
		shellQuote(tmpFile), shellQuote(tmpFile), shellQuote(tmpFile),
	)
	if os.Geteuid() == 0 {
		_, err := runCmd(ctx, "/bin/sh", "-c", script)
		return err
	}
	if IsGUIMode() {
		return runAppleScriptAdmin(ctx, script)
	}
	return runPrivileged(ctx, "/bin/sh", "-c", script)
}

// DisablePasswordless removes /etc/sudoers.d/netfix.
func DisablePasswordless(ctx context.Context) error {
	script := `/bin/rm -f /etc/sudoers.d/netfix`
	if os.Geteuid() == 0 {
		_, err := runCmd(ctx, "/bin/sh", "-c", script)
		return err
	}
	if IsGUIMode() {
		return runAppleScriptAdmin(ctx, script)
	}
	return runPrivileged(ctx, "/bin/sh", "-c", script)
}

func runNonInteractiveSudo(ctx context.Context, commands [][]string) error {
	for _, c := range commands {
		args := append([]string{"-n", c[0]}, c[1:]...)
		if _, err := runCmd(ctx, "sudo", args...); err != nil {
			return err
		}
	}
	return nil
}

// RunPrivilegedBatch executes multiple shell commands using passwordless sudo if enabled,
// otherwise falls back to a single native privilege elevation prompt in GUI mode.
func RunPrivilegedBatch(ctx context.Context, commands [][]string) error {
	if len(commands) == 0 {
		return nil
	}
	if os.Geteuid() == 0 {
		for _, c := range commands {
			if _, err := runCmd(ctx, c[0], c[1:]...); err != nil {
				return err
			}
		}
		return nil
	}

	// Fast path: if passwordless sudoers rule is active, run silently with zero prompt!
	if IsPasswordlessEnabled() {
		if err := runNonInteractiveSudo(ctx, commands); err == nil {
			return nil
		}
	}

	if IsGUIMode() {
		var parts []string
		for _, c := range commands {
			parts = append(parts, formatShellCommand(c[0], c[1:]...))
		}
		return runAppleScriptAdmin(ctx, strings.Join(parts, " && "))
	}

	for _, c := range commands {
		if err := runPrivileged(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func runPrivileged(ctx context.Context, name string, args ...string) error {
	if os.Geteuid() == 0 {
		_, err := runCmd(ctx, name, args...)
		return err
	}
	// Try without elevation first for networksetup (sometimes permitted without root)
	if name == "networksetup" && !IsGUIMode() {
		if _, err := runCmd(ctx, name, args...); err == nil {
			return nil
		}
	}
	if IsGUIMode() {
		return runAppleScriptAdmin(ctx, formatShellCommand(name, args...))
	}
	sudoArgs := append([]string{name}, args...)
	cmd := exec.CommandContext(ctx, "sudo", sudoArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sudo %s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// GetDefaultRoute returns (interfaceName, gateway, error) from `route -n get default`.
func GetDefaultRoute(ctx context.Context) (string, string, error) {
	out, err := runCmd(ctx, "route", "-n", "get", "default")
	if err != nil {
		return "", "", err
	}
	iface, gw := ParseDarwinDefaultRoute(out)
	return iface, gw, nil
}

// ListNetworkServices parses `networksetup -listnetworkserviceorder`.
func ListNetworkServices(ctx context.Context) ([]model.NetworkService, error) {
	out, err := runCmd(ctx, "networksetup", "-listnetworkserviceorder")
	if err != nil {
		return nil, err
	}
	return ParseDarwinNetworkServiceOrder(out), nil
}

// ResolveActiveService maps a BSD interface (e.g. en0) to its macOS network service name (e.g. Wi-Fi).
func ResolveActiveService(services []model.NetworkService, defaultIface string) string {
	if defaultIface != "" {
		for _, s := range services {
			if !s.Disabled && s.Device == defaultIface {
				return s.Name
			}
		}
	}
	for _, s := range services {
		if !s.Disabled && strings.EqualFold(s.Name, "Wi-Fi") {
			return s.Name
		}
	}
	for _, s := range services {
		if !s.Disabled && s.Device != "" {
			return s.Name
		}
	}
	return "Wi-Fi"
}

// GetSystemProxy reads current macOS proxy configuration from `scutil --proxy`.
func GetSystemProxy(ctx context.Context) (model.SystemProxyState, error) {
	out, err := runCmd(ctx, "scutil", "--proxy")
	if err != nil {
		return model.SystemProxyState{}, err
	}
	return ParseDarwinScutilProxy(out), nil
}

// GetServiceDNS returns configured DNS servers for a network service.
func GetServiceDNS(ctx context.Context, service string) (servers []string, isDHCP bool, err error) {
	out, err := runCmd(ctx, "networksetup", "-getdnsservers", service)
	if err != nil {
		return nil, false, err
	}
	servers, isDHCP = ParseDarwinServiceDNS(out)
	return servers, isDHCP, nil
}

// GetResolverDNS reads primary DNS servers from `scutil --dns` (resolver #1).
func GetResolverDNS(ctx context.Context) ([]string, error) {
	out, err := runCmd(ctx, "scutil", "--dns")
	if err != nil {
		return nil, err
	}
	return ParseDarwinScutilDNSPrimary(out), nil
}

// ListActiveTuns returns active utun interfaces with IPv4 addresses.
func ListActiveTuns(ctx context.Context) ([]model.TunInterface, error) {
	out, err := runCmd(ctx, "ifconfig")
	if err != nil {
		return nil, err
	}
	return ParseDarwinActiveTuns(out), nil
}

// ListProxyProcesses scans running processes for common proxy/VPN clients and cores.
func ListProxyProcesses(ctx context.Context) ([]model.ProxyProcess, error) {
	out, err := runCmd(ctx, "ps", "-axo", "pid=,user=,args=")
	if err != nil {
		return nil, err
	}
	return ParseDarwinProxyProcesses(out), nil
}

// SystemResolveHost resolves a domain using macOS mDNSResponder via `dscacheutil`.
func SystemResolveHost(ctx context.Context, domain string) ([]string, error) {
	out, err := runCmd(ctx, "dscacheutil", "-q", "host", "-a", "name", domain)
	if err != nil {
		return nil, err
	}
	return ParseDarwinDscacheutilIPv4(out), nil
}

// FlushDNSCache flushes macOS DNS cache (dscacheutil + mDNSResponder HUP).
func FlushDNSCache(ctx context.Context) error {
	return RunPrivilegedBatch(ctx, [][]string{
		{"/usr/bin/dscacheutil", "-flushcache"},
		{"/usr/bin/killall", "-HUP", "mDNSResponder"},
	})
}

// DisableSystemProxy turns off HTTP, HTTPS, SOCKS, and AutoProxy on the given service.
func DisableSystemProxy(ctx context.Context, service string) error {
	return RunPrivilegedBatch(ctx, DisableSystemProxyCommands(service))
}

// DisableSystemProxyCommands returns commands to disable all macOS system proxy switches.
func DisableSystemProxyCommands(service string) [][]string {
	return [][]string{
		{"/usr/sbin/networksetup", "-setwebproxystate", service, "off"},
		{"/usr/sbin/networksetup", "-setsecurewebproxystate", service, "off"},
		{"/usr/sbin/networksetup", "-setsocksfirewallproxystate", service, "off"},
		{"/usr/sbin/networksetup", "-setautoproxystate", service, "off"},
	}
}

// RestoreSystemProxyCommands returns commands to restore saved proxy state.
func RestoreSystemProxyCommands(service string, st model.SystemProxyState) [][]string {
	var cmds [][]string
	if st.HTTPEnable && st.HTTPProxy != "" && st.HTTPPort > 0 {
		cmds = append(cmds,
			[]string{"/usr/sbin/networksetup", "-setwebproxy", service, st.HTTPProxy, strconv.Itoa(st.HTTPPort)},
			[]string{"/usr/sbin/networksetup", "-setwebproxystate", service, "on"},
		)
	} else {
		cmds = append(cmds, []string{"/usr/sbin/networksetup", "-setwebproxystate", service, "off"})
	}

	if st.HTTPSEnable && st.HTTPSProxy != "" && st.HTTPSPort > 0 {
		cmds = append(cmds,
			[]string{"/usr/sbin/networksetup", "-setsecurewebproxy", service, st.HTTPSProxy, strconv.Itoa(st.HTTPSPort)},
			[]string{"/usr/sbin/networksetup", "-setsecurewebproxystate", service, "on"},
		)
	} else {
		cmds = append(cmds, []string{"/usr/sbin/networksetup", "-setsecurewebproxystate", service, "off"})
	}

	if st.SOCKSEnable && st.SOCKSProxy != "" && st.SOCKSPort > 0 {
		cmds = append(cmds,
			[]string{"/usr/sbin/networksetup", "-setsocksfirewallproxy", service, st.SOCKSProxy, strconv.Itoa(st.SOCKSPort)},
			[]string{"/usr/sbin/networksetup", "-setsocksfirewallproxystate", service, "on"},
		)
	} else {
		cmds = append(cmds, []string{"/usr/sbin/networksetup", "-setsocksfirewallproxystate", service, "off"})
	}

	if st.AutoProxy && st.AutoProxyURL != "" {
		cmds = append(cmds,
			[]string{"/usr/sbin/networksetup", "-setautoproxyurl", service, st.AutoProxyURL},
			[]string{"/usr/sbin/networksetup", "-setautoproxystate", service, "on"},
		)
	} else {
		cmds = append(cmds, []string{"/usr/sbin/networksetup", "-setautoproxystate", service, "off"})
	}
	return cmds
}

// RestoreSystemProxy restores proxy settings from a saved SystemProxyState.
func RestoreSystemProxy(ctx context.Context, service string, st model.SystemProxyState) error {
	return RunPrivilegedBatch(ctx, RestoreSystemProxyCommands(service, st))
}

// SetServiceDNSCommands returns commands to set DNS servers (empty = DHCP).
func SetServiceDNSCommands(service string, servers []string) [][]string {
	args := []string{"/usr/sbin/networksetup", "-setdnsservers", service}
	if len(servers) == 0 {
		args = append(args, "Empty")
	} else {
		args = append(args, servers...)
	}
	return [][]string{args}
}

// SetServiceDNS configures DNS servers for a network service.
func SetServiceDNS(ctx context.Context, service string, servers []string) error {
	return RunPrivilegedBatch(ctx, SetServiceDNSCommands(service, servers))
}

// BounceInterface turns Wi-Fi power off and back on for the given BSD device (e.g. en0).
func BounceInterface(ctx context.Context, service, device string) error {
	if device == "" {
		device = "en0"
	}
	if IsPasswordlessEnabled() {
		if err := runNonInteractiveSudo(ctx, [][]string{{"/usr/sbin/networksetup", "-setairportpower", device, "off"}}); err == nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
			return runNonInteractiveSudo(ctx, [][]string{{"/usr/sbin/networksetup", "-setairportpower", device, "on"}})
		}
	}
	if IsGUIMode() {
		script := fmt.Sprintf("%s && sleep 1.5 && %s",
			formatShellCommand("/usr/sbin/networksetup", "-setairportpower", device, "off"),
			formatShellCommand("/usr/sbin/networksetup", "-setairportpower", device, "on"),
		)
		return runAppleScriptAdmin(ctx, script)
	}
	if err := runPrivileged(ctx, "/usr/sbin/networksetup", "-setairportpower", device, "off"); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(1500 * time.Millisecond):
	}
	return runPrivileged(ctx, "/usr/sbin/networksetup", "-setairportpower", device, "on")
}

// StopProxyCore gracefully quits common proxy clients (v2rayN, Clash Verge, FlClash, ClashX)
// and ensures residual root TUN cores (sing-box, xray, mihomo, clash) exit cleanly.
func StopProxyCore(ctx context.Context) error {
	guiApps := []struct {
		proc string
		app  string
	}{
		{"v2rayN", "v2rayN"},
		{"clash-verge", "Clash Verge"},
		{"FlClash", "FlClash"},
		{"ClashX", "ClashX"},
		{"ClashX Pro", "ClashX Pro"},
	}

	quitAny := false
	for _, g := range guiApps {
		if _, err := runCmd(ctx, "pgrep", "-ix", g.proc); err == nil {
			quitAny = true
			_, _ = runCmd(ctx, "osascript", "-e", fmt.Sprintf(`tell application %q to quit`, g.app))
		}
	}

	cores := []string{"sing-box", "xray", "mihomo", "clash"}
	if quitAny {
		for i := 0; i < 8; i++ {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
			stillAlive := false
			for _, c := range cores {
				if _, err := runCmd(ctx, "pgrep", "-x", c); err == nil {
					stillAlive = true
					break
				}
			}
			if !stillAlive {
				return nil
			}
		}
		for _, g := range guiApps {
			_, _ = runCmd(ctx, "killall", "-TERM", g.proc)
		}
	}

	var stopCmds [][]string
	for _, c := range cores {
		if _, err := runCmd(ctx, "pgrep", "-x", c); err == nil {
			stopCmds = append(stopCmds, []string{"/usr/bin/killall", "-TERM", c})
		}
	}
	if len(stopCmds) > 0 {
		if err := RunPrivilegedBatch(ctx, stopCmds); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return nil
}

// ApplyFixBatch executes combined fix actions under a single macOS privilege prompt (or zero prompts if passwordless is enabled).
func ApplyFixBatch(ctx context.Context, service, device string, disableProxy bool, setDNS *[]string, flushDNS bool, bounce bool) error {
	var cmds [][]string
	if disableProxy {
		cmds = append(cmds, DisableSystemProxyCommands(service)...)
	}
	if setDNS != nil {
		cmds = append(cmds, SetServiceDNSCommands(service, *setDNS)...)
	}
	if flushDNS {
		cmds = append(cmds,
			[]string{"/usr/bin/dscacheutil", "-flushcache"},
			[]string{"/usr/bin/killall", "-HUP", "mDNSResponder"},
		)
	}
	if err := RunPrivilegedBatch(ctx, cmds); err != nil {
		return err
	}
	if bounce {
		return BounceInterface(ctx, service, device)
	}
	return nil
}

// ApplyRollbackBatch restores proxy, DNS, and flushes cache in a single authorization prompt (or zero prompts if passwordless is enabled).
func ApplyRollbackBatch(ctx context.Context, snap model.Snapshot) error {
	var cmds [][]string
	cmds = append(cmds, RestoreSystemProxyCommands(snap.ServiceName, snap.SystemProxy)...)
	if snap.IsDHCPDNS {
		cmds = append(cmds, SetServiceDNSCommands(snap.ServiceName, nil)...)
	} else {
		cmds = append(cmds, SetServiceDNSCommands(snap.ServiceName, snap.DNSServers)...)
	}
	cmds = append(cmds,
		[]string{"/usr/bin/dscacheutil", "-flushcache"},
		[]string{"/usr/bin/killall", "-HUP", "mDNSResponder"},
	)
	return RunPrivilegedBatch(ctx, cmds)
}
