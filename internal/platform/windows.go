//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"network-fixer/internal/model"
)

// OSName returns the human-readable operating system name.
func OSName() string {
	return "Windows"
}

// IsPasswordlessEnabled reports whether the current process already runs elevated (Windows).
func IsPasswordlessEnabled() bool {
	return false
}

// EnablePasswordless is reserved for future Windows elevated helper/task setup.
func EnablePasswordless(ctx context.Context) error {
	return fmt.Errorf("Windows 免密授权将在后续版本支持（目前清理代理和刷 DNS 缓存本身免 UAC）")
}

// DisablePasswordless is reserved for future Windows elevated helper/task cleanup.
func DisablePasswordless(ctx context.Context) error {
	return nil
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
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

func runPowerShell(ctx context.Context, script string) (string, error) {
	utf8Script := "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; " + script
	return runCmd(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", utf8Script)
}

func runElevatedPowerShell(ctx context.Context, script string) error {
	// Escape single quotes for PowerShell single-quoted string
	escaped := strings.ReplaceAll(script, "'", "''")
	wrapper := fmt.Sprintf(
		`$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-Command','%s'; exit $p.ExitCode`,
		escaped,
	)
	_, err := runPowerShell(ctx, wrapper)
	return err
}

// GetDefaultRoute returns (interfaceAlias, gateway, error) via PowerShell Get-NetRoute.
func GetDefaultRoute(ctx context.Context) (string, string, error) {
	script := `$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; if ($r) { [PSCustomObject]@{ Alias = $r.InterfaceAlias; Gateway = $r.NextHop } | ConvertTo-Json -Compress }`
	out, err := runPowerShell(ctx, script)
	if err != nil {
		return "", "", err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "", "", fmt.Errorf("未检测到默认路由")
	}
	var res struct {
		Alias   string `json:"Alias"`
		Gateway string `json:"Gateway"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return "", "", err
	}
	return res.Alias, res.Gateway, nil
}

// ListNetworkServices lists Windows network adapters via Get-NetAdapter.
func ListNetworkServices(ctx context.Context) ([]model.NetworkService, error) {
	script := `Get-NetAdapter | Select-Object Name, InterfaceDescription, Status | ConvertTo-Json -Compress`
	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, nil
	}
	if strings.HasPrefix(out, "{") {
		out = "[" + out + "]"
	}
	var raw []struct {
		Name        string `json:"Name"`
		Description string `json:"InterfaceDescription"`
		Status      string `json:"Status"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, err
	}
	services := make([]model.NetworkService, 0, len(raw))
	for _, r := range raw {
		services = append(services, model.NetworkService{
			Name:         r.Name,
			HardwarePort: r.Description,
			Device:       r.Name,
			Disabled:     strings.EqualFold(r.Status, "Disabled"),
		})
	}
	return services, nil
}

// ResolveActiveService picks the active Windows adapter name (preferring non-TUN physical adapter).
func ResolveActiveService(services []model.NetworkService, defaultIface string) string {
	if defaultIface != "" && !isWindowsTunName(defaultIface) {
		return defaultIface
	}
	for _, s := range services {
		if !s.Disabled && !isWindowsTunName(s.Name+" "+s.HardwarePort) {
			return s.Name
		}
	}
	if defaultIface != "" {
		return defaultIface
	}
	return "WLAN"
}

func isWindowsTunName(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "wintun") ||
		strings.Contains(lower, "sing-box") ||
		strings.Contains(lower, "singbox") ||
		strings.Contains(lower, "clash") ||
		strings.Contains(lower, "mihomo") ||
		strings.Contains(lower, "flclash") ||
		strings.Contains(lower, "meta") ||
		strings.Contains(lower, "tailscale") ||
		strings.Contains(lower, "wireguard") ||
		strings.Contains(lower, "tun")
}

// GetSystemProxy reads Windows WinINET proxy settings from HKCU Internet Settings.
func GetSystemProxy(ctx context.Context) (model.SystemProxyState, error) {
	script := `$p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue; [PSCustomObject]@{ Enable = [int]($p.ProxyEnable); Server = [string]($p.ProxyServer); Auto = [string]($p.AutoConfigURL); Override = [string]($p.ProxyOverride) } | ConvertTo-Json -Compress`
	out, err := runPowerShell(ctx, script)
	if err != nil {
		return model.SystemProxyState{}, err
	}
	var raw struct {
		Enable   int    `json:"Enable"`
		Server   string `json:"Server"`
		Auto     string `json:"Auto"`
		Override string `json:"Override"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &raw); err != nil {
		return model.SystemProxyState{}, err
	}
	return ParseWindowsProxyServer(raw.Enable == 1, raw.Server, raw.Auto, raw.Override), nil
}

// GetServiceDNS returns DNS servers configured on the given Windows network adapter.
func GetServiceDNS(ctx context.Context, service string) (servers []string, isDHCP bool, err error) {
	out, err := runCmd(ctx, "netsh", "interface", "ip", "show", "dnsservers", fmt.Sprintf("name=%s", service))
	if err != nil {
		// Fallback to PowerShell Get-DnsClientServerAddress
		ps := fmt.Sprintf(`(Get-DnsClientServerAddress -InterfaceAlias '%s' -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ","`,
			strings.ReplaceAll(service, "'", "''"))
		psOut, psErr := runPowerShell(ctx, ps)
		if psErr != nil {
			return nil, false, err
		}
		for _, s := range strings.Split(strings.TrimSpace(psOut), ",") {
			if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
				servers = append(servers, ip.String())
			}
		}
		return servers, len(servers) == 0, nil
	}
	servers, isDHCP = ParseWindowsNetshDNS(out)
	return servers, isDHCP, nil
}

// GetResolverDNS returns active IPv4 DNS servers across up adapters on Windows.
func GetResolverDNS(ctx context.Context) ([]string, error) {
	script := `(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object -First 1).ServerAddresses -join ","`
	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, s := range strings.Split(strings.TrimSpace(out), ",") {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			servers = append(servers, ip.String())
		}
	}
	return servers, nil
}

// ListActiveTuns detects active proxy/VPN TUN interfaces (Wintun / sing-box / Clash / Tailscale).
func ListActiveTuns(ctx context.Context) ([]model.TunInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var tuns []model.TunInterface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ipv4 string
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				ipv4 = ipnet.IP.To4().String()
				break
			}
		}
		if ipv4 == "" {
			continue
		}
		if isWindowsTunName(iface.Name) || strings.HasPrefix(ipv4, "172.18.") || strings.HasPrefix(ipv4, "172.19.") || strings.HasPrefix(ipv4, "198.18.") {
			tuns = append(tuns, model.TunInterface{
				Name: iface.Name,
				IPv4: ipv4,
				MTU:  iface.MTU,
			})
		}
	}
	return tuns, nil
}

// ListProxyProcesses scans running Windows tasks for common proxy/VPN processes.
func ListProxyProcesses(ctx context.Context) ([]model.ProxyProcess, error) {
	out, err := runCmd(ctx, "tasklist", "/FO", "CSV", "/NH")
	if err != nil {
		return nil, err
	}
	return ParseWindowsTasklistCSV(out), nil
}

// SystemResolveHost resolves a domain using Windows system DNS client (via default resolver).
func SystemResolveHost(ctx context.Context, domain string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var ips []string
	for _, ip := range addrs {
		if v4 := ip.To4(); v4 != nil {
			if _, ok := seen[v4.String()]; !ok {
				seen[v4.String()] = struct{}{}
				ips = append(ips, v4.String())
			}
		}
	}
	return ips, nil
}

// FlushDNSCache runs `ipconfig /flushdns` (does not require elevation on Windows).
func FlushDNSCache(ctx context.Context) error {
	_, err := runCmd(ctx, "ipconfig", "/flushdns")
	return err
}

// DisableSystemProxy disables HKCU Internet Settings proxy and removes AutoConfigURL (no admin required).
func DisableSystemProxy(ctx context.Context, service string) error {
	script := `
$path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Set-ItemProperty -Path $path -Name ProxyEnable -Value 0
Remove-ItemProperty -Path $path -Name AutoConfigURL -ErrorAction SilentlyContinue
`
	_, err := runPowerShell(ctx, script)
	return err
}

// RestoreSystemProxy restores HKCU Internet Settings proxy from snapshot.
func RestoreSystemProxy(ctx context.Context, service string, st model.SystemProxyState) error {
	enable, server := FormatWindowsProxyServer(st)
	enableInt := 0
	if enable {
		enableInt = 1
	}
	var sb strings.Builder
	sb.WriteString("$path = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'\n")
	sb.WriteString(fmt.Sprintf("Set-ItemProperty -Path $path -Name ProxyEnable -Value %d\n", enableInt))
	if server != "" {
		sb.WriteString(fmt.Sprintf("Set-ItemProperty -Path $path -Name ProxyServer -Value '%s'\n", strings.ReplaceAll(server, "'", "''")))
	}
	if st.AutoProxy && st.AutoProxyURL != "" {
		sb.WriteString(fmt.Sprintf("Set-ItemProperty -Path $path -Name AutoConfigURL -Value '%s'\n", strings.ReplaceAll(st.AutoProxyURL, "'", "''")))
	} else {
		sb.WriteString("Remove-ItemProperty -Path $path -Name AutoConfigURL -ErrorAction SilentlyContinue\n")
	}
	_, err := runPowerShell(ctx, sb.String())
	return err
}

func buildWindowsSetDNSScript(service string, servers []string) string {
	safeSvc := strings.ReplaceAll(service, "'", "''")
	if len(servers) == 0 {
		return fmt.Sprintf(`netsh interface ip set dns name="%s" source=dhcp`, safeSvc)
	}
	var cmds []string
	cmds = append(cmds, fmt.Sprintf(`netsh interface ip set dns name="%s" source=static addr=%s register=primary`, safeSvc, servers[0]))
	for i := 1; i < len(servers); i++ {
		cmds = append(cmds, fmt.Sprintf(`netsh interface ip add dns name="%s" addr=%s index=%s`, safeSvc, servers[i], strconv.Itoa(i+1)))
	}
	return strings.Join(cmds, "; ")
}

// SetServiceDNS sets DNS servers on a Windows adapter (uses UAC elevation if needed).
func SetServiceDNS(ctx context.Context, service string, servers []string) error {
	script := buildWindowsSetDNSScript(service, servers)
	if _, err := runPowerShell(ctx, script); err == nil {
		return nil
	}
	return runElevatedPowerShell(ctx, script)
}

// BounceInterface restarts the active Windows network adapter via Restart-NetAdapter (UAC elevated).
func BounceInterface(ctx context.Context, service, device string) error {
	name := service
	if name == "" {
		name = device
	}
	script := fmt.Sprintf(`Restart-NetAdapter -Name '%s' -Confirm:$false`, strings.ReplaceAll(name, "'", "''"))
	if _, err := runPowerShell(ctx, script); err == nil {
		return nil
	}
	return runElevatedPowerShell(ctx, script)
}

// StopProxyCore stops common proxy clients and TUN cores on Windows.
func StopProxyCore(ctx context.Context) error {
	procs := []string{
		"v2rayN.exe", "clash-verge.exe", "Clash for Windows.exe", "FlClash.exe",
		"sing-box.exe", "xray.exe", "mihomo.exe", "clash.exe",
	}
	for _, proc := range procs {
		_, _ = runCmd(ctx, "taskkill", "/IM", proc, "/T", "/F")
	}
	return nil
}

// ApplyFixBatch applies combined fixes with at most one UAC prompt on Windows.
func ApplyFixBatch(ctx context.Context, service, device string, disableProxy bool, setDNS *[]string, flushDNS bool, bounce bool) error {
	if disableProxy {
		if err := DisableSystemProxy(ctx, service); err != nil {
			return err
		}
	}
	var elevatedParts []string
	if setDNS != nil {
		elevatedParts = append(elevatedParts, buildWindowsSetDNSScript(service, *setDNS))
	}
	if bounce {
		name := service
		if name == "" {
			name = device
		}
		elevatedParts = append(elevatedParts, fmt.Sprintf(`Restart-NetAdapter -Name '%s' -Confirm:$false`, strings.ReplaceAll(name, "'", "''")))
	}
	if len(elevatedParts) > 0 {
		combined := strings.Join(elevatedParts, "; ")
		if _, err := runPowerShell(ctx, combined); err != nil {
			if err := runElevatedPowerShell(ctx, combined); err != nil {
				return err
			}
		}
	}
	if flushDNS {
		if err := FlushDNSCache(ctx); err != nil {
			return err
		}
	}
	return nil
}

// ApplyRollbackBatch restores proxy, DNS, and flushes cache on Windows.
func ApplyRollbackBatch(ctx context.Context, snap model.Snapshot) error {
	if err := RestoreSystemProxy(ctx, snap.ServiceName, snap.SystemProxy); err != nil {
		return err
	}
	var dns []string
	if !snap.IsDHCPDNS {
		dns = snap.DNSServers
	}
	if err := SetServiceDNS(ctx, snap.ServiceName, dns); err != nil {
		return err
	}
	return FlushDNSCache(ctx)
}
