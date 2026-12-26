//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"

	"network-fixer/internal/model"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	wininetDLL        = syscall.NewLazyDLL("wininet.dll")
	internetSetOption = wininetDLL.NewProc("InternetSetOptionW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

// notifyWinINETProxyChanged notifies Windows & browsers immediately that proxy registry settings changed.
func notifyWinINETProxyChanged() {
	_, _, _ = internetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = internetSetOption.Call(0, internetOptionRefresh, 0, 0)
}

// OSName returns the human-readable operating system name.
func OSName() string {
	return "Windows"
}

// IsPasswordlessEnabled reports whether passwordless sudo is configured (macOS-only concept).
func IsPasswordlessEnabled() bool {
	return false
}

// EnablePasswordless is not used on Windows.
func EnablePasswordless(ctx context.Context) error {
	return fmt.Errorf("Windows 无需配置免密规则")
}

// DisablePasswordless is not used on Windows.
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
		if msg != "" {
			return out.String(), fmt.Errorf("%s 失败: %s", name, msg)
		}
		return out.String(), fmt.Errorf("%s 失败: %w", name, err)
	}
	return out.String(), nil
}

// encodePowerShellUTF16LE encodes a PowerShell script for `-EncodedCommand`,
// completely avoiding quoting, newline, and Chinese adapter-name escaping issues.
func encodePowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	b := make([]byte, len(u16)*2)
	for i, v := range u16 {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func runPowerShell(ctx context.Context, script string) (string, error) {
	full := "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8\n" + script
	encoded := encodePowerShellUTF16LE(full)
	return runCmd(ctx, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
}

func runElevatedPowerShell(ctx context.Context, script string) error {
	encodedInner := encodePowerShellUTF16LE(script)
	wrapper := fmt.Sprintf(
		`$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','%s'; exit $p.ExitCode`,
		encodedInner,
	)
	_, err := runPowerShell(ctx, wrapper)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "canceled") || strings.Contains(err.Error(), "取消") {
			return fmt.Errorf("用户取消了管理员授权")
		}
		return err
	}
	return nil
}

// GetDefaultRoute returns (interfaceAlias, gateway, error) via PowerShell Get-NetRoute.
func GetDefaultRoute(ctx context.Context) (string, string, error) {
	script := `$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
if ($r) { [PSCustomObject]@{ Alias = $r.InterfaceAlias; Gateway = $r.NextHop } | ConvertTo-Json -Compress }`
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

// GetSystemProxy reads Windows WinINET proxy settings directly via native Windows registry API (zero shell overhead).
func GetSystemProxy(ctx context.Context) (model.SystemProxyState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return model.SystemProxyState{}, err
	}
	defer k.Close()

	enableVal, _, _ := k.GetIntegerValue("ProxyEnable")
	serverVal, _, _ := k.GetStringValue("ProxyServer")
	autoVal, _, _ := k.GetStringValue("AutoConfigURL")
	overrideVal, _, _ := k.GetStringValue("ProxyOverride")

	return ParseWindowsProxyServer(enableVal == 1, serverVal, autoVal, overrideVal), nil
}

// GetServiceDNS returns DNS servers configured on the given Windows network adapter.
func GetServiceDNS(ctx context.Context, service string) (servers []string, isDHCP bool, err error) {
	// Use PowerShell Get-DnsClientServerAddress + WMI/CIM to accurately tell static vs DHCP even on Chinese Windows.
	safeSvc := strings.ReplaceAll(service, "'", "''")
	script := fmt.Sprintf(`
$alias = '%s'
$addrs = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses)
$reg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\*" -ErrorAction SilentlyContinue
$adapter = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
$static = $false
if ($adapter) {
  $guid = $adapter.InterfaceGuid
  $p = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -ErrorAction SilentlyContinue
  if ($p -and $p.NameServer -and $p.NameServer.Trim() -ne '') { $static = $true }
}
[PSCustomObject]@{ Servers = $addrs; IsDHCP = (-not $static) } | ConvertTo-Json -Compress
`, safeSvc)

	out, psErr := runPowerShell(ctx, script)
	if psErr == nil && strings.TrimSpace(out) != "" {
		var res struct {
			Servers []string `json:"Servers"`
			IsDHCP  bool     `json:"IsDHCP"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &res); err == nil {
			for _, s := range res.Servers {
				if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil && ip.To4() != nil {
					servers = append(servers, ip.String())
				}
			}
			return servers, res.IsDHCP, nil
		}
	}

	// Fallback to netsh
	out, err = runCmd(ctx, "netsh", "interface", "ip", "show", "dnsservers", fmt.Sprintf("name=%s", service))
	if err != nil {
		return nil, false, err
	}
	servers, isDHCP = ParseWindowsNetshDNS(out)
	return servers, isDHCP, nil
}

// GetResolverDNS returns active IPv4 DNS servers across up adapters on Windows.
func GetResolverDNS(ctx context.Context) ([]string, error) {
	script := `@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object -First 1 -ExpandProperty ServerAddresses) -join ","`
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

// SystemResolveHost resolves a domain using Windows system DNS client.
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

// DisableSystemProxy disables HKCU Internet Settings proxy directly via native Windows registry API (no UAC, zero PowerShell).
func DisableSystemProxy(ctx context.Context, service string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开系统代理注册表失败: %w", err)
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("关闭系统代理失败: %w", err)
	}
	_ = k.DeleteValue("AutoConfigURL")
	notifyWinINETProxyChanged()
	return nil
}

// RestoreSystemProxy restores HKCU Internet Settings proxy directly via native Windows registry API.
func RestoreSystemProxy(ctx context.Context, service string, st model.SystemProxyState) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开系统代理注册表失败: %w", err)
	}
	defer k.Close()

	enable, server := FormatWindowsProxyServer(st)
	var enableVal uint32
	if enable {
		enableVal = 1
	}
	if err := k.SetDWordValue("ProxyEnable", enableVal); err != nil {
		return err
	}
	if server != "" {
		if err := k.SetStringValue("ProxyServer", server); err != nil {
			return err
		}
	}
	if st.AutoProxy && st.AutoProxyURL != "" {
		if err := k.SetStringValue("AutoConfigURL", st.AutoProxyURL); err != nil {
			return err
		}
	} else {
		_ = k.DeleteValue("AutoConfigURL")
	}
	notifyWinINETProxyChanged()
	return nil
}

func buildWindowsSetDNSScript(service string, servers []string) string {
	safeSvc := strings.ReplaceAll(service, "'", "''")
	if len(servers) == 0 {
		return fmt.Sprintf(`Set-DnsClientServerAddress -InterfaceAlias '%s' -ResetServerAddresses -ErrorAction Stop`, safeSvc)
	}
	quoted := make([]string, len(servers))
	for i, s := range servers {
		quoted[i] = fmt.Sprintf("'%s'", s)
	}
	return fmt.Sprintf(`Set-DnsClientServerAddress -InterfaceAlias '%s' -ServerAddresses @(%s) -ErrorAction Stop`, safeSvc, strings.Join(quoted, ","))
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
	script := fmt.Sprintf(`Restart-NetAdapter -Name '%s' -Confirm:$false -ErrorAction Stop`, strings.ReplaceAll(name, "'", "''"))
	if _, err := runPowerShell(ctx, script); err == nil {
		return nil
	}
	return runElevatedPowerShell(ctx, script)
}

func buildWindowsStopProxyScript() string {
	return `$names = @('v2rayN','clash-verge','Clash for Windows','FlClash','sing-box','xray','mihomo','clash')
foreach ($n in $names) { Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }`
}

// StopProxyCore stops common proxy clients and TUN cores on Windows (elevating via UAC if any high-privilege core lingers).
func StopProxyCore(ctx context.Context) error {
	script := buildWindowsStopProxyScript()
	_, _ = runPowerShell(ctx, script)

	// Check if any elevated TUN core is still alive; if so, elevate once to stop it cleanly.
	checkScript := `if (Get-Process -Name 'sing-box','xray','mihomo','clash','v2rayN','clash-verge' -ErrorAction SilentlyContinue) { exit 1 } else { exit 0 }`
	if _, err := runPowerShell(ctx, checkScript); err != nil {
		return runElevatedPowerShell(ctx, script)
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
		elevatedParts = append(elevatedParts, fmt.Sprintf(`Restart-NetAdapter -Name '%s' -Confirm:$false -ErrorAction Stop`, strings.ReplaceAll(name, "'", "''")))
	}
	if len(elevatedParts) > 0 {
		combined := strings.Join(elevatedParts, "\n")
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

// Unused import guard when strconv isn't referenced directly.
var _ = strconv.Itoa
