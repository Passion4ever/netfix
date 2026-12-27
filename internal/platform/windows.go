//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"network-fixer/internal/model"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	wininetDLL        = syscall.NewLazyDLL("wininet.dll")
	internetSetOption = wininetDLL.NewProc("InternetSetOptionW")

	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetOEMCP        = kernel32DLL.NewProc("GetOEMCP")
	procGetACP          = kernel32DLL.NewProc("GetACP")
	procMultiByteToWide = kernel32DLL.NewProc("MultiByteToWideChar")

	dnsapiDLL            = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolver = dnsapiDLL.NewProc("DnsFlushResolverCache")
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

// decodeWindowsBytes converts Windows console output (GBK/CP936, Big5, etc.) to clean UTF-8,
// permanently eliminating Chinese mojibake in error messages and command outputs.
func decodeWindowsBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(b) {
		return string(b)
	}
	cp, _, _ := procGetOEMCP.Call()
	if cp == 0 {
		cp, _, _ = procGetACP.Call()
	}
	if s, ok := multiByteToUTF8(uint32(cp), b); ok {
		return s
	}
	return string(b)
}

func multiByteToUTF8(codePage uint32, b []byte) (string, bool) {
	if len(b) == 0 {
		return "", true
	}
	n, _, _ := procMultiByteToWide.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
		0,
		0,
	)
	if n == 0 {
		return "", false
	}
	buf := make([]uint16, n)
	written, _, _ := procMultiByteToWide.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
		uintptr(unsafe.Pointer(&buf[0])),
		n,
	)
	if written == 0 {
		return "", false
	}
	return string(utf16.Decode(buf[:written])), true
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
	err := cmd.Run()
	stdoutStr := decodeWindowsBytes(out.Bytes())
	stderrStr := decodeWindowsBytes(stderr.Bytes())
	if err != nil {
		msg := strings.TrimSpace(stderrStr)
		if msg == "" {
			msg = strings.TrimSpace(stdoutStr)
		}
		if msg != "" {
			return stdoutStr, fmt.Errorf("%s 失败: %s", name, msg)
		}
		return stdoutStr, fmt.Errorf("%s 失败: %w", name, err)
	}
	return stdoutStr, nil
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
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "canceled") || strings.Contains(lower, "cancelled") || strings.Contains(err.Error(), "取消") {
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
// Only adapters with Status == "Up" are marked active (Disabled: false).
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
			Disabled:     !strings.EqualFold(strings.TrimSpace(r.Status), "Up"),
		})
	}
	return services, nil
}

// ResolveActiveService picks the active physical Windows adapter name (preferring Up non-TUN physical adapters).
func ResolveActiveService(services []model.NetworkService, defaultIface string) string {
	return ResolveWindowsActiveAdapter(services, defaultIface)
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
	safeSvc := strings.ReplaceAll(service, "'", "''")
	script := fmt.Sprintf(`
$alias = '%s'
$addrs = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses)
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

// ListActiveTuns detects active proxy/VPN TUN interfaces (Wintun / sing-box / Clash / Tailscale / wrapped clients).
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
		if IsWindowsTunAdapter(iface.Name, "") ||
			strings.HasPrefix(ipv4, "172.18.") ||
			strings.HasPrefix(ipv4, "172.19.") ||
			strings.HasPrefix(ipv4, "198.18.") {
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

// FlushDNSCache clears Windows DNS resolver cache via native dnsapi.dll!DnsFlushResolverCache.
// Falls back to Clear-DnsClientCache / ipconfig /flushdns, and gracefully skips when Windows Dnscache service is stopped/disabled.
func FlushDNSCache(ctx context.Context) error {
	// 1. Native Win32 API: instant, zero subprocess, zero encoding/PATH issues.
	if err := procDnsFlushResolver.Find(); err == nil {
		if ret, _, _ := procDnsFlushResolver.Call(); ret != 0 {
			return nil
		}
	}

	// 2. PowerShell native cmdlet fallback.
	if _, err := runPowerShell(ctx, `Clear-DnsClientCache -ErrorAction Stop`); err == nil {
		return nil
	}

	// 3. If Windows DNS Client (Dnscache) service is stopped/disabled, there is no local DNS cache to flush.
	if out, err := runPowerShell(ctx, `(Get-Service -Name Dnscache -ErrorAction SilentlyContinue).Status`); err == nil {
		status := strings.TrimSpace(out)
		if status != "" && !strings.EqualFold(status, "Running") {
			return nil
		}
	}

	// 4. Last resort: ipconfig /flushdns (decoded cleanly from OEMCP).
	_, err := runCmd(ctx, "ipconfig", "/flushdns")
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "function failed during execution") ||
			strings.Contains(err.Error(), "函数在执行时出了问题") ||
			strings.Contains(err.Error(), "无法刷新") {
			return nil
		}
	}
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

// buildWindowsStopProxyScript dynamically discovers and stops:
//  1. Any wrapped/white-label proxy client owning the active local proxy port (plus its non-system parent GUI),
//  2. Known & wildcard proxy clients/cores AND the parent wrapper GUI of any matched core (works even in TUN-only mode),
//  3. Running proxy TUN helper Windows services so they do not respawn killed cores.
//
// When checkRemaining is true (non-elevated pass), exits with code 2 if elevated targets still remain.
func buildWindowsStopProxyScript(proxyPorts []int, selfPID int, checkRemaining bool) string {
	portStrs := make([]string, len(proxyPorts))
	for i, p := range proxyPorts {
		portStrs[i] = strconv.Itoa(p)
	}
	portsLiteral := "@(" + strings.Join(portStrs, ",") + ")"
	checkFlag := "$false"
	if checkRemaining {
		checkFlag = "$true"
	}

	return fmt.Sprintf(`
$selfPid = %d
$ports = %s
$checkRemaining = %s
$protected = @(
  'system','idle','smss','csrss','wininit','winlogon','services','lsass',
  'svchost','explorer','dwm','conhost','cmd','powershell','pwsh',
  'windowsterminal','netfix','taskhostw','runtimebroker','sihost','ctfmon',
  'searchhost','startmenuexperiencehost','shellexperiencehost','dllhost',
  'msiexec','wmiprvse','fontdrvhost','spoolsv','audiodg','registry','memory compression'
)
$wildcards = @(
  '*v2ray*','*clash*','*mihomo*','*sing-box*','*singbox*','*xray*',
  '*flclash*','*nekoray*','*nekobox*','*hiddify*','*karing*','*v2box*',
  '*nyanpasu*','*shadowsocks*','*ss-local*','*trojan*','*hysteria*','*tuic*','*sparkle*'
)
$svcPatterns = @(
  '*clash*','*mihomo*','*flclash*','*karing*','*v2ray*','*sing-box*','*singbox*','*hiddify*','*nyanpasu*','*nekobox*'
)

function Is-SafeTarget([int]$id, [string]$name) {
  if ($id -le 4 -or $id -eq $selfPid -or $id -eq $PID) { return $false }
  $n = ($name + '').ToLower()
  if ($n -eq '' -or $n -like '*netfix*') { return $false }
  return -not ($protected -contains $n)
}

function Add-ParentGuiIfSafe([int]$childPid, $guiSet) {
  try {
    $wmi = Get-CimInstance Win32_Process -Filter "ProcessId=$childPid" -ErrorAction SilentlyContinue
    if ($wmi -and $wmi.ParentProcessId) {
      $ppid = [int]$wmi.ParentProcessId
      $pp = Get-Process -Id $ppid -ErrorAction SilentlyContinue
      if ($pp -and (Is-SafeTarget $ppid $pp.ProcessName)) {
        [void]$guiSet.Add($ppid)
      }
    }
  } catch {}
}

# 1. Stop proxy helper Windows services first so they cannot auto-respawn cores
$runningSvcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
  if ($_.Status -ne 'Running') { return $false }
  $svcName = $_.Name
  if ($svcName -like '*netfix*') { return $false }
  foreach ($pat in $svcPatterns) {
    if ($svcName -like $pat) { return $true }
  }
  return $false
})
foreach ($svc in $runningSvcs) {
  Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
}

# 2. Discover owning processes (and their parent wrapped GUI client) for active proxy ports
$guiPids = New-Object System.Collections.Generic.HashSet[int]
$corePids = New-Object System.Collections.Generic.HashSet[int]

foreach ($port in $ports) {
  $conns = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
  foreach ($c in $conns) {
    $cid = [int]$c.OwningProcess
    $cp = Get-Process -Id $cid -ErrorAction SilentlyContinue
    if ($cp -and (Is-SafeTarget $cid $cp.ProcessName)) {
      [void]$corePids.Add($cid)
      Add-ParentGuiIfSafe $cid $guiPids
    }
  }
}

# 3. Also match known/wildcard proxy clients & cores (and walk up from any core to its white-label GUI wrapper)
$allProcs = @(Get-Process -ErrorAction SilentlyContinue)
foreach ($p in $allProcs) {
  if (-not (Is-SafeTarget $p.Id $p.ProcessName)) { continue }
  $matched = $false
  foreach ($w in $wildcards) {
    if ($p.ProcessName -like $w) { $matched = $true; break }
  }
  if ($matched) {
    $ln = $p.ProcessName.ToLower()
    if ($ln -like '*sing-box*' -or $ln -like '*singbox*' -or $ln -like '*xray*' -or $ln -like '*mihomo*' -or $ln -eq 'clash' -or $ln -like '*clash-meta*' -or $ln -like '*clash-core*' -or $ln -like '*verge-mihomo*') {
      [void]$corePids.Add($p.Id)
      Add-ParentGuiIfSafe $p.Id $guiPids
    } else {
      [void]$guiPids.Add($p.Id)
    }
  }
}

# 4. Stop GUI wrappers FIRST so they cannot immediately respawn cores or rewrite proxy settings
foreach ($id in $guiPids) {
  Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
}
if ($guiPids.Count -gt 0) { Start-Sleep -Milliseconds 250 }
foreach ($id in $corePids) {
  Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
}

# 5. Check if any matched process or helper service survived (typically elevated Administrator TUN core)
Start-Sleep -Milliseconds 250
if (-not $checkRemaining) { exit 0 }

$remaining = 0
foreach ($id in $guiPids) {
  if (Get-Process -Id $id -ErrorAction SilentlyContinue) { $remaining++ }
}
foreach ($id in $corePids) {
  if (Get-Process -Id $id -ErrorAction SilentlyContinue) { $remaining++ }
}
foreach ($svc in $runningSvcs) {
  $cur = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
  if ($cur -and $cur.Status -eq 'Running') { $remaining++ }
}
if ($remaining -gt 0) { exit 2 }
exit 0
`, selfPID, portsLiteral, checkFlag)
}

// StopProxyCore stops both standard and wrapped/white-label proxy clients & TUN cores on Windows.
// Uses dynamic port-to-PID + parent GUI discovery and only elevates via UAC if an elevated core/service survives.
func StopProxyCore(ctx context.Context) error {
	var proxyPorts []int
	if st, err := GetSystemProxy(ctx); err == nil {
		proxyPorts = CollectLocalProxyPorts(st)
	}

	firstPass := buildWindowsStopProxyScript(proxyPorts, os.Getpid(), true)
	_, err := runPowerShell(ctx, firstPass)
	if err == nil {
		return nil
	}

	// Only elevate if elevated processes/services remained (script exit 2) or permission failed.
	elevatedPass := buildWindowsStopProxyScript(proxyPorts, os.Getpid(), false)
	if elevErr := runElevatedPowerShell(ctx, elevatedPass); elevErr != nil {
		return fmt.Errorf("部分管理员权限代理进程未能关闭（%v），可手动退出代理软件", elevErr)
	}
	return nil
}

// ApplyFixBatch applies combined fixes cleanly on Windows with at most one UAC prompt
// (and zero UAC prompts when DNS is already DHCP and no adapter restart is requested).
func ApplyFixBatch(ctx context.Context, service, device string, disableProxy bool, setDNS *[]string, flushDNS bool, bounce bool) error {
	if disableProxy {
		if err := DisableSystemProxy(ctx, service); err != nil {
			return err
		}
	}

	// Re-resolve the active physical adapter if service is empty or was a TUN adapter that just disappeared.
	targetSvc := service
	if targetSvc == "" || IsWindowsVirtualNonPhysicalAdapter(targetSvc, "") {
		iface, _, _ := GetDefaultRoute(ctx)
		services, _ := ListNetworkServices(ctx)
		if resolved := ResolveActiveService(services, iface); resolved != "" {
			targetSvc = resolved
		}
	}

	var elevatedParts []string
	if setDNS != nil && targetSvc != "" {
		needDNSChange := true
		// Skip unnecessary UAC prompt when resetting to DHCP if the physical adapter is ALREADY DHCP.
		if len(*setDNS) == 0 {
			if _, isDHCP, err := GetServiceDNS(ctx, targetSvc); err == nil && isDHCP {
				needDNSChange = false
			}
		}
		if needDNSChange {
			elevatedParts = append(elevatedParts, buildWindowsSetDNSScript(targetSvc, *setDNS))
		}
	}

	if bounce {
		name := targetSvc
		if name == "" {
			name = device
		}
		if name != "" {
			elevatedParts = append(elevatedParts, fmt.Sprintf(`Restart-NetAdapter -Name '%s' -Confirm:$false -ErrorAction Stop`, strings.ReplaceAll(name, "'", "''")))
		}
	}

	if len(elevatedParts) > 0 {
		combined := strings.Join(elevatedParts, "\n")
		if _, err := runPowerShell(ctx, combined); err != nil {
			if err := runElevatedPowerShell(ctx, combined); err != nil {
				return err
			}
		}
	}

	// Re-apply DisableSystemProxy once more in case a dying wrapped client rewrote registry during teardown.
	if disableProxy {
		time.Sleep(150 * time.Millisecond)
		_ = DisableSystemProxy(ctx, targetSvc)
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
