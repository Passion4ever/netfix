package platform

import (
	"reflect"
	"testing"

	"network-fixer/internal/model"
)

func TestParseDarwinDefaultRoute(t *testing.T) {
	sample := `   route to: default
destination: default
       mask: default
    gateway: 192.168.3.1
  interface: en0`
	iface, gw := ParseDarwinDefaultRoute(sample)
	if iface != "en0" || gw != "192.168.3.1" {
		t.Fatalf("got iface=%q gw=%q", iface, gw)
	}
}

func TestParseDarwinScutilProxy(t *testing.T) {
	sample := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 10808
  HTTPProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 10808
  SOCKSProxy : 127.0.0.1
}`
	st := ParseDarwinScutilProxy(sample)
	if !st.HTTPEnable || st.HTTPPort != 10808 || !st.SOCKSEnable {
		t.Fatalf("unexpected proxy: %+v", st)
	}
}

func TestParseDarwinServiceDNS(t *testing.T) {
	servers, dhcp := ParseDarwinServiceDNS("There aren't any DNS Servers set on Wi-Fi.\n")
	if !dhcp || len(servers) != 0 {
		t.Fatalf("expected DHCP")
	}
	servers, dhcp = ParseDarwinServiceDNS("8.8.4.4\n8.8.8.8\n223.5.5.5\n")
	want := []string{"8.8.4.4", "8.8.8.8", "223.5.5.5"}
	if dhcp || !reflect.DeepEqual(servers, want) {
		t.Fatalf("got %v, want %v", servers, want)
	}
}

func TestParseWindowsProxyServer(t *testing.T) {
	// Standard v2rayN format: single host:port
	st := ParseWindowsProxyServer(true, "127.0.0.1:10808", "", "localhost;127.*")
	if !st.HTTPEnable || !st.HTTPSEnable || st.HTTPProxy != "127.0.0.1" || st.HTTPPort != 10808 {
		t.Fatalf("unexpected simple proxy: %+v", st)
	}
	en, formatted := FormatWindowsProxyServer(st)
	if !en || formatted != "127.0.0.1:10808" {
		t.Fatalf("got enable=%v formatted=%q", en, formatted)
	}

	// Per-protocol format
	st2 := ParseWindowsProxyServer(true, "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", "", "")
	if !st2.SOCKSEnable || st2.SOCKSPort != 10808 || st2.HTTPPort != 10809 {
		t.Fatalf("unexpected per-protocol proxy: %+v", st2)
	}

	// Disabled
	st3 := ParseWindowsProxyServer(false, "127.0.0.1:10808", "", "")
	if st3.AnyEnabled() {
		t.Fatalf("expected disabled proxy: %+v", st3)
	}
}

func TestParseWindowsTasklistCSV(t *testing.T) {
	sample := `"System Idle Process","0","Services","0","8 K"
"v2rayN.exe","1234","Console","1","45,000 K"
"sing-box.exe","5678","Console","1","20,000 K"
"netfix.exe","9999","Console","1","10,000 K"`
	procs := ParseWindowsTasklistCSV(sample)
	if len(procs) != 2 {
		t.Fatalf("expected 2 proxy procs, got %d: %+v", len(procs), procs)
	}
	if procs[0].Name != "v2rayN" || procs[1].Name != "sing-box" {
		t.Fatalf("unexpected procs: %+v", procs)
	}
}

func TestParseWindowsNetshDNS(t *testing.T) {
	sample := `Configuration for interface "WLAN"
    Statically Configured DNS Servers:    8.8.8.8
                                          223.5.5.5
    Register with which suffix:           Primary only`
	servers, isDHCP := ParseWindowsNetshDNS(sample)
	want := []string{"8.8.8.8", "223.5.5.5"}
	if isDHCP || !reflect.DeepEqual(servers, want) {
		t.Fatalf("got servers=%v dhcp=%v, want %v", servers, isDHCP, want)
	}

	dhcpSample := `Configuration for interface "WLAN"
    DNS servers configured through DHCP:  192.168.1.1`
	servers2, isDHCP2 := ParseWindowsNetshDNS(dhcpSample)
	if !isDHCP2 || len(servers2) != 1 || servers2[0] != "192.168.1.1" {
		t.Fatalf("got servers=%v dhcp=%v", servers2, isDHCP2)
	}

	// Verify model import used cleanly
	_ = model.SystemProxyState{}
}

func TestResolveWindowsActiveAdapter(t *testing.T) {
	services := []model.NetworkService{
		{Name: "以太网", HardwarePort: "Realtek PCIe GbE", Disabled: true}, // Disconnected
		{Name: "VMware Network Adapter VMnet1", HardwarePort: "VMware Virtual Ethernet Adapter", Disabled: false},
		{Name: "蓝牙网络连接", HardwarePort: "Bluetooth Device (Personal Area Network)", Disabled: false},
		{Name: "singbox_tun", HardwarePort: "Wintun Userspace Tunnel", Disabled: false},
		{Name: "WLAN", HardwarePort: "Intel(R) Wi-Fi 6E AX211", Disabled: false},
	}

	got := ResolveWindowsActiveAdapter(services, "singbox_tun")
	if got != "WLAN" {
		t.Fatalf("expected physical Up adapter WLAN, got %q", got)
	}

	// When a wrapped VPN uses a generic TUN/VPN name, still resolve physical adapter
	got2 := ResolveWindowsActiveAdapter(services, "AirportVPN Tunnel")
	if got2 != "WLAN" {
		t.Fatalf("expected WLAN when default route is wrapped VPN, got %q", got2)
	}
}

func TestCollectLocalProxyPorts(t *testing.T) {
	st := model.SystemProxyState{
		HTTPEnable:  true,
		HTTPProxy:   "127.0.0.1",
		HTTPPort:    7897,
		HTTPSEnable: true,
		HTTPSProxy:  "127.0.0.1",
		HTTPSPort:   7897,
		SOCKSEnable: true,
		SOCKSProxy:  "localhost",
		SOCKSPort:   10808,
	}
	ports := CollectLocalProxyPorts(st)
	want := []int{7897, 10808}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("got ports %v, want %v", ports, want)
	}
}
