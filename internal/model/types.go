package model

import "time"

// Severity represents the severity level of a diagnostic finding.
type Severity string

const (
	SeverityOK       Severity = "ok"
	SeverityInfo     Severity = "info"
	SeverityWarn     Severity = "warn"
	SeverityError    Severity = "error"
	SeverityCritical Severity = "critical"
)

// OverallStatus summarizes the health of the network.
type OverallStatus string

const (
	StatusHealthy  OverallStatus = "healthy"
	StatusDegraded OverallStatus = "degraded"
	StatusBroken   OverallStatus = "broken"
)

// IssueCode identifies specific, actionable network issues.
type IssueCode string

const (
	IssueNoNetwork            IssueCode = "NO_NETWORK"
	IssueZombieSystemProxy    IssueCode = "ZOMBIE_SYSTEM_PROXY"
	IssueProxyPortUnreachable IssueCode = "PROXY_PORT_UNREACHABLE"
	IssueProxyNodeBroken      IssueCode = "PROXY_NODE_BROKEN"
	IssueEnvProxyMismatch     IssueCode = "ENV_PROXY_MISMATCH"
	IssueDualProxyMode        IssueCode = "DUAL_PROXY_MODE"
	IssueMultiProxyConflict   IssueCode = "MULTI_PROXY_CONFLICT"
	IssueDNSPolluted          IssueCode = "DNS_POLLUTED"
	IssueFakeIPResidual       IssueCode = "FAKE_IP_RESIDUAL"
	IssueDNSCachePoisoned     IssueCode = "DNS_CACHE_POISONED"
	IssuePlainForeignDNS      IssueCode = "PLAIN_FOREIGN_DNS"
	IssueDNSResolutionFailed  IssueCode = "DNS_RESOLUTION_FAILED"
)

// FixActionType identifies an executable fix operation.
type FixActionType string

const (
	ActionStopProxyCore   FixActionType = "stop_proxy_core"
	ActionFlushDNSCache   FixActionType = "flush_dns_cache"
	ActionDisableSysProxy FixActionType = "disable_system_proxy"
	ActionSetCleanDNS     FixActionType = "set_clean_dns"
	ActionSetDHCPDNS      FixActionType = "set_dhcp_dns"
	ActionBounceWiFi      FixActionType = "bounce_wifi"
)

// NetworkService describes a macOS network service (e.g. Wi-Fi -> en0).
type NetworkService struct {
	Name         string `json:"name"`
	HardwarePort string `json:"hardware_port"`
	Device       string `json:"device"`
	Disabled     bool   `json:"disabled"`
}

// SystemProxyState represents macOS scutil --proxy output.
type SystemProxyState struct {
	HTTPEnable     bool     `json:"http_enable"`
	HTTPProxy      string   `json:"http_proxy,omitempty"`
	HTTPPort       int      `json:"http_port,omitempty"`
	HTTPSEnable    bool     `json:"https_enable"`
	HTTPSProxy     string   `json:"https_proxy,omitempty"`
	HTTPSPort      int      `json:"https_port,omitempty"`
	SOCKSEnable    bool     `json:"socks_enable"`
	SOCKSProxy     string   `json:"socks_proxy,omitempty"`
	SOCKSPort      int      `json:"socks_port,omitempty"`
	AutoProxy      bool     `json:"auto_proxy_enable"`
	AutoProxyURL   string   `json:"auto_proxy_url,omitempty"`
	ExceptionsList []string `json:"exceptions_list,omitempty"`
}

// AnyEnabled returns true if any system proxy is enabled.
func (p SystemProxyState) AnyEnabled() bool {
	return p.HTTPEnable || p.HTTPSEnable || p.SOCKSEnable || p.AutoProxy
}

// PrimaryEndpoint returns the most representative proxy host:port and scheme.
func (p SystemProxyState) PrimaryEndpoint() (scheme, host string, port int) {
	if p.HTTPSEnable && p.HTTPSProxy != "" && p.HTTPSPort > 0 {
		return "http", p.HTTPSProxy, p.HTTPSPort
	}
	if p.HTTPEnable && p.HTTPProxy != "" && p.HTTPPort > 0 {
		return "http", p.HTTPProxy, p.HTTPPort
	}
	if p.SOCKSEnable && p.SOCKSProxy != "" && p.SOCKSPort > 0 {
		return "socks5", p.SOCKSProxy, p.SOCKSPort
	}
	return "", "", 0
}

// TunInterface describes an active utun interface.
type TunInterface struct {
	Name string `json:"name"`
	IPv4 string `json:"ipv4,omitempty"`
	MTU  int    `json:"mtu,omitempty"`
}

// ProxyProcess describes a running proxy/VPN process.
type ProxyProcess struct {
	PID     int    `json:"pid"`
	User    string `json:"user"`
	Name    string `json:"name"`
	Command string `json:"command"`
}

// ConnectivityCheck holds L1 connectivity probe results.
type ConnectivityCheck struct {
	DefaultInterface string   `json:"default_interface"`
	DefaultGateway   string   `json:"default_gateway"`
	ActiveService    string   `json:"active_service"`
	DirectChinaIPOK  bool     `json:"direct_china_ip_ok"`
	DirectChinaRTTMs int64    `json:"direct_china_rtt_ms,omitempty"`
	DirectGlobalIPOK bool     `json:"direct_global_ip_ok"`
	DirectGlobalRTT  int64    `json:"direct_global_rtt_ms,omitempty"`
	DirectIP         string   `json:"direct_ip,omitempty"`
	DirectLocation   string   `json:"direct_location,omitempty"`
	Notes            []string `json:"notes,omitempty"`
}

// ProxyCheck holds L2/L3 proxy and routing probe results.
type ProxyCheck struct {
	SystemProxy          SystemProxyState  `json:"system_proxy"`
	EnvProxies           map[string]string `json:"env_proxies,omitempty"`
	ActiveTuns           []TunInterface    `json:"active_tuns,omitempty"`
	ProxyTunDetected     bool              `json:"proxy_tun_detected"`
	Processes            []ProxyProcess    `json:"processes,omitempty"`
	OtherVPNServices     []string          `json:"other_vpn_services,omitempty"`
	LocalProxyReachable  bool              `json:"local_proxy_reachable"`
	LocalProxyEndpoint   string            `json:"local_proxy_endpoint,omitempty"`
	ProxyGlobalHTTPOK    bool              `json:"proxy_global_http_ok"`
	ProxyGlobalHTTPRTTMs int64             `json:"proxy_global_http_rtt_ms,omitempty"`
	ProxyGlobalHTTPError string            `json:"proxy_global_http_error,omitempty"`
	DirectChinaHTTPOK    bool              `json:"direct_china_http_ok"`
	DirectChinaHTTPRTTMs int64             `json:"direct_china_http_rtt_ms,omitempty"`
	DirectChinaHTTPError string            `json:"direct_china_http_error,omitempty"`
	GlobalIP             string            `json:"global_ip,omitempty"`
	GlobalLocation       string            `json:"global_location,omitempty"`
}

// DomainProbe holds DNS resolution comparison for a single domain.
type DomainProbe struct {
	Domain       string   `json:"domain"`
	IsForeign    bool     `json:"is_foreign"`
	SystemIPs    []string `json:"system_ips,omitempty"`
	SystemErr    string   `json:"system_err,omitempty"`
	DirectUDPIPs []string `json:"direct_udp_ips,omitempty"`
	DirectUDPErr string   `json:"direct_udp_err,omitempty"`
	TrustedIPs   []string `json:"trusted_ips,omitempty"`
	TrustedErr   string   `json:"trusted_err,omitempty"`
	HasFakeIP    bool     `json:"has_fake_ip"`
	TLSVerified  *bool    `json:"tls_verified,omitempty"`
	TLSError     string   `json:"tls_error,omitempty"`
	Verdict      string   `json:"verdict"` // ok, fake_ip, polluted, cache_poisoned, failed, mismatch
	Detail       string   `json:"detail,omitempty"`
}

// DNSCheck holds L4 DNS configuration and pollution probe results.
type DNSCheck struct {
	ServiceDNSServers []string      `json:"service_dns_servers"` // From networksetup -getdnsservers (empty = DHCP)
	IsDHCPDNS         bool          `json:"is_dhcp_dns"`
	ResolverServers   []string      `json:"resolver_servers"` // From scutil --dns resolver #1
	PlainForeignDNS   []string      `json:"plain_foreign_dns,omitempty"`
	Probes            []DomainProbe `json:"probes"`
}

// Finding represents one diagnosed issue or warning.
type Finding struct {
	Code       IssueCode       `json:"code"`
	Severity   Severity        `json:"severity"`
	Title      string          `json:"title"`
	Detail     string          `json:"detail"`
	Suggestion string          `json:"suggestion"`
	FixActions []FixActionType `json:"fix_actions,omitempty"`
}

// Report is the complete output of a diagnostic run.
type Report struct {
	OS           string            `json:"os"`
	Timestamp    time.Time         `json:"timestamp"`
	DurationMs   int64             `json:"duration_ms"`
	Status       OverallStatus     `json:"status"`
	Summary      string            `json:"summary"`
	Connectivity ConnectivityCheck `json:"connectivity"`
	Proxy        ProxyCheck        `json:"proxy"`
	DNS          DNSCheck          `json:"dns"`
	Findings     []Finding         `json:"findings"`
}

// Snapshot stores network settings before applying a fix so they can be rolled back.
type Snapshot struct {
	ID            string           `json:"id"`
	CreatedAt     time.Time        `json:"created_at"`
	Reason        string           `json:"reason"`
	ServiceName   string           `json:"service_name"`
	DNSServers    []string         `json:"dns_servers"` // empty means DHCP ("Empty")
	IsDHCPDNS     bool             `json:"is_dhcp_dns"`
	SystemProxy   SystemProxyState `json:"system_proxy"`
}

// FixStepResult records the outcome of executing one fix step.
type FixStepResult struct {
	Action  FixActionType `json:"action"`
	Title   string        `json:"title"`
	Applied bool          `json:"applied"`
	DryRun  bool          `json:"dry_run,omitempty"`
	Detail  string        `json:"detail,omitempty"`
	Error   string        `json:"error,omitempty"`
}

// FixResult summarizes a fix / panic / rollback execution.
type FixResult struct {
	SnapshotID string          `json:"snapshot_id,omitempty"`
	DryRun     bool            `json:"dry_run"`
	Steps      []FixStepResult `json:"steps"`
	Success    bool            `json:"success"`
}
