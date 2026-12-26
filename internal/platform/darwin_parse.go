package platform

import (
	"bufio"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"network-fixer/internal/model"
)

// ParseDarwinDefaultRoute parses output of `route -n get default`.
func ParseDarwinDefaultRoute(output string) (iface, gateway string) {
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		} else if strings.HasPrefix(line, "gateway:") {
			gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
	}
	return iface, gateway
}

var darwinServiceHeaderRe = regexp.MustCompile(`^\((\d+|\*)\)\s+(.+)$`)
var darwinHardwareDetailRe = regexp.MustCompile(`^\(Hardware Port:\s*([^,]+),\s*Device:\s*([^)]*)\)$`)

// ParseDarwinNetworkServiceOrder parses output of `networksetup -listnetworkserviceorder`.
func ParseDarwinNetworkServiceOrder(output string) []model.NetworkService {
	var services []model.NetworkService
	sc := bufio.NewScanner(strings.NewReader(output))
	var current *model.NetworkService
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if m := darwinServiceHeaderRe.FindStringSubmatch(line); m != nil {
			if current != nil {
				services = append(services, *current)
			}
			current = &model.NetworkService{
				Name:     strings.TrimSpace(m[2]),
				Disabled: m[1] == "*",
			}
			continue
		}
		if current != nil {
			if m := darwinHardwareDetailRe.FindStringSubmatch(line); m != nil {
				current.HardwarePort = strings.TrimSpace(m[1])
				current.Device = strings.TrimSpace(m[2])
			}
		}
	}
	if current != nil {
		services = append(services, *current)
	}
	return services
}

// ParseDarwinScutilProxy parses output of `scutil --proxy`.
func ParseDarwinScutilProxy(output string) model.SystemProxyState {
	var st model.SystemProxyState
	inExceptions := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ExceptionsList") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if idx := strings.Index(line, ":"); idx != -1 {
				val := strings.TrimSpace(line[idx+1:])
				if val != "" {
					st.ExceptionsList = append(st.ExceptionsList, val)
				}
			}
			continue
		}

		idx := strings.Index(line, ":")
		if idx == -1 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "HTTPEnable":
			st.HTTPEnable = val == "1"
		case "HTTPProxy":
			st.HTTPProxy = val
		case "HTTPPort":
			st.HTTPPort, _ = strconv.Atoi(val)
		case "HTTPSEnable":
			st.HTTPSEnable = val == "1"
		case "HTTPSProxy":
			st.HTTPSProxy = val
		case "HTTPSPort":
			st.HTTPSPort, _ = strconv.Atoi(val)
		case "SOCKSEnable":
			st.SOCKSEnable = val == "1"
		case "SOCKSProxy":
			st.SOCKSProxy = val
		case "SOCKSPort":
			st.SOCKSPort, _ = strconv.Atoi(val)
		case "ProxyAutoConfigEnable":
			st.AutoProxy = val == "1"
		case "ProxyAutoConfigURLString":
			st.AutoProxyURL = val
		}
	}
	return st
}

// ParseDarwinServiceDNS parses `networksetup -getdnsservers <service>`.
func ParseDarwinServiceDNS(output string) (servers []string, isDHCP bool) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || strings.Contains(trimmed, "There aren't any DNS Servers") {
		return nil, true
	}
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if ip := net.ParseIP(line); ip != nil {
			servers = append(servers, ip.String())
		}
	}
	if len(servers) == 0 {
		return nil, true
	}
	return servers, false
}

// ParseDarwinScutilDNSPrimary extracts nameservers from resolver #1 in `scutil --dns`.
func ParseDarwinScutilDNSPrimary(output string) []string {
	var servers []string
	inResolver1 := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "resolver #1") && (len(line) == len("resolver #1") || line[len("resolver #1")] == ' ') {
			inResolver1 = true
			continue
		}
		if inResolver1 && strings.HasPrefix(line, "resolver #") {
			break
		}
		if inResolver1 && strings.HasPrefix(line, "nameserver[") {
			if idx := strings.Index(line, ":"); idx != -1 {
				val := strings.TrimSpace(line[idx+1:])
				if val != "" {
					servers = append(servers, val)
				}
			}
		}
	}
	return servers
}

var darwinIfaceHeaderRe = regexp.MustCompile(`^([a-zA-Z0-9]+):\s+flags=\d+<([^>]*)>\s+mtu\s+(\d+)`)

// ParseDarwinActiveTuns parses `ifconfig` output for UP utun interfaces with IPv4 addresses.
func ParseDarwinActiveTuns(output string) []model.TunInterface {
	var tuns []model.TunInterface
	var current *model.TunInterface
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		raw := sc.Text()
		if !strings.HasPrefix(raw, "\t") && !strings.HasPrefix(raw, " ") {
			if current != nil && current.IPv4 != "" {
				tuns = append(tuns, *current)
			}
			current = nil
			if m := darwinIfaceHeaderRe.FindStringSubmatch(raw); m != nil {
				name, flags, mtuStr := m[1], m[2], m[3]
				if strings.HasPrefix(name, "utun") && strings.Contains(flags, "UP") {
					mtu, _ := strconv.Atoi(mtuStr)
					current = &model.TunInterface{
						Name: name,
						MTU:  mtu,
					}
				}
			}
			continue
		}
		if current != nil {
			trimmed := strings.TrimSpace(raw)
			if strings.HasPrefix(trimmed, "inet ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 && net.ParseIP(fields[1]) != nil {
					current.IPv4 = fields[1]
				}
			}
		}
	}
	if current != nil && current.IPv4 != "" {
		tuns = append(tuns, *current)
	}
	return tuns
}

// ParseDarwinProxyProcesses filters `ps -axo pid=,user=,args=` for known proxy/VPN processes.
func ParseDarwinProxyProcesses(output string) []model.ProxyProcess {
	var procs []model.ProxyProcess
	selfPID := os.Getpid()
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid == selfPID {
			continue
		}
		user := fields[1]
		cmd := strings.Join(fields[2:], " ")
		lower := strings.ToLower(cmd)
		if strings.Contains(lower, "netfix") || strings.HasPrefix(lower, "sudo ") {
			continue
		}
		for _, kw := range knownProxyKeywords {
			if strings.Contains(lower, kw.keyword) {
				procs = append(procs, model.ProxyProcess{
					PID:     pid,
					User:    user,
					Name:    kw.label,
					Command: cmd,
				})
				break
			}
		}
	}
	return procs
}

// ParseDarwinDscacheutilIPv4 extracts unique IPv4 addresses from `dscacheutil -q host -a name <domain>`.
func ParseDarwinDscacheutilIPv4(output string) []string {
	seen := make(map[string]struct{})
	var ips []string
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ip_address:") {
			ipStr := strings.TrimSpace(strings.TrimPrefix(line, "ip_address:"))
			ip := net.ParseIP(ipStr)
			if ip != nil && ip.To4() != nil {
				if _, ok := seen[ip.String()]; !ok {
					seen[ip.String()] = struct{}{}
					ips = append(ips, ip.String())
				}
			}
		}
	}
	return ips
}
