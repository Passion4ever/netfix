package platform

import (
	"bufio"
	"encoding/csv"
	"net"
	"strconv"
	"strings"

	"network-fixer/internal/model"
)

// ParseWindowsProxyServer parses Windows HKCU Internet Settings ProxyServer value.
// Supports both "127.0.0.1:10808" and per-protocol "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:10808".
func ParseWindowsProxyServer(enabled bool, proxyServer, autoConfigURL, override string) model.SystemProxyState {
	st := model.SystemProxyState{
		AutoProxy:    strings.TrimSpace(autoConfigURL) != "",
		AutoProxyURL: strings.TrimSpace(autoConfigURL),
	}
	if override != "" {
		for _, part := range strings.Split(override, ";") {
			if p := strings.TrimSpace(part); p != "" {
				st.ExceptionsList = append(st.ExceptionsList, p)
			}
		}
	}
	if !enabled || strings.TrimSpace(proxyServer) == "" {
		return st
	}

	ps := strings.TrimSpace(proxyServer)
	if !strings.Contains(ps, "=") {
		host, port := splitHostPortSafe(ps)
		if host != "" && port > 0 {
			st.HTTPEnable = true
			st.HTTPProxy = host
			st.HTTPPort = port
			st.HTTPSEnable = true
			st.HTTPSProxy = host
			st.HTTPSPort = port
		}
		return st
	}

	for _, entry := range strings.Split(ps, ";") {
		kv := strings.SplitN(strings.TrimSpace(entry), "=", 2)
		if len(kv) != 2 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(kv[0]))
		host, port := splitHostPortSafe(strings.TrimSpace(kv[1]))
		if host == "" || port <= 0 {
			continue
		}
		switch proto {
		case "http":
			st.HTTPEnable = true
			st.HTTPProxy = host
			st.HTTPPort = port
		case "https":
			st.HTTPSEnable = true
			st.HTTPSProxy = host
			st.HTTPSPort = port
		case "socks":
			st.SOCKSEnable = true
			st.SOCKSProxy = host
			st.SOCKSPort = port
		}
	}
	return st
}

func splitHostPortSafe(raw string) (string, int) {
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "socks5://")
	raw = strings.TrimPrefix(raw, "socks://")
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", 0
	}
	return host, port
}

// FormatWindowsProxyServer converts SystemProxyState back to Windows registry ProxyServer string.
func FormatWindowsProxyServer(st model.SystemProxyState) (enable bool, proxyServer string) {
	if !st.HTTPEnable && !st.HTTPSEnable && !st.SOCKSEnable {
		return false, ""
	}
	// If HTTP and HTTPS point to the same endpoint and SOCKS is off (standard v2rayN format), use host:port
	if st.HTTPEnable && st.HTTPSEnable && !st.SOCKSEnable &&
		st.HTTPProxy == st.HTTPSProxy && st.HTTPPort == st.HTTPSPort {
		return true, net.JoinHostPort(st.HTTPProxy, strconv.Itoa(st.HTTPPort))
	}
	var parts []string
	if st.HTTPEnable && st.HTTPProxy != "" && st.HTTPPort > 0 {
		parts = append(parts, "http="+net.JoinHostPort(st.HTTPProxy, strconv.Itoa(st.HTTPPort)))
	}
	if st.HTTPSEnable && st.HTTPSProxy != "" && st.HTTPSPort > 0 {
		parts = append(parts, "https="+net.JoinHostPort(st.HTTPSProxy, strconv.Itoa(st.HTTPSPort)))
	}
	if st.SOCKSEnable && st.SOCKSProxy != "" && st.SOCKSPort > 0 {
		parts = append(parts, "socks="+net.JoinHostPort(st.SOCKSProxy, strconv.Itoa(st.SOCKSPort)))
	}
	if len(parts) == 0 {
		return false, ""
	}
	return true, strings.Join(parts, ";")
}

// ParseWindowsTasklistCSV parses `tasklist /FO CSV /NH` output for known proxy processes.
func ParseWindowsTasklistCSV(output string) []model.ProxyProcess {
	r := csv.NewReader(strings.NewReader(output))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil
	}
	var procs []model.ProxyProcess
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		img := strings.TrimSpace(row[0])
		pid, _ := strconv.Atoi(strings.TrimSpace(row[1]))
		lower := strings.ToLower(img)
		if strings.Contains(lower, "netfix") {
			continue
		}
		for _, kw := range knownProxyKeywords {
			if strings.Contains(lower, kw.keyword) {
				procs = append(procs, model.ProxyProcess{
					PID:     pid,
					Name:    kw.label,
					Command: img,
				})
				break
			}
		}
	}
	return procs
}

// ParseWindowsNetshDNS parses `netsh interface ip show dnsservers name="<iface>"`.
func ParseWindowsNetshDNS(output string) (servers []string, isDHCP bool) {
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lower := strings.ToLower(line)
		if strings.Contains(lower, "dhcp") {
			isDHCP = true
		}
		// Extract any IPv4 address appearing on the line
		for _, token := range strings.Fields(line) {
			token = strings.Trim(token, ",;:")
			if ip := net.ParseIP(token); ip != nil && ip.To4() != nil {
				servers = append(servers, ip.String())
			}
		}
	}
	return servers, isDHCP
}
