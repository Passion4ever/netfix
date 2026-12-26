package checker

import (
	"net"

	"network-fixer/internal/model"
)

func isLikelyProxyTun(t model.TunInterface) bool {
	ip := net.ParseIP(t.IPv4)
	if ip == nil {
		return false
	}
	// sing-box / clash / surge common TUN CIDRs: 172.18.0.0/15, 198.18.0.0/15
	for _, c := range []string{"172.18.0.0/15", "198.18.0.0/15"} {
		_, ipnet, _ := net.ParseCIDR(c)
		if ipnet.Contains(ip) {
			return true
		}
	}
	return t.MTU >= 9000
}
