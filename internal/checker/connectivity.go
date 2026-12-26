package checker

import (
	"context"
	"fmt"
	"net"
	"time"
)

func tcpProbeAny(ctx context.Context, addrs []string, timeout time.Duration) (bool, time.Duration) {
	for _, addr := range addrs {
		start := time.Now()
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return true, time.Since(start)
		}
	}
	return false, 0
}

func localDialTargets(host string, port int) []string {
	p := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	if host == "127.0.0.1" {
		return []string{p, net.JoinHostPort("::1", fmt.Sprintf("%d", port))}
	}
	if host == "localhost" {
		return []string{net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)), net.JoinHostPort("::1", fmt.Sprintf("%d", port))}
	}
	return []string{p}
}

// probeLocalProxyWithRetry retries once after 350ms to prevent false zombie-proxy alerts
// while v2rayN/sing-box is restarting or switching TUN mode.
func probeLocalProxyWithRetry(ctx context.Context, host string, port int) bool {
	targets := localDialTargets(host, port)
	if ok, _ := tcpProbeAny(ctx, targets, 350*time.Millisecond); ok {
		return true
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(350 * time.Millisecond):
	}
	ok, _ := tcpProbeAny(ctx, targets, 400*time.Millisecond)
	return ok
}
