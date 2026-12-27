//go:build windows

package platform

import (
	"context"
	"testing"
	"time"
)

// TestWindowsLivePlatformAPIs runs on real Windows (including GitHub Actions windows-latest)
// to catch PowerShell/registry regressions before shipping NetFix.exe.
func TestWindowsLivePlatformAPIs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Native registry proxy read + safe round-trip restore
	origProxy, err := GetSystemProxy(ctx)
	if err != nil {
		t.Fatalf("GetSystemProxy failed: %v", err)
	}
	if err := DisableSystemProxy(ctx, ""); err != nil {
		t.Fatalf("DisableSystemProxy failed: %v", err)
	}
	afterDisable, err := GetSystemProxy(ctx)
	if err != nil {
		t.Fatalf("GetSystemProxy after disable failed: %v", err)
	}
	if afterDisable.HTTPEnable || afterDisable.HTTPSEnable || afterDisable.SOCKSEnable || afterDisable.AutoProxy {
		t.Fatalf("expected all system proxies disabled, got %+v", afterDisable)
	}
	if err := RestoreSystemProxy(ctx, "", origProxy); err != nil {
		t.Fatalf("RestoreSystemProxy failed: %v", err)
	}

	// 2. Route, adapters, DNS read, and flush cache
	iface, gw, err := GetDefaultRoute(ctx)
	if err != nil {
		t.Logf("GetDefaultRoute warning (may happen in isolated CI): %v", err)
	} else {
		t.Logf("DefaultRoute: iface=%q gw=%q", iface, gw)
	}

	services, err := ListNetworkServices(ctx)
	if err != nil {
		t.Fatalf("ListNetworkServices failed: %v", err)
	}
	active := ResolveActiveService(services, iface)
	t.Logf("ActiveService: %q (total adapters: %d)", active, len(services))

	if servers, isDHCP, err := GetServiceDNS(ctx, active); err != nil {
		t.Fatalf("GetServiceDNS(%q) failed: %v", active, err)
	} else {
		t.Logf("ServiceDNS: servers=%v isDHCP=%v", servers, isDHCP)
	}

	if err := FlushDNSCache(ctx); err != nil {
		t.Fatalf("FlushDNSCache failed: %v", err)
	}

	if _, err := ListActiveTuns(ctx); err != nil {
		t.Fatalf("ListActiveTuns failed: %v", err)
	}

	// 3. Verify StopProxyCore script executes cleanly with no proxy running (no syntax errors)
	if err := StopProxyCore(ctx); err != nil {
		t.Fatalf("StopProxyCore failed with no proxy running: %v", err)
	}

	// 4. Verify GBK/ANSI decoding returns valid UTF-8
	if s := decodeWindowsBytes([]byte("hello world")); s != "hello world" {
		t.Fatalf("decodeWindowsBytes ASCII mismatch: %q", s)
	}
}
