package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSelectReleaseAsset(t *testing.T) {
	assets := []releaseAsset{
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.com/SHA256SUMS.txt", Size: 180},
		{Name: "NetFix-macOS-arm64.dmg", BrowserDownloadURL: "https://example.com/NetFix-macOS-arm64.dmg", Size: 5800000},
		{Name: "NetFix-Windows-amd64.exe", BrowserDownloadURL: "https://example.com/NetFix-Windows-amd64.exe", Size: 11000000},
	}

	mac, ok := selectReleaseAsset("darwin", "arm64", assets)
	if !ok || mac.Name != "NetFix-macOS-arm64.dmg" {
		t.Fatalf("expected macOS dmg, got ok=%v asset=%+v", ok, mac)
	}

	win, ok := selectReleaseAsset("windows", "amd64", assets)
	if !ok || win.Name != "NetFix-Windows-amd64.exe" {
		t.Fatalf("expected Windows exe, got ok=%v asset=%+v", ok, win)
	}

	if _, ok := selectReleaseAsset("linux", "amd64", assets); ok {
		t.Fatalf("expected no asset for linux")
	}
}

func TestParseSHA256Sums(t *testing.T) {
	sample := `
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  NetFix-macOS-arm64.dmg
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *NetFix-Windows-amd64.exe
`
	h1, ok := parseSHA256Sums(sample, "NetFix-macOS-arm64.dmg")
	if !ok || h1 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected mac hash: ok=%v h=%q", ok, h1)
	}
	h2, ok := parseSHA256Sums(sample, "NetFix-Windows-amd64.exe")
	if !ok || h2 != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("unexpected win hash: ok=%v h=%q", ok, h2)
	}
	if _, ok := parseSHA256Sums(sample, "other.zip"); ok {
		t.Fatalf("expected miss for unknown file")
	}
}

func TestSummarizeReleaseNotes(t *testing.T) {
	body := `## 下载说明
- **macOS**：xxx
- **Windows**：yyy

## What's Changed
* fix: Windows proxy disable via native registry by @Passion4ever in https://github.com/Passion4ever/netfix/pull/1
* feat: in-app auto updater by @Passion4ever in https://github.com/Passion4ever/netfix/pull/2

**Full Changelog**: https://github.com/Passion4ever/netfix/compare/v1.0.1...v1.0.2
`
	got := summarizeReleaseNotes(body)
	want := "fix: Windows proxy disable via native registry\nfeat: in-app auto updater"
	if got != want {
		t.Fatalf("notes mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestDownloadAssetWithProgress(t *testing.T) {
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	tmp := filepath.Join(t.TempDir(), "test.bin")
	var lastPct int
	gotHex, written, err := downloadAssetWithProgress(context.Background(), srv.URL, tmp, int64(len(payload)), func(p UpdateProgress) {
		lastPct = p.Percent
	})
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if written != int64(len(payload)) {
		t.Fatalf("expected %d bytes, got %d", len(payload), written)
	}
	if gotHex != wantHex {
		t.Fatalf("sha256 mismatch: got %s, want %s", gotHex, wantHex)
	}
	if lastPct != 100 {
		t.Fatalf("expected final progress 100%%, got %d%%", lastPct)
	}
	st, err := os.Stat(tmp)
	if err != nil || st.Size() != int64(len(payload)) {
		t.Fatalf("downloaded file stat invalid: %v", err)
	}
}

func TestIsNewerVersion(t *testing.T) {
	if !isNewerVersion("1.0.3", "1.0.2") {
		t.Fatal("1.0.3 should be newer than 1.0.2")
	}
	if !isNewerVersion("v1.1.0", "1.0.9") {
		t.Fatal("v1.1.0 should be newer than 1.0.9")
	}
	if isNewerVersion("1.0.2", "1.0.2") {
		t.Fatal("same version should not be newer")
	}
	if isNewerVersion("1.0.1", "1.0.2") {
		t.Fatal("older version should not be newer")
	}
}
