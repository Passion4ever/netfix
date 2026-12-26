package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"network-fixer/internal/platform"
)

// UpdateInfo describes whether a newer GitHub release is available.
type UpdateInfo struct {
	HasUpdate      bool   `json:"has_update"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	ReleaseNotes   string `json:"release_notes,omitempty"`
	AssetName      string `json:"asset_name,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	AssetSize      int64  `json:"asset_size,omitempty"`
	ChecksumURL    string `json:"checksum_url,omitempty"`
	CanSelfUpdate  bool   `json:"can_self_update"`
}

// UpdateProgress is emitted via Wails event "update:progress" during in-app updates.
type UpdateProgress struct {
	Stage      string `json:"stage"` // downloading, verifying, installing, restarting, fallback, error
	Percent    int    `json:"percent"`
	Downloaded int64  `json:"downloaded"`
	Total      int64  `json:"total"`
	Message    string `json:"message"`
}

// UpdateApplyResult is returned by DownloadAndApplyUpdate.
type UpdateApplyResult struct {
	Success    bool   `json:"success"`
	Restarting bool   `json:"restarting"`
	Message    string `json:"message"`
	Error      string `json:"error,omitempty"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// newUpdateHTTPClient builds an HTTP client that honors active OS system proxy (if reachable)
// or environment/TUN routing, so GitHub downloads work whether the user uses System Proxy, TUN, or direct.
func newUpdateHTTPClient(ctx context.Context, responseHeaderTimeout time.Duration) (*http.Client, func()) {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: responseHeaderTimeout,
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
	}

	probeCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	if sysProxy, err := platform.GetSystemProxy(probeCtx); err == nil && sysProxy.AnyEnabled() {
		scheme, host, port := sysProxy.PrimaryEndpoint()
		if scheme == "http" && host != "" && port > 0 {
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			d := net.Dialer{Timeout: 300 * time.Millisecond}
			if conn, err := d.DialContext(probeCtx, "tcp", addr); err == nil {
				_ = conn.Close()
				if u, err := url.Parse("http://" + addr); err == nil {
					tr.Proxy = http.ProxyURL(u)
				}
			}
		}
	}

	client := &http.Client{Transport: tr}
	return client, tr.CloseIdleConnections
}

// CheckUpdate checks GitHub Releases for a newer version (silent no-op if githubRepo is unset or offline).
func (a *App) CheckUpdate() UpdateInfo {
	info := UpdateInfo{
		CurrentVersion: appVersion,
	}
	repo := strings.TrimSpace(githubRepo)
	if repo == "" || !strings.Contains(repo, "/") {
		return info
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	client, cleanup := newUpdateHTTPClient(ctx, 5*time.Second)
	defer cleanup()

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "NetFix/"+appVersion)

	resp, err := client.Do(req)
	if err != nil {
		return info
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info
	}

	var rel struct {
		TagName string         `json:"tag_name"`
		HTMLURL string         `json:"html_url"`
		Body    string         `json:"body"`
		Assets  []releaseAsset `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return info
	}

	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	if latest != "" && isNewerVersion(latest, appVersion) {
		info.HasUpdate = true
		info.LatestVersion = latest
		info.ReleaseURL = rel.HTMLURL
		info.ReleaseNotes = summarizeReleaseNotes(rel.Body)

		if asset, ok := selectReleaseAsset(runtime.GOOS, runtime.GOARCH, rel.Assets); ok {
			info.AssetName = asset.Name
			info.DownloadURL = asset.BrowserDownloadURL
			info.AssetSize = asset.Size
			info.CanSelfUpdate = runtime.GOOS == "darwin" || runtime.GOOS == "windows"
		}
		for _, asset := range rel.Assets {
			if strings.EqualFold(asset.Name, "SHA256SUMS.txt") {
				info.ChecksumURL = asset.BrowserDownloadURL
				break
			}
		}

		a.mu.Lock()
		copied := info
		a.lastUpdate = &copied
		a.mu.Unlock()
	}
	return info
}

// DownloadAndApplyUpdate downloads the latest platform asset, verifies it, swaps it into place, and relaunches.
func (a *App) DownloadAndApplyUpdate() UpdateApplyResult {
	if !a.updating.CompareAndSwap(false, true) {
		return UpdateApplyResult{
			Success: false,
			Message: "正在更新中，请稍候。",
		}
	}
	defer a.updating.Store(false)

	a.mu.Lock()
	var info *UpdateInfo
	if a.lastUpdate != nil {
		c := *a.lastUpdate
		info = &c
	}
	a.mu.Unlock()

	if info == nil || !info.HasUpdate || info.DownloadURL == "" {
		fresh := a.CheckUpdate()
		info = &fresh
	}
	if !info.HasUpdate || info.DownloadURL == "" || !info.CanSelfUpdate {
		return UpdateApplyResult{
			Success: false,
			Message: "未找到可直接安装的新版本包，请前往网页手动下载。",
		}
	}

	a.pauseWatcher.Store(true)
	defer a.pauseWatcher.Store(false)

	emit := func(p UpdateProgress) {
		if a.ctx != nil {
			wailsruntime.EventsEmit(a.ctx, "update:progress", p)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	emit(UpdateProgress{
		Stage:   "downloading",
		Percent: 0,
		Total:   info.AssetSize,
		Message: fmt.Sprintf("正在连接下载 v%s...", info.LatestVersion),
	})

	tmpDir, err := os.MkdirTemp("", "netfix-update-*")
	if err != nil {
		return failUpdate(emit, "创建临时目录失败", err)
	}
	keepTmpDir := false
	defer func() {
		if !keepTmpDir {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	destPath := filepath.Join(tmpDir, filepath.Base(info.AssetName))
	actualSHA256, downloadedBytes, err := downloadAssetWithProgress(ctx, info.DownloadURL, destPath, info.AssetSize, emit)
	if err != nil {
		return failUpdate(emit, "下载更新包失败，请检查网络或代理状态", err)
	}

	emit(UpdateProgress{
		Stage:      "verifying",
		Percent:    100,
		Downloaded: downloadedBytes,
		Total:      downloadedBytes,
		Message:    "正在校验安装包完整性...",
	})

	if info.AssetSize > 0 && downloadedBytes != info.AssetSize {
		return failUpdate(emit, "下载文件不完整，请重试", fmt.Errorf("expected %d bytes, got %d", info.AssetSize, downloadedBytes))
	}
	if info.ChecksumURL != "" {
		if expectedHash, ok := fetchExpectedSHA256(ctx, info.ChecksumURL, info.AssetName); ok {
			if !strings.EqualFold(expectedHash, actualSHA256) {
				return failUpdate(emit, "安装包完整性校验未通过，已取消更新", fmt.Errorf("sha256 mismatch"))
			}
		}
	}

	emit(UpdateProgress{
		Stage:      "installing",
		Percent:    100,
		Downloaded: downloadedBytes,
		Total:      downloadedBytes,
		Message:    "正在安装新版本...",
	})

	res, keepTmp, err := applyDownloadedUpdate(ctx, destPath)
	keepTmpDir = keepTmp
	if err != nil {
		return failUpdate(emit, "安装更新失败", err)
	}

	if res.Restarting {
		emit(UpdateProgress{
			Stage:      "restarting",
			Percent:    100,
			Downloaded: downloadedBytes,
			Total:      downloadedBytes,
			Message:    "更新完成，正在重启 NetFix...",
		})
		go func() {
			time.Sleep(350 * time.Millisecond)
			if a.ctx != nil {
				wailsruntime.Quit(a.ctx)
			}
		}()
	} else {
		emit(UpdateProgress{
			Stage:      "fallback",
			Percent:    100,
			Downloaded: downloadedBytes,
			Total:      downloadedBytes,
			Message:    res.Message,
		})
	}
	return res
}

func failUpdate(emit func(UpdateProgress), msg string, err error) UpdateApplyResult {
	emit(UpdateProgress{
		Stage:   "error",
		Message: msg,
	})
	return UpdateApplyResult{
		Success: false,
		Message: msg,
		Error:   err.Error(),
	}
}

func downloadAssetWithProgress(ctx context.Context, rawURL, destPath string, expectedSize int64, emit func(UpdateProgress)) (string, int64, error) {
	client, cleanup := newUpdateHTTPClient(ctx, 20*time.Second)
	defer cleanup()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "NetFix/"+appVersion)

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer out.Close()

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var written int64
	lastEmit := time.Time{}
	lastPct := -1

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return "", written, werr
			}
			_, _ = hasher.Write(buf[:n])
			written += int64(n)

			pct := 0
			if total > 0 {
				pct = int(written * 100 / total)
				if pct > 100 {
					pct = 100
				}
			}
			now := time.Now()
			if pct != lastPct && (now.Sub(lastEmit) >= 80*time.Millisecond || pct == 100) {
				lastPct = pct
				lastEmit = now
				emit(UpdateProgress{
					Stage:      "downloading",
					Percent:    pct,
					Downloaded: written,
					Total:      total,
					Message:    fmt.Sprintf("正在下载... %s / %s", formatBytes(written), formatBytes(total)),
				})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", written, readErr
		}
	}

	if err := out.Sync(); err != nil {
		return "", written, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), written, nil
}

func fetchExpectedSHA256(ctx context.Context, checksumURL, assetName string) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client, cleanup := newUpdateHTTPClient(cctx, 8*time.Second)
	defer cleanup()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "NetFix/"+appVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", false
	}
	return parseSHA256Sums(string(raw), assetName)
}

func parseSHA256Sums(content, assetName string) (string, bool) {
	target := strings.ToLower(strings.TrimSpace(assetName))
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		hash := strings.TrimSpace(fields[0])
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		name = filepath.Base(name)
		if len(hash) == 64 && strings.ToLower(name) == target {
			return strings.ToLower(hash), true
		}
	}
	return "", false
}

func selectReleaseAsset(goos, goarch string, assets []releaseAsset) (releaseAsset, bool) {
	switch goos {
	case "darwin":
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if strings.HasSuffix(lower, ".dmg") && (strings.Contains(lower, goarch) || strings.Contains(lower, "macos")) {
				return a, true
			}
		}
		for _, a := range assets {
			if strings.HasSuffix(strings.ToLower(a.Name), ".dmg") {
				return a, true
			}
		}
	case "windows":
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if strings.HasSuffix(lower, ".exe") && (strings.Contains(lower, goarch) || strings.Contains(lower, "windows")) {
				return a, true
			}
		}
		for _, a := range assets {
			if strings.HasSuffix(strings.ToLower(a.Name), ".exe") {
				return a, true
			}
		}
	}
	return releaseAsset{}, false
}

func summarizeReleaseNotes(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	var kept []string
	skipSection := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## 下载说明") {
			skipSection = true
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			skipSection = false
		}
		if skipSection {
			continue
		}
		// Keep concise bullet lines and changelog items
		if trimmed == "" || strings.HasPrefix(trimmed, "## What's Changed") || strings.HasPrefix(trimmed, "**Full Changelog**") {
			continue
		}
		if strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "- ") {
			item := strings.TrimSpace(trimmed[2:])
			// Trim trailing "by @user in https://..." noise from GitHub auto notes
			if idx := strings.Index(item, " by @"); idx > 0 {
				item = strings.TrimSpace(item[:idx])
			}
			if item != "" {
				kept = append(kept, item)
			}
		}
	}
	if len(kept) > 5 {
		kept = kept[:5]
	}
	return strings.Join(kept, "\n")
}

func formatBytes(b int64) string {
	if b <= 0 {
		return "0 MB"
	}
	const mb = 1024 * 1024
	if b >= mb {
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	}
	return fmt.Sprintf("%.0f KB", float64(b)/1024.0)
}

// OpenURL opens a URL in the user's default browser.
func (a *App) OpenURL(target string) {
	if a.ctx != nil && (strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://")) {
		wailsruntime.BrowserOpenURL(a.ctx, target)
	}
}

func isNewerVersion(latest, current string) bool {
	lParts := strings.Split(strings.TrimPrefix(latest, "v"), ".")
	cParts := strings.Split(strings.TrimPrefix(current, "v"), ".")
	maxLen := len(lParts)
	if len(cParts) > maxLen {
		maxLen = len(cParts)
	}
	for i := 0; i < maxLen; i++ {
		var lv, cv int
		if i < len(lParts) {
			lv, _ = strconv.Atoi(strings.SplitN(lParts[i], "-", 2)[0])
		}
		if i < len(cParts) {
			cv, _ = strconv.Atoi(strings.SplitN(cParts[i], "-", 2)[0])
		}
		if lv > cv {
			return true
		}
		if lv < cv {
			return false
		}
	}
	return false
}
