package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// UpdateInfo describes whether a newer GitHub release is available.
type UpdateInfo struct {
	HasUpdate      bool   `json:"has_update"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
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

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 4 * time.Second, Transport: tr}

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
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return info
	}

	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	if latest != "" && isNewerVersion(latest, appVersion) {
		info.HasUpdate = true
		info.LatestVersion = latest
		info.ReleaseURL = rel.HTMLURL
	}
	return info
}

// OpenURL opens a URL in the user's default browser.
func (a *App) OpenURL(target string) {
	if a.ctx != nil && (strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://")) {
		runtime.BrowserOpenURL(a.ctx, target)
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
