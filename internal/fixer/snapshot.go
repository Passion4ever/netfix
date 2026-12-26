package fixer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"network-fixer/internal/model"
	"network-fixer/internal/platform"
)

// DefaultSnapshotDir returns ~/.config/netfix/snapshots.
func DefaultSnapshotDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "netfix", "snapshots"), nil
}

// CaptureSnapshot captures current DNS and proxy settings and persists them to disk.
func CaptureSnapshot(ctx context.Context, dir, serviceName, reason string) (model.Snapshot, error) {
	if dir == "" {
		var err error
		dir, err = DefaultSnapshotDir()
		if err != nil {
			return model.Snapshot{}, err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return model.Snapshot{}, err
	}

	dnsServers, isDHCP, err := platform.GetServiceDNS(ctx, serviceName)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("读取当前 DNS 失败: %w", err)
	}
	proxyState, err := platform.GetSystemProxy(ctx)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("读取当前系统代理失败: %w", err)
	}

	now := time.Now()
	snap := model.Snapshot{
		ID:          now.Format("20060102-150405"),
		CreatedAt:   now,
		Reason:      reason,
		ServiceName: serviceName,
		DNSServers:  dnsServers,
		IsDHCPDNS:   isDHCP,
		SystemProxy: proxyState,
	}

	if err := SaveSnapshot(dir, snap); err != nil {
		return model.Snapshot{}, err
	}
	return snap, nil
}

// SaveSnapshot writes a snapshot JSON file into dir.
func SaveSnapshot(dir string, snap model.Snapshot) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, snap.ID+".json")
	return os.WriteFile(path, data, 0o600)
}

// ListSnapshots returns saved snapshots sorted newest first.
func ListSnapshots(dir string) ([]model.Snapshot, error) {
	if dir == "" {
		var err error
		dir, err = DefaultSnapshotDir()
		if err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var snaps []model.Snapshot
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var s model.Snapshot
		if err := json.Unmarshal(data, &s); err == nil {
			snaps = append(snaps, s)
		}
	}
	sort.Slice(snaps, func(i, j int) bool {
		return snaps[i].CreatedAt.After(snaps[j].CreatedAt)
	})
	return snaps, nil
}

// LoadSnapshot loads a specific snapshot by ID, or the latest one if id is "" or "latest".
func LoadSnapshot(dir, id string) (model.Snapshot, error) {
	snaps, err := ListSnapshots(dir)
	if err != nil {
		return model.Snapshot{}, err
	}
	if len(snaps) == 0 {
		return model.Snapshot{}, errors.New("未找到任何历史网络快照")
	}
	if id == "" || id == "latest" {
		return snaps[0], nil
	}
	for _, s := range snaps {
		if s.ID == id {
			return s, nil
		}
	}
	return model.Snapshot{}, fmt.Errorf("未找到 ID 为 %q 的快照", id)
}
