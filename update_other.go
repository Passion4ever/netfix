//go:build !darwin && !windows

package main

import (
	"context"
	"fmt"
)

func cleanupOldUpdateArtifacts() {}

func applyDownloadedUpdate(ctx context.Context, downloadedPath string) (UpdateApplyResult, bool, error) {
	return UpdateApplyResult{}, false, fmt.Errorf("当前系统暂不支持应用内自动替换，请手动下载")
}
