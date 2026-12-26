//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
)

func cleanupOldUpdateArtifacts() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	_ = os.Remove(exe + ".old")
	_ = os.Remove(exe + ".new")
}

func verifyPEExecutable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("安装包读取失败: %w", err)
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return fmt.Errorf("下载文件不是有效的 Windows 可执行程序")
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func applyDownloadedUpdate(ctx context.Context, downloadedExe string) (UpdateApplyResult, bool, error) {
	if err := verifyPEExecutable(downloadedExe); err != nil {
		return UpdateApplyResult{}, false, err
	}

	exePath, err := os.Executable()
	if err != nil {
		return UpdateApplyResult{}, false, fmt.Errorf("定位当前程序路径失败: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	stagedPath := exePath + ".new"
	backupPath := exePath + ".old"
	_ = os.Remove(stagedPath)
	_ = os.Remove(backupPath)

	// Fast path: directory is writable (portable exe on Desktop / Downloads / user folder).
	// Windows allows renaming a running .exe in place, so we can swap atomically without UAC!
	if err := copyFile(downloadedExe, stagedPath); err == nil {
		if err := os.Rename(exePath, backupPath); err != nil {
			_ = os.Remove(stagedPath)
			return UpdateApplyResult{}, false, fmt.Errorf("重命名旧版本失败: %w", err)
		}
		if err := os.Rename(stagedPath, exePath); err != nil {
			// Roll back immediately so the user is never left without an executable.
			_ = os.Rename(backupPath, exePath)
			_ = os.Remove(stagedPath)
			return UpdateApplyResult{}, false, fmt.Errorf("替换新版本失败: %w", err)
		}

		cmd := exec.Command(exePath)
		cmd.Dir = filepath.Dir(exePath)
		if err := cmd.Start(); err != nil {
			// Roll back if new binary fails to launch.
			_ = os.Remove(exePath)
			_ = os.Rename(backupPath, exePath)
			return UpdateApplyResult{}, false, fmt.Errorf("启动新版本失败: %w", err)
		}
		return UpdateApplyResult{
			Success:    true,
			Restarting: true,
			Message:    "更新完成，正在重启 NetFix...",
		}, false, nil
	}

	// Fallback for protected directories (e.g. C:\Program Files): elevated PowerShell swap after exit.
	safeSrc := strings.ReplaceAll(downloadedExe, "'", "''")
	safeDst := strings.ReplaceAll(exePath, "'", "''")
	script := fmt.Sprintf(`
$pidToWait = %d
for ($i = 0; $i -lt 80; $i++) {
  if (-not (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 100
}
Copy-Item -LiteralPath '%s' -Destination '%s' -Force -ErrorAction Stop
Start-Process -FilePath '%s'
Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue
`, os.Getpid(), safeSrc, safeDst, safeDst, safeSrc)

	encodedInner := encodeUTF16LEBase64(script)
	wrapper := fmt.Sprintf(`Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','%s'`, encodedInner)
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodeUTF16LEBase64(wrapper))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		return UpdateApplyResult{}, false, fmt.Errorf("请求管理员权限更新失败: %w", err)
	}

	return UpdateApplyResult{
		Success:    true,
		Restarting: true,
		Message:    "已启动更新安装，正在重启 NetFix...",
	}, true, nil
}

func encodeUTF16LEBase64(s string) string {
	u16 := utf16.Encode([]rune(s))
	b := make([]byte, len(u16)*2)
	for i, v := range u16 {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}
