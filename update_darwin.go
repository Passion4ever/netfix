//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func cleanupOldUpdateArtifacts() {
	// Clean up any leftover backup/staged bundle from a prior update in the same parent dir.
	if appPath, ok := currentMacAppBundlePath(); ok {
		parent := filepath.Dir(appPath)
		base := filepath.Base(appPath)
		_ = os.RemoveAll(filepath.Join(parent, "."+base+".old"))
		_ = os.RemoveAll(filepath.Join(parent, "."+base+".new"))
	}
}

func currentMacAppBundlePath() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return findAppBundleFromExecutable(exe)
}

func findAppBundleFromExecutable(exePath string) (string, bool) {
	dir := filepath.Dir(exePath)
	for i := 0; i < 6; i++ {
		if strings.HasSuffix(dir, ".app") {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", false
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".netfix-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func applyDownloadedUpdate(ctx context.Context, dmgPath string) (UpdateApplyResult, bool, error) {
	currentApp, inBundle := currentMacAppBundlePath()
	if !inBundle || !isDirWritable(filepath.Dir(currentApp)) {
		// Dev mode or non-writable install dir: open the downloaded DMG directly for drag-and-drop.
		_ = exec.Command("open", dmgPath).Start()
		return UpdateApplyResult{
			Success:    true,
			Restarting: false,
			Message:    "已下载并打开新版 DMG，请将 NetFix 拖入「应用程序」完成更新。",
		}, true, nil
	}

	mountDir := filepath.Join(filepath.Dir(dmgPath), "mnt")
	if err := os.MkdirAll(mountDir, 0o700); err != nil {
		return UpdateApplyResult{}, false, err
	}

	attachCmd := exec.CommandContext(ctx, "hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", mountDir, dmgPath)
	if out, err := attachCmd.CombinedOutput(); err != nil {
		return UpdateApplyResult{}, false, fmt.Errorf("挂载安装包失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	defer func() {
		_ = exec.Command("hdiutil", "detach", mountDir, "-force").Run()
	}()

	srcApp, err := findAppInsideDir(mountDir)
	if err != nil {
		return UpdateApplyResult{}, false, err
	}

	parentDir := filepath.Dir(currentApp)
	baseName := filepath.Base(currentApp)
	stagedApp := filepath.Join(parentDir, "."+baseName+".new")
	backupApp := filepath.Join(parentDir, "."+baseName+".old")
	_ = os.RemoveAll(stagedApp)
	_ = os.RemoveAll(backupApp)

	// Stage the complete new .app onto the same filesystem BEFORE quitting the running app.
	dittoCmd := exec.CommandContext(ctx, "ditto", srcApp, stagedApp)
	if out, err := dittoCmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(stagedApp)
		return UpdateApplyResult{}, false, fmt.Errorf("解压新版本失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	// Verify the copied bundle has an executable before swapping.
	macosDir := filepath.Join(stagedApp, "Contents", "MacOS")
	entries, err := os.ReadDir(macosDir)
	if err != nil || len(entries) == 0 {
		_ = os.RemoveAll(stagedApp)
		return UpdateApplyResult{}, false, fmt.Errorf("新版本安装包结构无效")
	}

	// Clear quarantine attribute so macOS does not show Gatekeeper warning after self-update.
	_ = exec.CommandContext(ctx, "xattr", "-cr", stagedApp).Run()

	// Write a tiny detached swap-and-relaunch script that waits for current PID to exit,
	// atomically swaps stagedApp into currentApp (with rollback on error), and opens the new app.
	scriptFile, err := os.CreateTemp("", "netfix-relaunch-*.sh")
	if err != nil {
		_ = os.RemoveAll(stagedApp)
		return UpdateApplyResult{}, false, err
	}
	scriptPath := scriptFile.Name()
	script := `#!/bin/sh
PID="$1"
OLD_APP="$2"
NEW_APP="$3"
BAK_APP="$4"

i=0
while kill -0 "$PID" 2>/dev/null && [ $i -lt 80 ]; do
  sleep 0.1
  i=$((i + 1))
done

rm -rf "$BAK_APP"
if mv "$OLD_APP" "$BAK_APP" && mv "$NEW_APP" "$OLD_APP"; then
  rm -rf "$BAK_APP"
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$OLD_APP" >/dev/null 2>&1 || true
  open -n "$OLD_APP"
else
  if [ -d "$BAK_APP" ] && [ ! -d "$OLD_APP" ]; then
    mv "$BAK_APP" "$OLD_APP"
  fi
  rm -rf "$NEW_APP"
  open -n "$OLD_APP"
fi
rm -f "$0"
`
	if _, err := scriptFile.WriteString(script); err != nil {
		_ = scriptFile.Close()
		_ = os.Remove(scriptPath)
		_ = os.RemoveAll(stagedApp)
		return UpdateApplyResult{}, false, err
	}
	_ = scriptFile.Close()
	_ = os.Chmod(scriptPath, 0o700)

	helper := exec.Command("/bin/sh", scriptPath, strconv.Itoa(os.Getpid()), currentApp, stagedApp, backupApp)
	helper.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := helper.Start(); err != nil {
		_ = os.Remove(scriptPath)
		_ = os.RemoveAll(stagedApp)
		return UpdateApplyResult{}, false, fmt.Errorf("启动更新替换进程失败: %w", err)
	}

	return UpdateApplyResult{
		Success:    true,
		Restarting: true,
		Message:    "更新完成，正在重启 NetFix...",
	}, false, nil
}

func findAppInsideDir(dir string) (string, error) {
	preferred := filepath.Join(dir, "NetFix.app")
	if st, err := os.Stat(preferred); err == nil && st.IsDir() {
		return preferred, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".app") {
			return filepath.Join(dir, e.Name()), nil
		}
	}
	return "", fmt.Errorf("安装包中未找到 .app 程序")
}
