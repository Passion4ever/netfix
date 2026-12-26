# NetFix

macOS & Windows 代理与 DNS 污染快速检测、一键修复工具（兼容 v2rayN / Clash / FlClash 等）。

## 下载

前往 [Releases](https://github.com/Passion4ever/netfix/releases) 下载对应版本：

- **macOS (Apple Silicon / M 芯片)**：`NetFix-macOS-arm64.zip`
- **macOS (Intel)**：`NetFix-macOS-amd64.zip`
- **Windows 10 / 11**：`NetFix-Windows-amd64.exe`（免安装，直接双击）

> macOS 首次打开如提示「无法验证开发者 / 已损坏」，在终端运行一次：
> ```bash
> xattr -cr /Applications/NetFix.app
> ```

## 按钮说明

- **一键修复**：优化 DNS 为 `223.5.5.5 / 119.29.29.29`、清理僵尸代理并刷缓存（不关正常代理）。
- **刷 DNS 缓存**：清理系统脏缓存（macOS 开启右上角「免密」后零弹窗）。
- **恢复直连**：退出代理与 TUN、关闭系统代理、恢复自动 DNS（酒店/校园网登认证页用；重开代理后自动切回防污染 DNS）。

## 发版

```bash
git tag v1.0.1 && git push origin v1.0.1
```
