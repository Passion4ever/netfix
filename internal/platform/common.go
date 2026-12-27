package platform

import (
	"sync/atomic"
)

var guiMode atomic.Bool

// SetGUIMode enables native OS elevation dialogs (macOS osascript / Windows UAC)
// instead of interactive terminal sudo prompts.
func SetGUIMode(enabled bool) {
	guiMode.Store(enabled)
}

// IsGUIMode reports whether GUI privilege elevation mode is enabled.
func IsGUIMode() bool {
	return guiMode.Load()
}

type proxyKeyword struct {
	keyword string
	label   string
}

var knownProxyKeywords = []proxyKeyword{
	{"sing-box", "sing-box"},
	{"v2rayn", "v2rayN"},
	{"xray", "xray"},
	{"v2ray", "v2ray"},
	{"mihomo", "mihomo"},
	{"clash-verge-service", "clash-verge-service"},
	{"clash-verge", "clash-verge"},
	{"clash", "clash"},
	{"flclash", "FlClash"},
	{"nekobox", "NekoBox"},
	{"nekoray", "NekoRay"},
	{"hiddify", "Hiddify"},
	{"karing", "Karing"},
	{"nyanpasu", "Clash Nyanpasu"},
	{"v2box", "V2Box"},
	{"sparkle", "Sparkle"},
	{"tailscaled", "tailscaled"},
	{"tailscale", "tailscale"},
	{"quantumult", "Quantumult X"},
	{"surge", "Surge"},
	{"shadowrocket", "Shadowrocket"},
}
