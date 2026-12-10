//go:build desktop

package main

import "fmt"

// The tray carries its own strings: it is drawn before the interface loads
// and has to be readable in the menu bar on its own.
var trayStrings = map[string]map[string]string{
	"zh": {
		"title":       "vpn-gateway",
		"description": "sing-box 代理客户端与企业网关",

		"open":       "打开控制台",
		"connect":    "连接",
		"disconnect": "断开",
		"quit":       "退出",

		"status.setup":       "尚未配置",
		"status.idle":        "未连接",
		"status.connecting":  "连接中…",
		"status.failed":      "连接失败",
		"status.connected":   "已连接",
		"status.up":          "%d/%d 条隧道在线",
		"status.unreachable": "后台服务没有响应",

		"tunnel.up":   "在线",
		"tunnel.down": "离线",

		"tip.setup":       "vpn-gateway — 打开窗口完成配置",
		"tip.idle":        "vpn-gateway — 未连接",
		"tip.connecting":  "vpn-gateway — 连接中",
		"tip.failed":      "vpn-gateway — 连接失败",
		"tip.connected":   "vpn-gateway — 已连接",
		"tip.ok":          "vpn-gateway — %d/%d 条隧道在线",
		"tip.unreachable": "vpn-gateway — 后台服务在运行，但界面连不上",

		"signon.title": "%s — 单点登录",
		"signon.done":  "登录完成，隧道正在连接。可以关闭这个窗口了。",
		"signon.lost":  "登录结果没能送回客户端：%s",

		"status.noservice": "后台服务未运行",
		"tip.noservice":    "vpn-gateway — 后台服务未运行，打开窗口处理",

		"service.outdated":        "后台服务版本为 %s，与本应用不一致，可能缺少部分功能。",
		"service.upgrade":         "更新服务",
		"service.later":           "以后再说",
		"service.outdated.detail": "本应用版本为 %s。更新需要输入一次管理员密码。",

		"lang": "zh",

		"uninstall":         "卸载后台服务…",
		"uninstall.confirm": "卸载后台服务？",
		"uninstall.detail":  "隧道和路由会随服务一起停止，直到再次安装服务前都不会有流量经过。配置文件会保留。",
		"uninstall.button":  "卸载",
		"cancel":            "取消",

		"setup.looking.title":      "正在查找后台服务…",
		"setup.unsupported.title":  "等待后台服务",
		"setup.unsupported.detail": "本平台上由系统启动后台服务（如 systemd 的 vpn-gateway 单元）。服务运行并开启界面后，这里会自动连上。",
		"setup.install.title":      "安装后台服务",
		"setup.install.detail":     "网络由后台服务负责：创建 TUN 网卡、修改路由、保持连接，开机自动运行。安装时需要输入一次管理员密码。",
		"setup.install.button":     "安装并启动",
		"setup.foreign.title":      "后台服务属于另一份配置",
		"setup.foreign.detail":     "已安装的后台服务运行的是另一份配置文件。重新安装后，它将改为运行这个应用的配置。",
		"setup.start.title":        "后台服务已停止",
		"setup.start.detail":       "后台服务已安装但没有运行，启动后即可连接。",
		"setup.start.button":       "启动服务",
		"setup.waiting.title":      "正在连接后台服务…",
		"setup.waiting.detail":     "服务已在运行，正在等它的界面响应。",
		"setup.busy":               "请稍候…",
	},
	"en": {
		"title":       "vpn-gateway",
		"description": "A sing-box client with an enterprise gateway",

		"open":       "Open console",
		"connect":    "Connect",
		"disconnect": "Disconnect",
		"quit":       "Quit",

		"status.setup":       "Not set up yet",
		"status.idle":        "Not connected",
		"status.connecting":  "Connecting…",
		"status.failed":      "Could not connect",
		"status.connected":   "Connected",
		"status.up":          "%d/%d tunnels up",
		"status.unreachable": "The service is not answering",

		"tunnel.up":   "up",
		"tunnel.down": "down",

		"tip.setup":       "vpn-gateway — open the window to set it up",
		"tip.idle":        "vpn-gateway — not connected",
		"tip.connecting":  "vpn-gateway — connecting",
		"tip.failed":      "vpn-gateway — could not connect",
		"tip.connected":   "vpn-gateway — connected",
		"tip.ok":          "vpn-gateway — %d/%d tunnels up",
		"tip.unreachable": "vpn-gateway — the background service is running but its interface cannot be reached",

		"signon.title": "%s — sign in",
		"signon.done":  "Signed in. The tunnel is connecting; you can close this window.",
		"signon.lost":  "The sign-on could not be handed back to the client: %s",

		"status.noservice": "The background service is not running",
		"tip.noservice":    "vpn-gateway — the background service is not running; open the window",

		"service.outdated":        "The background service is version %s, which does not match this application. Some features may be missing.",
		"service.upgrade":         "Update service",
		"service.later":           "Not now",
		"service.outdated.detail": "This application is version %s. Updating asks for an administrator password once.",

		"lang": "en",

		"uninstall":         "Uninstall background service…",
		"uninstall.confirm": "Uninstall the background service?",
		"uninstall.detail":  "The tunnels and routes stop with it, and nothing carries traffic until the service is installed again. The configuration is kept.",
		"uninstall.button":  "Uninstall",
		"cancel":            "Cancel",

		"setup.looking.title":      "Looking for the background service…",
		"setup.unsupported.title":  "Waiting for the background service",
		"setup.unsupported.detail": "On this platform the system starts the background service (for example the vpn-gateway systemd unit). Once it runs with its interface on, this connects by itself.",
		"setup.install.title":      "Install the background service",
		"setup.install.detail":     "The background service runs the network: it brings up the TUN interface, changes the routes and keeps the connection, and starts with the computer. Installing it asks for an administrator password once.",
		"setup.install.button":     "Install and start",
		"setup.foreign.title":      "The background service belongs to another configuration",
		"setup.foreign.detail":     "The installed service runs a different configuration file. Installing it again makes it run this application's configuration.",
		"setup.start.title":        "The background service is stopped",
		"setup.start.detail":       "The service is installed but not running. Start it to connect.",
		"setup.start.button":       "Start service",
		"setup.waiting.title":      "Connecting to the background service…",
		"setup.waiting.detail":     "The service is running; waiting for its interface to answer.",
		"setup.busy":               "Please wait…",
	},
}

// translator returns a lookup for one language, falling back to English for
// anything that language is missing.
//
// A missing string comes back as its own key rather than as nothing. A blank
// menu entry looks like a bug in the application; a visible key says which
// string is absent.
func translator(lang string) func(string, ...any) string {
	table, ok := trayStrings[lang]
	if !ok {
		table = trayStrings["en"]
	}
	return func(key string, args ...any) string {
		s, ok := table[key]
		if !ok {
			s, ok = trayStrings["en"][key]
		}
		if !ok {
			return key
		}
		if len(args) == 0 {
			return s
		}
		return fmt.Sprintf(s, args...)
	}
}
