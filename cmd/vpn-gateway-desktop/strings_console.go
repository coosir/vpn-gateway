//go:build desktop

package main

// The console's own words, beside the tray's: merged into the one table at
// start, so a key is looked up, and checked for both languages, in one place.
var consoleStrings = map[string]map[string]string{
	"zh": {
		"on": "开", "off": "关", "add": "添加", "apply": "应用", "revert": "还原", "cancel": "取消",
		"save": "保存", "saved": "已保存", "error.title": "操作失败",

		"page.home": "概览", "page.nodes": "节点", "page.rules": "代理规则",
		"page.gateway": "企业网关", "page.requests": "请求", "page.settings": "设置",

		"home.mode": "出站模式", "home.proxy": "代理节点", "home.proxy.change": "更换",
		"home.proxy.now": "当前使用：%s", "home.gateway": "企业网关", "home.gateway.setup": "去配置",
		"home.gateway.import": "导入管理员下发的配置包后即可访问内网。", "home.ingress": "接入方式",

		"mode.rule": "规则", "mode.global": "全局", "mode.direct": "直连",
		"mode.rule.detail":   "按代理规则分流，未命中的流量直连。",
		"mode.global.detail": "除内网外，所有流量经代理节点。",
		"mode.direct.detail": "所有流量直连，只有企业网关的路由走隧道。",

		"node.auto": "自动选择", "node.auto.detail": "定期测速，使用延迟最低的节点。",
		"node.direct": "直连", "node.direct.detail": "不经过任何代理节点。",
		"node.proxy": "代理（当前节点）", "node.block": "拦截", "node.timeout": "超时",

		"nodes.title": "节点（%d）", "nodes.empty": "还没有节点。添加分享链接或订阅。",
		"nodes.unsupported": "不支持", "nodes.delete": "删除节点", "nodes.ping": "全部测速",
		"nodes.add": "添加节点", "nodes.add.detail": "粘贴节点的分享链接。", "nodes.added": "节点已添加",

		"subs.title": "订阅", "subs.empty": "还没有订阅。", "subs.add": "添加订阅",
		"subs.add.detail": "订阅地址会每 24 小时自动更新一次。", "subs.added": "订阅已添加",
		"subs.update": "立即更新", "subs.updated": "订阅已更新", "subs.delete": "删除订阅",
		"subs.url": "订阅地址", "subs.name": "名称", "subs.name.placeholder": "名称（可选）",
		"subs.nodes": "%d 个节点", "subs.fetched": "更新于%s", "subs.usage": "已用 %s / %s", "subs.expires": "%s 到期",

		"time.now": "刚刚", "time.minutes": " %d 分钟前", "time.hours": " %d 小时前", "time.days": " %d 天前",

		"rules.title": "规则（%d）", "rules.empty": "还没有规则，所有流量按出站模式处理。",
		"rules.footer": "从上到下匹配，命中第一条即停止。", "rules.inactive": "当前是「%s」模式，代理规则不生效。",
		"rules.applied": "规则已应用", "rules.unsaved": "有未应用的修改", "rules.enabled": "启用",
		"rules.up": "上移", "rules.down": "下移", "rules.delete": "删除规则",
		"rules.add": "添加规则", "rules.kind": "匹配方式", "rules.value": "匹配内容", "rules.outbound": "出站",
		"rules.nodes":              "节点",
		"rules.kind.domain_suffix": "域名后缀", "rules.kind.domain_suffix.hint": "example.com, google.com",
		"rules.kind.domain": "完整域名", "rules.kind.domain.hint": "www.example.com",
		"rules.kind.domain_keyword": "域名关键字", "rules.kind.domain_keyword.hint": "google",
		"rules.kind.ip_cidr": "IP 网段", "rules.kind.ip_cidr.hint": "10.0.0.0/8",
		"rules.kind.geosite": "GeoSite", "rules.kind.geosite.hint": "geolocation-!cn",
		"rules.kind.geoip": "GeoIP", "rules.kind.geoip.hint": "cn",
		"rules.kind.process_name": "进程名", "rules.kind.process_name.hint": "chrome.exe",
		"rules.kind.port": "端口", "rules.kind.port.hint": "443, 8443",

		"gateway.status": "状态", "gateway.unconfigured": "未配置企业网关", "gateway.off": "已关闭",
		"gateway.idle": "未连接", "gateway.connecting": "连接中…", "gateway.connected": "已连接",
		"gateway.failed": "连接失败", "tunnel.off": "未使用",
		"gateway.bundle": "配置包", "gateway.bundle.footer": "配置包由管理员在网关管理面板生成，包含服务器地址与证书。",
		"gateway.bundle.paste": "粘贴配置包", "gateway.bundle.pick": "选择文件…", "gateway.bundle.type": "配置包",
		"gateway.bundle.import": "导入", "gateway.imported": "配置包已导入",
		"gateway.account": "账号", "gateway.account.footer": "登录网关所用的账号，保存在本机的配置文件中。",
		"gateway.username": "用户名", "gateway.password": "密码",
		"gateway.options": "路由", "gateway.onfailure": "隧道离线时",
		"gateway.onfailure.detail": "去往离线隧道的流量直连还是拦截。",
		"gateway.autoroutes":       "自动路由", "gateway.autoroutes.detail": "使用网关下发的内网网段。",
		"gateway.autodomains": "自动域名", "gateway.autodomains.detail": "使用网关下发的内网域名与 DNS。",

		"requests.record": "记录请求", "requests.filter": "按域名、规则或出站筛选",
		"requests.clear": "清空", "requests.off": "记录已关闭，打开后会显示最近的连接。",
		"requests.empty": "暂无请求。", "requests.blocked": "已拦截",

		"settings.tun": "TUN 模式", "settings.tun.detail": "接管整台电脑的流量。",
		"settings.tun.footer": "修改后服务会重新启动网络，连接会短暂中断。",
		"settings.tun.strict": "严格路由", "settings.tun.strict.detail": "防止流量绕过 TUN 网卡。",
		"settings.tun.stack": "网络栈", "settings.tun.stack.default": "默认（%s）",
		"settings.tun.iface": "出口网卡", "settings.tun.iface.auto": "自动",
		"settings.tun.iface.detail": "代理流量离开电脑所用的网卡。",
		"settings.tun.mtu":          "MTU",
		"settings.proxy":            "本地代理", "settings.proxy.detail": "HTTP 与 SOCKS5 混合端口。",
		"settings.proxy.footer": "供不走 TUN 的程序手动设置代理。", "settings.proxy.listen": "监听地址",
		"settings.dns": "DNS", "settings.dns.default": "国内 DNS", "settings.dns.remote": "远程 DNS",
		"settings.dns.footer": "内网域名始终使用网关下发的 DNS。",
		"settings.service":    "后台服务", "settings.service.footer": "网络由后台服务运行，关闭本应用不会断开连接。",
		"settings.service.version": "服务版本", "settings.service.app": "应用版本", "settings.service.config": "配置文件",
		"settings.service.reinstall": "重新安装", "settings.service.reinstall.button": "重新安装",
		"settings.service.reinstall.detail": "用本应用附带的版本替换后台服务。",
		"settings.service.uninstall":        "卸载服务", "settings.service.uninstall.button": "卸载",
		"settings.service.uninstall.detail":         "停止并移除后台服务，配置文件会保留。",
		"settings.service.uninstall.confirm":        "卸载后台服务？",
		"settings.service.uninstall.confirm.detail": "所有连接都会断开，直到重新安装服务。",

		"prompt.send": "提交", "prompt.skip": "稍后", "prompt.open": "在浏览器中打开",
		"prompt.expires": "%s 后过期", "prompt.expired": "已过期",
		"prompt.captcha.clicks": "已点击 %d 处", "prompt.captcha.reset": "重新点击",
		"prompt.sso.title":     "单点登录",
		"prompt.generic.title": "需要验证", "prompt.generic.detail": "网关要求完成安全二次验证。",
		"prompt.sms.title": "短信验证码", "prompt.sms.detail": "输入发送到手机上的验证码。",
		"prompt.totp.title": "动态口令", "prompt.totp.detail": "输入身份验证器上的 6 位口令。",
		"prompt.captcha.title": "图形验证", "prompt.captcha.detail": "按提示依次点击图片。",
		"prompt.url.title": "网页登录", "prompt.url.detail": "在浏览器中完成登录，再把跳转后的地址粘贴到这里。",
		"prompt.password.title": "密码", "prompt.password.detail": "输入网关账号的密码。",
		"prompt.vnc.title": "图形界面登录", "prompt.vnc.detail": "请联系管理员在网关管理面板的「画面」里完成图形登录。",
	},
	"en": {
		"on": "On", "off": "Off", "add": "Add", "apply": "Apply", "revert": "Revert", "cancel": "Cancel",
		"save": "Save", "saved": "Saved", "error.title": "That did not work",

		"page.home": "Overview", "page.nodes": "Nodes", "page.rules": "Proxy rules",
		"page.gateway": "Gateway", "page.requests": "Requests", "page.settings": "Settings",

		"home.mode": "Outbound mode", "home.proxy": "Proxy node", "home.proxy.change": "Change",
		"home.proxy.now": "In use: %s", "home.gateway": "Enterprise gateway", "home.gateway.setup": "Set up",
		"home.gateway.import": "Import the bundle your administrator issued to reach the intranet.", "home.ingress": "How traffic enters",

		"mode.rule": "Rule", "mode.global": "Global", "mode.direct": "Direct",
		"mode.rule.detail":   "Traffic follows the proxy rules; whatever matches none goes direct.",
		"mode.global.detail": "Everything but the intranet goes through the proxy node.",
		"mode.direct.detail": "Everything goes direct; only the gateway's routes use the tunnels.",

		"node.auto": "Automatic", "node.auto.detail": "Tests latency regularly and uses the fastest node.",
		"node.direct": "Direct", "node.direct.detail": "Through no proxy node at all.",
		"node.proxy": "Proxy (current node)", "node.block": "Block", "node.timeout": "timeout",

		"nodes.title": "Nodes (%d)", "nodes.empty": "No nodes yet. Add a share link or a subscription.",
		"nodes.unsupported": "Unsupported", "nodes.delete": "Delete node", "nodes.ping": "Test all",
		"nodes.add": "Add node", "nodes.add.detail": "Paste the node's share link.", "nodes.added": "Node added",

		"subs.title": "Subscriptions", "subs.empty": "No subscriptions yet.", "subs.add": "Add subscription",
		"subs.add.detail": "A subscription is fetched again every 24 hours.", "subs.added": "Subscription added",
		"subs.update": "Update now", "subs.updated": "Subscription updated", "subs.delete": "Delete subscription",
		"subs.url": "Address", "subs.name": "Name", "subs.name.placeholder": "Name (optional)",
		"subs.nodes": "%d nodes", "subs.fetched": "updated %s", "subs.usage": "%s of %s used", "subs.expires": "expires %s",

		"time.now": "just now", "time.minutes": "%d min ago", "time.hours": "%d h ago", "time.days": "%d days ago",

		"rules.title": "Rules (%d)", "rules.empty": "No rules yet; all traffic follows the outbound mode.",
		"rules.footer": "Matched top to bottom; the first match wins.", "rules.inactive": "The mode is %s, so proxy rules do not apply.",
		"rules.applied": "Rules applied", "rules.unsaved": "Changes not applied yet", "rules.enabled": "Enabled",
		"rules.up": "Move up", "rules.down": "Move down", "rules.delete": "Delete rule",
		"rules.add": "Add a rule", "rules.kind": "Match on", "rules.value": "Match", "rules.outbound": "Outbound",
		"rules.nodes":              "Nodes",
		"rules.kind.domain_suffix": "Domain suffix", "rules.kind.domain_suffix.hint": "example.com, google.com",
		"rules.kind.domain": "Full domain", "rules.kind.domain.hint": "www.example.com",
		"rules.kind.domain_keyword": "Domain keyword", "rules.kind.domain_keyword.hint": "google",
		"rules.kind.ip_cidr": "IP range", "rules.kind.ip_cidr.hint": "10.0.0.0/8",
		"rules.kind.geosite": "GeoSite", "rules.kind.geosite.hint": "geolocation-!cn",
		"rules.kind.geoip": "GeoIP", "rules.kind.geoip.hint": "cn",
		"rules.kind.process_name": "Process name", "rules.kind.process_name.hint": "chrome.exe",
		"rules.kind.port": "Port", "rules.kind.port.hint": "443, 8443",

		"gateway.status": "Status", "gateway.unconfigured": "No enterprise gateway", "gateway.off": "Off",
		"gateway.idle": "Not connected", "gateway.connecting": "Connecting…", "gateway.connected": "Connected",
		"gateway.failed": "Connection failed", "tunnel.off": "Not used",
		"gateway.bundle": "Bundle", "gateway.bundle.footer": "Your administrator makes the bundle in the gateway's admin panel; it holds the server's address and certificate.",
		"gateway.bundle.paste": "Paste a bundle", "gateway.bundle.pick": "Choose a file…", "gateway.bundle.type": "Gateway bundle",
		"gateway.bundle.import": "Import", "gateway.imported": "Bundle imported",
		"gateway.account": "Account", "gateway.account.footer": "The account that signs in to the gateway, kept in this computer's configuration file.",
		"gateway.username": "Username", "gateway.password": "Password",
		"gateway.options": "Routing", "gateway.onfailure": "When a tunnel is down",
		"gateway.onfailure.detail": "Send its traffic direct, or block it.",
		"gateway.autoroutes":       "Automatic routes", "gateway.autoroutes.detail": "Use the intranet ranges the gateway announces.",
		"gateway.autodomains": "Automatic domains", "gateway.autodomains.detail": "Use the intranet domains and DNS the gateway announces.",

		"requests.record": "Record requests", "requests.filter": "Filter by domain, rule or outbound",
		"requests.clear": "Clear", "requests.off": "Recording is off; turn it on to see recent connections.",
		"requests.empty": "No requests yet.", "requests.blocked": "blocked",

		"settings.tun": "TUN mode", "settings.tun.detail": "Takes over the whole computer's traffic.",
		"settings.tun.footer": "Changing these restarts the service's network; connections drop briefly.",
		"settings.tun.strict": "Strict route", "settings.tun.strict.detail": "Keeps traffic from going around the TUN interface.",
		"settings.tun.stack": "Stack", "settings.tun.stack.default": "Default (%s)",
		"settings.tun.iface": "Outbound interface", "settings.tun.iface.auto": "Automatic",
		"settings.tun.iface.detail": "The interface proxied traffic leaves the computer by.",
		"settings.tun.mtu":          "MTU",
		"settings.proxy":            "Local proxy", "settings.proxy.detail": "A mixed HTTP and SOCKS5 port.",
		"settings.proxy.footer": "For programs set to use a proxy by hand rather than through TUN.", "settings.proxy.listen": "Listen address",
		"settings.dns": "DNS", "settings.dns.default": "Domestic DNS", "settings.dns.remote": "Remote DNS",
		"settings.dns.footer": "Intranet domains always use the DNS the gateway announces.",
		"settings.service":    "Background service", "settings.service.footer": "The background service runs the network; quitting this application leaves the connection up.",
		"settings.service.version": "Service version", "settings.service.app": "Application version", "settings.service.config": "Configuration file",
		"settings.service.reinstall": "Reinstall", "settings.service.reinstall.button": "Reinstall",
		"settings.service.reinstall.detail": "Replace the service with the version this application carries.",
		"settings.service.uninstall":        "Uninstall the service", "settings.service.uninstall.button": "Uninstall",
		"settings.service.uninstall.detail":         "Stops and removes the service; the configuration stays.",
		"settings.service.uninstall.confirm":        "Uninstall the background service?",
		"settings.service.uninstall.confirm.detail": "Every connection drops until the service is installed again.",

		"prompt.send": "Submit", "prompt.skip": "Later", "prompt.open": "Open in browser",
		"prompt.expires": "Expires in %s", "prompt.expired": "Expired",
		"prompt.captcha.clicks": "%d clicks", "prompt.captcha.reset": "Start over",
		"prompt.sso.title":     "Single sign-on",
		"prompt.generic.title": "Verification needed", "prompt.generic.detail": "The gateway asks for multi-factor authentication.",
		"prompt.sms.title": "SMS code", "prompt.sms.detail": "Enter the code sent to your phone.",
		"prompt.totp.title": "One-time code", "prompt.totp.detail": "Enter the 6-digit code from your authenticator.",
		"prompt.captcha.title": "Picture check", "prompt.captcha.detail": "Click the picture in the order asked.",
		"prompt.url.title": "Sign in on the web", "prompt.url.detail": "Sign in in the browser, then paste the address it ends on here.",
		"prompt.password.title": "Password", "prompt.password.detail": "Enter the password of your gateway account.",
		"prompt.vnc.title": "Graphical login", "prompt.vnc.detail": "Ask an administrator to finish the graphical login from the gateway admin page.",
	},
}

func init() {
	for lang, table := range consoleStrings {
		for k, v := range table {
			if _, dup := trayStrings[lang][k]; dup {
				panic("console string " + k + " is already a tray string")
			}
			trayStrings[lang][k] = v
		}
	}
}
