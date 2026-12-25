//go:build desktop

package main

// consoleStrings are the console's words the web interface did not have, or
// wrote into its markup rather than its table.
var consoleStrings = map[string]map[string]string{
	"zh": {
		"lang.name":   "中文",
		"theme.auto":  "系统",
		"theme.light": "浅色",
		"theme.dark":  "深色",

		"service.state":                "状态",
		"service.runningShort":         "运行中",
		"service.versions":             "服务 %v · 应用 %v",
		"service.configFile":           "配置文件：%v",
		"service.uninstallConfirm":     "卸载后台服务？",
		"service.uninstallConfirmDesc": "停止并移除后台服务后，所有连接都会断开，直到重新安装服务。配置文件会保留。",
		"service.notAnswering":         "后台服务没有响应",

		"service.tooOld": "后台服务版本过旧，不支持这个操作，请先更新服务。",

		"setup.beside":     "把 client.json 放在程序所在的目录，首次打开时会自动导入。",
		"setup.found":      "程序目录中有一个 client.json：%v",
		"setup.foundUse":   "导入这个文件",
		"setup.autoDone":   "已自动导入 %v",
		"setup.autoFailed": "%v 无法导入：%v",

		"nodes.deleteConfirm": "删除 %v？",
		"setup.command":       "vgctl -config /etc/vpn-gateway/config.yaml client-config > client.json",
	},
	"en": {
		"lang.name":   "EN",
		"theme.auto":  "Auto",
		"theme.light": "Light",
		"theme.dark":  "Dark",

		"service.state":                "Status",
		"service.runningShort":         "Running",
		"service.versions":             "Service %v · application %v",
		"service.configFile":           "Configuration: %v",
		"service.uninstallConfirm":     "Uninstall the background service?",
		"service.uninstallConfirmDesc": "Every connection drops once the service is stopped and removed, until it is installed again. The configuration stays.",
		"service.notAnswering":         "The background service is not answering",

		"service.tooOld": "The background service is too old for this. Update it first.",

		"setup.beside":     "A client.json in the same folder as this application is imported by itself the first time it opens.",
		"setup.found":      "There is a client.json beside this application: %v",
		"setup.foundUse":   "Import this file",
		"setup.autoDone":   "Imported %v",
		"setup.autoFailed": "Could not import %v: %v",

		"nodes.deleteConfirm": "Delete %v?",
		"setup.command":       "vgctl -config /etc/vpn-gateway/config.yaml client-config > client.json",
	},
}

// The window's strings join the tray's at start, so a key is looked up, and
// checked for both languages, in one place. A key in two tables is a mistake
// that would show one of them by chance.
func init() {
	for _, table := range []map[string]map[string]string{webStrings, consoleStrings} {
		for lang, words := range table {
			for k, v := range words {
				if _, dup := trayStrings[lang][k]; dup {
					panic("console string " + k + " is defined twice")
				}
				trayStrings[lang][k] = v
			}
		}
	}
}
