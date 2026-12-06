# 项目执行规则

这些是本仓库固定的工作方式，除非当次明确另有说明，一律按此执行。

## 1. 客户端编译：默认只编译 Windows

```
make windows
```

产物在 `dist/windows-amd64/`（`vpn-gateway-desktop.exe` 内含 `vpn-gateway.exe`）。

macOS 的 `make app` / `make desktop`、Linux 的桌面构建，只有在明确要求时才做。

## 2. agent 变化：构建 docker 镜像，默认只 amd64 并推送

改动涉及 `cmd/vg-agent/`、被 agent 引用的 `internal/`、`pkg/`，或 `images/*/Dockerfile`（`images/inode-base/`、`images/forticlient-base/` 除外）时：

```
make push PLATFORMS=linux/amd64
```

发布 `mock`、`sangfor`、`openconnect`、`inode` 四个镜像到自建仓库 `192.168.2.32:5000/vpn-gateway/vg-*:latest`（HTTP，非 HTTPS）。
`inode` 基于 `192.168.2.32:5000/vpn-gateway/vg-inode-base` 构建，固定只构建 amd64，不需要安装包。

`vg-inode-base`（H3C 客户端 + 系统依赖）只在明确要求时手动构建：
`make push-inode-base`，需要 `images/inode-base/` 下的 H3C 安装包（git 忽略）。
`images/inode-base/` 有改动时也只按要求构建，不随 agent 变化推送。
`vg-forticlient-base`（Debian + 桌面、浏览器、FortiClient 依赖库，不含 Fortinet 的东西）同样只在明确要求或
`images/forticlient-base/` 有改动时手动构建：`make push-forticlient-base`。
`vg-forticlient` 基于它构建，只加 FortiClient、桌面配置和 agent：`make push-forticlient`（不在 `make push` 里）。
需要 arm64 时才去掉 `PLATFORMS` 覆盖（默认值是 amd64+arm64）。

## 3. 每完成一个需求变更：升 build 号 → 编译 → 提交并推送

顺序固定：

1. `internal/version/version.go` 里的 `Build` 加一（四位补零，如 `0046` → `0047`）；
   `Version` 只在明确要求发版时才动。
   纯文档变更（`*.md`、`docs/`、注释）不升 build，也不用编译，直接提交推送，
   提交类型用 `docs:`。
2. 编译验证：`make check`（build + vet + test）；涉及客户端时再按规则 1 编译 Windows；
   涉及 agent 时再按规则 2 构建并推送镜像。
3. 提交并推送到默认分支 `master`（origin: `git@github.com:coosir/vpn-gateway.git`）。

提交信息沿用现有格式，一句话描述行为变化，末尾带版本：

```
feat(agent): a gateway that signs you in through Microsoft (v1.0 build 0046)
fix(client): the window and the menu bar show the same thing (v1.0 build 0044)
```

scope 用 `agent` / `client` / `server` / `openconnect` 等，纯版本号变更用 `chore:`。

## 4. 服务端部署：默认使用 svr34

服务端以后默认部署到 SSH 主机 `svr34`（`192.168.2.34`），除非当次明确指定其他主机。
镜像仓库仍在 `svr12`（`192.168.2.32:5000`），不要随部署主机改动仓库地址。
部署时同时核对配置文件和数据库中的隧道镜像地址，使用
`192.168.2.32:5000/vpn-gateway/vg-*:latest`；已有数据库时，隧道配置以数据库为准。
迁移或重部署必须备份并保留 `/etc/vpn-gateway/` 和 `/var/lib/vpn-gateway/`，包括数据库、
`secrets/`、`tls/`、`wanted/` 和 `tunnels/` 内的登录会话、设备身份、EMS 注册与浏览器状态。
目标已有成功连接的同名隧道时，保留其配置和持久化状态，不能用源主机的旧状态覆盖。
