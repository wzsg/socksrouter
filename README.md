# SocksRouter

按用户选择出口的 SOCKS5 路由服务，支持 TCP CONNECT 代理，内置 Vue 3 管理后台。Go 同时提供 Web 和代理服务，使用 SQLite 持久化。仅支持一个服务实例独占一个数据目录。

## 部署

安装 Docker 和 Compose，在项目根目录运行以下命令。

```sh
# 新部署时按需复制。已有 .env 请保留。
test -f .env || cp .env.example .env
docker compose up -d --build
docker compose ps
docker compose logs --tail 50
```

使用示例环境文件时，打开 http://127.0.0.1:18080 。不使用环境文件时管理端口默认为 8080。代理地址为 127.0.0.1:1080 。两个端口默认只对本机开放。镜像使用非 root 用户 10001。

首次访问会进入 /setup，设置唯一管理员账号和至少 8 位密码，完成后在 /login 登录。没有默认密码。初始化后禁止再次注册。请在受信任网络内完成首次设置，任何能访问未初始化后台的人都能先行注册。管理员会话有效期 12 小时，修改密码或重启服务会注销所有会话。妥善保存密码，本版没有找回入口。

远程服务器建议通过 SSH 隧道访问管理端口，例如在自己的电脑执行以下命令。

```sh
ssh -N -L 18080:127.0.0.1:18080 -L 1080:127.0.0.1:1080 user@server
```

要在专网中提供代理，修改 .env 中的 SOCKS_BIND 为宿主机的专网 IP 和端口，再运行 docker compose up -d。做好来源访问控制。SOCKS5 用户认证及 HTTP 上游认证没有传输加密，建议使用 VPN 或其他受保护的链路。管理端需要外网访问时请配置 HTTPS 反向代理，保留 Host 并设置 X-Forwarded-Proto。

## 使用

1. 在“上游代理”添加 SOCKS5 或 HTTP CONNECT 节点，填写域名或 IP、端口和可选认证信息。容器内的 127.0.0.1 指向容器自身。点击检测会经该节点与 example.com:443 建立 TLS 连接，结果包含整个过程耗时。
2. 在“用户管理”创建独立代理账号，为其选择“本机直连”或一个上游。管理员账号不能直接用作代理账号。直连使用容器的默认出站路由。指定节点时域名交给上游解析，节点禁用或连接失败会拒绝新连接。更改出口仅影响新连接，编辑用户时可勾选断开现有连接。删除节点前先迁移关联用户。
3. 客户端选择 SOCKS5 并开启代理端域名解析。可用 curl 测试，替换 alice 为代理用户名，按提示输入密码。

```sh
curl --proxy socks5h://127.0.0.1:1080 --proxy-user alice https://example.com/
```

4. 在线连接每 2 秒刷新。可断开单条连接、让用户下线或禁用账号。下线允许重连，禁用会持续拒绝访问。到期日包括所选当天，按上海时间计算。额度为上传与下载有效载荷之和，1 GB 按 1024³ 字节计算，0 代表无限制。
5. 流量按小时保存，最多保留约 365 天，按传输时的用户名和出口名汇总。改名后旧数据保留原名，同名复用会在报表中合并。手动重置额度不会删除历史。每 10 秒批量落盘，意外关机可能损失最近一批数据。日志仅保留最近 500 条事件，默认关闭历史目标地址记录。

直连会过滤常见私网、本地和链路本地目标。上游解析的域名须在上游另行限制，容器也无法辨识宿主机全部地址，请结合网络出口防火墙使用。仅支持 TCP，不支持 UDP、BIND、自动节点切换或独立限速。

## 数据与更新

Compose 命名卷 data 挂载至 /data，包含 socksrouter.db、可能存在的 SQLite 辅助文件及 master.key。管理员与用户密码用 Argon2id 保存，上游密码用 AES-GCM 加密。整个卷包含解密密钥，备份应加密并限制访问权限。不要使用 docker compose down -v 删除持久化数据。

```sh
umask 077
docker compose stop
docker compose cp socksrouter:/data/. "./backup-$(date +%Y%m%d-%H%M%S)"
docker compose start
# 更新源码后重新构建
docker compose up -d --build
```

恢复时在服务停止状态将整份备份复制到空数据卷，确保文件归 UID 10001 所有，再启动服务。

## 本地开发

使用 Go 1.26.4 或更新版本、Node.js 24。前端构建结果由 go:embed 嵌入，修改前端后需要重新构建。

```sh
(cd web && npm ci && npm run build)
go test -race ./...
go vet ./...
WEB_ADDR=127.0.0.1:18081 SOCKS_ADDR=127.0.0.1:1081 DATA_DIR=./data go run .
```

测试覆盖并发首次设置、会话撤销、重启持久化、两种模拟上游、故障拒绝、流量归属及私网目标过滤。Web 接口使用同源 JSON POST，请求状态为 /api/status，健康探针为 GET /health。
