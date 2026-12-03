# gogogo

`gogogo` 是一个面向私有用例的高安全反向中继：位于内网的节点主动向公网 relay 建立出站连接，另一个已认证节点即可通过本机端口访问前者**明确暴露**的 TCP 服务。

它不做公网反向代理，不开放任何业务端口，relay 只转发端到端加密后的密文。双方都启用直连时，节点 A/B 还会在后台尝试 QUIC 直连：新的本地连接在直连已就绪时直接走直连，否则立即走 relay；直连失败对用户不可见。

```
                     公网 relay（7000/tcp；可选 7000/udp 地址观测）
                    ┌──────────────────────────────┐
                    │  TLS 1.3 mTLS（外层）         │
                    │  yamux 多路复用 / 直连信令    │
                    │  只按 target/service 转发     │
                    └───────▲──────────────▲───────┘
            出站 mTLS           │              │           出站 mTLS
       ┌────────────────────────┘              └────────────────────────┐
       │                                                                 │
┌──────┴───────┐                                         ┌───────────────┴──┐
│ 节点 A       │                                         │ 节点 B           │
│ 暴露 ssh     │◄════════ 内层 TLS 1.3 mTLS ════════════►│ 127.0.0.1:2222   │
│ -> LAN:22    │         （relay 无法解密）               │   -> a/ssh       │
└──────────────┘                                         └──────────────────┘
```

- 外层：节点与 relay 之间的 TLS 1.3 双向认证。
- 内层：B 与 A 之间的第二层 TLS 1.3 双向认证，证书同样来自离线 CA；无论数据走 relay 还是直连都保留。
- 直连：B 与 A 之间的 QUIC mTLS（`gogogo-direct/1`），relay 只中转候选地址信令，不承载直连数据。
- relay 只看到 `{from, target, service}`、直连信令、字节数和连接时间，不掌握 CA 私钥，也不掌握节点私钥，无法解密内层流量。
- 所有非证书配置都通过命令行参数提供，不使用 YAML/配置文件。

## 安全属性

- **双向主动连接**：relay 不主动连接内网，A/B 都只需出站访问 relay。
- **双层 mTLS**：外层保护节点到 relay 的连接；内层保护 B 到 A 的完整路径，relay 仅复制 TLS 记录。直连路径使用独立的 QUIC mTLS，并继续叠加内层 TLS。
- **透明直连与回退**：双方都启用直连时，后台自动协商并保持 QUIC 路径；本地连接只在直连已就绪时使用它，否则立即走 relay。直连建立失败、超时或被拒绝都不会暴露给本地调用方。
- **严格的证书启动校验**：证书/私钥匹配、CA 链、有效期、EKU、CN、私钥文件权限（Unix 上必须为 `0600`）全部检查通过才启动。
- **最小权限暴露**：A 只有通过 `--expose` 声明的服务可被访问，relay 永远不知道 A 的真实内网地址；直连同样要求服务已声明。
- **HTTP/HTTPS 上游可选**：A 可以在不改变 `--expose` / `--forward` 语法的情况下访问内网 HTTP 站点，并按域名重写 `Host`/注入 SNI；协议识别只在 A 侧完成，relay 和 B 仍然只看到密文 TCP。
- **默认认证即可访问**：任何由同一 CA 签发且通过认证的客户端都可访问；可用 `--allow-client` 收紧，A 侧还会再次校验内层证书 CN 与 relay 声明的来源一致。直连入口重复执行同一套 allowlist 与吊销检查。
- **吊销**：relay、A、B 都支持 `--revoked-serial`，以十进制或 `0x` 十六进制填写。
- **连接与流限制**：relay 限制并发连接和每客户端并发转发流；A/B 也限制本地并发流。
- **可恢复性**：断线后指数退避重连（1s 起，最大 30s），yamux keepalive 15s，TCP keepalive 30s。
- **元数据日志**：启用 `-v` 时只记录连接、服务名、字节数、耗时和错误，不记录业务内容。

## 非目标

v1 明确不包含：TUN、SOCKS5、UDP 业务转发、公网服务端口、Web 控制台、端口敲门/SPA、多租户计费。直连使用 UDP/QUIC 作为传输，但不提供任意 UDP 服务转发；relay 的业务流仍只支持 TCP。

HTTP 支持同样刻意保持最小：A 只做 `Host`/SNI 重写和普通反向代理，不对客户端发出的 TLS 做终止或中间人、不签发本地证书、不改写客户端 TLS `ClientHello`；HTTPS 上游模式下 A 只是一个普通的 TLS 客户端。因此客户端直连 `https://127.0.0.1:<forward-port>` 时，SNI 仍是 `127.0.0.1`；这种场景请使用 `--expose-mode name=tcp` 让 A 原样透传，或由客户端自行通过 `--resolve`/自定义 SNI 访问。

## 构建

要求 Go 1.24+。

```bash
make build          # 输出 bin/gogogo
make test           # 单元 + 集成测试
make race           # race detector
make vet
make release        # Linux/macOS/Windows, amd64/arm64
```

也可以直接：

```bash
CGO_ENABLED=0 go build -trimpath -o gogogo ./cmd/gogogo
```

`make` 会把版本号和 UTC 编译时间写入二进制：

```bash
bin/gogogo version
# gogogo dev (built 2026-12-02T10:00:00Z)
```

可用 `make VERSION=v1.2.3 BUILD_TIME=2026-12-02T10:00:00Z` 覆盖；Docker 构建对应 `--build-arg VERSION=... --build-arg BUILD_TIME=...`。直接执行 `go build` 时两个值不注入，`version` 只显示 `gogogo dev`。

### GitHub Releases

推送 `v*` 标签会触发 `.github/workflows/release.yml`：先运行 `go vet` 和测试，再通过 `make release` 构建六个平台的二进制，生成 `checksums.txt`，并创建对应的 GitHub Release。

```bash
git tag v0.1.1
git push origin v0.1.1
```

Release 资产包括 `gogogo-linux-amd64`、`gogogo-linux-arm64`、`gogogo-darwin-amd64`、`gogogo-darwin-arm64`、`gogogo-windows-amd64.exe`、`gogogo-windows-arm64.exe` 和 `checksums.txt`。

## 快速开始

以下命令假定域名 `relay.example.com`，A 的内网地址为 `192.168.1.50`。

### 1. 离线创建 CA

在离线的管理机上执行，生成的 `ca.key` 永远不要复制到 relay 或节点：

```bash
gogogo pki init --out ./pki
```

`./pki/ca.crt` 可以公开分发；`./pki/ca.key` 应离线保存。

### 2. 为 relay、A、B 签发证书

relay 证书的 SAN 必须包含 B 连接时使用的名字（`--server-name`，默认取 `--server` 的主机名）：

```bash
# relay：CN=relay，额外加入公网 DNS 名称
gogogo pki issue \
  --ca ./pki/ca.crt --ca-key ./pki/ca.key \
  --name relay --days 365 \
  --dns relay.example.com \
  --out ./pki/nodes/relay

# A：CN=a；自动包含 a.gogogo.internal
gogogo pki issue \
  --ca ./pki/ca.crt --ca-key ./pki/ca.key \
  --name a --days 365 --out ./pki/nodes/a

# B：CN=b；自动包含 b.gogogo.internal
gogogo pki issue \
  --ca ./pki/ca.crt --ca-key ./pki/ca.key \
  --name b --days 365 --out ./pki/nodes/b
```

如果 relay 通过 IP 连接，请为 relay 证书加 `--ip 203.0.113.10`，并在客户端加 `--server-name relay.example.com` 或直接使用该 IP。

检查与验证：

```bash
gogogo pki inspect --cert ./pki/nodes/a/tls.crt
gogogo pki verify --ca ./pki/ca.crt --cert ./pki/nodes/a/tls.crt \
  --dns a.gogogo.internal
```

### 3. 启动 relay

只复制 `ca.crt`、relay 的 `tls.crt`/`tls.key` 到服务器：

```bash
gogogo server \
  --listen :7000 \
  --cert /etc/gogogo/relay/tls.crt \
  --key /etc/gogogo/relay/tls.key \
  --client-ca /etc/gogogo/relay/ca.crt \
  --log-format json -v
```

### 4. 启动 A，暴露 SSH

```bash
gogogo client \
  --server relay.example.com:7000 \
  --name a \
  --cert /etc/gogogo/a/tls.crt \
  --key /etc/gogogo/a/tls.key \
  --ca /etc/gogogo/a/ca.crt \
  --expose ssh=127.0.0.1:22 \
  --expose web=192.168.1.50:8080
```

目标可以是 localhost、LAN IP/DNS 或 IPv6，例如 `--expose web=[::1]:8080`。

### 5. 启动 B，建立本地转发

```bash
gogogo client \
  --server relay.example.com:7000 \
  --name b \
  --cert /etc/gogogo/b/tls.crt \
  --key /etc/gogogo/b/tls.key \
  --ca /etc/gogogo/b/ca.crt \
  --forward 127.0.0.1:2222=a/ssh
```

然后：

```bash
ssh -p 2222 user@127.0.0.1
```

`--forward :2222=a/ssh` 等价于绑定 `127.0.0.1:2222`。一个进程可以同时 `--expose` 和 `--forward`，角色完全对称。

直连默认开启（`--direct auto`），无需额外参数。relay 会尝试在 TCP 端口相同的 UDP 端口上做地址观测；节点的 QUIC 直连使用随机 UDP 源端口。若防火墙只放行 TCP，或 NAT 不允许 UDP 打洞，系统会自动保持 relay 路径，不影响使用。需要完全关闭直连时，在 relay 和节点上分别加 `--direct off`。

## 直连（QUIC）

直连是对 relay 路径的自动优化，不改变任何命令、转发方式或访问控制：

- **无感切换**：本地连接创建时只检查“直连是否已经就绪”；未就绪立即走 relay，绝不等待直连协商。已建立的连接不会迁移路径。
- **后台协商**：每个 `target` 在后台通过 relay 交换候选地址（本机地址 + relay 观测到的公网映射），双方用同一 UDP socket 进行 QUIC mTLS 握手和 NAT 打洞。一个 target 复用一条 QUIC 连接，每个业务连接使用一条 QUIC stream。
- **共享安全逻辑**：QUIC 外层校验节点证书、CN、吊销列表；随后每条 stream 仍执行内层 TLS 1.3 mTLS，A 再次检查 allowlist、服务声明和吊销列表。内层 TLS 只加密业务数据；服务名、目标节点、连接时间和字节数属于 relay 可见的元数据，直连数据不经过 relay。
- **失败静默回退**：探测超时、候选不可达、对端禁用直连（`--direct off`）、relay 不支持直连时，均只在 debug 日志记录原因，新连接继续走 relay。
- **网络变化**：直连丢失后后台会指数退避重新协商；relay 重连后会重新获取候选地址。旧连接不受影响。
- **限制**：对称 NAT、严格的企业防火墙或禁用 UDP 的网络可能无法直连；这只会失去优化，不影响 relay 路径的正确性。双方必须都启用直连，且 relay 的 UDP 观测端口可达（仅在需要公网映射候选时）。直连候选会忽略 loopback 地址，绑定到 `127.0.0.1` 的直连监听会回退到 relay。
- **关闭方式**：`--direct off` 可分别关闭 relay 的直连能力或节点的直连能力；任意一侧关闭后不会建立直连。

## HTTP/HTTPS 上游

`--expose name=host:port` 和 `--forward listen=target/service` 的语法不变。A 在完成内层 TLS 认证后，对每条连接嗅探首字节，再决定如何处理：

- **HTTP/1.x**：走内置反向代理，把请求的 `Host` 重写为 `--expose` 中的域名（默认端口会省略端口），从而命中 nginx 的 `server_name`；请求体和响应（包括 SSE 等流式响应）边读边转发。
- **TLS ClientHello**：原样透传，客户端自己的 SNI 和证书校验继续生效，A 不终止 TLS。
- **其他字节或首轮静默超时（500ms）**：按原始 TCP 透传，SSH/MySQL 等协议行为不变。

上游是 HTTP 还是 HTTPS 无法只靠字节嗅探确定。默认按端口推断：`443`/`8443` 用 HTTPS，其他用 HTTP；不确定时用 `--expose-mode` 显式指定：

| `--expose-mode` | 行为 |
| --- | --- |
| `auto`（默认） | 嗅探 HTTP/TLS，其余按 TCP 透传 |
| `http` | 强制按 HTTP 反向代理转发 |
| `https` | 强制按 HTTPS 反向代理转发（自动注入 SNI 并校验证书） |
| `tcp` | 跳过嗅探，始终原样透传（SSH、数据库、自定义协议） |

HTTPS 上游如果使用内网/自签 CA，可重复传入 `--expose-ca FILE` 追加信任根；未提供时使用系统根证书。

示例：A 在内网通过域名访问 nginx：

```bash
# A
gogogo client ... \
  --expose openwrt=a.com:80 \
  --expose nas=nas.lan:443 --expose-mode nas=https

# B（本地仍使用普通 http://127.0.0.1:8080）
gogogo client ... --forward 127.0.0.1:8080=office/openwrt

curl http://127.0.0.1:8080/v1/chat/completions
```

注意：

- 反向代理模式会拒绝 `CONNECT`，避免把暴露端口变成通用代理。
- h2c（明文 HTTP/2）目前按原始 TCP 透传，不做 `Host` 重写；请让客户端使用 HTTP/1.1，或让上游自行处理。
- 嗅探只等待首轮字节；如果客户端建立连接后超过 500ms 才发送 HTTP 请求，可能被判为原始 TCP。对这类客户端请显式使用 `--expose-mode name=http`。
- 直连（QUIC）路径使用同一套嗅探、HTTP 代理和上游拨号逻辑。

## 参数说明

### `gogogo server`

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--listen` | `:7000` | relay 监听地址 |
| `--cert` / `--key` | 必填 | relay 证书与私钥 |
| `--client-ca` | 必填 | 校验客户端证书的 CA |
| `--allowed-client` | 空 | 仅允许该客户端名，可重复；空表示允许所有已认证客户端 |
| `--revoked-serial` | 空 | 吊销的证书序列号，可重复 |
| `--direct` | `auto` | `auto` 启用直连信令与 UDP 地址观测；`off` 完全关闭 |
| `--udp-listen` | 与 `--listen` 同主机端口 | UDP 地址观测监听地址；仅 `--direct auto` 时使用 |
| `-d` / `--daemon` | 关 | 后台运行；日志仍写继承的 stderr，生产环境优先使用 systemd |
| `--max-clients` | `100` | 最大已注册客户端数 |
| `--max-streams` | `256` | 每客户端最大并发转发流 |
| `--handshake-timeout` | `10s` | TLS/yamux/控制握手超时 |
| `--status-file` | 空 | 将 relay 状态原子写入该绝对路径；仅供 LuCI 读取，不开放端口 |
| `--log-level` | `off` | `off`/`debug`/`info`/`warn`/`error`；默认不输出日志 |
| `-v` | 关 | 等价于 `--log-level info`，显式 `--log-level` 优先 |
| `--log-format` | `text` | `text` 或 `json` |

### `gogogo client`

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--server` | 必填 | relay 地址 |
| `--name` | 必填 | 节点名，必须等于证书 CN |
| `--cert` / `--key` / `--ca` | 必填 | 节点证书、私钥、CA |
| `--server-name` | 取 `--server` 主机名 | relay 证书校验名 |
| `--expose` | 空 | `name=host:port`，可重复 |
| `--expose-mode` | `auto` | `name=auto\|http\|https\|tcp`，可重复；覆盖按端口推断的上游协议 |
| `--expose-ca` | 系统根证书 | 追加用于校验 HTTPS 上游的 CA 文件，可重复 |
| `--forward` | 空 | `listen=target/service`，可重复 |
| `--allow-client` | 空 | 仅允许这些节点访问本机暴露的服务，可重复 |
| `--revoked-serial` | 空 | 吊销的对端证书序列号，可重复 |
| `--direct` | `auto` | `auto` 启用透明直连；`off` 只用 relay |
| `--direct-listen` | `:0` | 直连 QUIC 的 UDP 监听地址；`auto` 时使用 |
| `-d` / `--daemon` | 关 | 后台运行；日志仍写继承的 stderr，生产环境优先使用 systemd |
| `--max-streams` | `256` | 本地并发转发/入站流上限 |
| `--connect-timeout` | `10s` | 连接与握手超时 |
| `--log-level` / `--log-format` | `off` / `text` | 日志设置；默认不输出日志 |
| `-v` | 关 | 等价于 `--log-level info`，显式 `--log-level` 优先 |

服务端和客户端默认完全静默，只有启动失败等致命错误会写到 stderr。需要观察连接、转发和重连时，给对应进程加 `-v`（或显式设置 `--log-level`）。

### relay 状态文件

`gogogo server --status-file /var/run/gogogo/status.json` 会以原子替换的方式写出一份只读 JSON 快照，供 OpenWrt LuCI 页面读取。文件包含 relay 的 PID、监听地址、启动时间和在线客户端列表（名称、远端地址、证书序列号、连接时间、已暴露服务、当前 relay 流数），不包含任何业务数据或私钥。

写入时机是事件驱动的：启动时写一次，客户端注册/断开时写一次，流数变化最多每秒合并写一次；空闲时不写，也不会作为心跳。状态文件默认不存在；不使用 LuCI 时可以不开启。目录建议为 `0700`，文件为 `0600`，路径必须是绝对路径。relay 停止后文件可能仍然存在，读者应结合进程状态判断是否有效。

### 后台运行

`gogogo server -d` 和 `gogogo client -d` 会重新执行自身并脱离当前终端，父进程打印子进程 PID 后退出；也可使用 `--daemon`。子进程继承启动时的 stdout/stderr，因此需要日志时先重定向：

```bash
gogogo client ... -d -v 2>>/var/log/gogogo-client.log
```

`-d` 不创建 PID 文件，也不做服务监督。生产环境仍建议使用 systemd、launchd 或 Windows 服务托管，让进程运行在前台交给服务管理器；不要在 systemd 单元里再叠加 `-d`。相对路径会按启动时的工作目录解析，长期运行建议使用绝对路径。

### `gogogo pki`

```text
gogogo pki init    --out DIR
gogogo pki issue   --ca FILE --ca-key FILE --name NAME [--days N]
                   [--dns NAME ...] [--ip ADDR ...] --out DIR
gogogo pki inspect --cert FILE
gogogo pki verify  --ca FILE --cert FILE [--dns NAME ...] [--ip ADDR ...]
```

`pki issue` 默认签发 365 天，最长 3650 天；拒绝覆盖已有文件。节点证书为 Ed25519，同时包含 `serverAuth` 和 `clientAuth` EKU，并自动加入 `<name>.gogogo.internal` SAN。

## 访问控制

默认策略：**同一 CA 签发并通过认证的任何客户端都可以访问 A 暴露的服务**。空的 allowlist 不是“拒绝所有”：多设备部署应显式配置 `--allow-client`，否则任一节点被攻陷后都可以横向访问其他节点暴露的服务。

- 在 relay 上限制哪些节点能接入：`--allowed-client a --allowed-client b`。
- 在 A 上限制哪些节点能访问自己：`--allow-client b`。
- 吊销某个证书：在所有相关节点加入同一个序列号：

```bash
gogogo pki inspect --cert ./pki/nodes/b/tls.crt   # 查看 serial
gogogo server ... --revoked-serial 0x51ec...      # relay 拒绝其外层连接
gogogo client ... --revoked-serial 0x51ec...      # A/B 拒绝其外层或内层对端
```

内层 TLS 握手后，A 会检查对端证书 CN 是否等于 relay 声明的 `from`；B 会检查 A 的证书 CN 是否等于 `target`，并检查吊销列表。因此被攻破的 relay 无法冒充其他节点。直连入口使用同一套证书、CN、吊销和 allowlist 检查：relay 只能促成信令，不能借直连绕过访问控制。

## 部署示例

见 [`deploy/`](deploy/)：

- `gogogo-server.service`：relay 的 systemd 单元。
- `gogogo-client.service`：节点的 systemd 单元示例。
- `Dockerfile`：静态、非 root 运行的最小镜像。
- `docker-compose.example.yml`：relay 容器示例。

relay 防火墙需要放行 TCP 和 UDP 的 `7000` 端口。UDP 只用于直连地址观测：只放行 TCP 时 relay 仍可正常转发，节点会自动保持 relay 路径。节点的出站方向需要允许 TCP 连接 relay；直连还需要允许 UDP 出站与入站（或至少允许回包），否则同样自动回退到 relay。

证书目录建议权限：

```bash
install -d -m 0750 -o gogogo -g gogogo /etc/gogogo/{relay,a,b}
install -m 0600 -o gogogo -g gogogo pki/nodes/a/tls.key /etc/gogogo/a/
install -m 0644 pki/nodes/a/tls.crt pki/ca.crt /etc/gogogo/a/
```

## 运维与故障排查

- **relay 报 `client certificate rejected`**：客户端证书不是该 CA 签发、已过期、CN 非法，或缺少 `clientAuth` EKU。
- **`server certificate: ...`**：relay 启动时用 `--client-ca` 校验自己的证书。relay 证书必须由该 CA 签发并包含 `serverAuth`。
- **B 报 `x509: certificate is valid for ...`**：`--server-name` 与 relay 证书 SAN 不一致。
- **B 报 `target offline`**：A 尚未注册或已断线；relay 开启 `-v` 后会记录该事件。
- **B 报 `service not exposed`**：A 没有用 `--expose` 声明该名字，或名字拼写不一致。
- **内网站点返回 404 或默认站点**：确认 `--expose` 的目标写的是域名（例如 `openwrt=a.com:80`）而不是 IP，A 才会把 `Host` 重写为该域名；HTTPS 上游不在 443/8443 时加 `--expose-mode name=https`；`--expose-mode name=tcp` 会跳过 `Host` 重写。
- **`end-to-end TLS handshake failed`**：A 的内层证书问题、A 侧 `--allow-client` 拒绝、或 A 的本地目标端口拒绝连接。
- **本地端口连不上**：确认 `--forward` 的监听地址；不带主机名时只绑定 `127.0.0.1`。
- **直连没有生效**：确认 relay 与两端都没有 `--direct off`，relay 的 UDP 端口可达；用 `-v` 查看 `direct path ready`。debug 日志会记录回退原因。对称 NAT 或禁用 UDP 时保持 relay 是预期行为。
- **relay 日志出现 `direct UDP listen failed; continuing relay-only`**：UDP 端口被占用或无权限，relay 仍可正常服务，只是不提供公网映射候选。
- **私钥权限错误**：Unix 上执行 `chmod 600 tls.key`；程序拒绝加载权限过宽的私钥。

### relay 不稳定时

- relay 只承担外层连接、信令和兜底转发。直连一旦就绪，已建立的数据流以及后续新连接都不再依赖 relay；relay 重启或短时中断不会拆掉直连路径。
- 直连未就绪时按 relay-only 模式工作：客户端会用 1s 起、最大 30s 的指数退避持续重连，A 重新注册后恢复服务；本地 `--forward` 监听器不会退出。
- relay 中断期间到达的新连接会最多等待 `--connect-timeout`（默认 10s）寻找可用的 relay 会话，仍失败才关闭。网络 RTT 较高或 relay 经常短暂重启时，可适当放宽到 `15s`–`20s`；不要设置得过大，否则 relay 真正不可用时本地连接会长时间挂起。
- 两端建议保持 `--direct auto` 并放行 UDP；这样即使 relay 链路抖动，只要双方 UDP 可达，数据面仍可通过 QUIC 继续工作。
- relay 目前是单地址单实例，没有多 relay 自动故障转移。要求更高的可用性时，应把 relay 部署在稳定、低延迟、不会被 NAT/防火墙中途回收长连接的主机上；不要把 relay 放在会休眠或频繁更换公网地址的网络后面。

## 安全边界

- relay 被信任以**正确路由、保持可用并促成直连信令**，但不应被信任以保密或完整性。它可以看到连接元数据与直连候选地址，也可以丢弃或错误路由流量；它无法解密内层流量，也无法伪造节点身份；直连数据不经过 relay。
- 如果 CA 私钥或某个节点私钥泄露，应视为对应信任域失守：重新签发 CA 或使用 `--revoked-serial` 并重启相关进程。
- 直连会把节点的可达 IP/端口暴露给已认证的对端和 relay（信令需要），数据仍受 QUIC mTLS + 内层 TLS 保护。若节点 IP 本身敏感，使用 `--direct off`。
- 内层 TLS 的 SNI/校验名只绑定目标节点名（`<target>.gogogo.internal`），服务名属于 relay 可见的元数据；恶意 relay 对路由元数据的篡改不在 v1 防护范围内，请仅部署自己控制的 relay。
- TCP 半关闭通过内层 TLS 的 `close_notify` 端到端传播；不提供 UDP 服务转发。
- 直连协商不做 0-RTT，QUIC 监听启用地址验证（Retry），并对候选数量、信令频率、握手和流数量设限。
- 启用日志时只包含元数据，但元数据本身（谁在何时访问了哪个服务、流量大小）仍可能敏感。

## 测试

```bash
go test ./... -count=1
go test -race ./... -count=1
```

集成测试覆盖：

- 完整的 B → relay → A → echo 服务转发；
- HTTP 上游的 `Host` 重写（显式 `http` 与自动嗅探两条路径）；
- HTTPS 上游的 `Host` 重写与 SNI 注入；
- TLS ClientHello 原样透传；
- SSE 流式响应不被缓冲；
- HTTP/1.1 keep-alive 复用同一条隧道连接；
- 直连路径上的 HTTP 转发；
- relay 重启、A 重启后的自动重连；
- hello 名称与证书 CN 不一致、跨 CA 证书、吊销序列号、错误信任根等认证失败场景；
- 未暴露服务的拒绝；
- 直连成功时本地转发实际使用 QUIC 路径；
- relay 关闭直连、对端关闭直连时静默回退 relay；
- A 侧 allowlist、证书吊销对直连信令和数据入口的拒绝；
- 直连丢失后的后台重新协商；
- relay 中断时已建立的直连和后续新连接不受影响；
- TLS/TCP 半关闭传播。

## 许可

本项目以 MIT 许可证发布，见 `LICENSE`。
