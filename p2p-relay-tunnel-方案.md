# P2P 隧道中转服务 — 技术方案（v4：TCP-only · 常驻/轮询双连接模式）

> 场景：rs（VPS，公网）做中转；两台电脑 A、B **均无公网地址、NAT 复杂
> （CGNAT / 对称 NAT / 多层 NAT）**，打洞不指望。
> 需求：A 的本地端口 ↔ B 的本地端口互相映射，双向均可主动发起。
>
> **v3：数据面纯 TCP。单条 TCP+TLS 连接 + yamux 复用，中继为主，无 QUIC、无打洞。**
> **v4：设备连接双模式 —— ①always：常规 TCP+TLS 实时在线；②ondemand：不常驻，低频轮询，一旦有入访即在下次轮询建立隧道，连上后与在线无区别。**

---

## 1. 结论先行

- 传输只有一种：**TCP + TLS(rustls) 长连接**，一条连接内用 **yamux** 多路复用它映射/会话。
- 数据面 100% 走 rs 中继；连接方向永远是 agent 主动外连 —— 出向 TCP 在任意 NAT 后都通，这是全系统唯一依赖的 NAT 性质。
- 打洞彻底移出本期范围（TCP 打洞本就不可靠）；将来要做也只在协议上留 `mode` 字段的位置，不影响现有设计。
- 设备连接有两种模式：`always`（常驻长连接）与 `ondemand`（低频轮询，入访到来时借轮询连接升级为隧道）。**隧道协议、映射语义、中继交换逻辑对两者完全一致**，差别只在 agent↔VPS 连接"何时存在"。

## 2. 总体架构

```
      A (CGNAT/对称NAT)                    B (CGNAT/对称NAT)
   agent-a ──监听127.0.0.1:9000        agent-b ──接本地22/任意端口
        │  1条 TCP+TLS 连接(yamux复用)      │
        └────────────┐         ┌───────────┘
                     ▼         ▼
              ┌──────────────────────┐
              │   rs VPS: relayd     │  只开 1 个端口：TCP 443
              │ 认证 · 映射表 · 交换器│  （TLS ALPN 分流控制/数据）
              └──────────────────────┘
        连接方向：永远 agent → VPS 主动外连
```

- VPS 不分配公网业务端口：`A:9000 ↔ B:22` 只是交换表一行，无 frp 式端口撞车问题。
- 对外仅一个 TCP 端口（443），防火墙、监控、排障都最简单。
- 设备可达性两类：`always` 秒级可达；`ondemand` 的"可达时刻 = 下次轮询"，VPS 先把入访连接挂起，轮询唤醒时配对，发起方应用只感知为建连慢了一会儿。

## 3. 核心语义

```
mapping { id, a_device, a_listen(127.0.0.1:9000),
          b_device, b_target(127.0.0.1:22), keepalive }
```

- A 上执行：`ctl map --peer pc-b --listen 9000 --peer-target 22`
  → A 监听 `127.0.0.1:9000`，访问它即访问 B 的 22。
- 反向再加一条反向 mapping，二者共享同一条 agent↔VPS 隧道 —— 即"本地端口互映射"。
- 生效前提：B 可达（`always` 在线，或 `ondemand` 未超发轮询），且 ACL 放行。
- ACL 放行条件（满足其一即可）：① B 显式声明 `[[allow]] from = <A 的 device> port = <peer_target 字符串>`（精确匹配，由 B 的 agent 在握手时上报 relay）；② `peer_target` 的端口落在 relay 的**自动白名单段** `auto_allow_from..auto_allow_to`，默认 **8000-8999** —— 该段内两端都无需任何配置即放行（对每个已注册设备生效；relayd.toml 可改，`0/0` 关闭）。设备未注册 / token 不符仍在更早的阶段直接拒连。

## 4. 技术选型（Rust）

| 层 | 选型 | 说明 |
|---|---|---|
| 运行时 | tokio | — |
| 传输 | **TCP + TLS（tokio-rustls）** | 唯一传输，无 fallback 分支需要维护 |
| 复用 | **yamux**（RFC: multiplexing over TCP） | 单连接承载控制流+全部业务流；成熟 crate（`yamux`） |
| TLS 重连 | rustls Session Resumption（session ticket） | 断线重连省 1–2 个 RTT 握手 |
| 帧协议 | 自定简单帧：`[type:u8][len:u32][payload]`（控制流 JSON，数据流裸字节） | 控制可读、数据零包装开销 |
| E2E 加密 | agent↔agent Noise_XX 会话（VPS 只分发对方 long-term key 指纹） | VPS 只见密文 |
| 存储 | 映射表落盘 JSON | 中继为主 ⇒ 映射表是核心状态 |
| CLI/守护 | clap；systemd / WinSW | |

**TCP-only 的已知代价（接受之）：**
- **队头阻塞**：yamux 共享一条 TCP，丢包重传会卡住同连接上所有流。两台个人电脑并发映射本来就少（SSH、几个 dev server），可接受；每流设发送缓冲上限（如 256 KB）+ 背压防饿死。
- **换网必断**：IP 变了 TCP 必断（QUIC 迁移优势在此），靠 M2 的快速重连+重放弥补，用户感知是"隧道断几秒"。
- CGNAT 对已建立 TCP 的 NAT 映射超时较长（分钟~小时级），**30s keepalive** 足够（半开检测用 3×30s 超时）。

## 5. 协议要点

### 5.1 连接建立

1. agent 连 `rs:443`，TLS ALPN 协商 `ptun/1`；发 `hello{device, token(sha256), ver, noise_pub}`，VPS 校验后回 `ok`。
2. TLS 上开 yamux 的 **stream 0 作为永久控制流**（JSON 帧）；业务流按需开。

### 5.2 控制流（30s 心跳）

```jsonc
// agent -> relayd
{"t":"map_add","id":"m1","peer":"pc-b","listen":"127.0.0.1:9000","peer_target":"127.0.0.1:22"}
{"t":"allow","port":"127.0.0.1:22","from":"laptop-a"}   // B 侧授权声明
{"t":"map_del","id":"m1"}
{"t":"ping"}
// relayd -> agent
{"t":"ok"} {"t":"error","code":"peer_offline|denied|port_in_use"}
{"t":"open_stream","id":"m1","stream":"7"}   // 通知 B 开配对流（yamux 只能发起方开流，VPS 反向通知）
{"t":"peer_state","peer":"pc-b","online":true|false}
```

### 5.3 数据面（中继交换）

1. 新 TCP 连接进 A 的 listen 端口 → agent 在 yamux 上开新流，首帧写 `{mapping_id, nonce, noise_hello}`。
2. VPS 交换器查表找到 B 的连接：若交换表允许被动接收（QUIC 语义下可主动开流；TCP+yamux 下 VPS 经 B 的控制流下发 `open_stream`），让 B 开出配对 yamux 流，B 先回配对手柄帧再进 splice。
3. 配对后 VPS 只做 `(connA,stream_i) ↔ (connB,stream_j)` 双向前拷贝；表项 60s 无流量且两端 TCP 死亡即回收。
4. 流内容在 agent↔agent Noise 通道内传输：VPS 解密 TLS 后看到的仍是密文帧。

### 5.4 双连接模式：always / ondemand 轮询

VPS 设备表扩展：

```
device { id, mode: always|ondemand, poll_interval_s,
         last_poll, state: online|standby|unreachable,
         pending: [ {from, mapping_id, accepted_at} ] }
```

**mode=always：** 5.1–5.3 的常驻 TCP+TLS+yamux 连接 + 30s 心跳，不变。

**mode=ondemand（低频轮询）：**

1. **自适应轮询节律（已实现）**：`poll_interval_s` 是静默期上限。任何活跃（收到 `Wake`；或好链路后的首次连接失败）后从 5s 快速轮询起步，之后每收到一次 `Idle`（或宕机期间的连续失败）沿阶梯上移一档：5→10→20→40→80→160→300s，封顶于 `poll_interval_s`。每轮 agent 建一次 TLS 连接（session ticket 缩略握手，开销一两个 RTT），在控制流发 `{"t":"poll"}`：
   - 无待办 → VPS 回 `{"t":"idle"}`，连接即关，本轮结束；
   - 有入访 → 回 `{"t":"wake","pending":[{"id":"m1","from":"laptop-a","sessions":2}]}`。
2. **poll-as-connect**：收到 `wake` 的那条 TLS 连接**就地升级为隧道连接**（同一条连接上起 yamux、走 `hello{resume}`、重放映射），省一次握手；此后与 always 模式完全等同 —— 配对挂起会话、继续接收新会话、本设备反向发起映射都走它。
3. **闲置退出**：隧道上活跃会话归 0 且 `idle_exit_s`（默认 30s）无流量 → agent 主动断开回到轮询节律。期间新入访重新进 pending 等下轮唤醒。
4. **VPS 挂起队列**：对 ondemand peer 发起会话时，VPS 先 accept 发起方 TCP 连接挂起（每 mapping ≤16，满则拒 `backpressure`；超过 `pending_timeout_s` 未唤醒则断开发起方并回 `peer_unreachable`——**必须 ≥ B 端静默期轮询上限**，否则静默期首包会先被清扫）。唤醒配对后挂起连接直接进 splice，对发起方应用透明。
5. **可达性判定**：`now − last_poll > 3×poll_interval` → `unreachable`；`ctl list` 和发起方得到明确状态（`standby(≤Xs)` / `unreachable`），CLI 可提示 `peer ondemand, next wake ≤ Xs`，而不是盲等。
6. ondemand 设备**主动**访问 peer 不受节律限制：想连就立即建隧道连上，无需等轮询。

两种 peer 的行为差异一览：

| 维度 | always peer | ondemand peer |
|---|---|---|
| 首包延迟 | 毫秒级 | ≤ 一个轮询周期（最坏），连接存续期内与 always 完全相同 |
| VPS 视角 | 连接在=在线 | 可达性表 + pending 挂起队列 |
| 连接寿命 | 常驻，断线重连 | 借 poll 连接升级而来，闲置即散 |
| 长会话（如 SSH） | 无差别 —— 隧道只要有活跃会话就一直在线，不会中途被拆 |

### 5.5 端口与安全

- 每设备随机 token；TLS 全覆盖；token 可撤销。（当前实现：`relayd.toml` 内**明文**存 token，
  仅在内存/比对时用 SHA-256；"服务端只存哈希"尚未落地，见 §7/§9 现状说明。）
- `allow` 白名单 + 默认只允许代理 `127.0.0.1`，防止误暴露 `0.0.0.0` 服务。
- 每设备 token-bucket 限速；连接数/流数上限；审计日志（谁在何时映射了谁的哪个端口）。

### 5.6 连接安全：relay 证书持久化 + agent 端锁定（已实现）

**relay 侧**（`relayd`）：自签证书不再每次重启随机生成，而是持久化复用 ——
`load_or_create_cert(cert_path, key_path)` 默认读写 config 同目录的 `relayd.crt` / `relayd.key`
（可用 `tls_cert` / `tls_key` 覆盖），key 落盘 `chmod 600`（unix），启动日志打印
`cert_sha256=<hex>`，agent 照着这份证书锁定。首次运行才生成，之后重启
日志为 `reusing persisted TLS identity`，身份稳定。

**证书有效期坑（已修）**：rcgen 的 `CertificateParams::default()` 把 `not_before/not_after`
锚在 `UNIX_EPOCH`，`not_after = epoch + 3650d` 实际是 **1980 年过期**。此前 `NoVerifier`
不校验有效期，所以一直没暴露；一旦 agent 开始正式校验就会立刻 `certificate expired`。
现改为 `not_before = now_utc() - 24h`、`not_after = now_utc() + 3650d`（rs 当前证书
2026-12-14 → 2036-12-12）。

**agent 侧**：新增 `tls_ca_cert = "<relayd.crt 路径>"`。设置后把该证书装成
`RootCertStore` 的**唯一信任锚**，rustls 走完整校验（签名 + 有效期 + SAN），
不再需要自定义指纹 verifier；未设置时退回原 `NoVerifier`（M1 兼容，不校验）。
按路径缓存 `TlsConnector`（`OnceLock<Mutex<HashMap<..>>>`），避免每次重连重复解析。

**中间人防护实测**（agent 锁定 rs 证书，另一端换成"假 relay"）：

| 场景 | 结果 |
|---|---|
| 两端都锁定 rs 正式证书 → 真 relay（公网 VPS） | 两轮 E2E 均 `EXIT=0` 正常回显（锁定生效且可用） |
| 两端都锁定 rs 正式证书 → 持**别的**私钥的"假 relay" | `WARN tunnel failed: invalid peer certificate: BadSignature` 连续 6 次重连全部拒绝；假 relay 里 sim-a 未注册，隧道客户端超时拿不到回显 |
| 同样两端**不设** `tls_ca_cert` → 同一假 relay | `RESULT=ALLOWED`、假 relay 侧收到 `ECHO-GOT: b'hello-tunnel'`，0 次拒绝 —— 证明上面的拒绝来自锁定本身；也说明不锁定时中间人可顺利钓走两端 token |

`BadSignature` 说明锁定校验到了签名层：中间人只拿到锁定的那份**证书**没用，必须同时
持有 `relayd.key` 才能冒充 relay。因此 key 泄露 = 可冒充 relay 窃取 token，需与
`relayd.toml` 一起按机密文件保护。

运维要点：VPS 上 `rm /opt/ptun/relayd.crt /opt/ptun/relayd.key` 后重启会换身份，
此时必须重新 `scp` 新证书到各 agent 的 `test/relayd-rs.crt` 并更新 `tls_ca_cert`，
否则所有已锁定的 agent 都连不上（这正是锁定的预期行为）。

### 5.7 端到端加密：把 VPS 当不可信第三方（已实现）

**定位**：TLS 只保护到 relay 这一段，且 TLS 在 relay 终结——不加额外一层，VPS
运营方仍能读隧道内容。E2E 之后 relay 只负责唤醒、路由、改写 stream id，
**解不开**数据载荷；只有两端能解密。

**Kx 帧**：新增帧类型 `5 (Kx)`，payload = 32 字节 X25519 公钥。relayd 与 Data
同分支路由（缓冲/drain 类型无关，只改写 stream id），不理解内容。

**握手（会话级）**：
- 发起方（有 `[[mapping]]` 的一侧）：`Open → Kx(自己的临时公钥)`，随后 pump
  等待会话密钥建立。等待**不设固定超时**——ondemand 静默期的冷唤醒可达
  `poll_interval_s`（300s）；Close/teardown 会立刻终止等待（watch 状态机
  Pending→Ready/Dead）。
- 应答方（被叫）：收到 `OpenIn` 时先注册会话、生成临时密钥对；收到发起方
  `Kx` 后派生密钥并回 `Kx(自己的临时公钥)`。
- 双方各自独立派生，无密钥确认报文：
  ```
  ikm  = sha256(e2e_secret) || X25519(eph_a, eph_b)
  salt = sha256("ptun-e2e-v1" || initiator_pub || responder_pub)
  HKDF-SHA256 -> k-i2r, k-r2i     （ChaCha20-Poly1305 密钥，每方向一把）
                -> n-init, n-resp （4B nonce 前缀；nonce = 前缀||BE64 计数器）
  ```
- **PSK 混入密钥材料** → 不可信 relay 换公钥也无法中间人：ECDH 仍匹配，但
  双方派生出的密钥发散 → 第一个数据帧 AEAD 校验失败 → 断腿（fail-closed）。
- AAD = `[帧类型=3][BE32 线上载荷长度(tag||ct)]`。**刻意不含 stream id**
  （relay 会改写它）；seal 与 open 两侧都用线上长度（tag+ct，不是明文长）。
- 密钥绑定**会话**而非连接：relay 缓冲/drain、重唤醒不影响已建立会话；
  临时密钥对每会话现生成（前向保密）。

**配置**：两端 `e2e_secret = "共享口令"`（同一字符串，内部 SHA-256 归一成
32B 密钥）。VPS 侧零配置。

**上线顺序（硬约束）**：先升级 VPS relayd（旧 relay 把未知帧类型 5 判致命错误
断连）→ 更新两端 agent → 最后**同时**给两端加 `e2e_secret`。

**本地实测**（本地 relay + 字节级 tap 截 agent→relay 线上流量）：

| 场景 | 结果 |
|---|---|
| 两端同 `e2e_secret` | echo 回环正常；tap 明文标记 **0 命中**（对照组不开 e2e：4 命中）→ 线上为密文 |
| 两端 secret 不一致 | 应答方 `WARN e2e open failed ... closing leg`，客户端立刻 EOF，无明文 |
| 单边启用 | 被叫丢 Kx（`WARN Kx frame but e2e not enabled`）；发起方挂到客户端超时，无明文（fail-closed 但慢，见已知边界） |

**已知边界（v1）**：
- 元数据不隐藏：配对关系、端口、字节数、时序对 relay 可见；
- 全局共享 PSK（非每设备密钥，v2 再考虑）；X25519 单曲线、不抗量子；
- 单边启用 = 会话挂到隧道重连（established 等待按设计不设超时，避免误杀
  冷唤醒）。启用/停用都必须两端同时。

## 6. 可靠性设计（中继 = 单点，重点加固）

| 故障 | 对策 |
|---|---|
| agent 掉线/换网 | 指数退避重连 1→30s（session ticket 加速 TLS）；重连后自动重放全部 `map_add/allow`；离线期间 listen 端口行为可配：挂起 accept 队列(≤16) 或直接拒连 |
| TCP 半开（CGNAT 静默丢状态） | 30s 心跳，3 次未回即主动断开重建 —— 半开检测是 TCP 方案的第一排障点 |
| VPS 重启/升级 | 映射表持久化，重启即恢复；进行中的 TCP 会话不存活，客户端应用层重试即可（SSH/HTTP 天然可重试）；agent 检测断连→立即重连 |
| 拥塞/大文件挤占小流 | 每流发送缓冲上限 + 写入背压；映射级限速 |
| 端口占用 | listen 失败上报 `port_in_use`，CLI 明确报错 |
| ondemand 设备超发轮询（宕机/崩溃） | VPS 在 3×poll_interval 后标记 `unreachable`，挂起队列超时释放，发起方收 `peer_unreachable` 而非干等 |
| 入访先于 ondemand 唤醒到达 | VPS accept 后挂起（≤`pending_timeout_s`，队列≤16），唤醒即配对；对发起方仅是建连延迟，应用无感 |

## 7. VPS (rs) 部署

```toml
# /etc/relayd/config.toml
listen_tcp  = "0.0.0.0:443"          # 唯一对外端口（TLS, ALPN 分流）
data        = "/var/lib/relayd/state.json"
rate_limit_per_device_mbps = 30
idle_stream_timeout_s      = 60
heartbeat_interval_s       = 30
pending_timeout_s          = 330    # 等待 ondemand 设备唤醒的最大挂起时长（须 ≥ B 端 poll_interval_s）
ondemand_stale_factor      = 3     # 超发 poll_interval×N 判定 unreachable
```

- 证书：自签并持久化（`/opt/ptun/relayd.crt` + `relayd.key`，key 权限 600），
  指纹 `b30f2ab557e3070124fc707205e270e2c104eaadead80e8835f31e8b44ed3623`，
  有效期 2026-12-14 → 2036-12-12；agent 用 `tls_ca_cert` 锁定它（见 §5.6）。
  换证书 = 换身份，所有 agent 必须重新拉取并更新锁定文件。
- systemd `Restart=always`；tracing 结构化日志按 device 打 span（agent 日志走
  **stdout**，`RUST_LOG=info` 可调级别）；`/metrics`（Prometheus）为 M3 计划项。
- 实测环境现状（rs，未加固项，见 §9）：对外端口 `10443/tcp` 全网可达、VPS 防火墙未启用
  （nft 默认 accept）、服务以 root 运行、`relayd.toml` 为 **644 且 token 明文存放**
  （同机任何账号可读即等于拿到设备身份）、认证失败暂无速率限制与审计日志。
- 自动白名单：`peer_target` 端口落在 `auto_allow_from..auto_allow_to`（默认 8000–8999）
  时免配 `[[allow]]` 直接放行；设 0/0 关闭。仅对已注册设备生效，不削弱 token 与 ACL 其它层。
- 当前生产注册表（2026-12-15 起）：只有 `pc-a`（Windows 远端 PC，`always`）与
  `pc-b`（本机，`ondemand` poll 5s）；早期用于联调的模拟端 `sim-a` 已从注册表删除，
  旧 token 现返回 auth 错误。生产方向为单向「远端 → 本机」：远端 pc-a 的一个
  `[[mapping]]` 对应一个端口（远端 `listen` ↔ 本机 `peer_target`），要多端口就写多段；
  本机作为被叫方只需 `[[allow]]`（目标端口落在 8000–8999 时连 `[[allow]]` 都不用写），
  无需任何本地 `[[mapping]]`。已实测：远端 `127.0.0.1:11801` → 本机 `127.0.0.1:8801`
  上的真实 HTTP 服务（冷启动唤醒与热态各多轮，均拿到 `Server: Kestrel` 响应）；
  段外端口（如 7000）未放行时 relay 正确返回 `denied`。
- 本机部署：`C:\Users\rico\ptun\`（exe + agent.toml + ca.crt + run.cmd 日志包装），
  开机自启用 Startup 文件夹快捷方式（计划任务 `schtasks` 在本机需 UAC 管理员，故不用）；
  远端 PC 指引见 `docs/deploy-remote-pc-windows.md`。

agent 侧：配置文件声明 device/token/allow 白名单 + `mode = always|ondemand` + `poll_interval_s`。ondemand 有两种落地形态：常驻进程内部按节律 poll（实现最简单，推荐）；或连常驻进程都不要 —— 计划任务/systemd timer 每 N 分钟拉起一次性 agent，`poll → wake? 建隧道服务到闲置 : 退出`，断网/省电要求极端时用后者。Windows：WinSW/计划任务；Linux：systemd/timer。

## 8. 里程碑

| 阶段 | 内容 | 估计 |
|---|---|---|
| M1 | TLS+yamux 中继：hello 认证、map_add/allow、open_stream 配对、双向 splice —— **完整可用** | 2 天 |
| M2 | 心跳半开检测、重连重放、映射持久化、限速、CLI 体验、systemd/WinSW 打包 | 2–3 天 |
| M2.5 | **ondemand 轮询模式**：可达性表、pending 挂起队列、poll-as-connect、闲置退出 | 2 天 |
| M3 | Noise E2E、metrics 面板、多设备(>2)与映射冲突处理打磨 | 2–3 天 |

没有 M4 —— 打洞/QUIC 已从路线图上移除，需要时再加。

## 9. 风险与取舍

- **全部流量过 rs**：延迟两段、带宽是硬上限；rs 到 A/B 的物理距离决定体验下限。
- **rs 单点**：重启丢进行中的 TCP 会话（配置不丢）。本期不做 HA。
- **队头阻塞**：单 TCP 复用在大文件传输时会拖累同连接的小流（SSH 打字卡顿）；映射少时无感，若成为真痛点，方案是把"重映射"（大流量）拆第二条 TCP 连接 —— 协议不变，只在 agent 加一条策略。
- **ondemand 首包延迟 = 轮询周期剩余**：交互式使用（SSH 首次连）最坏要等一个周期；缓解手段是"先 ping 通再连"的 CLI 提示 + 把常用时段的 `poll_interval` 调小。连接建立后无此问题，长会话期间根本不会再回轮询。
- 已消除的复杂度：QUIC 栈、STUN、打洞状态机、direct/relay 双路径一致性、UDP QoS 问题。

- **安全边界（本期只做了"锁定 relay 证书"，其余为已知取舍）**：
  1. **rs 看得到明文载荷** —— TLS 只防链路中间人，relay 本身是可信中介；要 rs 不可信需
     M3 的 Noise E2E（隧道之上再加密）。
  2. **token = 完整身份** —— 没有 IP/客户端证书绑定，拿到 token 即可冒充该设备（证书锁定只
     防止 token 被假 relay 钓走，不防止 token 本身泄露）。
  3. **无认证限速/审计** —— 10443 全网可达且防火墙未开，可无限尝试 token；暴力破解当前只靠
     256-bit token 空间兜底。
  4. **VPS 上以 root 运行、`relayd.toml` 644 且 token 明文** —— 同机任何账号读该文件即取得
     全部设备身份（最省力的收紧：`chmod 600` + 服务改用非 root `User=`）；`relayd.key` 已 600。
  以上 4 项已在 §7 记录为现状，未来要收紧时按 ①chmod600+非 root User= ②认证限速/审计
  ③ufw 白名单 顺序最省力（都属部署侧改动，不动协议）。
