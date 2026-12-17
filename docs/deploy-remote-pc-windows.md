# 远端 PC（pc-a / Windows）部署指引

拓扑（当前只开了一个方向：远端 → 本机）：

```
远端 PC 上的应用 -> 127.0.0.1:11801（远端 pc-a agent 监听）
        --TLS--> relay(rs: 144.225.8.154:10443) --TLS--> 本机 pc-b agent -> 127.0.0.1:8801
```

即：**远端 PC 上的应用访问本机的服务**。本机 `8000–8999` 里的任意端口都能映射到远端 PC 的
任意端口（一个 `[[mapping]]` 一个端口，要几个写几个）。远端 PC 只需向外发起连接，不需要公网
IP、不需要开放任何入站端口、防火墙不用加规则。

## 0. 参数

| 项 | 值 |
|---|---|
| relay | `144.225.8.154:10443`（TCP + TLS） |
| 本设备名 | `pc-a` |
| 本设备 token | `c13dd35e16e9478a22c463a677f02cb6` |
| 连接模式 | `always`（常驻） |
| 映射模型 | 一个 `[[mapping]]` = 一个端口：远端本地入口 `listen` ↔ 本机服务地址 `peer_target`；要多端口就写多段 |
| 本机端口段 | 落在 `8000–8999` 的本机端口由 relay 自动放行，本机零配置；段外端口需在本机 `agent.toml` 里加 `[[allow]]` |
| 举例 | 本机 `127.0.0.1:8801` 的服务 → 远端 `127.0.0.1:11801` |

token 等同于设备身份，`agent.toml` 请按机密文件对待（不要截图/贴群里）。

## 1. 取二进制

方式 A（最省事）：直接从本机拷已编好的 release 版

```
本机路径: C:\Users\rico\ptun\ptun-agent.exe     (x86_64 Windows, 约 10 MB)
```

方式 B：在远端 PC 上自己编（需要 Rust 工具链）

```bat
git clone git@github.com:it-rico/pp-tunnel.git
cd pp-tunnel
cargo build --release -p ptun-agent
:: 产物 target\release\ptun-agent.exe
```

## 2. 建目录与取证书

在远端 PC 建 `C:\ptun\`，放三样东西：`ptun-agent.exe`、`agent.toml`、`ca.crt`。

证书 `ca.crt` 是 relay 的自签证书，agent 只信任这一份 —— 别的 TLS 端点
（中间人冒充 relay）会在握手阶段直接被拒，token 不会被钓走。取法二选一：

```bat
:: 方式 A：从仓库取（已提交为 test/relayd-rs.crt）
copy pp-tunnel\test\relayd-rs.crt C:\ptun\ca.crt

:: 方式 B：从 VPS 取
scp -P 10022 rs:/opt/ptun/relayd.crt C:\ptun\ca.crt
```

**必须校验指纹**（PowerShell，在 `C:\ptun\` 下执行）：

```powershell
(Get-FileHash -Algorithm SHA256 C:\ptun\ca.crt).Hash.ToLower()
# 期望：b30f2ab557e3070124fc707205e270e2c104eaadead80e8835f31e8b44ed3623
```

不一致就别用那份证书。只需 `.crt`，**不要**把 `relayd.key` 拷到客户端机器。
（VPS 上 `rm /opt/ptun/relayd.crt /opt/ptun/relayd.key` 后重启会换身份，
届时所有 agent 都要重新取证书并重新核对指纹，否则一律连不上——这是锁定的预期行为。）

## 3. `C:\ptun\agent.toml`

注意 TOML 存 UTF-8，不要带 BOM；路径必须是绝对路径（计划任务的工作目录不是 `C:\ptun`）。

```toml
server = "144.225.8.154:10443"
device = "pc-a"
token  = "c13dd35e16e9478a22c463a677f02cb6"
mode = "always"
heartbeat_s = 30
tls = true
tls_ca_cert = 'C:\ptun\ca.crt'

# 一个 [[mapping]] = 一个端口；要几个端口就写几段，id 在本机内唯一。

# 本机 127.0.0.1:8801 的服务 -> 远端 127.0.0.1:11801
[[mapping]]
id = "p8801"
peer = "pc-b"
listen = "127.0.0.1:11801"
peer_target = "127.0.0.1:8801"

# 本机 127.0.0.1:8802 的服务 -> 远端 127.0.0.1:11802
[[mapping]]
id = "p8802"
peer = "pc-b"
listen = "127.0.0.1:11802"
peer_target = "127.0.0.1:8802"
```

含义：`listen` 是**远端 PC 本地**的入口端口（远端上的应用连它），`peer_target` 是**本机**上
真正提供服务的地址；方向永远是「远端 → 本机」。规则：

- `peer_target` 端口落在 `8000–8999` → relay 自动放行，**本机什么都不用改**（建议把要暴露的
  本机服务都放这一段）。
- 落在这一段外 → 要在本机的 `agent.toml` 里加
  `[[allow]] port = "<与 peer_target 完全一致的字符串>" from = "pc-a"`，并重启本机 agent。
- `listen` 端口不能被远端 PC 上别的东西占用，否则日志里报 `bind ... failed`。
- 默认只绑 `127.0.0.1`（只有远端 PC 本机的程序能用）。要远端 PC 局域网里其他机器也能用，
  写 `listen = "0.0.0.0:11801"` 并在远端防火墙放行该端口。

### 3.1 （可选）端到端加密 `e2e_secret`

锁定 `ca.crt` 之后 VPS 已无法冒充 relay，但 **VPS 自己**仍能看到隧道内容
（TLS 在 relay 终结）。要对 VPS 运营方也保密：两端 `agent.toml` 各写**同一句**
`e2e_secret = "<口令>"`，两端 agent 同时重启。

- 数据在隧道里再按会话加密一层（X25519 密钥交换 + ChaCha20-Poly1305），
  relay 只转密切文；配对、端口、流量这类元数据它仍看得见。
- 口令只要两端一致即可；VPS 不需要任何配置，也别把口令提交进 git。
- **必须两端同时启用**：不一致或只一边启用 = 隧道 fail-closed（首包即断/
  请求超时），不会明文泄露，但不可用。
- 第一次启用前先把 VPS 的 `relayd` 升到新版（旧版不认识 Kx 帧会断隧道）：
  顺序 = 升级 relayd → 两端换新 agent → 两端同时加 secret。

## 4. `C:\ptun\run.cmd`

```bat
@echo off
cd /d C:\ptun
C:\ptun\ptun-agent.exe --config C:\ptun\agent.toml >> C:\ptun\agent.log 2>&1
```

## 5. 注册开机自启并立即启动

```bat
schtasks /create /tn "ptun-agent" /tr "C:\ptun\run.cmd" /sc onlogon /rl limited /f
schtasks /run /tn "ptun-agent"
```

要停：`schtasks /end /tn "ptun-agent"` 再 `taskkill /im ptun-agent.exe /f`；
要彻底取消自启：`schtasks /delete /tn "ptun-agent" /f`。

## 6. 验证

```bat
:: 1) agent 起来了
tasklist | findstr ptun-agent

:: 2) 入口端口在听（换成你自己的 listen 端口，如 11801）
netstat -ano | findstr 11801

:: 3) 日志里没有反复的 WARN（文件：C:\ptun\agent.log）
```

打通验证（本机的目标端口上要有服务在监听）。假设本机 `127.0.0.1:8801` 上是 HTTP 服务，
在远端 PC 上：

```bat
curl.exe http://127.0.0.1:11801/
```

能拿到本机服务返回的内容即通（实测：本机 `ps-server` 在 8801，远端 11801 直接拿到
`HTTP/1.1 ... Server: Kestrel` 响应）。非 HTTP 服务用对应的客户端连 `127.0.0.1:11801` 就行。

## 6.5 加端口 / 改端口

- **加一个本机 8000–8999 内的端口**：只在远端 `agent.toml` 追加一段 `[[mapping]]`
  （`id` 唯一、`listen` 不撞），然后重启远端 agent：

  ```bat
  taskkill /im ptun-agent.exe /f
  schtasks /run /tn "ptun-agent"
  ```

  **本机不需要任何改动、也不用重启**（8000–8999 由 relay 自动放行）。
- **改映射**：改那两行（`listen` / `peer_target`）后重启远端 agent。
- **删映射**：删掉那一段 `[[mapping]]` 后重启远端 agent。
- **要映射的本机端口不在 8000–8999**：先在本机 `agent.toml` 加对应 `[[allow]]` 并重启本机
  agent，再去远端加 `[[mapping]]`。

## 7. 故障对照

| 现象 | 原因 / 处理 |
|---|---|
| `WARN tunnel failed: invalid peer certificate: BadSignature` | `ca.crt` 不是当前 relay 的那份（拿错文件，或 VPS 换过身份）。重新取证书并核对指纹 |
| `invalid peer certificate: Other`（有效期类） | 本机系统时钟不对，先校时 |
| `WARN relay error code=auth` | `device`/`token` 与 VPS `/opt/ptun/relayd.toml` 不一致 |
| 连上但访问 `11801` 立刻断（收到 0 字节） | 本机目标端口上没有服务在监听（本机连不上目标会立刻回错并断开，这是正常的快速失败，不是挂住） |
| 访问挂住直到超时 + `peer_unreachable` | 本机 agent 没在轮询（掉线/关机/被杀），或本机 `[[allow]]` 没写对 |
| 日志 `relay error code=denied` | `[[allow]].port` 必须与发起方 `peer_target` **字符串完全一致**（含 `127.0.0.1:` 前缀）；或把目标端口挪到 8000–8999 免配置 |
| 首次访问慢 | `always` 模式无轮询等待；若对端是 `ondemand`（本机就是），轮询节奏是自适应的：任何活跃（被唤醒/连接失败重试）后 5s 起步，静默期按 5→10→20→40→80→160→300s 阶梯退避。长时间静默后首包最多等 `poll_interval_s`（本机现为 300s），重试一次即可 |
| `WARN poll cycle failed: tunnel read: peer closed connection without sending TLS close_notify` | 无害：ondemand 端一轮轮询结束后 relay 直接关了连接。agent 会自动进入下一轮，忽略即可 |
| 对端 API 报 `custom API error (400): {"message":"the request body ended before Content-Length bytes arrived"}`，且日志里有 `WARN tunnel failed: tunnel read: unknown frame type NN`（NN 常是 48~122 的 ASCII 值） | **同一个故障**：agent 的读循环过去被 `timeout` 取消，`read_exact` 只读了一半的帧头就被丢弃，几个字节沉入水底 → 帧流错位 → 整条隧道重连 → 正在上传 body 的请求被削断。已于 2026-12-15 修复（读半交给一个不被取消的 reader task）。**两端 `ptun-agent` + VPS 上 `relayd` 都换新二进制**（协议未变，可以分开重启）；旧二进制下重试该请求即可 |
| 日志 `WARN relay error code=session_gone` / 一大片 `data for unknown stream` | 同上故障的下游现象（隧道刚被拆，两边腿还在互相送数据），不是独立问题 |
| ondemand 端的隧道每隔 ~30s 掉一次（旧 `relayd`） | 旧版 relay 对 ondemand 连接的读超时写死 30s，止 agent 的 `heartbeat_s = 30` 正好撞上。新版改为 `max(poll_interval*3, heartbeat*2) + 10`；升级 relay 前可先把 agent 的 `heartbeat_s` 调成 10 |
| 配了 `e2e_secret` 后请求立刻 EOF 或超时 | 两端口令不一致，或只一边配了。日志里有 `WARN e2e open failed ...` 或 `WARN Kx frame but e2e not enabled`。两端同时配成一样，或两端同时删掉 |

## 8. 2026-12-15 修复了什么（升级时看这里）

1. **帧流错位（主因）**：agent 的读循环过去包在 `tokio::time::timeout(read_frame)` 里，
   超时取消会丢掉 `read_exact` 已吞下的一半帧头 → `unknown frame type` → 整隧道重连 →
   在途请求的 body 被削断。现在读半由一个**永不被取消**的 reader task 独占有，
   定时器只 `select!` 在 mpsc 上（`recv` 可安全取消）。
2. **`Open` 与 `Data` 抢顺序**：`Open` 过去在另一个 `spawn` 里发，唤醒路径下
   socket 里已经缓存了整个请求，头几个 `Data` 会跑到 `Open` 前面，relay 认不出腿
   就直接丢帧 + 关腿。现在同一个任务里严格按 `Open -> Data -> Close` 入队。
3. **relay 对 ondemand 的 30s 读超时**与 agent 心跳 30s 同量级 → 改为
   `max(poll_interval*3, heartbeat*2) + 10`。
4. **relay 缓冲上限** 256 帧（约 2 MB，ondemand 唤醒窗口内大 body 会撞上限，
   而且是**静默**削腿）→ 4096 帧 / 32 MB，并且溢出、丢帧、`open denied` 都有 WARN 日志。
5. `Close` 帧不再用 `try_send`（通道满时会静默丢，对端会一直等）。
6. `idle_exit_s` 默认从 30s 提到 **300s**：ondemand 端退出隧道会拆掉所有腿，
   所以这个值必须远大于一次真实请求的时长（本机的 `agent.toml` 已同步改成 300）。

协议没变，因此两端 agent 和 VPS 上的 relayd **可以分开重启**；但要彻底消除上表里的
 400，三个二进制都得换。

回归测试（本地三件套 + 故意把字节流切碎，验证 body 不削断）：

```powershell
test/soak/run.ps1 -Seconds 150 -MB 1     # 新版：应输出 0 bad / none
test/soak/run.ps1 -Seconds 75  -Old      # target\debug 里的旧版：会复现 unknown frame type + 400
```
