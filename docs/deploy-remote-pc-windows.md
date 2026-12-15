# 远端 PC（pc-a / Windows）部署指引

拓扑（本期只开了一个方向）：

```
远端 PC 上的应用 -> 127.0.0.1:25001（本机 pc-a agent 监听）
        --TLS--> relay(rs: 144.225.8.154:10443) --TLS--> 本机 pc-b agent -> 127.0.0.1:25099
```

即：**远端 PC 的本地客户端访问本机 25099 上的服务**。远端 PC 只需向外发起连接，
不需要公网 IP、不需要开放任何入站端口、防火墙不用加规则。

## 0. 参数

| 项 | 值 |
|---|---|
| relay | `144.225.8.154:10443`（TCP + TLS） |
| 本设备名 | `pc-a` |
| 本设备 token | `c13dd35e16e9478a22c463a677f02cb6` |
| 连接模式 | `always`（常驻） |
| 本地入口端口 | `127.0.0.1:25001` |
| 目标（对端机器上的地址） | `127.0.0.1:25099` |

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

# 远端 PC 上的应用连 127.0.0.1:25001，流量经 relay 送到本机的 127.0.0.1:25099
[[mapping]]
id = "echo"
peer = "pc-b"
listen = "127.0.0.1:25001"
peer_target = "127.0.0.1:25099"
```

要换服务就改这两行：`listen` 是远端 PC 本地的入口端口，`peer_target` 是**本机**上
真正的目标地址。注意 `peer_target` 的端口必须被对端 ACL 放行：落在
`8000–8999` 内由 relay 自动放行；否则要在本机的 `agent.toml` 里加
`[[allow]] port = "<与 peer_target 完全一致的字符串>" from = "pc-a"`。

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

:: 2) 入口端口在听
netstat -ano | findstr 25001

:: 3) 日志里没有反复的 WARN（文件：C:\ptun\agent.log）
```

打通验证（本机的 `127.0.0.1:25099` 上要先有服务在监听）：在远端 PC 上

```powershell
$c = New-Object IO.Sockets.TcpClient('127.0.0.1', 25001)
$s = $c.GetStream(); $w = New-Object IO.StreamWriter($s); $w.WriteLine('hello-tunnel'); $w.Flush()
$r = New-Object IO.StreamReader($s); $r.ReadLine()
```

回显 `hello-tunnel` 即通。也可以直接把这个口当普通 TCP 服务用（HTTP/SSH 之类都可以）。

## 7. 故障对照

| 现象 | 原因 / 处理 |
|---|---|
| `WARN tunnel failed: invalid peer certificate: BadSignature` | `ca.crt` 不是当前 relay 的那份（拿错文件，或 VPS 换过身份）。重新取证书并核对指纹 |
| `invalid peer certificate: Other`（有效期类） | 本机系统时钟不对，先校时 |
| `WARN relay error code=auth` | `device`/`token` 与 VPS `/opt/ptun/relayd.toml` 不一致 |
| 连上但访问 25001 报 `peer_unreachable` | 本机 agent 没在轮询（掉线/关机/被杀），或本机 `[[allow]]` 没写对 |
| 连上但访问被拒 `denied` | `[[allow]].port` 必须与发起方 `peer_target` **字符串完全一致**（含 `127.0.0.1:` 前缀）；或把目标端口挪到 8000–8999 免配置 |
| 首次访问慢 | `always` 模式无轮询等待；若对端是 `ondemand`（本机就是），首包最多等一个 `poll_interval_s`（本机现为 5s） |
