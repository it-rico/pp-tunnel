# pp-tunnel — NAT 双端穿透的 TCP 隧道（经 VPS 中继）

两台都没有公网 IP、且都在复杂 NAT（CGNAT / 对称 NAT / 多层内网）后面的机器，
互相打洞不可靠。本项目用一个 VPS 中继做**数据面**，把 A 的本地端口和 B 的本地端口
双向映射起来：

```
client -> A:listen --TLS--> relay(VPS) --TLS--> B -> target
```

不能保持常驻连接的机器走 `ondemand`：低频轮询 relay，被叫时由 relay 唤醒并升级为
持久连接。只有 TCP + TLS，没有 QUIC / STUN / 打洞状态机。

设计与取舍的完整说明见 [p2p-relay-tunnel-方案.md](p2p-relay-tunnel-方案.md)。

## 组成

| crate | 二进制 | 作用 |
|---|---|---|
| `crates/ptun-proto` | — | 帧协议：9 字节头 `[type:u8][stream:u32 BE][len:u32 BE]`，stream 0 为控制流，载荷上限 16 KB |
| `crates/relayd` | `relayd` | VPS 中继：token 认证、映射表、ACL、pending 挂起队列、会话交换 |
| `crates/ptun-agent` | `ptun-agent` | 两端 agent：本地监听、帧复用、`always` / `ondemand` 两种连接模式 |

## 构建

```sh
cargo build            # debug
cargo build --release
```

## 本地冒烟（无需公网）

`test/relayd.toml` 是一个明文、假 token 的三件套配置（relay + 两个 agent），
把这台机器同时当 A 和 B：

```sh
# 1. 本机起一个要被暴露的服务，监听 127.0.0.1:25099（任何 echo 服务都行）
# 2. relay
cargo run -p relayd      -- --config test/relayd.toml
# 3. B 端（ondemand：低频轮询，被叫才建连）
cargo run -p ptun-agent  -- --config test/agent-b.toml
# 4. A 端（always：常驻连接）
cargo run -p ptun-agent  -- --config test/agent-a.toml
# 5. 打 A 的本地 listen 端口，流量会被送到 B 的 target
echo hi | nc 127.0.0.1 25001
```

第二轮连接用来验证 B 空闲退出后能被重新唤醒（`idle_exit_s` 之后再来一次即可；默认已是 300s，
想快点看到退出就把 `idle_exit_s` 临时改成 5）。

## 流量浸泡测试（body 不削断）

`test/soak/` 下的三件套 + 一个**故意把字节流切成 97 字节一片**的 TCP 代理：客户端每个请求
推 1–4 MB body，目标服务比对 `Content-Length` 与实际收到的字节数，正是线上那条
"the request body ended before Content-Length bytes arrived" 的复现手段。

```powershell
cargo build --release
test/soak/run.ps1 -Seconds 150 -MB 1     # 期望：0 bad / frame errors: none
test/soak/run.ps1 -Seconds 75  -Old      # 用 target\debug 里的旧二进制跑：会复现 unknown frame type + 400
```

为什么要代理：loopback 上整个帧通常一次 read 就到齐，`read_exact` 不会停在帧中间，那个
被 `timeout` 取消导致的丢字节 bug 在本地根本发不出来；把流切碎后才会频繁停在帧中间。

## 公网部署（relay 在 VPS）

```sh
# VPS 上
relayd --config /opt/ptun/relayd.toml
# 首次运行会在 config 同目录生成并持久化 relayd.crt / relayd.key（key 权限 600），
# 启动日志打印 cert_sha256=<hex>。之后每次重启复用同一身份（reusing persisted TLS identity）。
```

客户端把 `test/agent-a-rs.example.toml` / `test/agent-b-rs.example.toml`
复制成 `test/agent-a-rs.toml` / `test/agent-b-rs.toml`（已被 `.gitignore` 忽略，
因为里面是明文 token），填上真实的 `server` / `token`：

```sh
scp VPS:/opt/ptun/relayd.crt test/relayd-rs.crt
ptun-agent --config test/agent-b-rs.toml
```

## 配置要点

- `mode = "always" | "ondemand"`；ondemand 下 `poll_interval_s` 就是首包延迟上限，
  `idle_exit_s` 控制无流量后多久退回轮询。
- `[[mapping]]`：`listen`（本机暴露端口）↔ `peer_target`（对端机器上的目标地址）。
- ACL 两层：① `relayd.toml` 里的设备 + token 注册表；② agent 上报的 `[[allow]]`。
  `[[allow]].port` 必须与发起方 mapping 的 `peer_target` **字符串完全一致**。
- `peer_target` 端口落在 relay 的 `auto_allow_from..auto_allow_to`（默认 8000–8999）
  内时免配 `[[allow]]` 直接放行；两个都设 0 关闭。只对已注册设备生效。
- `tls_ca_cert`：把 relay 的证书作为**唯一信任锚**，rustls 完整校验签名 + 有效期 + SAN。
  不设则不校验证书（方便测试）。中间人只拿到这份证书没用，必须同时持有 `relayd.key`，
  否则握手即 `invalid peer certificate: BadSignature`。

## 已知边界

relay 看得到隧道内明文（要 relay 不可信需再做端到端加密）；token 等于完整设备身份，
没有 IP / 客户端证书绑定；`relayd.toml` 里 token 明文存放，请按机密文件保护。
详见方案文档 §9。
