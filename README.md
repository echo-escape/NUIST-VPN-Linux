# NUIST-VPN-Linux

面向 **Arch Linux**（同时支持 Windows / macOS 端口转发与 SOCKS5）的南京信息工程大学（NUIST）易安联（Enlink / SwordAgent）SSL VPN 轻量命令行客户端。

- **零第三方依赖**：仅使用 Python 3.11+ 标准库（内置通过 NIST SP 800-38A 验证的 AES-128-CBC + PKCS#7、纯用户态 IPv4/TCP/UDP 协议栈与终端验证码预览），无需配 venv、不触发 Arch 的 PEP 668 冲突。
- **双模式可选（彻底解决 FlClash TUN 冲突）**：
  - **`proxy` 模式（推荐，免 root / 全平台）**：纯用户态 TCP 端口转发（`-L`）与内置 SOCKS5 代理（`-D`，支持通过校内 DNS 解析 `*.nuist.edu.cn`），**不需要 `sudo`、不建 TUN 网卡、不改路由表、与 FlClash TUN 彻底 0 冲突**，Arch Linux / Windows / macOS 均可直接用。
  - **`connect` 模式（Linux 三层 TUN）**：创建临时 `nuist0` 网卡，仅对指定 `--target` IP/CIDR 加路由，并默认添加高优先级策略路由（`ip rule pref 100 table 51822`）自动压过 FlClash/mihomo TUN 的策略路由，退出时自动清理。
- **面向手机热点优化**：单写者锁防并发写竞争、3 秒保活 + 15 秒无回包死链检测、指数退避自动重连、`SIGINT`/`SIGTERM` 优雅退出并自动登出。

---

## 快速开始

### 方式一：免 Root 端口转发 / SOCKS5 模式（最推荐，Linux / Windows / macOS 通用）

不需要 `sudo`，不需要改 FlClash 配置，直接把校内 SSH 映射到本机 `127.0.0.1:2222`（同时可选开本地 SOCKS5 代理）：

```sh
python -m nuist_vpn proxy \
  -L 2222:10.255.252.52:22 \
  -D 127.0.0.1:1080 \
  --gateway-ip 202.195.225.220
```

按提示输入南信大统一身份认证账号密码（如要求验证码，终端会直接渲染预览并保存 PNG 供手动输入），看到 `Userspace tunnel active` 后，另开终端直接连：

```sh
# 直连映射好的本地端口
ssh -p 2222 user@127.0.0.1

# 或者直接通过内置 SOCKS5 代理连任意校内主机（支持校内域名）
ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:1080 %h %p' user@10.255.252.52
curl --socks5-hostname 127.0.0.1:1080 http://xxx.nuist.edu.cn
```

也可以把下面这段写进 `~/.ssh/config`，以后直接 `ssh nuist`：

```sshconfig
Host nuist
    HostName 127.0.0.1
    Port 2222
    User 你的用户名
```

---

### 方式二：Linux 三层 TUN 模式（需要访问 ping / UDP / 透明三层流量时）

```sh
# 仅路由指定校内 IP / CIDR（默认自动加高优先级 ip rule 压过 FlClash TUN）
sudo python -m nuist_vpn connect \
  --target 10.255.252.52 \
  --gateway-ip 202.195.225.220
```

隧道就绪后可直接 `ssh user@10.255.252.52`。按 `Ctrl+C` 优雅退出：自动清理高优先级 `ip rule`、关闭 `/dev/net/tun`（内核立即回收 `nuist0` 及路由）并调用登出接口。

---

### 方式三：连通性体检与 Dry-Run 握手实测

```sh
# 1. 无需登录：检测 DNS、FlClash Fake-IP、TLS 证书链和控制器可达性
python -m nuist_vpn check

# 2. 不建网卡：完整实测 登录 -> 规则 -> 真实 TLS 隧道鉴权 + 保活回包 -> 登出（Windows/Linux 均可）
python -m nuist_vpn connect --dry-run --gateway-ip 202.195.225.220
```

---

## 常用参数与环境变量

| 参数 | 环境变量 | 说明 |
| --- | --- | --- |
| `-u, --user` | `NUIST_VPN_USER` | 统一身份认证学号/工号（不传则交互输入） |
| *(交互输入)* | `NUIST_VPN_PASSWORD` | 密码（不设命令行参数，避免泄露到进程列表；`sudo` 需加 `-E`） |
| `-L, --forward` | — | `proxy` 模式本地端口转发 `[bind:]port:remote_host:remote_port`，可重复指定 |
| `-D, --socks` | — | `proxy` 模式本地 SOCKS5 代理 `[bind:]port`（如 `127.0.0.1:1080`） |
| `-t, --target` | — | `connect` 模式走 VPN 的校内 IPv4 或 CIDR，可重复指定 |
| `--no-policy-route` | — | `connect` 模式禁用高优先级 `ip rule`，仅写入 `main` 路由表 |
| `--gateway` | `NUIST_VPN_GATEWAY` | 网关域名（默认 `client.vpn.nuist.edu.cn`） |
| `--port` | `NUIST_VPN_PORT` | 网关 TLS 端口（默认 `443`） |
| `--gateway-ip` | `NUIST_VPN_GATEWAY_IP` | 指定直连 IP（绕过 Fake-IP，仍严格校验 `--gateway` 证书与 SNI） |
| `--no-reconnect` | — | 断线后直接退出，不自动重连 |
| `--no-ansi-captcha` | — | 仅保存验证码 PNG 文件，不在终端渲染 ANSI 预览 |
| `--dry-run` | — | `connect` 模式下实测登录与 TLS 鉴权握手后立即登出 |
| `-v, --verbose` | — | 输出调试日志 |

---

## 与 FlClash 共存

- **`proxy` 模式**：**开不开 FlClash TUN 都不冲突**；如果 FlClash 开了 Fake-IP，启动时带 `--gateway-ip 202.195.225.220`（或挂载 [flclash-nuist-split.js](flclash-nuist-split.js)）即可。
- **`connect`（Linux TUN）模式**：默认自动为每个 `--target` 写入 `pref 100` 的策略路由压过 FlClash TUN；配合 [flclash-nuist-split.js](flclash-nuist-split.js) 排除 `client.vpn.nuist.edu.cn` 与 `202.195.225.220/32` 效果最佳。

---

## 模块结构

```text
nuist_vpn/
├── crypto.py       # 纯标准库 AES-128-CBC + PKCS#7（反转密钥作为 IV）
├── protocol.py     # Enlink TLS 鉴权包、会话 TLV 配置、数据帧与保活编解码
├── controller.py   # 控制器 HTTPS 客户端（密钥、验证码、登录、规则、虚 IP 上报、保活校验、登出）
├── captcha.py      # 验证码 PNG 落盘与纯标准库 ANSI 半块终端预览
├── tun.py          # Linux TUN 创建、多路由 + 高优先级 ip rule、单写者锁、死链检测、TLS 握手探测
├── netstack.py     # 纯标准库用户态 IPv4/TCP/UDP(DNS) 协议栈（免 root、跨平台）
├── proxy.py        # 本地 TCP 端口转发（-L）与 RFC 1928 SOCKS5 服务端（-D）
└── cli.py          # 命令行入口（check / connect / proxy）、交互登录、自动重连与信号处理
```

---

## 运行测试

```sh
python -m unittest discover -s tests -v
```
