# NUIST-VPN-Linux

面向 **Arch Linux** 的南京信息工程大学（NUIST）易安联（Enlink / SwordAgent）SSL VPN 轻量命令行客户端。

- **零第三方依赖**：仅使用 Python 3.11+ 标准库（内置通过 NIST SP 800-38A 验证的 AES-128-CBC + PKCS#7 与终端验证码预览），在 Arch Linux 上无需配 venv、不触发 PEP 668 冲突。
- **完整控制面 + 数据面**：直接完成控制器密钥协商、交互式验证码、登录、获取网关规则、TLS 隧道鉴权、虚 IP 上报、断线重连和退出登出。
- **最小路由面与 FlClash 友好**：仅对指定的 `--target` IP/CIDR 添加路由，不劫持全局流量；支持自动检测 Clash Fake-IP（`198.18.0.0/15`）及 `--gateway-ip` 直连（保留 SNI 与证书链严格校验）。
- **面向手机热点优化**：单写者锁防并发写竞争、3 秒保活 + 15 秒无回包死链检测、指数退避重连、`SIGINT`/`SIGTERM` 优雅退出并自动释放 TUN 接口与路由。

---

## 快速开始（Arch Linux）

### 1. 准备环境

确保已安装 Python 3.11+ 和 `iproute2`（Arch 基础安装一般已包含）：

```sh
python --version
which ip
```

可以直接在仓库目录运行 `python -m nuist_vpn`，或以可编辑模式安装命令：

```sh
# 方式 A：直接运行（零安装）
sudo python -m nuist_vpn connect --target 10.255.252.52

# 方式 B：用 pipx 安装为系统命令（推荐）
pipx install .
sudo nuist-vpn connect --target 10.255.252.52
```

### 2. 先做连通性体检（无需 root、无需登录）

```sh
python -m nuist_vpn check
```

如果检测到 `client.vpn.nuist.edu.cn` 被 FlClash Fake-IP 劫持，终端会自动提示，可搭配 `--gateway-ip 202.195.225.220` 或使用仓库里的 [flclash-nuist-split.js](flclash-nuist-split.js)。

### 3. 测试完整登录与 TLS 隧道握手但不建网卡（Windows / Linux 均可）

```sh
python -m nuist_vpn connect --dry-run --gateway-ip 202.195.225.220
```

当控制器返回 `2100` 要求图形验证码时，程序会将验证码保存到临时目录（Linux 为 `/tmp/nuist-vpn-captcha.png`，Windows 为 `%TEMP%\nuist-vpn-captcha.png`）并在支持真彩色的终端中直接显示预览，由你手动输入验证码（输入 `r` 可刷新）。随后会真实连接网关 443 完成 TLS 鉴权与一次保活回包探测，打印分配到的虚拟 IPv4/IPv6 后自动登出。

### 4. 建立隧道并 SSH 连接校内主机

```sh
sudo python -m nuist_vpn connect \
  --user 2024xxxxxxxx \
  --target 10.255.252.52
```

支持重复指定多个 `--target`（单个 IP 或 CIDR，如 `--target 10.255.252.52 --target 10.255.0.0/16`）。隧道就绪后另开终端即可直接：

```sh
ssh user@10.255.252.52
```

按 `Ctrl+C` 即可优雅退出：自动关闭 `/dev/net/tun`（内核立即回收 `nuist0` 及相关路由）并向控制器发送登出请求。

---

## 常用参数与环境变量

| 参数 | 环境变量 | 说明 |
| --- | --- | --- |
| `-u, --user` | `NUIST_VPN_USER` | 统一身份认证学号/工号 |
| *(交互输入)* | `NUIST_VPN_PASSWORD` | 密码（不提供命令行参数，避免泄露到进程列表） |
| `-t, --target` | — | 需要走 VPN 的校内 IPv4 或 CIDR，可多次指定 |
| `--gateway` | `NUIST_VPN_GATEWAY` | 网关域名（默认 `client.vpn.nuist.edu.cn`） |
| `--port` | `NUIST_VPN_PORT` | 网关 TLS 端口（默认 `443`） |
| `--gateway-ip` | `NUIST_VPN_GATEWAY_IP` | 指定直连 IP（绕过 Fake-IP，仍严格校验 `--gateway` 证书与 SNI） |
| `--no-reconnect` | — | 断线后直接退出，不自动重连 |
| `--no-ansi-captcha` | — | 仅保存验证码 PNG 文件，不在终端渲染 ANSI 预览 |
| `--dry-run` | — | 仅验证登录与规则获取后立即登出 |
| `-v, --verbose` | — | 输出调试日志 |

---

## 与 FlClash 共存

如果你在 Arch 上同时启用了 FlClash 的 TUN 模式：

1. 将 [flclash-nuist-split.js](flclash-nuist-split.js) 添加为 FlClash 覆写脚本（排除 `client.vpn.nuist.edu.cn` 的 Fake-IP，并在 `route-exclude-address` 中放行网关 IP `202.195.225.220/32` 和你的校内目标主机）。
2. 或者在启动时显式加上 `--gateway-ip 202.195.225.220`，同时在 FlClash 中放行对应校内目标 IP。

---

## 模块结构

```text
nuist_vpn/
├── crypto.py       # 纯标准库 AES-128-CBC + PKCS#7（反转密钥作为 IV）
├── protocol.py     # Enlink TLS 鉴权包、会话 TLV 配置、数据帧与保活编解码
├── controller.py   # 控制器 HTTPS 客户端（密钥、验证码、登录、规则、虚 IP 上报、保活校验、登出）
├── captcha.py      # 验证码 PNG 落盘与纯标准库 ANSI 半块终端预览
├── tun.py          # Linux TUN 创建、多路由配置、单写者锁、心跳死链检测与转发
└── cli.py          # 命令行入口、交互式登录、自动重连与信号处理
```

---

## 协议说明（核对自 SwordAgent / EnUEP）

1. **控制器登录**：
   - `GET /enlink/api/client/auth/generateKey` 获取 `ENSSESSIONID` Cookie 与 16 字节 AES 密钥。
   - 若返回 `code=2100`，调用 `GET /enlink/api/client/auth/v2/getCaptcha` 获取 Base64 PNG 验证码。
   - 密码经 AES-128-CBC（PKCS#7，IV 为密钥字节反转）加密后 `POST /enlink/api/client/auth/login`。
   - `GET /enlink/api/client/user/terminal/rules/<user_id>` 获取网关列表与策略（南信大当前 `spa_status=false`，无需 SPA 单包授权，也无强制终端进程/杀软检查）。
2. **TLS 数据隧道**：
   - 与 `client.vpn.nuist.edu.cn:443` 建立标准 TLS 1.2+ 连接（严格校验证书链与主机名）。
   - 发送 12 字节帧头 + 用户名（TLV `0x01`）+ 会话 Token（TLV `0x02`）+ `0xFF` 鉴权帧。
   - 接收 12 字节响应头（`0x01 0x02 ... status=1 err=0000`）与配置 TLV（`0x0B` IPv4、`0x0C` 掩码、`0x23` 网关、`0x24` DNS、`0x35` IPv6、`0x36` DNSv6、`0xFF` 结束）。
   - `PUT /enlink/api/client/user/updateUserSession` 上报分配到的虚拟 IP。
   - 数据帧：客户端出站 12 字节头（`0x01 0x04 <len_be16> 00000000 00000029`），网关入站 8 字节头（`0x02` 保活回包、`0x04` IPv4、`0x08` IPv6）；每 3 秒发送 `0101000c0000000003000000` 保活。
3. **重连与登出**：
   - 断线重连前调用 `POST /enlink/api/client/gateway/v2/terminal/checkByIds` 校验会话有效性。
   - 退出时调用 `POST /enlink/api/client/auth/logout` 释放会话。

---

## 运行测试

```sh
python -m unittest discover -s tests -v
```
