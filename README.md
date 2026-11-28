# 南信大 VPN 的 Arch Linux 移植

目标是在 Arch Linux 使用手机热点时，通过学校授权的 VPN 会话，用本机 OpenSSH 连接校内 IPv4 服务器。

`enlink_frames.py` 实现了隧道内的 IPv4 数据帧。`enlink_tun.run_linux_tunnel` 接受已经完成授权的异步 TLS 流和网关分配的 IPv4 地址，在 Linux 创建临时 TUN 接口，只添加指定目标的 `/32` 路由，并负责收发与保活。函数退出时关闭设备，Linux 随之移除接口上的路由。

Arch 端的控制器登录、网关授权和隧道建立仍待实现。本机测试覆盖了双向转发、保活、短读、截断、目标过滤和异常退出，使用的是模拟网关与网卡。还没有在 Arch 的 `/dev/net/tun` 和学校网关上实测这份实现。

## Windows 实测

2026-11-28，SwordAgent 登录后与学校网关建立了 TCP 443 连接，校内服务器的 22 端口返回 SSH 协议标识。同时，关闭 TUN 的 FlClash 本地代理仍能访问 ChatGPT 公开首页。这次测试只验证了网络连通性。

| 本机二进制中的证据 | 已确认的职责 |
| --- | --- |
| `main.startTunnelAndRule` 和 `main.setupTun` | 初始化流量过滤、处理单包授权和 TLS 建连，并启动转发任务 |
| `main.connectTLS` 和 `main.connectGMSSL` | 分别调用 Go TLS 和随附的 `gmtls.dll` 建立 TLS 连接 |
| `main.sendFlowPkt2Tun` | 给出站 IPv4 包加上 12 字节帧头，长度字段为大端帧总长 |
| `main.InRecv` | 先读 8 字节帧头，再按总长接收负载，区分 IPv4、IPv6 和保活帧 |
| `main.HeartKeepAlive` | 每约 3 秒发送一个 12 字节保活请求 |

使用 Python 标准库运行本地测试。

```sh
python -m unittest -v
```
