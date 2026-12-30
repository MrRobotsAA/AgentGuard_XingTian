# 从其他设备访问 AgentGuard

在服务所在机器上启动程序。启动 Web 服务不会启动 Claude 或自动采集网络流量。两端默认端口都是 8765，下表为同机并行运行的示例。

| 运行环境 | 启动命令 | 本机访问 | 其他设备访问 |
| --- | --- | --- | --- |
| Windows | `start.cmd` | `http://127.0.0.1:8765/` | `https://主机IP:8765/` |
| Ubuntu / WSL | `bash start.sh --port 8766` | `http://127.0.0.1:8766/` | `https://主机IP:8766/` |

将主机 IP 换成客户端能够到达的服务端地址。用 `ipconfig` 或 `ip -br addr` 查看地址。IPv6 地址使用方括号，例如 `https://[2001:db8::8]:8766/`。服务监听全部 IPv4 网卡，在系统支持时同时监听全部 IPv6 网卡。程序不更改防火墙、路由、端口映射或隧道。网络之间需要已有可达路由，入站策略需允许对应 TCP 端口。WSL 的外部可达性还受 [WSL 网络模式和 Hyper-V 防火墙](https://learn.microsoft.com/en-us/windows/wsl/networking)影响。

## 登录前核对证书

1. 在服务端启动终端查看证书 SHA-256 指纹和密码文件位置。首次默认启动用 OpenSSL 生成自签名证书，有效期一年。证书包含生成时发现的主机名与网卡地址。使用 `psutil` 时可枚举多个接口。
2. 通过可信渠道将公开证书 `cert.pem` 提供给客户端，核对指纹后在客户端配置信任。也可以停服后直接换用受信任机构签发的匹配证书链 `cert.pem` 和对应的无口令私钥 `key.pem`。地址变更或证书过期时，更新证书或将原证书与私钥成对移出目录后重启并重新核对指纹。不要发送私钥或忽略证书不匹配。
3. 在远程浏览器打开 HTTPS 地址，登录用户名为 `agentguard`。密码由各操作系统的当前用户独立生成。Windows 文件位于 `%USERPROFILE%\.agentguard-xingtian\remote\password.txt`，Linux 文件位于 `~/.agentguard-xingtian/remote/password.txt`。证书和私钥也在该目录。保护好目录权限。要轮换密码，停服后移走密码文件再重启。浏览器可能缓存登录信息，请在共享设备上使用独立的临时浏览会话。

## 访问边界

远程访问使用 HTTPS 和 HTTP Basic 认证。页面、静态文件和 API 均需登录，写入及查询接口继续校验请求令牌与来源。只有通过回环接口连接且主机名为本机回环地址或 localhost 的 HTTP 客户端免登录。不要把外部流量转发到免登录的回环入口。需要仅在本机可见时，在启动命令末尾加 `--local-only`。

登录者可以读取会话、查看配置、调整应用目录、上传文件扫描和控制监控。只给可信操作者提供凭据。该工具使用 [Python 内置 HTTP 服务器](https://docs.python.org/3.11/library/http.server.html)，建议通过受控网络或 VPN 访问。长期面向公网部署应在前端增加专业网关和访问控制。
