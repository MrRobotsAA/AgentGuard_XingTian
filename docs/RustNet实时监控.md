# Windows 进程网络监控

## 从进程找到一个数据包

1. 打开[本机网络监控](http://127.0.0.1:8765/#network)。输入任务管理器「详细信息」中的 PID，多个 PID 用逗号或空格分隔。也可以点选检测到的 Claude、Codex 或 Pi 原生进程。核对进程名和启动时间，再点击「开始监控」。每轮最多 16 个指定 PID。
2. 「跟踪子进程」默认开启。树中列出指定进程及随后发现的子孙进程。同一 PID 只计一次。手动选中的目标作为独立根节点。折叠树枝只改变显示。点进程查看它自己的速率、累计量与连接，点「全部进程」恢复合计。
3. 在「RustNet 记录」中搜索域名、IP 或端口。四元组由本地 IP 和端口、远端 IP 和端口组成。表中显示连接的末次状态、收发量和包数。「Windows TCP」显示系统当前存在的连接，含空闲连接，单独展示，不参与流量累加。
4. 如需逐包查看，开始前打开「采集数据包摘要」。点击任一 RustNet 连接即可筛选这条连接的包，点击筛选标签的 × 恢复进程范围。可按协议过滤、搜索当前列表、暂停或恢复滚动。向下滚动阅读旧记录也会暂停显示，后台仍在采集。
5. 关闭标签页不会停止采集。点击「停止监控」、所有被跟踪进程都退出或服务关闭后结束。要更换目标或采集选项，停止后重新开始。进程重启后须重新选择。

## 数据来源和可见范围

- [RustNet 1.8.0](https://github.com/domcyrus/rustnet/blob/v1.8.0/USAGE.md) 每秒输出连接快照。每个接口共享一个 RustNet 实例。单 PID 且不跟踪子进程时使用 `--filter pid:<PID>`。多进程模式在本机筛选，按 PID、创建时间以及连接开始时间排除不匹配记录。全网卡计数不计入目标进程的流量。
- [后端](../guard/network.py) 约每半秒更新一次可用进程与 TCP 状态。每个接口和连接 ID 单独计算正增量。进程树共用一份连接账本，按实际采样间隔计算速率。快照连续约 5 秒未更新时停止并报错。单轮上限为 256 个进程及 16,384 个连接 ID。
- RustNet JSONL 不是逐包日志。开启逐包功能时，[Npcap 读取器](../guard/packets.py) 在同一网卡以非混杂模式读取帧，解析每帧最多前 8 KiB。包长取自 Npcap 报告的原始长度。按接口、协议、正反向四元组和时间窗口与授权连接关联，不从字节增量推算包大小。网卡层仍会看到其他流量。每个接口临时等待匹配的摘要上限为 8,192 条，约 6 秒后清除未匹配项，未归属内容不返回网页或写入留存。
- 可见字段包括 TCP 标志、UDP、普通 DNS 问题域名、TLS ClientHello 的明文 SNI、HTTP/1.x 方法、Host、简化路径与响应状态码。不保存原始报文、HTTP 查询参数、认证头、Cookie 或正文。页面不会解密 HTTPS。域名和可见路径仍可能含有敏感业务信息。
- 暂不做跨包重组。已建立的 TLS 会话、加密 DNS、ECH、QUIC、分片和走代理的流量可能缺少域名或只能看到直连代理。Windows IP Helper 回退、短命进程、缓存延迟、端口复用以及多网卡也可能造成漏记或误归属。切换网络后重新开始采集。包摘要条数与 RustNet 统计的包数可能不同。
- 网页使用带请求令牌的 JSON POST 请求，每秒刷新可见视图。收起数据包面板会停止请求包列表。[远程浏览器](NetworkAccess.md)通过 HTTPS 登录后与本机共用一轮监控，看到的是服务所在系统的进程和数据包。

## 留存和清理

默认只保存在内存。下一次开始采集或关闭服务后，上一轮未留存的数据会清空。「本地留存」需在开始前主动开启。正常采集时约每 10 秒写入一次，停止时再保存一次。服务突然退出可能丢失最近一次保存后的数据。

默认保存到 `.agentguard/network/`，自定义 `--settings` 时改为设置文件旁的 `network/` 目录。文件为本地明文 JSON，仅供可信单用户环境使用。每次记录含进程、收发汇总、最多 60 个趋势采样点、最近的连接明细（单进程 100 条，随有流量的进程数量增加，合计最多 600 条），以及启用时最近 2,000 条已关联的包摘要。网页按进程、连接和协议筛选后显示最新 300 条，再在列表中搜索。留存不包含原始抓包文件。

最多保留最近 10 轮，超限自动淘汰最旧记录。点击「留存记录」可回看或确认删除。进行中的记录需先停止采集。删除清除磁盘副本，当前轮次仍可在内存中查看。

## 在新机器上准备

Windows x64 需要 [Npcap](https://npcap.com/) 和 Python 3.11 或更高版本。确保当前用户有权使用本机 Npcap。由管理员管理的设备请沿用现有抓包权限。普通会话浏览不需要这些采集组件。

从 [RustNet v1.8.0 官方发布页](https://github.com/domcyrus/rustnet/releases/tag/v1.8.0) 取得 `rustnet-v1.8.0-x86_64-pc-windows-msvc.zip`，放在用户的 Downloads 目录。从仓库根目录运行以下 PowerShell 命令。

```powershell
python -m pip install -r requirements-network.txt
$archive = Join-Path $HOME 'Downloads\rustnet-v1.8.0-x86_64-pc-windows-msvc.zip'
$expected = '8D74294876F14796532A419439D48865595FBDA38693F5F0036E5ACFBE436F67'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'RustNet ZIP 校验失败'
}
Expand-Archive -LiteralPath $archive -DestinationPath .agentguard/rustnet
python server.py --open
```

服务启动采集前还会检查解压出的 `.agentguard/rustnet/rustnet-v1.8.0-x86_64-pc-windows-msvc/rustnet.exe` 的 SHA-256。二进制文件和机器配置均不入库。使用其他版本前需要先验证命令行、快照格式和摘要。

也可用 `Get-Process -Name claude | Select-Object Id, StartTime` 查找进程。服务尚未运行时，执行 `python server.py --monitor-claude 1234 --open`，将 1234 换成实际 PID。普通启动不会自动采集。

## 验证与排查

- 提示采集失败时，使用 `Get-Service -Name npcap` 核对驱动状态，确认当前用户有抓包权限。逐包读取失败时页面会单独显示警告，RustNet 的连接统计可以继续工作。
- 运行 `python -m unittest discover -v` 验证协议解析、归属和留存。安装 Python Playwright 和 Edge 后，运行 `python -m tests.network_ui`，用临时合成数据验证多 PID、进程树、连接与数据包切换、留存回看和删除。
