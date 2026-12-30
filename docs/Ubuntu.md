# 刑天 AgentGuard_XingTian · Ubuntu 24.04

**[Pi 风险研判与安装](PiReview.md)**　启用模型复核需要 Node.js 22.19 或以上版本，并在项目根目录运行 `npm ci --prefix pi-review --ignore-scripts --no-audit --no-fund`。详见 [Windows Claude Code 实例](Windows-Claude-Pi.md)。

目标为 Ubuntu 24.04 LTS x86_64，已在 WSL2 Ubuntu 24.04.4 的普通用户环境验证。Windows 继续使用原来的启动入口。Linux 程序只观察同一 Linux 系统和网络命名空间内的进程，不接管 Windows 宿主上的 PID。

## 启动

本机已安装的版本直接从安装目录执行 `bash start.sh`。迁移到另一台 Ubuntu 24.04 时，把压缩包和同名校验文件放在一起，再执行以下命令。

```bash
sha256sum -c AgentGuard_XingTian-Ubuntu-24.04-x86_64-Pi.tar.gz.sha256
tar -xzf AgentGuard_XingTian-Ubuntu-24.04-x86_64-Pi.tar.gz
cd AgentGuard_XingTian
sha256sum -c SHA256SUMS
bash setup-ubuntu.sh
bash start.sh
```

打开 [AgentGuard 首页](http://127.0.0.1:8765/)。与 Windows 并行运行时推荐 `bash start.sh --port 8766`。桌面版可加 `--open`。按 Ctrl+C 停止。不要以 root 身份启动 Web 服务。

默认监听所有网卡。远程打开 `https://主机IP:端口/`，核对证书后使用 `agentguard` 和 `~/.agentguard-xingtian/remote/password.txt` 中的密码登录。仅限本机时使用 `bash start.sh --local-only`。详见[跨网络访问](NetworkAccess.md)（压缩包根目录中对应 `docs/NetworkAccess.md`）。

安装脚本只在需要安装系统依赖或复制 RustNet 时使用 sudo。没有管理员权限时，可在具备 Python 和 venv 的系统执行 `bash setup-ubuntu.sh --user-only`。只有 Python 3.11+ 时，可用 `python3 server.py` 启动会话浏览、应用配置和概览。

## 需要哪些依赖

| 依赖 | 用途 | Ubuntu 24.04 x86_64 安装方式 |
| --- | --- | --- |
| Python 3.11+、python3-venv | Web 服务、隔离的扫描进程 | 系统包，建议 24.04 自带 Python 3.12 |
| psutil 7.0.0 | 进程树、进程创建时间与 TCP 表 | 交付包内含 Linux wheel，脚本装入独立虚拟环境 |
| yara-python 4.5.4 | 本地扫描器 | 交付包内含 CPython 3.12 wheel，不依赖 Windows 运行时 |
| RustNet 1.8.0 | 每秒连接快照、字节数、协议和进程归属 | 交付包含已校验的官方 x86_64 静态发行包，脚本安装到 `/usr/local/lib/agentguard/rustnet` |
| wireshark-common | dumpcap 逐包摘要，libpcap 等由 apt 拉取 | 系统包，无需 Wireshark 图形界面 |
| libcap2-bin、iproute2 | 采集能力管理、查询实际回环路由 | 系统包 |
| ca-certificates、curl | 缺少内置上游包时通过 HTTPS 下载 | 系统包 |
| openssl | 首次生成远程 HTTPS 证书 | 系统包，标准安装自动补齐。仅本机模式无需此组件 |
| VALHALLA Demo | 1,704 条基线规则 | 本次本地交付包从已有 AIYara.zip 取出校验过的规则源。代码仓库不附带此资源 |

新机器如果缺少系统包，需要访问 Ubuntu 软件源或使用本地 apt 镜像。Python 依赖和 RustNet 在本次交付的 24.04 x86_64 包中可离线安装。源码安装或其他 Python/CPU 组合可能需要访问 PyPI 和 GitHub。安装脚本提供 ARM64 的发行包校验值，尚未在 ARM64 设备运行验证。Ubuntu 22.04 自带的 Python 3.10 低于本版本要求。

已包含构建好的网页。运行时不需要 Node.js、npm、Rust 编译器、Npcap、Windows DLL 或云端模型密钥。只有开发网页时需要执行 `npm ci` 和 `npm run build`。Codex、Claude Code、Pi 属于被观察的应用，按需独立安装，也可直接指定已有日志目录。

## 网络监控和授权

| 模式 | 能力 | 需要的授权 |
| --- | --- | --- |
| 系统 TCP | 手动选择最多 16 个当前用户 PID、子进程跟踪、地址端口、状态、留存和回看 | 普通用户。未采集的流量指标显示为不可用 |
| RustNet | 连接、收发量、进程统计、趋势、协议 | 已校验版本的专用 RustNet 具备抓包能力 |
| 逐包摘要 | 可选的滚动包长、四元组、DNS、TLS SNI、明文 HTTP 摘要 | 额外需要专用 dumpcap |

仅在管理员明确允许本用户持续读取网络报文时，才执行下方可选命令。脚本创建 `agentguard-pcap` 组，将指定用户加入组，只为 `/usr/local/lib/agentguard/` 中受限的两个专用程序设置 `CAP_NET_RAW`。该权限允许使用原始套接字，采集后端能接触网卡上的其他流量。应用按目标 PID、创建时间和连接筛选，未匹配报文不写入留存。系统 Python、Web 服务和系统自带的 `/usr/bin/dumpcap` 不获得额外权限。

```bash
sudo bash enable-capture.sh "$USER"
```

重新登录 Ubuntu，确认 `id -nG` 中有 `agentguard-pcap` 后再启动服务。可用 `getcap /usr/local/lib/agentguard/{rustnet,dumpcap}` 复查。更新 wireshark-common 后需重新运行授权脚本刷新受限的 dumpcap 副本。要撤销授权，先停止采集和服务，再移除专用程序的能力和本用户的组成员资格，重新登录后生效。

```bash
sudo setcap -r /usr/local/lib/agentguard/rustnet
sudo setcap -r /usr/local/lib/agentguard/dumpcap
sudo gpasswd -d "$USER" agentguard-pcap
```

打开[网络监控](http://127.0.0.1:8765/#network)，用 `ps -u "$USER" -o pid,ppid,comm` 查找 Linux PID。可同时跟踪多个进程和子进程。Linux 依据实际 IPv4 回环路由选择接口，兼容 WSL2 镜像网络中的 `loopback0`。WSL2 实测 RustNet 使用 procfs 进行进程归属，未额外开启 eBPF 权限。半秒的进程轮询和一秒的连接快照会遗漏部分短连接，PID 重用、代理、加密 DNS 或 ECH 也可能限制可见性。网络模块不解密 HTTPS，不执行连接阻断。参见 [RustNet 1.8.0 使用说明](https://github.com/domcyrus/rustnet/blob/v1.8.0/USAGE.md) 和 [dumpcap 说明](https://www.wireshark.org/docs/man-pages/dumpcap.html)。

## 会话、扫描与数据位置

从「下载物扫描 → YARA 规则 → 配置规则」编辑或批量导入自定义规则。详见[网页配置与无害样本验证](YaraRules.md)。Linux 规则保存在 `.agentguard/ubuntu/yara-rules.json`，重启后自动加载。

- 默认读取 `~/.codex/sessions`、`~/.claude/projects` 和 `~/.pi/agent/sessions`。可在“应用配置”中设置其他绝对路径。Linux 用户目录独立于 Windows。
- Ubuntu 的配置、扫描结果和可选留存位于程序目录的 `.agentguard/ubuntu/`，请把程序放在本人可写的私有目录中。进程监控默认不保存，主动开启后保留最近 10 轮，单轮最多 2,000 条包摘要。没有原始抓包文件。
- 本机 Python 环境位于 `~/.local/share/agentguard-xingtian/venv`，可用 `AGENTGUARD_VENV` 自定义。配置和启动时使用相同的路径。
- [下载物扫描](http://127.0.0.1:8765/#scan)支持上传单个文件或批量扫描本机归档。此交付包只含 3 个无执行行为的合成测试包，分别用于验证正常对照、Athena 专项规则、入口缺失。仓库的其他样本不随该包分发。
- Linux 版直接读取经过固定 SHA-256 校验的规则源，不执行上游归档内的程序。没有基线规则时，界面明确标记未启用，仍可运行 npm 专项规则与结构检查。扫描无命中不代表安全。规则与检测统计以实际报告为准。

在程序目录中执行以下命令可更换批量扫描目录，替换示例路径即可。使用原始 AIYara.zip 时保留该文件。只使用交付包的规则时，也可以将归档参数写为 `resources/valhalla.zip`。

```bash
py="$HOME/.local/share/agentguard-xingtian/venv/bin/python"
"$py" -m guard.setup_aiyara /path/to/AIYara.zip --samples /path/to/npm-samples
"$py" -m guard.scan
```

## 验证

```bash
py="$HOME/.local/share/agentguard-xingtian/venv/bin/python"
"$py" -m unittest discover -s tests -p 'test_*.py'
"$py" -m tests.ubuntu_capture
```

第一条测试涵盖会话、接口、扫描、进程树、普通 TCP 模式、留存和协议解析。最后一条测试需要已授权的抓包程序，仅选择回环网卡，使用测试进程发起的本机 HTTP 请求验证 RustNet 和 dumpcap，关闭留存。运行结束后自动停止本轮监控。

## 第三方资源

[RustNet v1.8.0](https://github.com/domcyrus/rustnet/releases/tag/v1.8.0) 原始归档中保留 Apache-2.0 许可证。psutil 与 yara-python 的许可信息保留在相应 wheel 中。此次本地交付使用用户提供的 Nextron Systems GmbH [VALHALLA](https://valhalla.nextron-systems.com/) Demo 原始规则，文件头标注 [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)，仅重新打包，未修改内容。请按授权范围使用。未包含密钥、个人会话、原始 AIYara 软件包或真实恶意 npm 包。
