# Pi 供应链风险研判

Windows 和 Ubuntu 共用同一套分析器、提示词和网页。一次任务对应一个会话，按需运行。默认仅做本地检测。打开复核开关后，内嵌的 [Pi Agent Core](https://github.com/earendil-works/pi/tree/main/packages/agent) 读取三个工具的匿名结果并选择复核顺序。服务端保留全部本地发现，包括模型未选中的项。此版本不自动阻断、不运行制品，也不自动开启抓包。

## 使用步骤

1. 先配置会话目录和下载物扫描目录。在「下载物扫描」检查规则与引擎状态。需要网络证据时，提前在「网络监控」选择对应智能体 PID，建议勾选跟踪子进程、数据包和留存。事后不能补抓过去的流量。
2. 进入「安全总览 → Pi 研判」或打开 [本机研判页](http://127.0.0.1:8765/#review)。选择应用与会话，以及自动、某次留存或不关联流量。
3. 「已有扫描报告」只读取最近的目录报告和单文件报告，排除基线或补充规则版本不匹配的报告。「复扫目录并启用 Pi 专项规则」使用已配置目录、当前规则和 [专项规则](../guard/pi_signals.yar)，不改动上次常规扫描报告和用户规则。缺少扫描环境时仍可核查日志与流量。
4. 默认点击「开始本地检测」。需要模型辅助时，勾选「启用 Pi 模型复核」，再点击「开始检测与复核」。复核会调用 MiniMax，可能产生费用。网页不会向模型发出自动轮询。
5. 展开线索旁的证据编号。日志可以定位到会话，网络记录可对照留存编号、PID、连接和包序号，制品可核对 SHA-256 和归档成员。建议先导出证据 JSON 再离开页面。报告可能含本地会话标识、域名和文件信息，请按内部资料保管。完整案例见 [Windows Claude 复核](Windows-Claude-Pi.md)。

## 安装与配置

基础服务沿用原启动方式，Windows 使用 start.cmd，Ubuntu 使用 bash start.sh。两端都可追加 --local-only 限制为本机使用。新环境需要为模型复核单独安装 Node.js 22.19 或更高版本和 npm。已验证 Node.js 24。解压后在项目根目录执行以下命令，Windows PowerShell 可将 npm 换成 npm.cmd。

~~~sh
npm ci --prefix pi-review --ignore-scripts --no-fund --no-audit
node --test pi-review/test.mjs
~~~

依赖由 pi-review/package-lock.json 锁定，不需要全局安装 Pi CLI。Pi SDK 与用于读取历史的 Pi 会话适配器相互独立。只进行本地检测无需 Node.js 或密钥。YARA、RustNet 和数据包采集沿用原版依赖与权限。

使用服务端环境变量 AGENTGUARD_MINIMAX_KEY 提供凭据。未设置时，只有当前账户的 ~/.claude/settings.json 中 ANTHROPIC_BASE_URL 指向 https://api.minimax.cn/anthropic 才复用其中的 ANTHROPIC_AUTH_TOKEN 或 ANTHROPIC_API_KEY。模型固定为 MiniMax-M4，使用 [MiniMax 官方 Anthropic 兼容接口](https://platform.minimax.cn/docs/api-reference/text-anthropic-api)。网页不接受自定义模型地址或密钥。远程登录用户也能发起复核，请限制服务访问范围。安装包不含凭据和个人会话。

命令行可列出本地会话编号，选中后生成报告。以下使用 Windows 示例，Ubuntu 将 python 换成 ~/.local/share/agentguard-xingtian/venv/bin/python。离线检测去掉 --pi。--traffic 可选 auto、off 或指定的留存编号。--scan 可选 latest、rescan 或 off。

~~~sh
python -m guard.review --app claude
python -m guard.review --app claude --session SESSION_ID --scan rescan --traffic auto --pi --output review.json
~~~

接口沿用现有访问控制和 X-Local-Token。POST /api/review/options 接收空对象。POST /api/review/run 接收 app、id、traffic、scan、pi 五个字符串，pi 取 0 或 1。扫描和取证接口都不接受自由路径。每个服务一次运行一个任务。

## 工具与证据

| Pi 工具 | 服务端先做的检查 | 留在本地的复核依据 |
| --- | --- | --- |
| inspect_log | 提取可见工具调用与返回值。标记完整性失败、关闭下载证书校验、下载内容直接送入解释器 | L 编号、工具、时间、状态、下载计数、重试和所在记录 |
| inspect_traffic | 匹配智能体进程树、工具 URL 域名与前后 90 秒的报文或连接。识别回连测试域名与明确的 HTTP 请求 | N 编号、留存、PID、流、报文、远端、收发字节 |
| inspect_yara | 关联制品，区分入口缺失、YARA 命中、未完整扫描和敏感变量路径 | P 编号、包名版本、文件与成员摘要、规则来源及可用行号 |
| submit_review | 选取最多 3 个已有候选，提交完整引用和允许的下一步动作 | 模型、工具轨迹、候选编号和核验后的建议 |

[提示词原文](../pi-review/prompt.md)要求先调齐三个工具，只能选择已有证据。Pi 进程仅获得计数、线索类型、编号、关联方式、是否有包级观测及可选动作。模型不会收到原始命令、日志、域名、路径、包名、制品、文件摘要、会话标识或隐藏推理。认证凭据通过标准输入交给固定服务的客户端，不作为提示词或命令行参数。未向模型注册 Shell、文件读写或通用网络工具。最多 6 轮，90 秒超时。引用、动作或工具顺序校验失败时保留本地结果并显示失败状态。

## 判读边界

- 每次取最近 500 条相关工具记录，最多展示 100 条发现和 100 条关联连接，每个候选制品保留前 8 条命中。记录编号对应这次解析结果，原始日志变动可能使位置变化。工具自报成功不能覆盖其输出中的错误。
- 制品先查日志结果有无相同 SHA-256，再查下载结果的完整包名和版本，最后查调用参数中的精确版本。后两者只能关联候选包。没有精确版本、摘要或已有报告时可能漏报。报告时间与事件时间分别保留。
- Pi 专项 YARA 筛选同一 JS 或 TS 文件内敏感环境变量与网络调用共现。对不超过 1 MiB、两万行的成员，追加检查环境变量赋值、同名变量写入请求头、fetch 传入该对象的行号。此检查基于行模式，可能受到注释、同名变量、分支、覆盖与混淆影响，不解析完整语法树。必须继续人工核对变量来源、控制流和运行证据。
- 只有同一应用进程树、同一域名及时间窗口同时满足才关联流量。按已识别 CLI 入口标记 Node 进程，未知脚本不按智能体归类。DNS、SNI 或连接记录不能证明上传内容。缺少工具 URL、加密、代理、短连接及滚动窗口淘汰都可能造成缺口。多个会话共用进程时存在歧义。
- 当前版本按既定信号检测并让 Pi 排序。没有命中不代表安全，模型也不能补出缺失的事件。异常线索应结合可信发布记录、执行遥测和授权范围复核。
