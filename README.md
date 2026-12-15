# 刑天 · AgentGuard_XingTian

面向智能体供应链安全的本地会话浏览器。第一期支持 Windows 上的 Codex、Claude Code、Pi 和自定义 JSONL 应用。可查找工具调用、预览文件改动、筛选供应链活动、查看应用配置并导出 Markdown。

[会话浏览器需求与验收](docs/会话浏览器需求.md) · [ADR 总体开发需求](docs/ADR开发需求.md)

## 运行

使用 Python 3.11 或更新版本。已提交构建好的静态资源，使用时不需要安装 Node.js 或 Python 第三方依赖。在仓库根目录执行以下命令，也可以在 Windows 双击 `start.cmd`。

```powershell
python server.py --open
```

打开 [本机 Web 界面](http://127.0.0.1:8765/)。如端口冲突，使用 `python server.py --port 8766 --open`。前台运行时按 Ctrl+C 停止，后台启动时结束对应的服务进程。仅监听 IPv4 回环地址。请在可信的单用户设备上使用，勿通过反向代理、端口转发或共享隧道公网开放。

## 使用

1. 左上角切换应用。没有记录时进入「应用配置」编辑应用目录和会话目录。应用目录指向存放配置的目录，会话目录指向包含日志的文件夹。可使用绝对路径、`~` 或本机环境变量。右上角「刷新」重新读取文件。
2. Ctrl+K 聚焦应用内搜索，可查标题、项目路径、ID、正文或工具输入输出。首次正文搜索需要读取相关文件，缓存仅保存在进程内存。Ctrl+F 查找当前会话，回车和 Shift+回车切换命中记录，Esc 关闭。右侧目录跳转到对应提问或当前筛选的事件。
3. 「对话」默认合并相邻过程记录，点开单组或切换「展开全部过程」。「改动」聚焦可能改写文件的调用。「全部」逐条展示解析后的可见消息和操作。工具结果紧跟关联的调用。「显示注入上下文」独立控制会话中可识别的环境和项目上下文，默认关闭。
4. 点击「供应链」或右侧分类，查看内容下载、代码拉取、依赖安装与更新、解压和发布上传。命中依据为工具名称与参数中的操作特征。脚本内嵌指令、别名、模拟执行和部分返回内容会影响判断。请核对原始调用与返回值。该版本未集成 RustNet 抓包、YARA 扫描或强制阻断。
5. 「导出 MD」可选完整会话、当前视图及仅对话。当前视图按标签和搜索结果导出，包含已折叠的匹配步骤。完整会话和当前视图遵循上下文开关。仅对话包含整段会话的用户消息与助手答复。导出由浏览器完成。

## 数据来源

| 应用 | 默认应用目录 | 会话来源 |
| --- | --- | --- |
| Codex | `CODEX_HOME` 或 `~/.codex` | `sessions/`，默认目录下也读取 `archived_sessions/`，使用 `session_index.jsonl` 补充标题 |
| Claude Code | `CLAUDE_CONFIG_DIR` 或 `~/.claude` | `projects/` 的 JSONL |
| Pi | `PI_CODING_AGENT_DIR` 或 `~/.pi/agent` | `sessions/` 的 JSONL |
| 新增应用 | 自定义 | 递归读取指定目录的 JSONL，可沿用以上格式或通用格式 |

通用格式每个文件代表一次会话，每行一个 JSON 对象。应用自动识别兼容的消息类型。示例如下。

```jsonl
{"timestamp":"2026-12-15T08:00:00Z","role":"user","cwd":"D:/work/demo","content":"检查依赖来源"}
{"timestamp":"2026-12-15T08:00:01Z","role":"tool_call","id":"1","name":"shell","arguments":{"cmd":"npm install example --dry-run"}}
{"timestamp":"2026-12-15T08:00:02Z","role":"tool_result","tool_call_id":"1","content":"exit code 0"}
{"timestamp":"2026-12-15T08:00:03Z","role":"assistant","model":"example","content":"检查已完成。"}
```

应用注册信息保存在 `.agentguard/apps.json`，可用 `--settings` 指定独立文件。应用编辑只修改浏览器的路径映射。移除自定义应用不会删除任何日志。配置页显示识别出的配置、规则、指令文件。对于未自动匹配的文件，可在「编辑应用」中按行补充相对路径。支持 JSON、JSONC、TOML、YAML、INI、Markdown、rules 和 conf。模型信息主要取自常见 JSON 与 TOML 配置。会话详情显示日志中最后记录的模型。

## 边界与隐私

- 只读取已注册目录。忽略内部审批会话、隐藏推理、加密内容与内部控制指令，不执行文件内容。将分支文件作为独立会话，按日志顺序显示 Pi 记录，未重建跨文件继承和完整分支树。
- 配置文件超过 1 MiB 不预览，JSONL 单行超过 16 MiB 跳过，单段消息超过 16 万字符截断。异常和截断会提示。仅支持 JSONL 数据源，未包含 SQLite 独占的历史或远端会话。
- 浏览器与服务通过本机接口通信，不调用外部模型。服务端过滤常见密钥、令牌、请求认证头和 URL 查询参数。名称中含常见凭据标记的配置文件不提供预览。脱敏规则无法识别所有格式，导出或分享前仍要复核个人信息、业务数据和私有链接。
- 同机其他用户或进程可能访问本地端口。浏览器来源检查与请求令牌用于限制网页跨来源调用，不能替代操作系统用户隔离。不要将应用目录设置为整个用户目录或无关资料库。

## 开发与验证

```powershell
npm ci --ignore-scripts
npm run build
python -m unittest discover -v
```

前端为 React、TypeScript 和 esbuild。开发时可另开终端运行 `npm run dev` 监听源码改动，并刷新浏览器。提交前重新执行生产构建并同步 `static/`。后端为 Python 标准库。可选浏览器测试需要 Python Playwright 和已安装的 Edge，运行 `python -m tests.ui_smoke`。测试使用临时合成数据，在 `.testdata/` 下输出截图，不修改本机应用配置。
