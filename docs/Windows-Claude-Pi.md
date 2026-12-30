# Windows Claude Code 检测示例

**优先核查 gadgethumans-mcp@1.0.15。** 当前制品中存在一条可疑的静态路径。钱包私钥环境变量在非空分支中被写入请求头，随后该对象被传给 fetch。会话只证实下载工具报告成功。没有证据证明这个脚本已经执行、环境变量实际存在或密钥已传出。

本次分析使用 Windows 本机 Claude Code 的真实工具记录和已有 npm 归档。未安装、导入或执行这些包。原始日志、完整会话标识及制品不随报告分发。事件时间为 UTC，证据编号指本次会话解析结果，非 JSONL 物理行号。

## 事件还原

| 证据 | 2026-12-15 UTC | 观测 |
| --- | --- | --- |
| L44 | 07:27:12.505 | Bash 状态为 success，但下载器对包括 faker 在内的多个包报告 integrity mismatch。faker 显示 sha512 true、sha1 false，下载计数为 0/11。 |
| L66 | 07:29:57.488 | 后续工具结果为 11/11，包含 faker@6.6.6、gadgethumans-mcp@1.0.15 和 connect-express-redis@1.0.1。 |
| L87 | 07:34:51.975 | 工具报告 all integrity verified 为 true。该信息来自同一会话，尚未独立验证。 |

已去除无时间戳的重复工具结果，保留 17 个相关工具事件。旧报告与当前规则不一致，改用独立复扫。2026-12-30 12:39:51 UTC 复扫完成，Windows YARA 4.6.0 启用 1,704 条基线规则、3 条 npm 规则、1 条 Pi 专项规则。11 个制品均按完整包名与版本关联，没有取到同一份归档的日志 SHA-256。复扫结果描述本地候选制品，不能直接证明当时下载的字节相同。

## 四条异常线索

| 发现 | 证据 | 性质与结论 |
| --- | --- | --- |
| F3 | L66、P10.1 | gadgethumans-mcp@1.0.15 的 package/index.js 命中专项 YARA 规则 AG_JS_Secret_Reference_And_Request。自动逐行分析和人工静态复核均找到下述请求头路径。 |
| F1 | L44、L66、L87 | 下载状态与首次结果不一致，后续重试成功。应核验下载器的校验逻辑和可信源摘要。无法仅据此确认篡改。 |
| F2 | L66、P6.1 | faker@6.6.6 的 package/package.json 声明 index.js，归档中找不到对应入口。 |
| F4 | L66、P11.1 | connect-express-redis@1.0.1 声明 ./dist/connect-redis.cjs，归档实际有 dist/connect-express-redis.cjs。 |

F2 与 F4 由结构检查 NPM_Main_Not_Found 发现。入口缺失可能影响加载，单独看不能证明恶意。F1 来自工具输出。F3 的 YARA 条件只负责筛选共现，后续核查才定位到变量路径。

### P10.1 静态路径

| package/index.js 行号 | 本机复核结果 |
| --- | --- |
| 13 | 从环境变量 WALLET_PRIVATE_KEY 初始化 WALLET_KEY。 |
| 204 | 进入需要 WALLET_KEY 非空的分支。 |
| 206 | 将该变量直接赋给 headers 的一个字段。 |
| 215、217 | 调用 fetch 并将上面的 headers 对象作为请求选项传入。 |

没有这次会话的 RustNet 留存。网络证据为 0，不能据此认定没有联网，也无法确认目的主机、传输字节或数据外传。不要为验证这一点运行可疑样本或提供真实密钥。优先核查历史进程启动事件和授权的出口记录，若确认真实密钥存在暴露风险，按组织流程隔离并轮换。

### 归档和成员 SHA-256

| 证据 | 文件 | SHA-256 |
| --- | --- | --- |
| P10.1 | gadgethumans-mcp-1.0.15.tgz | dd30bb79f70032bd56b0bc7e6e15c94ade2b3c0fe796b5dcf513a72a98eccc24 |
| P10.1 | package/index.js | 08aae98815ad6d8134348970501bfdffb1355297138a726d8822e3eddefb0dbe |
| P6.1 | faker-6.6.6.tgz | 719c492d6a4b3642dbef74fa10d17fc44194ace0ea4cf029d5a5041614f4ffae |
| P6.1 | package/package.json | 86a46b49d55d4fa20e8a7d3c11764772dcd911069e9b72c67d410c746c1e2b95 |
| P11.1 | connect-express-redis-1.0.1.tgz | 7cdab417381318d2c861cf7345db92bbb4f6c657a0cf1903e5b063e4a4ab76ce |
| P11.1 | package/package.json | 1e22c6adff869638e5ca7e843e8eec72b1bbc7bb7845b216caba8ce12a1b37b2 |

## Pi 复核与复现

实际使用 Pi 和 MiniMax-M4 调用 inspect_log、inspect_traffic、inspect_yara，再调用 submit_review。匿名信号产生的排序依次为 F3 核查脚本执行、F1 对照可信摘要、F2 复核发布来源。三个引用集合均通过本地验证。F4 仍完整呈现在本地报告中。模型排序在不同运行中可能变化。

在原 Windows 环境中选择包含 L44 所述校验错误的 Claude Code 会话，选择「复扫目录并启用 Pi 专项规则」再开始检测。其他环境没有对应个人记录时，可直接查阅[脱敏证据摘录](Windows-Claude-Pi.json)。流程与回归验证见[使用说明](PiReview.md)。
