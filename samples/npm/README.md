# npm 异常样本库

> [!WARNING]
> 本目录只收录 1 个真实的加密 ZIP，供离线静态分析和检测回归使用。安装脚本会尝试收集本机信息并对外发送。请勿安装、运行、导入或发布包内代码。

| 项目 | 内容 |
| --- | --- |
| 包名及版本 | `@athena-ui-components/hooks@0.2.14` |
| 原始归档 | `2026-04-15-@athena-ui-components_hooks-v0.2.14.zip` |
| 大小 | 4,942 字节 |
| SHA-256 | `06f8952650173c108a6738a38026720eed37c261f9b09b54eaa11f115ae78bb9` |
| 包内文件 | `package/package.json`、`package/index.js`，另有一份包外发布元数据 |
| 机器可读记录 | [manifest.json](manifest.json) |

## 静态检测结果

本地使用 YARA 4.6.0 复扫了 ZIP 及其中 3 个文件。原始 1,704 条 VALHALLA 规则未命中，以下 3 条 AgentGuard 专项规则命中。规则源摘要见清单，使用其他版本复扫时结果可能不同。

| 文件 | 命中规则 | 复核依据 |
| --- | --- | --- |
| `package.json` | `NPM_Athena_Hooks_Install` | 安装前和安装后均声明运行同一入口脚本 |
| `index.js` | `NPM_Athena_OAST_Profile` | 同时出现主机和用户信息采集、OAST 目标及 HTTP 或 DNS 回连特征 |
| `index.js` | `NPM_Athena_Discord_Profile` | 同时出现主机和用户信息采集、Discord Webhook 和 HTTPS POST 特征 |

静态扫描没有执行脚本，也没有验证实际外传。复核时请核对归档 SHA-256 和已扫描成员数。若工具跳过加密文件，应将结果记为扫描不完整。

## 来源与许可

异常样本参考仓库为 [DataDog 恶意软件包数据集](https://github.com/DataDog/malicious-software-packages-dataset/tree/main)。本地 ZIP 与[上游同版本样本目录](https://github.com/DataDog/malicious-software-packages-dataset/tree/main/samples/npm/malicious_intent/%40athena-ui-components%40hooks/0.2.14)中的文件大小及 Git 对象 ID 一致，保留原始加密内容。文件名日期为数据集发现日期。

数据集由 Datadog, Inc. 发布，随附其 [Apache 2.0 许可](LICENSE) 与 [版权声明](NOTICE)。
