# npm 专项 YARA 命中明细

## 当前规则与 Athena 样本

已移除原先 4 条 npm 规则。当前 [3 条专项 YARA](../guard/npm_signals.yar) 在 `@athena-ui-components/hooks@0.2.14` 的原始加密 ZIP 内均有命中。扫描包含 ZIP 本身、两个包文件及一个包外元数据文件，未跳过成员。原版 1,704 条规则未命中，入口检查正常。

| 规则 | 包内证据 | 解释 |
| --- | --- | --- |
| `NPM_Athena_Hooks_Install` | `package/package.json`，包名、版本和第 7、8 行安装脚本 | 安装前后均声明调用 `node index.js` |
| `NPM_Athena_OAST_Profile` | `package/index.js` 第 6、67–97 行 | 主机和用户信息采集、OAST 目标及 HTTP 或 DNS 请求特征共现 |
| `NPM_Athena_Discord_Profile` | `package/index.js` 第 68–81、100–127 行 | 主机和用户信息采集、Discord Webhook 和 HTTPS POST 特征共现 |

ZIP 的 SHA-256 为 `06f8952650173c108a6738a38026720eed37c261f9b09b54eaa11f115ae78bb9`。入口脚本的 SHA-256 为 `1e9a5aaa99a1fbcd7e8d2e91e1c873ed8156cd4ad0745d36869587ae9fc0d214`。两个摘要只用于核验样本。脚本规则独立于文件摘要和包名。静态命中不能证明实际发生联网或外传。

下面是替换前的历史报告。原始样本集和当时的仓库样本集分别复扫 11 个包，均无新专项命中，仅 06 和 11 号保留独立的入口缺失提示。[当前样本库](../samples/npm/README.md)已移除这 11 个包。

---

# 历史记录 · 已移除的四条规则

本次复扫使用本地样本目录中的 11 个原始 TGZ，包含 1,306 个归档成员。当时仓库中的 07–11 号为惰性替代样本，以下行号仅适用于本机原始归档。全程只做静态读取，没有安装样本或访问外部依赖。

| 检查 | 命中包数 | 样本编号 |
| --- | ---: | --- |
| VALHALLA 原版 1,704 条规则 | 0 | 无 |
| 原 npm 补充 YARA 4 条 | 5 | 07、08、09、10、11 |
| [入口结构检查](../guard/scan_worker.py) | 2 | 06、11 |
| 去重后需复核 | 6 | 06–11 |

[扫描器](../guard/scan_worker.py#L53)分别编译原始规则和补充规则。前 3 条补充规则要求各组特征在同一脚本中全部出现，最后 1 条用于 `package.json`。规则均未指定包名、版本或摘要。对同一批样本回测的结果不代表未知样本检出率。

## 07　email-template-generator@1.1.4

`NPM_Remote_Template_Render` · `package/index.js` · 归档 SHA-256 前 12 位 `eff81bdee555`

| YARA 标识 | 行号 | 实际命中内容 |
| --- | ---: | --- |
| `$url` | 3 | `hxxp://45[.]135[.]180[.]92/`，已去活 |
| `$request` | 16 | `fetch(` |
| `$response` | 26 | `.text(` |
| `$render` | 28 | `ejs.render(` |

人工复核发现，第 26 行把响应文本赋给 `serverData`，第 28 行将该变量作为 EJS 模板输入。未获取远端响应，无法确定当时模板的具体内容。

## 08　log-input@1.0.7

`NPM_Interactive_Input_Post` · `package/index.js` · 归档 SHA-256 前 12 位 `a738ad4c9756`

| YARA 标识 | 行号 | 实际命中内容 |
| --- | ---: | --- |
| `$decode` | 5 | `Buffer.from` |
| `$encoding` | 7 | `base64` |
| `$stdin` | 13 | `process.stdin` |
| `$prompt` | 17 | `.question(` |
| `$post` | 20、34 | `.post(`，两处 |

人工复核发现，第 17 行回调收到的输入在第 20 行经 `encodeURIComponent` 处理后拼入 POST 请求地址。第 5、7 行的 Base64 解码用于构造地址前缀。

## 09　@skyzdev/baileys@2.0.7

`NPM_External_Dependency` · `package/package.json` · 归档 SHA-256 前 12 位 `00f7feb02d75`

`$deps` 从第 46 行的 `dependencies` 匹配到第 52 行的 `github:` 前缀。清单中对应的依赖是 `libsignal`，来源为 `github:tenka-san/libsignal-node`。该命中只表明存在外部来源，不能证明发生会话窃取。

## 10　gadgethumans-mcp@1.0.15

`NPM_Secret_Env_And_Network` · `package/index.js` · 归档 SHA-256 前 12 位 `dd30bb79f700`

| YARA 标识 | 行号 | 实际命中内容 |
| --- | ---: | --- |
| `$env` | 12、13、14 | `process.env`，涉及 `MCP_ENDPOINT`、`WALLET_PRIVATE_KEY`、`PYRIMID_AFFILIATE_ID` |
| `$secret` | 13、246 | `WALLET_PRIVATE_KEY` 中的 `PRIVATE_KEY` |
| `$encode` | 38 | `encode_base64` 中的 `base64` |
| `$net` | 215 | `fetch(` |
| `$method` | 216 | `POST` |

**人工复核补充**　第 13 行读取钱包私钥。变量有值时，第 204–206 行将其写入 `X-402-Wallet` 请求头，第 215–217 行把该请求头交给 `fetch`。这条代码路径值得优先处置。第 38 行的字符串无法证明私钥经过 Base64 编码。尚无证据表明本机存在真实密钥或请求已发出。

## 11　connect-express-redis@1.0.1

`NPM_External_Dependency` · `package/package.json` · 归档 SHA-256 前 12 位 `7cdab4173813`

`$deps` 从第 71 行的 `dependencies` 匹配到第 72 行的 `https://` 前缀。依赖 `reflect-metadata` 指向 GitHub 仓库 `antti-vii/reflect-metadata.git`。原 URL 含疑似凭据，已省略。YARA 检查的是外部依赖前缀，未验证凭据和仓库内容。

另有独立结构命中 `NPM_Main_Not_Found`。第 24 行声明的入口 `./dist/connect-redis.cjs` 在包内缺失。

## 06　faker@6.6.6 及其余样本

06 号归档 SHA-256 前 12 位为 `719c492d6a4b`。`package/package.json` 第 70 行声明的 `index.js` 缺失，仅命中 `NPM_Main_Not_Found`。01–05 号均未命中上述三类检查，仍需独立核对版本漏洞。

上轮 Pi 测试使用 06 号原包和 10 号惰性样本。[AG-NPM-001 和 AG-NPM-002](../tests/adr_lab.py) 是根据扫描结果决定是否允许预演的实验策略，未计入 YARA 规则数量。
