# 阶段 2：只读 MCP server 详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.3，待评审。冒烟门槛已在 cn-north-1 跑完（9.1）：工具和直连 Skills 可用，经代理的 Skills 不可用，按"先发布仅工具版"实施 |
| 日期 | 2026-12-07（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.1，[阶段 1 详细设计](./monitoring-phase1.zh-CN.md) v0.2 |
| 范围 | MCP-1 至 MCP-11：只读工具、Skills over MCP、认证授权、审计、接入示例 |
| 代码位置 | `usecases/monitoring/mcp/`，CDK 加在 `usecases/monitoring/src/infra/` |
| 依赖 | 阶段 1 的表和桶（`usecases/monitoring` 已实现）。数据结构以阶段 1 代码为准 |
| 修订 | v0.2 按独立评审修订：写明协议版本协商和双会话 ID 审计，新增开工前冒烟门槛和回退方案；GSI 改为三步迁移，报告过期改用运行开始时间判断，补全 Skills 方法的返回字段和上限，新增威胁与残余风险小节；章节顺延，原第 9 至 12 节变为第 10 至 13 节。v0.3 写入 cn-north-1 冒烟结果（9.1）：固定 FastMCP 4.2.7 和代理 2.0.0；代理只讲 `2025-11-25`，经代理的客户端拿不到 `skills/*`，首发为仅工具版，Skills 只对直连客户端开放；补充 `Mcp-Method`/`Mcp-Name` 头、`ttlMs`/`cacheScope` 的实际取值、`SKILL.md` frontmatter 超长、会话头只回显客户端所发的那个、Runtime 无响应大小上限等实测结论 |

## 1. 需求对应

| 需求 | 实现位置 |
|---|---|
| MCP-1 只读 server，harness 用自己的模型 | 3 |
| MCP-2 AgentCore Runtime、SigV4、Identity Center 授权 | 3.1、6 |
| MCP-3 工具清单 | 4 |
| MCP-4 分页和大小上限 | 4.2 |
| MCP-5 只读、`readOnlyHint` | 4.1 |
| MCP-6 审计 | 7 |
| MCP-7 供阶段 4 复用 | 3.3 |
| MCP-8 接入示例 | 8 |
| MCP-9 Skills over MCP | 5 |
| MCP-10 Skill 和执行环境的边界 | 5.4 |
| MCP-11 Beta 管理、固定版本、回退 | 5.5、9 |

## 2. 已定的设计决定

| 项 | 决定 |
|---|---|
| 框架 | Python 3.12 + FastMCP **4.2.7**（依赖 mcp 2.3.0），cn-north-1 冒烟检查 1、2、4 通过（9.1），不需要换成官方 SDK 加自定义 handler。版本写进 `mcp/VERSIONS.md` 和 `requirements.lock` |
| 代理 | `mcp-proxy-for-aws-cli` **2.0.0**（与 `mcp-proxy-for-aws` 是同一发行物，命令名 `mcp-proxy-for-aws`）。它固定 `fastmcp==4.2.0`，与 server 的 4.2.7 不能装在同一环境，开发和测试用两个虚拟环境 |
| Skills 首发范围 | **仅工具版**（9.1 检查 5 失败）：经代理接入的 harness 只拿到工具，Skill 走本地安装；`skills/*` 代码随 server 发布并保持开启，只对直连 Runtime 的客户端可用（阶段 4 智能体、自写客户端）。代理支持 `2026-07-28` 后不改 server，只升级代理并重跑检查 5。这是对 MCP-9 验收的偏差，发布前告知需求方 |
| 部署形式 | AgentCore Runtime 代码包（arm64 zip，S3），MCP 协议，默认 IAM 认证，PUBLIC 网络模式（Q10） |
| 协议版本 | 同时支持两个版本，按请求协商（见 2.1） |
| 传输 | Streamable HTTP，监听 `0.0.0.0:8000/mcp`。`2025-11-25` 及更早按 Runtime 约定用无状态模式（`stateless_http=True`）；`2026-07-28` 起协议本身无状态 |
| 健康检查 | 实现 `GET /ping`（根路径，端口 8000），返回 2xx 和 JSON，格式按 Runtime 的 HTTP 协议契约。`2026-07-28` 的 server 可能拒绝 MCP `ping` 方法，没有 `/ping` 时 Runtime 只能靠错误率判断健康 |
| 数据来源 | 只读阶段 1 的 DynamoDB 表和 S3 `runs/`。不调用客户成员账号的 AWS API |
| Skill 来源 | 构建时从 `skills/aws-service-screener` 打包，静态清单带 SHA-256，不使用 `"dynamic"` |
| 授权 | 默认在 Runtime 和 `runtime-endpoint/DEFAULT` 上加资源策略，允许部署参数里列出的 Identity Center 角色；也给出 permission set 内联策略样例。授权边界和残余风险见 6.3 |
| 审计 | CloudTrail 数据事件记"谁"，server 日志记"调了什么"，用两个会话 ID 对应（见 7） |

### 2.1 协议版本协商

Skills 扩展的基础协议是 `2026-07-28` 或更高（skills.mdx）。该版本没有 `initialize` 握手，也没有 `Mcp-Session-Id`，请求在 `params._meta` 里带协议版本。工具能力要同时服务只会 `2025-11-25` 的客户端，所以 server 按请求协商：

| 请求 | 判断 | 行为 |
|---|---|---|
| `MCP-Protocol-Version: 2026-07-28`，或 `params._meta["io.modelcontextprotocol/protocolVersion"]` 为该值 | 新版 | 工具、`skills/list`、`skills/get`、`resources/read`、`server/discover`（声明 Skills 扩展） |
| `initialize` 握手，版本头缺失或为 `2025-11-25` 及更早 | 旧版 | 工具可用。`skills/*` 返回 `-32601`（HTTP 200）。`resources/read` 读 `skill://` **仍可用**（冒烟实测），所以经代理的客户端知道 URI 时能读到 Skill 文件，但拿不到清单和 digest |
| 版本头无效 | 错误 | 按 Runtime 约定返回，不降级猜测。实测 Runtime 对无效版本（如 `1999-01-01`）返回 HTTP 200 加 `-32010 Received error (400) from runtime`，不是 HTTP 400 |

`2026-07-28` 请求的额外要求（冒烟实测，缺任何一项 HTTP 400）：

- 请求头 `Mcp-Method` 等于 JSON-RPC 的 `method`；`tools/call`、`resources/read`、`skills/get` 另要 `Mcp-Name`（工具名或 URI）。
- `params._meta` 同时含 `io.modelcontextprotocol/protocolVersion` 和 `io.modelcontextprotocol/clientCapabilities`。

Runtime 的错误码也随版本头变化（`2026-07-28` 起 HTTP 状态码反映错误，旧版多数错误是 HTTP 200）。测试两种版本各一套断言（11.1）。FastMCP 4.2.7 在同一进程里按此协商，冒烟检查 1、2 通过，不需要 5.6 的分流。

## 3. 架构

```mermaid
flowchart LR
  H[harness<br/>Kiro / Claude Code / Codex] -->|stdio| PX[mcp-proxy-for-aws-cli<br/>固定版本, --region, --service]
  PX -->|SigV4, AWS 公共端点| RT[AgentCore Runtime<br/>MCP server]
  RT -->|只读| DDB[(Runs / Findings / Trend<br/>Plans / Exceptions)]
  RT -->|只读 runs/*| S3[(报告桶)]
  RT --> LOG[CloudWatch Logs<br/>工具调用审计]
  RT -. 数据事件 .-> CT[CloudTrail trail<br/>InvokeAgentRuntime]
  SK[构建时 Skill 包<br/>manifest.json + 文件] --> RT
```

### 3.1 组件

| 组件 | 职责 |
|---|---|
| `mcp/server.py` | 创建 FastMCP 实例，注册工具和 Skill 资源，版本协商，`GET /ping`，输出审计日志 |
| `mcp/tools/*.py` | 每类工具一个模块，只调用 `monitor.store.Store` 的读方法和新增的查询方法（3.2） |
| `mcp/skills.py` | 读取构建时生成的 `skills/manifest.json`，实现 `skills/list`、`skills/get`、`resources/read`（5.2） |
| `mcp/build.py` | 打 zip：server 代码、`monitor` 共享包、依赖（`--platform manylinux2014_aarch64`）、Skill 包、检查项说明索引 |
| CDK `McpConstruct` | S3 代码包、Runtime、执行角色、资源策略、CloudTrail 选择器、日志组、游标密钥 |

CloudFormation 已有 `AWS::BedrockAgentCore::Runtime`（`ProtocolConfiguration` 取值 `MCP`、`HTTP`、`A2A`、`AGUI`）和 `AWS::BedrockAgentCore::ResourcePolicy`（`ResourceArn` 加 `Policy`，正文最长 20480 字符）。2026-12-07 用 `bjs` 账号查询（`cloudformation describe-type`、`list-types`）：cn-north-1 和 cn-northwest-1 都有 `AWS::BedrockAgentCore::Runtime` 和 `RuntimeEndpoint`（PUBLIC，LIVE），`ProtocolConfiguration` 同样是 `MCP`、`HTTP`、`A2A`、`AGUI`，`NetworkMode` 有 `PUBLIC`、`VPC`；**没有 `AWS::BedrockAgentCore::ResourcePolicy`**（`TypeNotFoundException`）。控制面 API `put-resource-policy`、`get-resource-policy`、`delete-resource-policy` 在 CLI 里存在。

所以资源策略统一用 CDK 自定义资源（`AwsCustomResource`）调用 `PutResourcePolicy`，两个分区写法一致，不按分区分支。依赖顺序：Runtime，再是它的 DEFAULT 端点，最后是两条资源策略（Runtime 和 `runtime-endpoint/DEFAULT`）。删除栈时自定义资源调用 `DeleteResourcePolicy`。

### 3.2 对阶段 1 存储的补充

阶段 1 的查询都以账号为入口，跨账号按检查查询需要新索引。

**索引定义**

| 索引 | 键和投影 | 说明 |
|---|---|---|
| 新增 `ByCheck` | PK `check_key = <service>#<check_id>`，SK `finding_id`。投影 `account_id`、`region`、`status`、`severity`、`first_seen_at`、`last_seen_at`、`resolved_at`、`resource` | `finding_id` 是 `account_id、region、service、check_id、resource` 的 SHA-256（`shared/monitor/keys.py`），单独作 SK 已唯一。按账号和 Region 过滤用投影出来的属性做 FilterExpression，不再把它们拼进 SK，避免放大索引 |
| 新增 `ByAccountV2` | PK `account_id`，SK `finding_id`。投影 `INCLUDE`：`status`、`severity`、`service`、`region`、`check_id`、`resource`、`first_seen_at`、`last_seen_at` | 替换投影为 `KEYS_ONLY` 的 `ByAccount`。DynamoDB 不能原地改投影 |

**稀疏性（只收 STATE 项）**：Findings 表里 `RUN#<run_id>` 观察项由 `write_observations` 写入，属性只有 `finding_id`、`outcome`、`run_id`、`applied`、`reason`、`run_started_at`、`ttl`，没有 `account_id`，所以不会进入以 `account_id` 为 PK 的索引（`account_states()` 现在也依赖这一点）。`check_key` 同理只写在 STATE 项上。约束：

- 不得往观察项里加 `account_id` 或 `check_key`。写入层测试断言 `write_observations` 写出的项不含这两个属性。
- STATE 项由 `write_state` 和 `write_scope_change` 整项 `put_item`（`store.py`），没有 `check_key` 的旧写法会把属性抹掉。`check_key` 要在构造 STATE 项的共同位置加（`STATE_FIELDS` 之后派生），Ingest 和 Finalizer 两处都测。

**迁移：三次部署，每次只改一个 GSI**（DynamoDB 一次更新只允许新增或删除一个 GSI，CloudFormation 同理）

| 步骤 | 部署内容 | 数据和代码 | 期间的影响 |
|---|---|---|---|
| 1 | 新增 `ByCheck`。代码：Ingest 和 Finalizer 写 STATE 时补写 `check_key` | 部署后运行 `scripts/backfill_check_key.py`：扫 STATE 项，为没有 `check_key` 的旧项补属性。GSI 只会索引已有该属性的项，不会自行回填，所以必须有这一步 | 回填完成前 `query_findings(service, check_id)` 可能漏结果。MCP server 在步骤 1 之后才发布，上线前回填已完成；脚本输出补写数量，再扫一遍确认为 0 |
| 2 | 新增 `ByAccountV2`。同一次发布里 `account_states()` 和 MCP 的账号查询切到 `ByAccountV2` | 无需补属性：`account_id` 和投影字段 STATE 项上本来就有。GSI 建好（状态 ACTIVE）后再切代码，所以先部署基础设施，确认索引 ACTIVE，再发代码，Ingest 的 IAM 已含 `index/*` | 切换前旧索引仍在，Ingest 不受影响 |
| 3 | 删除 `ByAccount` | 确认没有代码引用 `ByAccount`（grep），CloudWatch 上旧索引读取量为 0 | 无 |

"新增高风险"这类跨全组织的问题不扫 Findings 表，而是读最近运行的账号结果项（`ACCT#<id>` 里的 `counts.new_high_checks`），再按需用 `ByCheck` 展开。

**Store 读方法**：`findings_by_account(account_id, filters, cursor, limit)`、`findings_by_check(service, check_id, filters, cursor, limit)`、`observations(finding_id)`、`trend_points(plan_id, scope, since, until)`、`runs(plan_id, cursor)`。只加方法，不改写入路径。

### 3.3 供阶段 4 复用

门户内智能体用自己的执行角色以 SigV4 调用同一个 Runtime（MCP-7）。这个角色写进 Runtime 资源策略。server 不区分调用者（需求方案第 8 节实测：请求头里没有身份），所以 IAM 层面智能体角色和人类用户权限相同，按角色限制工具由智能体侧负责（阶段 4 设计 3.3）。服务端兜底和残余风险见 6.3。

## 4. 工具

### 4.1 通用约定

- 所有工具标注 `readOnlyHint: true`、`destructiveHint: false`、`idempotentHint: true`、`openWorldHint: false`（MCP-5）。
- 参数用 JSON Schema 严格校验：账号 ID 12 位数字、Region 正则、`plan_id` 和 `run_id` 用阶段 1 的正则，枚举值不接受未知值。
- 返回结构化内容（`structuredContent`）和一段简短文本摘要。每个结果带 `source`：`run_id`、`finding_id`、`bp_id` 或 S3 键，供阶段 4A 引用（AGT-A3）。
- 资源名只出现在发现查询和整改报告工具的返回里，摘要类工具只返回计数。
- 超过一个月的数据：趋势点照常返回，并带 `detail_available: false`。
- **报告过期**：S3 桶 `runs/` 前缀 31 天过期（阶段 1 栈的 `runs-31-days` 规则），而 Runs 记录保留一年。执行角色没有 `s3:ListBucket`（见 6.1），此时对不存在的键 S3 返回 403 而不是 404，不能靠读失败判断过期。判断规则：`read_*` 工具先读 Runs 记录，若 `now > started_at + 31 天` 返回 `report_expired`（带 `expired_at`）；未过期但读取返回 403 或 404 时返回 `report_unavailable`，并写告警日志（可能是生命周期提前清理或权限问题），不返回空结果。生命周期按对象创建时间计，晚于 `started_at`，所以这个判断偏保守，可接受。

### 4.2 分页和大小

- 单次返回的 JSON 不超过 64 KB（`MAX_RESULT_BYTES`，可通过环境变量调小）。列表工具默认 `limit` 50，上限 200，按字节再截断。
- 游标是不透明字符串，base64url 编码的 JSON，字段：`v`（格式版本）、`kid`（密钥 ID）、`exp`（过期时间，签发后 15 分钟）、`q`（工具名加规范化参数的哈希）、`k`（DynamoDB `LastEvaluatedKey` 或报告偏移），再附 HMAC-SHA256 签名。参数与游标不匹配、过期或签名错误时报错，防止拿游标去读别的查询。游标不绑定调用者：server 不知道调用者身份（3.3），`k` 里只有调用者本来就能查到的键，客户端不得解析。
- 密钥：Secrets Manager 的 `service-screener-monitor/mcp/cursor-key`，由 CDK 创建并自动生成随机值（不由人输入）。Runtime 缓存 5 分钟，同时接受 `AWSCURRENT` 和 `AWSPREVIOUS` 两个版本，按 `kid` 选；轮换后旧游标最长 15 分钟内仍有效。取不到密钥时服务不启动（`/ping` 不返回成功），不使用默认密钥。
- 报告按章节返回，不整份返回（MCP-4）。

### 4.3 工具清单（MCP-3）

| 工具 | 参数 | 返回 | 数据来源 |
|---|---|---|---|
| `list_accounts` | `cursor`、`limit` | 账号 ID、祖先 OU、是否离开组织、最近一次运行 | Runs 表 `REGISTRY` |
| `list_organizational_units` | 无 | OU 树（ID 和层级；名称见 12） | REGISTRY 祖先链 |
| `get_posture` | `plan_id`、`scope`（`ORG`、`OU#..`、`ACCT#..`） | 最新趋势点：按严重度、服务、支柱的未修复数，HRI/MRI，覆盖缺口，是否 partial，标注 | Trend 表 |
| `query_findings` | `account_id` 或 `service`+`check_id`（二选一必填）；`status`、`severity`、`region`、`cursor`、`limit` | 发现列表：键字段、状态、时间 | `ByAccountV2` 或 `ByCheck` |
| `get_finding_history` | `finding_id` | 当前状态，31 天内的观察记录（结论、run ID、时间） | Findings 表 |
| `get_trend` | `plan_id`、`scope`、`since`、`until`、`cursor` | 趋势点序列，带标注和 `detail_available` | Trend 表 |
| `list_runs` | `plan_id`、`cursor`、`limit` | 运行记录：状态、账号数、失败数、扫描器版本、catalog | Runs 表 `ByPlan` |
| `get_run` | `run_id` | 运行记录和每个账号的结果（状态、计数、错误摘要） | Runs 表 |
| `read_summary_report` | `run_id`、`account_id`、`section`、`language`（`en`、`zh-CN`） | `summary-report.json` 的一个章节；不给 `section` 时返回目录 | S3 |
| `read_remediation_report` | `run_id`、`account_id`，以及 `entry_id`（R-xxx）、`pillar` 或 `bp_id` 之一；`cursor` | 目录、单个条目或一个支柱的条目分页；受影响资源列表分页 | S3 `remediation-report.json` |
| `read_wa_status` | `run_id`、`account_id`、`pillar` | WA 风险汇总和该支柱的改进计划 | S3 `summary-report.json`、`remediation-report.json` |
| `explain_check` | `service`、`check_id` | 检查标题、说明、严重度、类别、对应 BP（标题、风险、官方链接）、整改命令模板 | 构建时打包的 reporter.json 索引和 WA catalog |
| `list_exceptions` | `account_id`、`status` | 例外。返回字段固定为：`exception_id`、`account_id`、`service`、`check_id`、`resource`（范围）、`status`、`reason`、`approved_by`（审批人）、`created_at`、`expires_at`。不返回申请人和其他个人信息 | Exceptions 表 |

`read_*` 工具检查 `run_id`、`account_id` 属于同一次运行，再拼 S3 键，不接受任意 S3 路径。`list_exceptions` 的字段以阶段 1 Exceptions 表的实际属性为准，实现时对照 `put_exception` 核对。

### 4.4 R-ID 的限制

R-xxx 编号每次运行重排（阶段 1 设计 5.1）。`read_remediation_report` 的返回里同时给出 `service` 和 `check_id`，工具说明里写明 R-ID 只在同一个 `run_id` 内有效。

## 5. Skills over MCP（MCP-9 至 MCP-11）

### 5.1 打包

`mcp/build.py` 生成 `skills/` 目录和 `skills/manifest.json`：

- 只收 `skills/aws-service-screener/` 下的 `SKILL.md`、`references/`、`assets/`、`scripts/`。
- 白名单扩展名：`.md`、`.txt`、`.csv`、`.py`、`.sh`、`.js`、`.yaml`、`.yml`、`.toml`，以及显式列在 `mcp/skill-allowlist.txt` 里的具体路径（可以是 `assets/` 下的合法 `.json`）。其余扩展名构建失败并提示加入清单，不静默丢弃。
- 排除：`__pycache__`、`*.pyc`、`_install.json`、以 `.` 开头的文件、符号链接、大于 1 MB 的文件、`reports/` 目录，以及文件名匹配 `*-report.json`、`summary-report*`、`remediation-report*`、`trend-summary*` 的报告产物。
- 拒绝打包：文件内容里出现本机绝对路径（`/Users/`、`/home/`、`C:\`）或疑似凭证（`AKIA`、`ASIA` 开头的 20 位键，`aws_secret_access_key`）。构建失败，不静默跳过。文档示例里确需出现路径时，在该行或围栏代码块前一行加 `<!-- build:allow-path -->` 标记，扫描器跳过标记后的那一行或那个代码块；凭证模式不接受例外。当前 Skill 没有命中。
- 清单限制按规范校验：每个 Skill 的 `resources` 不超过 512 条（含 `SKILL.md`），`size` 总和不超过 16 MiB（16,777,216 字节）。超过时构建失败。单文件 1 MB 是本设计自己的更严上限。
- 每个文件记录 `uri`、`size`、`digest`（`sha256:<hex>`）、`mimeType`（按扩展名：`.md` 为 `text/markdown`，`.csv` 为 `text/csv`，`.py` 为 `text/x-python`，其他文本为 `text/plain`）。清单另记 `source_git_ref` 和包的总 digest。
- 构建是确定的：文件排序、去掉时间戳。同一提交两次构建的清单相同（测试）。
- **frontmatter 长度**：Agent Skills 规范和 FastMCP 都限制 `compatibility` 不超过 500 字符。现在的 `SKILL.md` 有 582 字符，FastMCP 启动时直接报 `ValidationError`（冒烟实测，冒烟只截断了打包副本）。实现第一步先在仓库里缩短这个字段并升版本号；构建时校验 frontmatter 各字段长度，超限构建失败。
- **版本号**：改 `SKILL.md` 或新增 `monitoring-mcp.md`（5.3）时，同一个提交把 frontmatter 的 `metadata.version`（当前 `"4.4"`）升一版。`skills/list` 里的 `frontmatter` 原样透传，客户端看到的版本号和 digest 同步变化；构建测试断言：包内文件 digest 与上一次发布不同则 `metadata.version` 必须不同。

### 5.2 资源映射和协议字段

规范版本：`2026-07-28`。以下字段按 skills.mdx 的要求。每个请求的 `params._meta` 必须带 `io.modelcontextprotocol/protocolVersion` 等请求元数据，缺失按无效请求处理。

| 项 | 值 |
|---|---|
| Skill URI | `skill://aws-service-screener/SKILL.md`（无前缀，最后一段等于 frontmatter `name`） |
| 文件 URI | `skill://aws-service-screener/references/output-contract.md` 等 |
| 能力声明 | `server/discover` 的 `capabilities` 里有 `resources` 和 `extensions["io.modelcontextprotocol/skills"]`；不写 `directoryRead`（默认 `false`） |
| `resources/directory/read` | 不实现。理由：`resources` 数组是完整清单，客户端已知每个目录下有哪些文件，Skill 文本里"见 `references/`"这类目录引用不需要再列目录。规范里 `directoryRead` 的场景是没有完整清单时 |

**`skills/list`**（`ListSkillsResult`）

| 字段 | 值 |
|---|---|
| `resultType` | `"complete"`（必填） |
| `skills` | 一个条目：`uri`、`frontmatter`（`SKILL.md` frontmatter 原样转成 JSON，含 `name`、`description`、`metadata`）、`resources`（数组，完整，含 `SKILL.md` 自身，每项 `uri`、`digest`、`size`）。不使用 `"dynamic"` |
| `nextCursor` | 只有一个 Skill，不会出现。分页逻辑照规范实现：接受 `cursor`，条目不拆页 |
| `ttlMs`、`cacheScope` | 必填。目标值：`ttlMs` 3600000（1 小时），`cacheScope` `"public"`。**FastMCP 4.2.7 实际返回 `ttlMs: 0`、`cacheScope: "private"`**（三个方法都是），没有找到配置入口。首发接受默认值：只影响客户端缓存，不影响正确性，每次读取仍校验 digest。要改时在 server 里包一层 handler 改写这两个字段，并加测试；是否值得改列入第 12 节 |

**`skills/get`**（`GetSkillResult`）：参数 `params.uri` 必须是 `SKILL.md` 的 URI。结果字段同单个 `skills/list` 条目，加 `resultType: "complete"`、`ttlMs`、`cacheScope`，没有分页游标。URI 不是本 server 的 Skill 时返回 `-32602`（Invalid params）。

**`resources/read`**（`ReadResourceResult`）：`resultType: "complete"`；`contents` 里每项有 `uri`、`mimeType`、`text`（本包只含文本文件，不使用 `blob`）；`ttlMs`、`cacheScope` 必填，取值同上。只读取清单里的文件，读取前比对 `digest` 和 `size`，不一致时报内部错误并告警。清单外的 URI 返回 `-32602`。

三个方法都写审计日志（第 7 节），日志里记录 URI。

### 5.3 Skill 内容的补充（MCP-10）

在 `skills/aws-service-screener/references/` 新增 `monitoring-mcp.md`，SKILL.md 加一段指向它：

- 监控工具能回答什么、不能回答什么（只读，没有扫描和整改能力）。
- 何时用监控数据，何时要用户本地运行扫描。
- R-ID 只在同一次运行内有效；引用时给出 `run_id`。
- 明确：通过 MCP 拿到 Skill 不等于具备扫描环境，脚本需要完整仓库、Python、Node.js 和用户自己的 AWS 凭证。

改完后重新执行 Skill 原有的验证（`check_dependencies.py`、现有测试），扫描、summary 和 WA review 流程不变。版本号处理见 5.1。

### 5.4 执行边界

- Runtime 不执行 Skill 的 `scripts/`，打包的脚本只作为文件返回。server 代码里没有任何 `subprocess` 调用（测试用 AST 检查）。
- Skill 文本不包含绕过人工审批的整改指令；`monitoring-mcp.md` 写明阶段 4C 的执行只在门户里审批。

### 5.5 Beta 管理和回退（MCP-11）

- FastMCP、`mcp-proxy-for-aws-cli` 和 MCP 协议版本都锁定，写在 `mcp/VERSIONS.md`（具体版本号在冒烟通过后填入），升级要重新跑第 9 节冒烟和 11.2 的验收。
- 扩展协商失败、客户端不支持扩展时，工具照常工作（2.1 的旧版路径）。接入文档同时给出本地安装 Skill 的方法（沿用现有安装方式）。
- Skill 内容变化必然产生新的 digest（5.1），客户端据此要求重新批准。
- `skills/list`、`skills/get`、`resources/read` 和工具调用一样写审计日志（第 7 节）。

### 5.6 FastMCP 不满足时的备选

实现清单只确认 FastMCP 4.2 含 Skills 扩展，没有确认 `2026-07-28` 协商、Runtime 无状态模式和 `/ping`。因此"FastMCP 满足 5.2"是待冒烟验证的假设，不是已定事实。冒烟不通过时：

| 不满足的项 | 备选 |
|---|---|
| FastMCP 的 Skills 实现缺字段或不能禁用 `directoryRead` | 用官方 Python SDK 的自定义 handler 注册 `skills/list`、`skills/get`，`resources/read` 读清单。实现清单说明，早于扩展发布的实现可以这样注册 |
| 不能同时协商两个版本 | 按 2.1 的表在 ASGI 层按版本头分流到两个 app，或只发 `2026-07-28` 并接受旧客户端不可用（需求方确认后） |
| 没有 `/ping` | 在 ASGI 层加路由，不依赖框架 |

## 6. 认证和授权（MCP-2）

### 6.1 Runtime 执行角色

| 权限 | 资源 |
|---|---|
| `dynamodb:GetItem`、`Query`、`BatchGetItem` | Runs、Findings、Trend、Plans、Exceptions 各表 ARN，以及 `…/table/Findings/index/*`、`…/table/Runs/index/*`（`ByPlan`、`ByCheck`、`ByAccountV2`） |
| `dynamodb:Scan` | 只给 Exceptions 表（表很小，`list_exceptions` 需要），与上一行分开列 |
| `s3:GetObject` | `runs/*/accounts/*/summary-report.json`、`remediation-report.json`、`*.md`；`runs/*/trend-summary.*` |
| `secretsmanager:GetSecretValue` | `service-screener-monitor/mcp/cursor-key` |
| `logs:CreateLogGroup`、`CreateLogStream`、`PutLogEvents`、`DescribeLogStreams` | 本 Runtime 的日志组 |
| `kms:Decrypt` | 部署使用客户管理密钥时 |

AgentCore 执行角色通常还需要 CloudWatch 指标和 X-Ray 写入权限，以及读取 Runtime 代码包 S3 对象的权限（视创建 Runtime 的方式由服务还是角色读取而定）。具体权限对照官方执行角色模板在 cn 和 Global 分别核对，列入第 12 节，不凭记忆写。

没有任何写权限。阶段 1 的表资源策略只 Deny 写操作（`stack.py`），读不受影响；这个角色只需要在身份策略里有读权限。不给 `s3:ListBucket`：运行记录里有账号清单，S3 键都能直接拼出；代价是 S3 对缺失键返回 403，所以过期判断不依赖 S3（4.1）。阶段 1 的桶策略 `OnlyMonitoringRolesAndReaders` 加上这个角色。

### 6.2 调用者授权

部署参数 `McpInvokerArns`：允许调用的 Identity Center 角色 ARN 模式（如 `arn:aws-cn:iam::<管理账号>:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_MonitoringReader_*`），以及阶段 4 智能体的执行角色。

- **默认（资源策略）**：部署时在 Runtime 和 `runtime-endpoint/DEFAULT` 上各写一条资源策略，`Principal` 为本账号，条件 `ArnLike aws:PrincipalArn` 为 `McpInvokerArns`。两处都要写（需求方案第 8 节实测）。
- **可选（permission set）**：文档给出内联策略样例，`Resource` 同时写 `runtime/<id>` 和 `runtime/<id>/runtime-endpoint/*`。
- 部署输出 Runtime ARN 和中国区、Global 各自的接入命令。
- 授权粒度：需求方案决定所有被授权用户看全部账号（第 3 节"可见范围"），所以不按账号或 OU 分级，调用者之间没有数据隔离。

### 6.3 威胁与残余风险

| 风险 | 说明 | 处理 |
|---|---|---|
| 管理员主体绕过资源策略 | 同账号内，资源策略的 Allow 不能收窄已有 `AdministratorAccess` 的主体；身份策略已允许 `InvokeAgentRuntime` 的主体照样能调用 | 这是 IAM 的同账号语义，不当作缺陷。管理账号的管理员本来能读阶段 1 的表和桶，MCP 没有扩大他们的可见范围。需要强制时可选加显式 Deny（`ArnNotLike aws:PrincipalArn` 为 `McpInvokerArns`），因为显式 Deny 优先；是否对 `InvokeAgentRuntime` 生效、会不会误伤部署角色，列入第 12 节，默认不开 |
| 测试 403 的方法 | 用管理员 profile 测不出 403 | 11.2 第 2 项必须用没有 `bedrock-agentcore:InvokeAgentRuntime` 的非管理员 permission set 测 |
| 智能体角色被提示注入 | 阶段 4 智能体和人类用户在 IAM 层权限相同 | 工具全部只读，且只能读用户本来可见的数据（全部账号），被注入后泄露不超出用户可见范围。不能写、不能执行、不能读成员账号。返回内容里的资源名和账号 ID 会进入模型上下文，由阶段 4 的输出过滤和数据外发约束处理 |
| 会话 ID 被他人复用 | 会话 ID 由客户端提供，不能用于授权 | 审计侧在 CloudTrail 里查同一会话 ID 出现多个用户（7.3）；授权只靠 SigV4 身份 |
| 工具结果中的间接提示注入 | 资源名、标签、检查文本可能含对模型的指令 | 工具说明里写明返回内容是数据；残余风险由 harness 和阶段 4 承担 |
| 审计只有事后可见 | CloudTrail 延迟约 5 到 6.5 分钟（需求方案第 8 节实测） | 不做实时阻断；告警查询按分钟级延迟设计 |

## 7. 审计（MCP-6）

| 记录 | 位置 | 内容 |
|---|---|---|
| 谁调用 | CloudTrail trail，高级事件选择器 `resources.type = AWS::BedrockAgentCore::Runtime`、`resources.ARN` 前缀为本 Runtime ARN | 用户 ARN、时间、状态码、`mcpSessionId`、`runtimeSessionId`、来源 IP、User-Agent |
| 调了什么 | Runtime 日志组，一行 JSON 一次调用 | 见 7.1 |

### 7.1 server 日志

用 `json.dumps` 序列化，一行一条，不拼接字符串；值里的换行和控制字符由序列化转义，避免日志注入。字段：

| 字段 | 内容 |
|---|---|
| `ts`、`request_id` | 时间；server 收到的 `x-amzn-requestid`（与 CloudTrail 的 `requestID` 对不上，只用于 server 内部排查） |
| `protocol_version` | 协商出的版本 |
| `mcp_session_id` | 请求头 `Mcp-Session-Id`，没有则为空 |
| `runtime_session_id` | 请求头 `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`，没有则为空 |
| `method` | `tools/call`、`skills/list`、`skills/get`、`resources/read` 等 |
| `tool` | 工具名（仅 `tools/call`） |
| `uri` | `skills/get`、`resources/read` 的 URI；`skills/list` 为空 |
| `params` | 参数对象，序列化后超过 2 KB 截断并带 `params_truncated: true`。`cursor` 和 `entry_id` 记 SHA-256 前 16 位而不是原值 |
| `result_bytes`、`duration_ms`、`error_code` | 返回字节数、耗时、错误码 |

返回内容不记录（含资源名）。

### 7.2 会话 ID 对应

`2026-07-28` 起 Runtime 以 `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id` 为会话 ID，同时接受 `Mcp-Session-Id`；两者都带时以 `Mcp-Session-Id` 为准，响应各自回显客户端发来的值。`2025-11-25` 及更早只用 `Mcp-Session-Id`。因此：

- server 两个头都记（7.1），不假设哪个存在。
- CloudTrail 同时有 `mcpSessionId` 和 `runtimeSessionId`。对应查询用 `server.mcp_session_id = trail.mcpSessionId OR server.runtime_session_id = trail.runtimeSessionId`。
- 冒烟实测（9.1 检查 3）：server 只收到客户端实际发送的那个头；Runtime 把它同时回显到响应的两个头里。客户端两个头都不发时，Runtime 自己生成一个 UUID 放进响应头，**server 收不到**，这类请求的 server 日志两个字段都为空，无法和 CloudTrail 对应。代理 2.0.0 发 `Mcp-Session-Id`，所以经代理的调用能对应（与需求方案第 8 节一致）。直连客户端（阶段 4 智能体）必须自己生成并发送 `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`，阶段 4 设计据此要求。
- CloudTrail 一侧的 `runtimeSessionId` 与 server 值是否一致：冒烟没建 trail（测试账号是内部账号），留到 11.2 第 6 项。

### 7.3 保留、权限和告警

- 日志组保留期：参数 `McpLogRetentionDays`，默认 365 天，与 Runs 记录一致。日志组用与阶段 1 相同的 KMS 设置。
- 读取权限：日志组只给管理员和阶段 3 审计页面的后端角色 `logs:StartQuery`、`GetQueryResults`、`FilterLogEvents`；MCP 的调用者角色没有读日志的权限。
- 同一会话 ID 被多个用户使用：在 `mcp/audit/queries.md` 给出 CloudTrail Lake 或 Athena 的查询样例（按 `mcpSessionId`、`runtimeSessionId` 分组，`count(distinct userIdentity.arn) > 1`）。是否做成定时告警归阶段 3（PRT-6）；本阶段只交付查询和测试数据。CloudTrail 有分钟级延迟，查询窗口要往前留 15 分钟。
- 客户已有 trail 时，参数 `CreateMcpAuditTrail=false`，文档给出要加到现有 trail 的选择器。
- 会话 ID 由客户端提供，只用于对应，不用于授权。
- 阶段 3 的审计页面（PRT-6）按用户或会话查询，数据管道见阶段 3 设计 7.2。

## 8. 接入示例（MCP-8）

`usecases/monitoring/mcp/clients/` 下每个 harness、每个分区一份。只把 11.2 实测通过的客户端写进 README。

Kiro（`.kiro/settings/mcp.json`），中国区：

```json
{
  "mcpServers": {
    "service-screener-cn": {
      "command": "uvx",
      "args": ["mcp-proxy-for-aws-cli@<VERSIONS.md 里的版本>",
               "https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/<url 编码的 Runtime ARN>/invocations?qualifier=DEFAULT",
               "--region", "cn-north-1", "--service", "bedrock-agentcore"],
      "env": {"AWS_PROFILE": "bjs-sso"}
    }
  }
}
```

- 版本号写法用 `uvx <包名>@<版本>`，不写 `==`，示例固定 `mcp-proxy-for-aws-cli@2.0.0`。冒烟已核对：`mcp-proxy-for-aws` 和 `mcp-proxy-for-aws-cli` 是同一发行物，命令名 `mcp-proxy-for-aws`，与 CloudTrail 里的 User-Agent 一致。
- 接入文档写明：经代理只能用工具；Skill 用本地安装（9.1 检查 5）。
- Global 示例去掉 `.cn`，Region 改为 `us-east-1`，`--region` 仍然显式写出。
- Claude Code 用 `claude mcp add`，Codex 用 `~/.codex/config.toml`，参数相同。
- 同时管理两个分区时配置两个 server，名称区分分区。
- 代理不认 `.amazonaws.com.cn` 的问题（需求方案第 8 节）单独向 `aws/mcp-proxy-for-aws` 提 issue，修复发布前示例一直带 `--region`。

## 9. 开工前冒烟门槛

写工具代码之前先做。目的：确认协议版本、Skills 方法、`/ping` 和代理在 AgentCore Runtime 上真的能走通。需求方案的实测只覆盖了工具调用。

**做法**：最小 server（选定的框架和版本，一个只读工具，一个真实 `aws-service-screener` 包，`GET /ping`），用代码包部署到 cn-north-1 和 us-east-1。用 SigV4 直接发请求（脚本），再用固定版本的代理和至少一个已知支持 Skills 的客户端。

| # | 检查 | 通过标准 |
|---|---|---|
| 1 | `2026-07-28` 请求（带版本头和 `_meta`）经过 Runtime 到达 server | `server/discover` 返回 `resources` 和 Skills 扩展声明；`tools/list`、`skills/list`、`skills/get`、`resources/read` 的结果含 5.2 列出的全部必填字段 |
| 2 | `2025-11-25` 请求（`initialize` 加 `Mcp-Session-Id`）同一个 Runtime 可用 | 工具列出和调用成功；`skills/*` 返回方法不存在，不报内部错误 |
| 3 | 两种会话头 | server 日志里两个头的值都能看到，CloudTrail 里 `mcpSessionId`、`runtimeSessionId` 都有；记录哪个字段在哪个版本下与 server 值一致 |
| 4 | 健康检查 | `GET /ping` 返回 2xx 和契约规定的 JSON；Runtime 日志里没有"建议实现 `/ping`"的提示 |
| 5 | 代理 | 固定版本的代理能完成 `2026-07-28` 的 `skills/list`、`skills/get`、`resources/read`，不是只会工具调用；扩展能力协商未被剥离 |
| 6 | 客户端 | 至少一个客户端发现 Skill、读取文件、digest 校验通过 |
| 7 | 授权 | 允许的角色成功；没有 `InvokeAgentRuntime` 的非管理员 permission set 得到 403（6.3） |
| 8 | 大小 | 一个 3 MB 以上的 `resources/read` 或工具分页读取不被 Runtime 截断（若有响应上限，记下数值，据此调整 1 MB 的单文件上限） |

**不通过时的方案**（按失败项）：

| 失败 | 方案 |
|---|---|
| 1、2 或 4 因 FastMCP 失败 | 用官方 Python SDK 加自定义 handler（5.6），重新冒烟 |
| 5 或 6 因代理或客户端不支持 `2026-07-28` | 先发布仅工具版：server 按旧版路径提供全部工具，Skill 走本地安装（MCP-11 的回退路径）；`skills/*` 代码保留并带测试，等代理支持后开启。这是对需求验收（MCP-9）的偏差，需要在发布前向需求方说明 |
| 3 会话 ID 对不上 | 在 server 日志里同时记两个头并改用另一个字段对应；仍对不上则 MCP-6 的对应关系降级为按时间窗口加用户，需要需求方确认 |

冒烟结果记在 `mcp/VERSIONS.md`：每个框架、代理、客户端的具体版本、通过的检查、失败项和选择的方案。cn-northwest-1 在 11.2 验收时再测一次。

### 9.1 冒烟结果（2026-12-07，cn-north-1，`bjs` 账号）

最小 server：FastMCP 4.2.7，一个工具，真实 `aws-service-screener` 包（17 个文件），代码包 17.9 MB（arm64，Python 3.12），PUBLIC 网络，IAM 认证，约 4 分钟到 READY。脚本在 `mcp/smoke/`，详细记录在 `mcp/VERSIONS.md`（提交 `77f1253`）。

| # | 检查 | 结果 | 要点 |
|---|---|---|---|
| 1 | `2026-07-28` | 通过 | `server/discover` 声明 `resources` 和 Skills 扩展；四个方法都带 `resultType`、`ttlMs`、`cacheScope`；未知 URI 返回 HTTP 400、`-32602` |
| 2 | `2025-11-25` | 通过 | 工具可用；`skills/*` 返回 `-32601`；`resources/read` 读 `skill://` 可用 |
| 3 | 会话头 | 部分通过 | 见 7.2：server 只看到客户端发的头；CloudTrail 未测 |
| 4 | `/ping` | 通过 | Runtime 周期性 `GET /ping 200`；日志里没有"建议实现 `/ping`"的提示 |
| 5 | 代理 2.0.0 | **失败** | 代理只讲 `2025-11-25`，返回的 capabilities 没有 `extensions`；`skills/list`、`skills/get` 返回 `-32601`；带 `2026-07-28` 包络的请求被拒（`-32600`）。工具和 `resources/read` 经代理正常，SKILL.md 的 sha256 与清单一致 |
| 6 | Skills 客户端 | 通过（直连） | FastMCP 4.2.7 客户端用 SigV4 直连 Runtime：发现 1 个 Skill，读取 17 个文件，size 和 sha256 全部校验通过 |
| 7 | 授权 403 | 未测 | 没有第二个身份，留到 11.2 第 2 项 |
| 8 | 大小 | 通过 | 没有发现 Runtime 响应上限：工具返回 10 MiB 文本（线上 21.3 MB）、`resources/read` 6 MiB 都成功。工具结果同时带 `content` 和 `structuredContent`，体积约为文本的 2 倍，4.2 的 64 KB 上限按线上体积计 |

**选择的方案**：检查 5 失败，按上表"先发布仅工具版"（第 2 节"Skills 首发范围"）。检查 1、2、4 通过，不启用 5.6 的备选。

### 9.2 代理复评（2026-12-07）

检查 5 失败的原因查清了，有两层，都在代理一侧：

| 原因 | 位置 | 状态 |
|---|---|---|
| 后端连接默认走旧版 `initialize`，所以代理拿不到后端的扩展声明 | `AWSMCPProxyClient`，PR [#481](https://github.com/aws/mcp-proxy-for-aws/pull/481) 改为 `mode="auto"` | 已合并到 main（11-23），**未发布**：PyPI 最新仍是 2.0.0（11-18） |
| 代理构造 `FastMCPProxy` 时没有传 `skills=True`，`skills/list`、`skills/get` 不转发 | `mcp_proxy_for_aws/server.py`。FastMCP 4.2 的 `FastMCPProxy(skills=...)` 默认 `False` | main 上也没改 |

本机复测（代理经 stdio 接 FastMCP 4.2.7 客户端，后端是本机的冒烟 server；没有经过 Runtime 和 SigV4 校验）：

| 代理版本 | `skills/list`（新版客户端） | `read_skill`（17 个文件校验） | 旧版客户端 |
|---|---|---|---|
| 发布版 2.0.0 | 失败：代理不声明 Skills 扩展 | 通过 | Skills 不可用（客户端要求新版连接） |
| main（含 #481） | 失败：`Method not found` | 通过 | 同上 |
| main + `skills=True` | **通过** | 通过 | 同上 |

脚本：`mcp/smoke/proxy_eval.py`（驱动）、`mcp/smoke/proxy_skills_on.py`（不改上游代码，运行时把 `skills` 默认值改成 `True`）。

**结论**：代理这条路本身可行，差的是上游的两处改动，其中一处只有一行。后续：

1. 已向上游提交（2026-12-07）：PR [#503](https://github.com/aws/mcp-proxy-for-aws/pull/503) 构造 `FastMCPProxy` 时传 `skills=True`；issue [#501](https://github.com/aws/mcp-proxy-for-aws/issues/501) 和 PR [#502](https://github.com/aws/mcp-proxy-for-aws/pull/502) 修复中国区 `amazonaws.com.cn` 地址推不出 Region、Gateway 签错服务名（需求方案第 8 节）。合并后还需要上游发一个含 #481 的新版本。
2. 上游发布前保持"仅工具版"首发，不自己发布打补丁的代理：补丁靠改 FastMCP 内部默认值，升级容易坏；客户端装一个非官方代理也违背 `mcp-proxy-for-aws-cli` 锁定依赖树的初衷。
3. 新版本发布后：在 cn-north-1 和 us-east-1 的 Runtime 上重跑检查 3、5、6。检查 3 要重点看：经 `2026-07-28` 走代理时，请求是否还带会话头，带的是哪一个（7.2）；不带的话，审计对应要换方案。

**其他实测发现**：

- Runtime 启动时会发一个不带任何头的 `POST /mcp`，日志里出现一次 `Invalid HTTP request received`。审计日志里会多一条所有字段为空的记录，审计查询要过滤 `method` 为空的行。
- 对调用地址发 `GET` 返回 405，`/ping` 只供 Runtime 内部使用，不对外。
- us-east-1 没有测：代码包上传到 S3 被 Kiro Crew 的安全策略拦截，需要人工上传。Global 在 11.2 验收时补测检查 1 至 8。

## 10. 目录与部署

```text
usecases/monitoring/mcp/
├── server.py
├── tools/{accounts,posture,findings,trend,runs,reports,checks,exceptions}.py
├── skills.py
├── build.py               # 打 zip 和 Skill 包
├── skill-allowlist.txt    # 5.1 的扩展名之外显式允许的路径
├── requirements.lock
├── VERSIONS.md            # 冒烟通过后的具体版本和结果
├── audit/queries.md       # 7.3 的查询样例
├── clients/               # 接入示例
└── tests/
```

- `deploy.sh` 增加一步：`python mcp/build.py` 生成 zip，上传到镜像栈的源桶，再部署监控栈（Runtime 引用 zip 的 S3 版本 ID）。
- 部署参数：`EnableMcp`（默认 `true`）、`McpInvokerArns`、`CreateMcpAuditTrail`（默认 `true`）、`McpLogRetentionDays`（默认 365）。
- 游标密钥由 CDK 创建（4.2），部署时不需要人输入。
- 首次启用的 GSI 迁移按 3.2 的三步分三次部署，`deploy.sh` 对每一步检查索引状态为 ACTIVE 后才继续；MCP 的 Runtime 在步骤 1 的回填完成后才创建。

## 11. 测试

### 11.1 自动化测试

- **工具**：用 moto 构造阶段 1 的数据，逐个工具验证返回内容、`source` 字段、权限外参数被拒绝、R-ID 跨运行时的提示、`list_exceptions` 的字段集合固定。
- **报告过期**：`started_at` 超过 31 天的运行，`read_*` 返回 `report_expired`，不发 S3 请求；未过期但 S3 返回 403 时返回 `report_unavailable`。
- **分页**：超过 64 KB 的结果被截断并给出游标；篡改游标、换参数复用游标、过期游标、未知 `kid` 都报错；轮换后旧版本密钥签发的游标在窗口内有效。
- **只读**：所有工具都带 `readOnlyHint`；执行角色策略里没有写操作（解析 CDK 模板）；server 代码没有 `subprocess`、没有 boto3 写方法调用（AST 检查）。
- **索引写入层**：`write_observations` 写出的项不含 `account_id`、`check_key`；Ingest 和 Finalizer 写的 STATE 项都带 `check_key`（moto 的 GSI 查询能查到）；回填脚本只补缺失的项且可重复执行。
- **Skill 包**：清单完整、每个文件只出现一次、digest 和 size 正确；条目数和总大小超限时构建失败；同一提交构建两次结果相同；放入绝对路径或假凭证时构建失败，带 `build:allow-path` 标记的路径通过、凭证不通过；白名单外的 `.json` 构建失败，`reports/` 和报告文件名不进包；`_install.json` 和 `__pycache__` 不进包；内容变化而 `metadata.version` 未变时失败。
- **协议**：用客户端走 Streamable HTTP，两种请求都要测：（a）不带会话头的 `2026-07-28` 请求（带 `Mcp-Method`、需要时带 `Mcp-Name`，`_meta` 含协议版本和客户端能力），验证 `server/discover` 能力声明、`skills/list`、`skills/get`、`resources/read` 的 `resultType`、`ttlMs`、`cacheScope`、`mimeType`，未知 URI 返回 `-32602`；缺 `Mcp-Method` 或 `_meta` 字段时 HTTP 400；（b）带 `Mcp-Session-Id` 的 `2025-11-25` 请求，验证工具可用、`skills/*` 返回 `-32601`、`resources/read` 读 `skill://` 可用。`GET /ping` 返回 2xx。`mcp/smoke/probe.py` 的断言迁进这组测试。
- **frontmatter**：`SKILL.md` 各字段长度不超过规范上限（`compatibility` 500 字符），超限构建失败。
- **审计日志**：每次调用一行 JSON，含两个会话 ID（缺失时为空）、方法、工具名或 URI，不含返回内容；参数里含换行和引号时仍是合法的单行 JSON；`cursor` 只记哈希。
- **CDK**：两个分区合成；资源策略同时覆盖 Runtime 和端点；trail 选择器正确；游标密钥由 CDK 创建；日志组保留期。

### 11.2 真实账号验收

中国区和 Global 各一套：

1. 用 Identity Center profile 从 Kiro、Claude Code、Codex 中至少两个接入，列出工具，查询发现和趋势，分页读取一份 3 MB 以上的整改报告。
2. 用**没有** `bedrock-agentcore:InvokeAgentRuntime` 的非管理员 permission set 调用，返回 403（管理员 profile 不能用来测，见 6.3）。
3. 工具返回的计数和 S3 原始产物一致（脚本对比）。
4. 至少两个实测支持 Skills 扩展的客户端：发现 Skill、按需读取文件、digest 校验通过；改一处 Skill 内容重新部署，客户端要求重新批准。
5. 不支持扩展的客户端：工具正常，本地安装的 Skill 正常。
6. CloudTrail 和 server 日志能用会话 ID 对上（`mcpSessionId` 或 `runtimeSessionId`）；`skills/get` 也有记录。
7. cn-northwest-1 部署一次（需求方案第 8 节未测项）。
8. GSI 三步迁移在一个有真实数据的环境走完，每步检查 Ingest 正常、回填后 `ByCheck` 的计数与全表扫描一致。

## 12. 实现时需要验证的点

- 冒烟门槛在 us-east-1 补测（9.1 只测了 cn-north-1）；检查 7（非管理员 403）和 CloudTrail 侧的会话 ID 对应在 11.2 补测。
- `mcp-proxy-for-aws` 的新版本：需要含 #481，并在 `FastMCPProxy` 上开启 `skills`（9.2）。发布后在两个分区的 Runtime 上重跑检查 3、5、6，即可开放经代理的 Skills。
- FastMCP 能否配置 `ttlMs`、`cacheScope`；不能时自己包 handler 是否值得（5.2）。
- 中国区 `PutResourcePolicy` 能否以 `runtime-endpoint/DEFAULT` 为资源（类型可用性已查，见 3.1）；DEFAULT 端点的创建时机和依赖顺序。Global 有 CFN `ResourcePolicy` 类型，但为保持一致也用自定义资源。
- 对 `InvokeAgentRuntime` 加显式 Deny（6.3）是否对管理员生效，是否影响部署和排错角色。
- 执行角色的完整权限：CloudWatch 指标、X-Ray、代码包 S3 读取，对照官方模板在两个分区核对。
- `cacheScope` 的可选值（规范示例只有 `public`），以及 `public` 在经 AgentCore 和本地代理的链路里是否会被共享缓存。
- `2026-07-28` 路径下，CloudTrail 的 `mcpSessionId`、`runtimeSessionId` 与 server 收到的两个头各自是否一致。
- S3 在没有 `ListBucket` 时对缺失键返回 403（阶段 1 的桶策略和 KMS 是否改变这一点）。
- `list_exceptions` 返回字段与阶段 1 Exceptions 表实际属性的对照。
- OU 名称：阶段 1 只存 OU ID。需要名称时，在 Dispatcher 的组织发现里加 `organizations:DescribeOrganizationalUnit`，存进 REGISTRY。
- 64 KB 上限对各 harness 是否合适（有的客户端对单个工具结果有更小的上限）。

## 13. 不在本阶段

- 写操作和整改执行（MCP-5）。
- VPC 终端节点访问（Q10 决定走公共端点）。
- 动态 Skill 和多个 Skill 的发布。
- 跨分区汇总。
- 审计告警的定时运行和页面（阶段 3，PRT-6）。
