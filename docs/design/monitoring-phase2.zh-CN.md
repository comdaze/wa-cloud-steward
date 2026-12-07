# 阶段 2：只读 MCP server 详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.1，待评审 |
| 日期 | 2026-12-07（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.1，[阶段 1 详细设计](./monitoring-phase1.zh-CN.md) v0.2 |
| 范围 | MCP-1 至 MCP-11：只读工具、Skills over MCP、认证授权、审计、接入示例 |
| 代码位置 | `usecases/monitoring/mcp/`，CDK 加在 `usecases/monitoring/src/infra/` |
| 依赖 | 阶段 1 的表和桶（`usecases/monitoring` 已实现）。数据结构以阶段 1 代码为准 |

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
| MCP-11 Beta 管理、固定版本、回退 | 5.5 |

## 2. 已定的设计决定

| 项 | 决定 |
|---|---|
| 框架 | Python 3.12 + FastMCP，版本锁到 `fastmcp==4.2.*` 中实测通过的一个补丁版本，写进 `requirements.lock`。官方 Python SDK 的 Skills 扩展发布后再评估迁移 |
| 部署形式 | AgentCore Runtime 代码包（arm64 zip，S3），MCP 协议，默认 IAM 认证，PUBLIC 网络模式（Q10） |
| 传输 | Streamable HTTP，无状态（`stateless_http=True`），监听 `0.0.0.0:8000/mcp`，符合 Runtime 的 MCP 约定 |
| 数据来源 | 只读阶段 1 的 DynamoDB 表和 S3 `runs/`。不调用客户成员账号的 AWS API |
| Skill 来源 | 构建时从 `skills/aws-service-screener` 打包，静态清单带 SHA-256，不使用 `"dynamic"` |
| 授权 | 默认在 Runtime 和 `runtime-endpoint/DEFAULT` 上加资源策略，允许部署参数里列出的 Identity Center 角色；也给出 permission set 内联策略样例 |
| 审计 | CloudTrail 数据事件记"谁"，server 日志记"调了什么"，用 `mcp-session-id` 对应 |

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
| `mcp/server.py` | 创建 FastMCP 实例，注册工具和 Skill 资源，输出审计日志 |
| `mcp/tools/*.py` | 每类工具一个模块，只调用 `monitor.store.Store` 的读方法和新增的查询方法（3.2） |
| `mcp/skills.py` | 读取构建时生成的 `skills/manifest.json`，实现 `skills/list`、`skills/get`、`resources/read` |
| `mcp/build.py` | 打 zip：server 代码、`monitor` 共享包、依赖（`--platform manylinux2014_aarch64`）、Skill 包、检查项说明索引 |
| CDK `McpConstruct` | S3 代码包、Runtime（L1 或自定义资源，见 11）、执行角色、资源策略、CloudTrail 选择器、日志组 |

### 3.2 对阶段 1 存储的补充

阶段 1 的查询都以账号为入口，跨账号按检查查询需要新索引。

| 变更 | 内容 | 迁移 |
|---|---|---|
| Findings GSI `ByCheck` | PK `check_key = <service>#<check_id>`，SK `account_id#region#finding_id`，只在 STATE 项上写，投影 `status`、`severity`、`first_seen_at`、`last_seen_at`、`resolved_at`、`resource` | 在线加 GSI，DynamoDB 自动回填。Ingest 和 Finalizer 写 STATE 时补写 `check_key` 和 `check_sk`；没有这两个属性的旧项由一次性脚本 `scripts/backfill_check_key.py` 补齐 |
| Findings GSI `ByAccount` | 投影从 `KEYS_ONLY` 改为 `INCLUDE`，包含 `status`、`severity`、`service`、`region`、`check_id`、`resource`、`first_seen_at`、`last_seen_at` | 不能原地改投影：新建 `ByAccountV2`，代码切换后删除旧索引 |
| Store 读方法 | `findings_by_account(account_id, filters, cursor, limit)`、`findings_by_check(service, check_id, filters, cursor, limit)`、`observations(finding_id)`、`trend_points(plan_id, scope, since, until)`、`runs(plan_id, cursor)` | 只加方法，不改写入路径 |

"新增高风险"这类跨全组织的问题不扫 Findings 表，而是读最近运行的账号结果项（`ACCT#<id>` 里的 `counts.new_high_checks`），再按需用 `ByCheck` 展开。

### 3.3 供阶段 4 复用

门户内智能体用自己的执行角色以 SigV4 调用同一个 Runtime（MCP-7）。这个角色写进 Runtime 资源策略。server 不区分调用者（第 8 节实测：请求头里没有身份），按角色限制工具由智能体侧负责（阶段 4 设计 3.3）。

## 4. 工具

### 4.1 通用约定

- 所有工具标注 `readOnlyHint: true`、`destructiveHint: false`、`idempotentHint: true`、`openWorldHint: false`（MCP-5）。
- 参数用 JSON Schema 严格校验：账号 ID 12 位数字、Region 正则、`plan_id` 和 `run_id` 用阶段 1 的正则，枚举值不接受未知值。
- 返回结构化内容（`structuredContent`）和一段简短文本摘要。每个结果带 `source`：`run_id`、`finding_id`、`bp_id` 或 S3 键，供阶段 4A 引用（AGT-A3）。
- 资源名只出现在发现查询和整改报告工具的返回里，摘要类工具只返回计数。
- 超过一个月的数据：趋势点照常返回，并带 `detail_available: false`；查询已过期的运行报告返回明确的错误 `report_expired`，不返回空结果。

### 4.2 分页和大小

- 单次返回的 JSON 不超过 64 KB（`MAX_RESULT_BYTES`，可通过环境变量调小）。列表工具默认 `limit` 50，上限 200，按字节再截断。
- 游标是 base64url 编码的 JSON（DynamoDB `LastEvaluatedKey` 加查询参数的哈希），用 Runtime 执行角色可读的 HMAC 密钥签名（Secrets Manager `service-screener-monitor/mcp/cursor-key`）。参数与游标不匹配或签名错误时报错，防止拿游标去读别的查询。
- 报告按章节返回，不整份返回（MCP-4）。

### 4.3 工具清单（MCP-3）

| 工具 | 参数 | 返回 | 数据来源 |
|---|---|---|---|
| `list_accounts` | `cursor`、`limit` | 账号 ID、祖先 OU、是否离开组织、最近一次运行 | Runs 表 `REGISTRY` |
| `list_organizational_units` | 无 | OU 树（ID 和层级；名称见 11） | REGISTRY 祖先链 |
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
| `list_exceptions` | `account_id`、`status` | 例外（不含审批人以外的个人信息） | Exceptions 表 |

`read_*` 工具检查 `run_id`、`account_id` 属于同一次运行，再拼 S3 键，不接受任意 S3 路径。

### 4.4 R-ID 的限制

R-xxx 编号每次运行重排（阶段 1 设计 5.1）。`read_remediation_report` 的返回里同时给出 `service` 和 `check_id`，工具说明里写明 R-ID 只在同一个 `run_id` 内有效。

## 5. Skills over MCP（MCP-9 至 MCP-11）

### 5.1 打包

`mcp/build.py` 生成 `skills/` 目录和 `skills/manifest.json`：

- 只收 `skills/aws-service-screener/` 下的 `SKILL.md`、`references/`、`assets/`、`scripts/`。
- 排除：`__pycache__`、`*.pyc`、`_install.json`、以 `.` 开头的文件、符号链接、大于 1 MB 的文件、`reports/` 和任何 `*.json` 报告产物。
- 拒绝打包：文件内容里出现本机绝对路径（`/Users/`、`/home/`、`C:\`）或疑似凭证（`AKIA`、`ASIA` 开头的 20 位键，`aws_secret_access_key`）。构建失败，不静默跳过。
- 每个文件记录 `uri`、`size`、`digest`（`sha256:<hex>`）。清单另记 `source_git_ref` 和包的总 digest。
- 构建是确定的：文件排序、去掉时间戳。同一提交两次构建的清单相同（测试）。

### 5.2 资源映射

| 项 | 值 |
|---|---|
| Skill URI | `skill://aws-service-screener/SKILL.md`（无前缀，最后一段等于 frontmatter `name`） |
| 文件 URI | `skill://aws-service-screener/references/output-contract.md` 等 |
| `skills/list` | 返回一个条目：`uri`、原样的 frontmatter、完整的 `resources` 数组（含 SKILL.md 自身） |
| `skills/get` | 按 URI 返回同一条目；其他 URI 返回错误 |
| `resources/read` | 只读取清单里的文件，读取前比对 digest，不一致时报内部错误并告警 |
| `resources/directory/read` | 不实现，不声明 `directoryRead` |
| 能力声明 | `resources` 能力，`extensions["io.modelcontextprotocol/skills"]`，`server/discover` 返回 |

### 5.3 Skill 内容的补充（MCP-10）

在 `skills/aws-service-screener/references/` 新增 `monitoring-mcp.md`，SKILL.md 加一段指向它：

- 监控工具能回答什么、不能回答什么（只读，没有扫描和整改能力）。
- 何时用监控数据，何时要用户本地运行扫描。
- R-ID 只在同一次运行内有效；引用时给出 `run_id`。
- 明确：通过 MCP 拿到 Skill 不等于具备扫描环境，脚本需要完整仓库、Python、Node.js 和用户自己的 AWS 凭证。

改完后重新执行 Skill 原有的验证（`check_dependencies.py`、现有测试），扫描、summary 和 WA review 流程不变。

### 5.4 执行边界

- Runtime 不执行 Skill 的 `scripts/`，打包的脚本只作为文件返回。server 代码里没有任何 `subprocess` 调用（测试用 AST 检查）。
- Skill 文本不包含绕过人工审批的整改指令；`monitoring-mcp.md` 写明阶段 4C 的执行只在门户里审批。

### 5.5 Beta 管理和回退（MCP-11）

- FastMCP、`mcp-proxy-for-aws-cli` 和 MCP 协议版本都锁定，写在 `mcp/VERSIONS.md`，升级要重新跑 10.2 的验收。
- 扩展协商失败、客户端不支持扩展时，工具照常工作；`skill://` 资源对这些客户端就是普通资源。接入文档同时给出本地安装 Skill 的方法（沿用现有安装方式）。
- Skill 内容变化必然产生新的 digest（5.1），客户端据此要求重新批准。
- `skills/list`、`skills/get`、`resources/read` 和工具调用一样写审计日志（第 7 节）。

## 6. 认证和授权（MCP-2）

### 6.1 Runtime 执行角色

| 权限 | 资源 |
|---|---|
| `dynamodb:GetItem`、`Query`、`BatchGetItem` | Runs、Findings（含索引）、Trend、Plans、Exceptions |
| `s3:GetObject` | `runs/*/accounts/*/summary-report.json`、`remediation-report.json`、`*.md`；`runs/*/trend-summary.*` |
| `secretsmanager:GetSecretValue` | `service-screener-monitor/mcp/cursor-key` |
| `logs:CreateLogStream`、`PutLogEvents` | 本 Runtime 的日志组 |
| `kms:Decrypt` | 部署使用客户管理密钥时 |

没有任何写权限。`dynamodb:Scan` 只给 Exceptions 表（表很小，`list_exceptions` 需要）。不给 `s3:ListBucket`：运行记录里有账号清单，S3 键都能直接拼出。阶段 1 的桶策略 `OnlyMonitoringRolesAndReaders` 加上这个角色。

### 6.2 调用者授权

部署参数 `McpInvokerArns`：允许调用的 Identity Center 角色 ARN 模式（如 `arn:aws-cn:iam::<管理账号>:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_MonitoringReader_*`），以及阶段 4 智能体的执行角色。

- **默认（资源策略）**：部署时在 Runtime 和 `runtime-endpoint/DEFAULT` 上各写一条资源策略，`Principal` 为本账号，条件 `ArnLike aws:PrincipalArn` 为 `McpInvokerArns`。两处都要写（第 8 节实测）。
- **可选（permission set）**：文档给出内联策略样例，`Resource` 同时写 `runtime/<id>` 和 `runtime/<id>/runtime-endpoint/*`。
- 部署输出 Runtime ARN 和中国区、Global 各自的接入命令。

## 7. 审计（MCP-6）

| 记录 | 位置 | 内容 |
|---|---|---|
| 谁调用 | CloudTrail trail，高级事件选择器 `resources.type = AWS::BedrockAgentCore::Runtime`、`resources.ARN` 前缀为本 Runtime ARN | 用户 ARN、时间、状态码、`mcpSessionId`、来源 IP、User-Agent |
| 调了什么 | Runtime 日志组，一行 JSON 一次调用 | `mcp-session-id`、方法（`tools/call`、`skills/get`、`resources/read`）、工具名、参数、返回字节数、耗时、错误码 |

- 参数原样记录，只截断到 2 KB。返回内容不记录（含资源名）。
- 客户已有 trail 时，参数 `CreateMcpAuditTrail=false`，文档给出要加到现有 trail 的选择器。
- 会话 ID 由客户端提供，只用于对应，不用于授权（第 8 节）。
- 阶段 3 的审计页面（PRT-6）按用户或会话查询，数据管道见阶段 3 设计 7.2。

## 8. 接入示例（MCP-8）

`usecases/monitoring/mcp/clients/` 下每个 harness、每个分区一份。只把 10.2 实测通过的客户端写进 README。

Kiro（`.kiro/settings/mcp.json`），中国区：

```json
{
  "mcpServers": {
    "service-screener-cn": {
      "command": "uvx",
      "args": ["mcp-proxy-for-aws-cli==2.0.0",
               "https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/<url 编码的 Runtime ARN>/invocations?qualifier=DEFAULT",
               "--region", "cn-north-1", "--service", "bedrock-agentcore"],
      "env": {"AWS_PROFILE": "bjs-sso"}
    }
  }
}
```

- Global 示例去掉 `.cn`，Region 改为 `us-east-1`，`--region` 仍然显式写出。
- Claude Code 用 `claude mcp add`，Codex 用 `~/.codex/config.toml`，参数相同。
- 同时管理两个分区时配置两个 server，名称区分分区。
- 代理不认 `.amazonaws.com.cn` 的问题（第 8 节）单独向 `aws/mcp-proxy-for-aws` 提 issue，修复发布前示例一直带 `--region`。

## 9. 目录与部署

```text
usecases/monitoring/mcp/
├── server.py
├── tools/{accounts,posture,findings,trend,runs,reports,checks,exceptions}.py
├── skills.py
├── build.py               # 打 zip 和 Skill 包
├── requirements.lock
├── VERSIONS.md
├── clients/               # 接入示例
└── tests/
```

- `deploy.sh` 增加一步：`python mcp/build.py` 生成 zip，上传到镜像栈的源桶，再部署监控栈（Runtime 引用 zip 的 S3 版本 ID）。
- 部署参数：`EnableMcp`（默认 `true`）、`McpInvokerArns`、`CreateMcpAuditTrail`（默认 `true`）。

## 10. 测试

### 10.1 自动化测试

- **工具**：用 moto 构造阶段 1 的数据，逐个工具验证返回内容、`source` 字段、权限外参数被拒绝、R-ID 跨运行时的提示、过期报告返回 `report_expired`。
- **分页**：超过 64 KB 的结果被截断并给出游标；篡改游标、换参数复用游标都报错。
- **只读**：所有工具都带 `readOnlyHint`；执行角色策略里没有写操作（解析 CDK 模板）；server 代码没有 `subprocess`、没有 boto3 写方法调用（AST 检查）。
- **Skill 包**：清单完整、每个文件只出现一次、digest 和 size 正确；同一提交构建两次结果相同；放入绝对路径或假凭证时构建失败；`_install.json` 和 `__pycache__` 不进包。
- **协议**：用 FastMCP 客户端走 Streamable HTTP，验证能力声明、`skills/list`、`skills/get`、`resources/read`、未知 URI 报错。
- **审计日志**：每次调用一行，含会话 ID 和工具名，不含返回内容。
- **CDK**：两个分区合成；资源策略同时覆盖 Runtime 和端点；trail 选择器正确。

### 10.2 真实账号验收

中国区和 Global 各一套：

1. 用 Identity Center profile 从 Kiro、Claude Code、Codex 中至少两个接入，列出工具，查询发现和趋势，分页读取一份 3 MB 以上的整改报告。
2. 不在 `McpInvokerArns` 里的 permission set 调用返回 403。
3. 工具返回的计数和 S3 原始产物一致（脚本对比）。
4. 至少两个实测支持 Skills 扩展的客户端：发现 Skill、按需读取文件、digest 校验通过；改一处 Skill 内容重新部署，客户端要求重新批准。
5. 不支持扩展的客户端：工具正常，本地安装的 Skill 正常。
6. CloudTrail 和 server 日志能用会话 ID 对上；`skills/get` 也有记录。
7. cn-northwest-1 部署一次（需求方案第 8 节未测项）。

## 11. 实现时需要验证的点

- CloudFormation 在两个分区是否支持 `AWS::BedrockAgentCore::Runtime` 和它的资源策略。不支持时用 CDK 自定义资源调用控制面 API（`CreateAgentRuntime`、`PutResourcePolicy`）。
- FastMCP 4.2 的 Skills 实现是否满足 5.2（完整清单、不声明 `directoryRead`、`server/discover`），以及在 Runtime 无状态模式下能否工作。
- `mcp-proxy-for-aws-cli` 2.0.0 是否透传扩展能力协商和 `skills/*` 方法。
- OU 名称：阶段 1 只存 OU ID。需要名称时，在 Dispatcher 的组织发现里加 `organizations:DescribeOrganizationalUnit`，存进 REGISTRY。
- 64 KB 上限对各 harness 是否合适（有的客户端对单个工具结果有更小的上限）。

## 12. 不在本阶段

- 写操作和整改执行（MCP-5）。
- VPC 终端节点访问（Q10 决定走公共端点）。
- 动态 Skill 和多个 Skill 的发布。
- 跨分区汇总。
