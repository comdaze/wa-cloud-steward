# 阶段 3：门户详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.1，待评审 |
| 日期 | 2026-12-07（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.1，[阶段 1](./monitoring-phase1.zh-CN.md)，[阶段 2](./monitoring-phase2.zh-CN.md) |
| 范围 | PRT-1 至 PRT-7：登录和角色、视图、报告、配置、双语、审计、通知渠道 |
| 代码位置 | 后端 `usecases/monitoring/portal/backend/`，前端在现有 `cloudscape-ui/` 上扩展（`cloudscape-ui/src/portal/`），CDK 加在 `usecases/monitoring/src/infra/` |

## 1. 需求对应

| 需求 | 实现位置 |
|---|---|
| PRT-1 Identity Center 登录、角色、超时、登出 | 4 |
| PRT-2 视图 | 6.1 |
| PRT-3 打开和下载报告 | 6.2 |
| PRT-4 计划管理、例外审批 | 6.3 |
| PRT-5 双语 | 8 |
| PRT-6 审计 | 7 |
| PRT-7 通知渠道配置（P1） | 6.4 |

## 2. 已定的设计决定

| 项 | 决定 |
|---|---|
| 后端 | Python 3.12 + FastAPI + Uvicorn，一个 ECS Fargate 服务。复用阶段 1 的 `monitor` 共享包读写 DynamoDB 和 S3 |
| 前端 | React + Cloudscape，构建成静态文件，由同一个后端容器提供。和单次运行的 HTML 报告共用组件和 i18n 模块 |
| 入口 | 内部 ALB，只开 443，用客户的域名和 ACM 证书。没有公网入口 |
| 登录 | 后端作为 SAML 2.0 SP，接入 Identity Center 客户管理的 SAML 应用。库用 `python3-saml`（依赖 `xmlsec1`，在镜像里安装），版本锁定 |
| 组和角色 | SAML 断言只用于确认身份（NameID 为 Identity Center 用户 ID）。组从 Identity Store API 读取，再按部署参数映射成门户角色（4.2） |
| 会话 | 服务端会话存 DynamoDB，Cookie 只带随机会话 ID |
| 身份传递 | 门户后端用自己的任务角色访问 AWS。门户内的"谁做的"用门户用户 ID 记录，不用 IAM 身份 |
| 镜像构建 | 扩展阶段 1 的 CodeBuild 项目，构建门户镜像，按 digest 部署 |

## 3. 架构

```mermaid
flowchart LR
  U[浏览器<br/>客户内网] -->|HTTPS 443| ALB[内部 ALB<br/>客户证书]
  ALB --> APP[门户容器 ECS Fargate<br/>FastAPI + 静态前端]
  U <-->|SAML 重定向| IDC[IAM Identity Center<br/>SAML 应用]
  APP -->|ListGroupMembershipsForMember| IDS[Identity Store API]
  APP --> DDB[(阶段 1 表<br/>+ Sessions / Audit / Settings)]
  APP --> S3[(报告桶 runs/)]
  APP -->|InvokeFunction| DISP[Dispatcher<br/>手动触发、重试]
  APP -->|InvokeAgentRuntime 阶段 4| AG[智能体 Runtime]
  CT[CloudTrail 数据事件<br/>MCP Runtime] --> EB[EventBridge] --> AUD[AuditIngest Lambda] --> DDB
```

### 3.1 网络

- 部署参数：`PortalVpcId`、`PortalSubnetIds`（私有子网，至少两个 AZ）、`PortalAllowedCidrs`（客户内网网段，写进 ALB 安全组）、`PortalDomainName`、`PortalCertificateArn`。
- ALB 安全组只放行 `PortalAllowedCidrs` 的 443；任务安全组只放行来自 ALB 安全组的 8080。
- 出站：任务要访问 DynamoDB、S3、Lambda、Identity Store、Secrets Manager、CloudWatch Logs、ECR、STS，阶段 4 还要访问 AgentCore。客户 VPC 没有出口时，栈按参数 `CreateVpcEndpoints=true` 创建接口终端节点（`ecr.api`、`ecr.dkr`、`logs`、`secretsmanager`、`sts`、`lambda`、`identitystore`、`bedrock-agentcore`）和网关终端节点（`s3`、`dynamodb`）。`identitystore` 在中国区是否有接口终端节点要验证（12）。
- DNS：客户把 `PortalDomainName` 指向 ALB（私有托管区或企业 DNS），栈输出 ALB 的 DNS 名称。

### 3.2 新增的表

| 表 | 键 | 内容 | 保留 |
|---|---|---|---|
| Sessions | `session_id` | 用户 ID、显示名、门户角色、CSRF 令牌、创建时间、最近访问时间 | TTL：绝对超时 |
| Audit | PK `DAY#<yyyy-mm-dd>`，SK `<时间>#<事件 ID>`；GSI `ByActor`（`actor`、`time`）；GSI `BySession`（`mcp_session_id`、`time`） | 事件类型、操作者、对象、结果、前后值摘要 | 一年 |
| Settings | `key` | 角色映射、通知渠道名单、模型配置的非密钥部分（阶段 4） | 一直保留 |

阶段 1 的 Plans 和 Exceptions 表的资源策略加上门户任务角色（只允许写，删除计划也走这个角色）。

## 4. 登录和角色（PRT-1）

### 4.1 SAML

| 项 | 值 |
|---|---|
| SP Entity ID | `https://<PortalDomainName>/saml/metadata` |
| ACS URL | `https://<PortalDomainName>/saml/acs`（HTTP-POST 绑定） |
| NameID | `${user:subject}`（Identity Center 用户 ID），格式 persistent |
| 属性 | `email` = `${user:email}`，`name` = `${user:name}` |
| IdP 元数据 | 客户在 Identity Center 创建应用后下载，部署时作为参数 `IdpMetadataSecretArn`（Secrets Manager）传入 |
| SP 密钥 | 部署时生成，存 Secrets Manager，用于签名 AuthnRequest |

流程：未登录访问任何页面时跳到 `/saml/login`，生成带 `RelayState`（随机值，存短期 Cookie）的 AuthnRequest，重定向到 Identity Center。`/saml/acs` 校验签名、受众、`InResponseTo`、有效期（允许 2 分钟时钟偏差）、`RelayState`，一个断言 ID 只能用一次（存 Sessions 表，TTL 10 分钟）。

### 4.2 组到角色

- 登录成功后，后端用 NameID 调 `identitystore:ListGroupMembershipsForMember`，得到组 ID，按 Settings 里的映射算角色：

  | 门户角色 | 部署参数 | 说明 |
  |---|---|---|
  | 查看者 | `ViewerGroupIds` | |
  | 运维 | `OperatorGroupIds` | 包含查看者的权限 |
  | 审批人 | `ApproverGroupIds` | 可以和运维叠加 |
  | 管理员 | `AdminGroupIds` | |

- 不在任何映射组里的用户登录后看到"没有权限"页面，不建会话。
- 组成员关系每 15 分钟刷新一次（会话里记 `roles_checked_at`）。用户被移出组后，最长 15 分钟内失去对应权限。
- 用组 ID 而不是组名映射：组名可以被改，ID 不变。管理员页面显示组名（`DescribeGroup`）。
- 为什么不用 SAML 属性传组：Identity Center 的 SAML 属性映射是否能传组成员关系没有确认，Identity Store API 两个分区都有（12）。

### 4.3 会话

- Cookie：`__Host-portal_session`，`Secure`、`HttpOnly`、`SameSite=Lax`，值为 256 位随机数。
- 空闲超时 30 分钟，绝对超时 8 小时，都可由部署参数调整。登出删除会话并跳到 Identity Center 的登出地址。
- 所有修改类请求（POST、PUT、DELETE）要求请求头 `X-CSRF-Token` 等于会话里的令牌。
- 响应头：`Content-Security-Policy`（只允许同源脚本和样式，`frame-ancestors 'none'`）、`Strict-Transport-Security`、`X-Content-Type-Options`、`Referrer-Policy: same-origin`。

### 4.4 权限矩阵

后端每个 API 声明需要的角色，由一个装饰器统一检查，前端只据此隐藏按钮。

| 操作 | 查看者 | 运维 | 审批人 | 管理员 |
|---|---|---|---|---|
| 看总览、趋势、发现、报告 | ✓ | ✓ | ✓ | ✓ |
| 导出发现 CSV | ✓ | ✓ | ✓ | ✓ |
| 管理扫描计划、手动触发、重试 | | ✓ | | ✓ |
| 提交例外 | | ✓ | | |
| 审批例外（不能审批自己的） | | | ✓ | |
| 通知渠道、角色映射、模型配置 | | | | ✓ |
| 查看审计 | | | ✓ | ✓ |

## 5. 后端 API

所有接口在 `/api/v1/` 下，返回 JSON。列表接口统一用 `cursor` 和 `limit`，游标签名方式与阶段 2 相同。

| 接口 | 方法 | 角色 | 说明 |
|---|---|---|---|
| `/me` | GET | 任意 | 用户、角色、CSRF 令牌、语言偏好 |
| `/plans`、`/plans/{id}` | GET | 查看者 | 计划列表和详情 |
| `/plans`、`/plans/{id}` | POST、PUT、DELETE | 运维 | 用阶段 1 的 `validate_plan` 校验，`revision` 条件写防止并发覆盖 |
| `/plans/{id}/runs` | POST | 运维 | 调 Dispatcher，`trigger = manual` |
| `/runs/{id}/retry` | POST | 运维 | 调 Dispatcher，`trigger = retry` |
| `/runs`、`/runs/{id}` | GET | 查看者 | 运行列表、每账号结果 |
| `/posture`、`/trend` | GET | 查看者 | 范围为 ORG、OU、ACCT |
| `/accounts`、`/accounts/{id}` | GET | 查看者 | 账号列表和详情 |
| `/findings` | GET | 查看者 | 按账号或检查查询，过滤状态、严重度、Region、服务 |
| `/findings/{id}` | GET | 查看者 | 当前状态和 31 天内的历史 |
| `/findings/export` | POST | 查看者 | 生成 CSV（见 6.1） |
| `/reports/{run}/{account}/{name}` | GET | 查看者 | 报告文件（6.2） |
| `/exceptions` | GET、POST | 查看者、运维 | 列表、提交 |
| `/exceptions/{id}/decision` | POST | 审批人 | 批准或拒绝 |
| `/settings/*` | GET、PUT | 管理员 | 角色映射、通知渠道 |
| `/audit` | GET | 审批人、管理员 | 按时间、操作者、会话查询 |

查询逻辑和阶段 2 的 MCP 工具共用 `monitor` 包里的读方法，保证门户和 MCP 返回同样的数字（验收要求）。

## 6. 功能

### 6.1 视图（PRT-2）

| 页面 | 内容 |
|---|---|
| 总览 | 选择计划；组织、OU、账号三级切换；未修复按严重度、支柱、服务的分布；HRI/MRI；最近运行状态；趋势图（标注扫描器版本、catalog、账号集变化，partial 点用虚线） |
| 账号详情 | 账号的趋势；当前未修复发现；最近运行结果；该账号的例外 |
| 发现列表 | Cloudscape Table，服务端分页和过滤；列：账号、Region、服务、检查、资源、严重度、状态、首次发现、最近发现 |
| 发现详情 | 当前状态和原因；31 天内的观察记录；检查说明和 BP 链接（`explain_check` 的同一份数据）；相关例外；提交例外按钮 |
| WA 支柱 | 按支柱的 HRI/MRI 和改进计划，链接到官方 BP 页面 |
| 运行 | 运行列表、每账号状态和错误摘要、可能留下标记栈的账号 |

- 超过一个月的趋势点在图上可以点开看数字，旁边注明"明细已超过保留期"（MON-5）。
- 导出：CSV 在后端生成，写到 `exports/<用户 ID>/<时间>.csv`（S3 生命周期 1 天），通过后端下载接口返回，不用预签名 URL。每次导出写审计，导出行数上限 5 万行。

### 6.2 报告（PRT-3）

- 后端代理读取 S3 对象再返回，浏览器不直接访问 S3。可下载的文件限定为阶段 1 的 `ACCOUNT_ARTIFACTS` 列表和 `trend-summary.*`，名称不在列表里返回 404。
- HTML 报告：`report.zip` 在后端解压到内存（大小上限 200 MB），按请求路径返回其中的文件，挂在 `/reports/{run}/{account}/html/`，响应头加 `Content-Security-Policy: sandbox allow-scripts`，和门户的 Cookie 隔离（报告页面拿不到门户会话）。
- Markdown 报告在前端渲染，原文下载也提供。

### 6.3 配置（PRT-4）

- **扫描计划**：表单对应阶段 1 的计划字段，保存前调后端校验，错误逐字段显示。保存后写 Plans 表，由 PlanSync 同步到 Scheduler；页面显示 PlanSync 的结果（读 Scheduler 的 schedule 状态和 PlanSync DLQ 里该计划的最近错误）。
- **例外**：运维提交，审批人批准或拒绝。门户里的申请人和审批人记门户用户 ID（`portal:<Identity Center 用户 ID>`），后端强制两者不同。CLI 提交的例外仍按 IAM 身份比较（阶段 1 第 7 节），两种来源混用时，`portal:` 和 `arn:` 前缀不同，不会被误判为同一人；同一个人分别用两种方式提交和审批的情况在文档里说明，由审计发现。

### 6.4 通知渠道（PRT-7，P1）

- 管理员在页面上新建 Webhook 渠道：类型、名称、URL、签名密钥。后端校验主机白名单（阶段 1 的 `alerts.validate_webhook`），写入 Secrets Manager `service-screener-monitor/webhook/<名称>`。保存后显示"已配置"，不再显示 URL 和密钥。
- "发送测试消息"按钮调 Alert Lambda 的测试模式，只发到这一个渠道。
- 门户任务角色对这个前缀有 `CreateSecret`、`PutSecretValue`、`DescribeSecret`、`DeleteSecret`（删除默认 7 天恢复期），没有 `GetSecretValue`。

## 7. 审计（PRT-6）

### 7.1 门户事件

| 事件 | 内容 |
|---|---|
| `login`、`login_denied`、`logout`、`session_expired` | 用户 ID、来源 IP、User-Agent |
| `plan_create`、`plan_update`、`plan_delete`、`run_trigger`、`run_retry` | 计划 ID、新旧 revision、变更字段 |
| `exception_submit`、`exception_decide` | 例外 ID、结论 |
| `export`、`report_download` | 范围、行数或文件名 |
| `settings_update`、`channel_create`、`channel_delete` | 改了哪一项（不含密钥） |
| `agent_invoke`、`proposal_*`、`execution_*` | 阶段 4 |

每条写 Audit 表，同时写结构化日志。写审计失败时，修改类操作回滚并返回错误（先写审计，再执行，再更新结果）。

### 7.2 MCP 审计查询

- EventBridge 规则匹配 CloudTrail 送来的 `InvokeAgentRuntime` 数据事件（来源 `aws.bedrock-agentcore`，事件类型 `AWS API Call via CloudTrail`），交给 `AuditIngest` Lambda，写 Audit 表：用户 ARN、时间、状态码、`mcp_session_id`。
- Runtime 日志里的工具调用记录用 CloudWatch Logs 订阅过滤器送到同一个 Lambda，写 Audit 表的同一会话下。
- 审计页面按用户或会话 ID 查询，同时显示"谁"和"调了什么"。CloudTrail 事件约 5 到 7 分钟后才到（需求方案第 8 节），页面注明。
- 数据事件能否送到 EventBridge 要在中国区验证（12）；不能时改为 S3 事件触发 Lambda 解析 trail 日志文件。

## 8. 双语（PRT-5）

### 8.1 机制

- 新增 `cloudscape-ui/src/i18n/`：`en.json`、`zh-CN.json` 两个消息目录，`I18nProvider` React context，`t(key, params)` 函数。
- Cloudscape 组件自带文字用 `@cloudscape-design/components/i18n` 的 `I18nProvider` 和官方中英消息包。
- 语言选择存 `localStorage['portal.locale']`；首次访问按 `navigator.languages`，以 `zh` 开头选中文，否则英文。切换后 context 更新，所有页面立即重绘，不刷新页面。
- 日期、数字用 `Intl.DateTimeFormat`、`Intl.NumberFormat`，时区用浏览器时区，悬停显示 UTC 原值。
- 检查标题、问题说明、整改文字来自扫描器，原样显示英文，不走 `t()`（Q9）。

### 8.2 和单次运行报告共用

- 现有单次运行报告的 Cloudscape 界面（`cloudscape-ui/src/components/`）改用同一个 `t()`，消息目录在构建时打进单文件 HTML。报告没有后端也能切换语言。
- 门户和报告用同一套消息键，报告专用的键放在 `report.*` 命名空间下。

### 8.3 防遗漏

- ESLint 规则 `i18next/no-literal-string`（只检查 JSX 文本和指定属性，如 `header`、`description`、`ariaLabel`），CI 里失败即阻止合并。
- 单元测试：两个目录的键集合相同；所有 `t()` 用到的键都存在（扫描源码）；把每个页面在两种语言下渲染一遍，检查 DOM 文本里没有未翻译的键名。

## 9. 部署

- CodeBuild 项目增加门户镜像的构建：`docker build -f usecases/monitoring/portal/Dockerfile`。Dockerfile 分两阶段：Node 20 构建前端，Python 3.12-slim 安装 `xmlsec1` 和后端依赖，复制前端产物。
- 栈增加：ECS 集群、Fargate 服务（默认 1 个任务，参数 `PortalDesiredCount`，0.5 vCPU / 1 GB）、内部 ALB、目标组健康检查 `/healthz`、三张新表、AuditIngest Lambda、EventBridge 规则、可选终端节点。
- 部署参数：`EnablePortal`（默认 `false`，阶段 1 和 2 不受影响）、3.1 和 4 里列出的参数。
- 部署后的手工步骤（文档）：在 Identity Center 创建客户管理的 SAML 应用，填 ACS URL 和 Entity ID，配置属性映射，分配组；下载 IdP 元数据存入 Secrets Manager；在企业 DNS 里加记录。

## 10. 测试

### 10.1 自动化测试

- **SAML**：用测试 IdP（`python3-saml` 自签名证书）生成断言：签名错误、受众错误、过期、重放、`RelayState` 不匹配都被拒绝；正常断言建立会话。
- **角色**：stub Identity Store：不在任何组拒绝登录；运维能改计划，查看者被拒（403）；审批人不能审批自己提交的例外；组变更 15 分钟后生效。
- **会话**：空闲和绝对超时；CSRF 缺失或错误时修改请求被拒；Cookie 属性正确。
- **数据一致**：同一份 moto 数据，门户 API 和阶段 2 MCP 工具返回相同的计数。
- **报告**：不在白名单的文件名返回 404；`report.zip` 里的路径穿越（`../`）被拒；HTML 响应带 sandbox CSP。
- **导出**：上限、审计记录、文件 1 天过期。
- **审计**：每类事件都写入；写审计失败时操作不执行。
- **前端**：8.3 的检查；Cloudscape 页面在两种语言下的快照测试；`vitest` 覆盖过滤、分页、表单校验。
- **CDK**：两个分区合成；ALB 是 internal，没有 0.0.0.0/0 入站；任务角色没有 `secretsmanager:GetSecretValue` 在 webhook 前缀上。

### 10.2 真实账号验收

1. 测试环境没有客户域名：用自签名证书导入 ACM，私有托管区解析测试域名，测试机加信任根证书。确认 Identity Center 是否接受这个 ACS URL（12）。
2. 四种角色各一个测试用户登录，逐项验证 4.4 的权限矩阵。
3. 总览、趋势、发现历史的数字与 S3 原始产物和阶段 2 的 MCP 返回一致。
4. 例外从提交、审批到下一次扫描生效走通；自己审批被拒。
5. 审计页面能查到登录、计划修改、例外审批，以及某个 MCP 会话的调用者和工具。
6. 切换语言后所有页面的界面文字随之切换。
7. 从公网访问不通（ALB internal，没有公网 IP）。

## 11. 不在本阶段

- 智能体页面（阶段 4，只预留导航入口和 `/api/v1/agent/*`）。
- 按组限制可见的账号（Q5 决定不限制）。
- 多部署（中国区和 Global）之间的单点登录或汇总。

## 12. 实现时需要验证的点

- Identity Center 自定义 SAML 应用对 ACS URL 的要求（是否必须 HTTPS、是否接受私有域名），以及 NameID 用 `${user:subject}` 是否可行。
- Identity Center SAML 属性映射能否直接传组；能的话可以省去 Identity Store 调用，但保留现有方案作为默认。
- `identitystore` 在中国区是否有接口 VPC 终端节点；没有时任务要经 NAT 或代理访问。
- CloudTrail 的 AgentCore 数据事件能否送到 EventBridge（7.2）。
- `python3-saml` 和 `xmlsec1` 在 `linux/amd64` 和 arm64 镜像里的构建。
- Cloudscape 官方 i18n 消息包是否包含简体中文的全部组件。
