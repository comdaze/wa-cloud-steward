# 监控智能体门户：需求方案

| 项 | 内容 |
|---|---|
| 状态 | 草案 v1.1，需求已全部确认（Q8 除外） |
| 日期 | 2026-12-02（北京时间） |
| 修订 | v0.2 纳入部署账号、内网访问、证书、模型配置、Runtime 网络、界面双语、SNS 邮件的决定。v0.3 纳入保留期、告警渠道、可见范围、扫描频率、检查内容不翻译的决定，新增第 12 节成本估算。v0.4 新增阶段 2 只读 MCP server（中国区已实测），门户和智能体顺延为阶段 3、4，智能体子阶段改为 4A、4B、4C。v0.5 纳入 Q10 的决定：MCP server 走 AWS 公共服务端点。v0.6 纳入 Identity Center 凭证路径的实测结果，修改 MCP-2、MCP-6。阶段 1 的详细设计见 [monitoring-phase1.zh-CN.md](./monitoring-phase1.zh-CN.md)。v0.7 纳入 CloudTrail 实测结果，确定 MCP-6 的审计方案。v0.8 决定成员账号角色模板支持多个信任来源（MON-12）。v0.9 纳入新建目录、每次扫描都告警、趋势保留一年、每个分区各部署一套的决定。v1.0 确认历史存储、门户后端、SAML 登录、门户角色和部署方式，第 7.2 节的推荐项改为采用。v1.1 采用 Skills over MCP：阶段 2 的 MCP server 同时分发已验证的 Agent Skill，并补充兼容、安全和验收要求 |
| 基线 | `main` @ `23ca77c` |
| 范围 | 需求和总体方案。详细设计和任务拆分在本方案评审通过后再写 |

## 1. 背景

项目现在能做的事：

- 扫描单账号、CSV 批量账号和整个 AWS Organization，支持 `aws` 和 `aws-cn` 两个分区。
- 生成 HTML、Excel、`summary-report.json`、`remediation-report.json`、`api-full.json`，以及中英双语的整改报告。
- 由 Agent Skill 驱动 Well-Architected Review。
- `usecases/scheduler` 提供定时扫描：EventBridge Scheduler 触发 AWS Batch（Fargate Spot）运行扫描器，结果存 S3，再由 Lambda 和上次结果对比，通过 SNS 发邮件。

现有定时扫描离"持续监控"还差这些（均来自当前代码）：

1. **产物不全。** 容器直接运行 `main.py`（`usecases/scheduler/docker/docker-entrypoint.sh`），不产出 `summary-report.json` 和 `remediation-report.json`。这两个文件由 skill 启动脚本（`run_scan.py`、`run_batch.py`、`run_org_scan.py`）生成，而 WA 风险汇总和覆盖缺口都在里面。
2. **跨账号凭证会过期。** 跨账号扫描走旧的 `--crossAccounts`，使用固定的 STS 凭证，扫描排队或单账号扫描超过一小时就会失败。它也不能通过 Organizations 自动发现账号。
3. **历史会被覆盖。** 结果按 `<configId>/<YYYYMMDD>/` 存放，同一天扫两次，后一次覆盖前一次。
4. **对比不准。** 新增和已修复是按 Excel 行的整行文本比出来的（`resultProcesser.py`），检查标题或列内容一变，同一个问题就会被算成"新增一条、修复一条"。某项检查这次没能执行（例如权限不足）时，它上次的问题也会被算成已修复。
5. **告警泄露资源名。** 通知只有 SNS 纯文本邮件，正文里列出了资源名。
6. **缺少运营功能。** 没有门户、趋势和例外审批，也没有 WA 风险的历史。
7. **未在中国区部署过。** CDK 在 `cn-north-1` 上 synth 通过，但还没有真正部署和运行过。
8. **界面只有英文。** `cloudscape-ui` 没有多语言机制，界面文字都直接写在组件里。中文报告（如 `remediation-report.zh-CN.md`）只翻译了标题和标签，检查标题和问题说明仍是英文。

## 2. 目标与非目标

**目标**

- G1：持续监控安全、合规和 Well-Architected 状态，包括定时扫描、趋势和新增问题告警。
- G2：客户部署在自己的 AWS 账号里，给自己的 AWS 运维团队使用。
- G3：AWS 中国区（北京、宁夏）和 Global 使用同一套代码，功能一致。
- G4：智能体分三个阶段逐步上线：先做解释和问答，再生成整改方案或 IaC 改动，最后在人工审批后执行整改。
- G5：用户在任何支持 MCP 的 harness（Kiro、Claude Code、Codex 等）里都能查询监控数据和报告。
- G6：通过 MCP 接入的用户在兼容客户端里同时获得与 server 版本一致的 Agent Skill；不兼容 Skills 扩展的客户端仍可使用原有工具和本地安装的 Skill。

**非目标**

- 运行时指标、日志、APM 和故障排查。这些由 CloudWatch 负责。
- 多租户 SaaS，即一个门户服务多个客户。
- 跨分区汇总。中国区和 Global 各部署一套，数据不跨分区复制。
- 替代 Security Hub 或 AWS Config。它们以后可以作为数据源接入。
- 替代 WA 评审中的人工访谈。门户只跟踪扫描证据能支撑的那部分 WA 状态。

## 3. 已确定的决策

| 项 | 决策 |
|---|---|
| 部署方式 | 客户自部署，单租户 |
| 部署账号 | AWS Organizations 管理账号 |
| 访问方式 | 只在客户内网访问，不对公网开放 |
| 域名和证书 | 部署时由客户提供自己的域名和 ACM 证书，当前阶段不需要 |
| 用户认证 | AWS IAM Identity Center，门户用客户管理的 SAML 2.0 应用接入 |
| 门户角色 | 查看者、运维、审批人、管理员四种，由 Identity Center 的组映射（第 4 节） |
| 历史数据存储 | DynamoDB 存发现状态和趋势，S3 存原始报告 |
| 门户后端 | ECS Fargate，前面是内部 ALB |
| 部署方式 | CDK（Python）。栈里附带 CodeBuild 项目，从仓库源码构建镜像，推到本账号的 ECR，客户不需要本地 Docker |
| 界面语言 | Cloudscape 界面中英双语，可以全局切换 |
| 智能体框架 | Strands Agents SDK |
| 智能体运行环境 | Amazon Bedrock AgentCore Runtime，VPC 网络模式 |
| 模型 | 任意 OpenAI 兼容 endpoint。管理员在方案里填写 URL 和 API key |
| 发给模型的数据 | 暂不脱敏，以后再讨论 |
| 检查内容的语言 | 不翻译。只有界面文字双语，检查标题、问题说明和整改文字保持英文，和现有中文报告一致 |
| 告警渠道 | Amazon SNS 邮件（中国区可用），以及企业微信、钉钉、飞书、Slack 的 Webhook |
| 历史保留 | 发现明细和原始报告保留一个月；趋势计数保留一年 |
| 可见范围 | 所有门户用户都能看到全部账号和 OU，不按 Identity Center 组限制 |
| 扫描频率 | 默认每两周一次，管理员在配置界面调整 |
| 成本预算 | 暂不设预算控制；成本估算见第 12 节 |
| 代码位置 | 新建目录（暂定 `usecases/monitoring/`）。现有 `usecases/scheduler/` 标为弃用，保持原样，不再加功能 |
| 分区 | 中国区和 Global 各部署一套，各有自己的门户、MCP server 和告警配置 |
| 告警时机 | 每次扫描结束都发一份摘要，不论有没有变化 |
| 成员账号角色的信任来源 | `ServiceScreenerRole` 模板改为可以信任多个来源角色，定时扫描和人工扫描可以同时使用（MON-12） |
| MCP server | 只读，部署在 AgentCore Runtime（MCP 协议、IAM 认证）。用户用 Identity Center 凭证，通过 AWS 的 `mcp-proxy-for-aws` 从任何 harness 接入，走 AWS 公共服务端点，靠 IAM 认证（Q10）。门户内智能体共用同一套工具 |
| Skill 分发 | 阶段 2 起采用 Skills over MCP（SEP-2640，扩展 ID `io.modelcontextprotocol/skills`）：MCP server 与只读工具一起发布仓库现有的 `aws-service-screener` Skill。扩展按 Beta 能力管理，固定实现版本并做端到端验证；不支持扩展的客户端继续使用本地安装，不因此失去工具能力 |
| 交付顺序 | 阶段 1 持续监控；阶段 2 只读 MCP server；阶段 3 门户；阶段 4 门户内智能体，分 4A 解释与问答、4B 生成整改方案、4C 人工审批后执行整改 |

## 4. 用户与角色

门户角色由 Identity Center 的组映射而来，组名由客户在部署时配置。

| 角色 | 能做什么 |
|---|---|
| 查看者 | 看总览、趋势、发现和报告；向智能体提问 |
| 运维 | 查看者的全部权限；管理扫描计划、手动触发扫描、提交例外申请、生成整改方案 |
| 审批人 | 审批例外和整改执行，但不能审批自己提交的申请 |
| 管理员 | 门户配置：模型 endpoint、通知渠道、角色映射 |

角色只决定能做什么。所有角色都能看到全部账号和 OU（Q5）。

## 5. 功能需求

优先级：P0 表示该阶段必须有，P1 表示该阶段应该有，可以顺延。

### 5.1 阶段 1：持续监控

| ID | 优先级 | 需求 |
|---|---|---|
| MON-1 | P0 | 扫描计划可以针对组织（可按 OU 过滤）、账号清单或单个账号，可配置频率、Region、服务和框架，支持 `aws` 和 `aws-cn`。频率默认每两周一次。门户上线前通过配置表修改，上线后在门户的配置界面修改（PRT-4） |
| MON-2 | P0 | 扫描任务调用 skill 启动脚本，产出 `summary-report.json`、`remediation-report.json` 和 `api-full.json`。跨账号使用可自动刷新的 AssumeRole 凭证，不再使用 `--crossAccounts` |
| MON-3 | P0 | 每次运行有唯一的 run ID，不覆盖历史。记录扫描器版本（git commit）、WA catalog 的 `sha256` 和 `retrieved_at`、Region、服务和使用的权限模型 |
| MON-4 | P0 | 发现入库。发现键为（账号, Region, 服务, 检查 ID, 资源 ID），记录首次发现时间、最近发现时间、修复时间和状态（open、resolved、suppressed）。检查没有执行（覆盖缺口、AccessDenied、服务不可用）时，记为"本次未评估"，不能算作已修复 |
| MON-5 | P0 | 趋势：按组织、OU、账号统计，维度包括严重度、服务、WA 支柱和 HRI/MRI 数量。趋势计数保留一年，发现明细和原始报告保留一个月，过期数据自动删除（DynamoDB TTL、S3 生命周期规则）。超过一个月的趋势点只能看数字，不能再查到具体资源，界面上要注明。趋势图上标注扫描器版本变化、WA catalog 变化和账号增减，避免把这些变化误读为安全状态的变化 |
| MON-6 | P0 | 与最新 WA 框架同步：每次扫描前刷新 WA catalog；catalog 有变化时在趋势上标注，避免把框架变化当成状态变化 |
| MON-7 | P0 | 每次扫描结束，按扫描计划发一份汇总摘要（不按账号分别发），没有变化也发。标题直接写出变化，例如"新增高风险 3、已修复 5、失败账号 1"；正文列出新增高风险发现、HRI 变化、失败或部分失败的账号、覆盖缺口变化。另外两种告警不依赖扫描结束：扫描超时没有完成（含没有启动），例外即将到期。告警只含计数和链接，不含资源名。门户上线前，链接指向 S3 里的趋势摘要（MON-11） |
| MON-8 | P0 | 告警渠道：SNS 邮件，以及企业微信、钉钉、飞书、Slack 的 Webhook，每个扫描计划可以选多个渠道。Webhook 地址含访问令牌，钉钉和飞书的签名密钥也一样，都保存在 Secrets Manager。各平台对单条消息长度和发送频率有限制，消息超长时截断并附链接。发送失败要重试并记录，不影响其他渠道 |
| MON-9 | P1 | 例外：按"服务 + 检查 ID + 资源 ID"提交申请，审批后生效，必须有到期时间。扫描时作为 suppressions 文件传给扫描器 |
| MON-10 | P1 | 失败处理：可以只重试失败的账号，并从 checkpoint 续扫；中断扫描留下的 `ssv2-*` 标记栈要能列出来 |
| MON-11 | P1 | 在门户上线前，每次运行生成一份趋势摘要（Markdown 和 JSON）存到 S3，供运维查看 |
| MON-12 | P0 | 成员账号角色模板（`usecases/organization-scan/service-screener-role.yml`）的 `SourceRoleArnPattern` 从单个值改为列表，可以同时信任 Identity Center 操作员角色和定时扫描任务的角色。已部署的 StackSet 只填了一个值，升级后仍然有效；客户要加来源时更新一次 StackSet。每个值的校验规则不变：必须是管理账号里的具体角色，只允许末尾一个 `*`，不允许 `role/*`。部署脚本、cfn-guard 规则、测试和文档一起修改。已在提交 `df39ac6` 实现，并在 cn-north-1 用真实栈验证：两个值都写进了信任策略，列表里的角色能 AssumeRole，更新为只剩一个值后被移除的角色被拒绝，列表里任一值不合法时创建被拒绝 |

### 5.2 阶段 2：只读 MCP server

| ID | 优先级 | 需求 |
|---|---|---|
| MCP-1 | P0 | 提供一个只读 MCP server，用户在任何支持 stdio MCP 的 harness 里查询监控数据和报告。harness 用自己的模型回答问题，管理员不需要配置模型 |
| MCP-2 | P0 | 部署在 AgentCore Runtime，使用 MCP 协议和 IAM（SigV4）认证。用户 `aws sso login` 后通过 `mcp-proxy-for-aws` 接入；访问权限由 Identity Center permission set 授予 `bedrock-agentcore:InvokeAgentRuntime`。IAM 对这个操作同时检查 Runtime 和它的端点，所以 Resource 要同时写 `runtime/<id>` 和 `runtime/<id>/runtime-endpoint/*`（实测，见第 8 节）。不想改 permission set 时，也可以在 Runtime 和端点上各加一条资源策略授权 |
| MCP-3 | P0 | 工具：列出账号和 OU；总体态势（严重度、HRI/MRI 数量）；按条件查询发现；单个发现的历史；趋势；运行记录；读取报告（摘要、整改报告、WA 状态，中英文）；检查项说明 |
| MCP-4 | P0 | 大结果分页或按章节返回，单次返回有大小上限。`bjs` 一份 `remediation-report.json` 就有 3.4 MB，不能整份返回 |
| MCP-5 | P0 | 所有工具只读，并标注 `readOnlyHint`。阶段 4C（人工审批后执行整改）的审批和执行不通过 MCP 提供 |
| MCP-6 | P0 | 审计分两部分，用 MCP 会话 ID 对应起来（实测，见第 8 节）。CloudTrail 记录谁在什么时间调用、结果状态码和会话 ID，但不记录调用了哪个工具和参数；MCP server 记录每次工具调用的工具名、参数和 `mcp-session-id`。部署时创建一个只记录这个 Runtime 数据事件的 trail（`resources.type` 为 `AWS::BedrockAgentCore::Runtime`，再按 Runtime ARN 过滤），客户已有 trail 时也可以在现有 trail 上加这条规则。门户提供按用户或会话查询审计记录的页面（阶段 3） |
| MCP-7 | P0 | 阶段 4 的门户内智能体复用这个 MCP server 作为工具层 |
| MCP-8 | P1 | 提供 Kiro、Claude Code、Codex 的接入配置示例，中国区和 Global 各一份（中国区必须带 `--region`，见第 8 节）。同时管理两个分区的用户可以在 harness 里同时配置两个 MCP server，由 harness 合并回答 |
| MCP-9 | P0 | 基于 MCP `2026-07-28` 或后续兼容版本，通过 Skills over MCP 扩展（SEP-2640，扩展 ID `io.modelcontextprotocol/skills`）发布现有的 `aws-service-screener` Agent Skill，与只读工具一起部署和升级。声明 `resources` 和扩展能力，实现 `skills/list`、`skills/get`，Skill 文件通过 `resources/read` 按需读取，并返回完整文件清单、大小和 SHA-256 digest。Skill 包从仓库 canonical 目录 `skills/aws-service-screener` 构建，只允许 `SKILL.md`、`references/`、`assets/`、`scripts/`，不读取 harness 安装副本，不把 `_install.json`、本机绝对路径、缓存、凭证或报告打入包中 |
| MCP-10 | P0 | 明确 Skill 和执行环境的边界：MCP 只分发文件，Runtime 不执行 Skill 的 `scripts/`，脚本仍由客户端按自身权限运行。现有 Skill 对完整仓库、Python、Node.js 和 AWS 凭证的要求不变，不能把“装好了 Skill”当成“客户端具备扫描环境”。阶段 2 在现有 Skill 中补充监控 MCP 工具的用法和只读约束，并重新执行原有验证；扫描、summary 和 WA review 工作流不因 MCP 分发而改变。Skill 不扩大工具权限，也不提供绕过人工审批的整改指令 |
| MCP-11 | P0 | Skills 扩展按 Beta 能力管理，固定 SDK 和扩展实现版本。服务端只提供构建时固化的静态文件清单，不使用 `resources: "dynamic"`。验证客户端的 digest 校验和按版本授权；Skill 内容变化后必须产生新的 digest。客户端不支持扩展、协商失败或校验失败时，MCP 工具仍正常使用，Skill 回退到原来的本地安装方式。`skills/list`、`skills/get` 和 Skill 文件读取纳入 MCP-6 审计 |

### 5.3 阶段 3：门户

| ID | 优先级 | 需求 |
|---|---|---|
| PRT-1 | P0 | 通过 Identity Center 登录，按组映射角色；会话有超时，可以登出 |
| PRT-2 | P0 | 视图：组织、OU、账号三级总览；账号详情；发现列表（可过滤、可导出）；单个发现的历史；WA 支柱视图（HRI/MRI，链接到官方 BP 指南） |
| PRT-3 | P0 | 在门户里打开或下载每次运行的 HTML 报告、整改报告和摘要报告 |
| PRT-4 | P0 | 配置界面：管理扫描计划（增删改查、调整频率，替代现在直接写 DynamoDB 的方式），审批例外 |
| PRT-5 | P0 | Cloudscape 界面支持中文和英文，在顶部导航全局切换：切换后所有页面的界面文字立即改变，不用重新登录或刷新；选择保存在浏览器里，首次访问按浏览器语言决定。门户和每次运行生成的 HTML 报告用同一套机制。日期和数字按所选语言格式化。检查标题、问题说明和整改文字来自扫描器，保持英文，不随语言切换（Q9） |
| PRT-6 | P0 | 审计：记录登录、配置变更、例外审批、智能体调用和执行审批 |
| PRT-7 | P1 | 配置通知渠道 |

前端在现有 `cloudscape-ui` 组件的基础上扩展。PRT-5 的双语机制不依赖门户后端，现有的单次运行报告也能用上。

### 5.4 阶段 4：门户内智能体

**4A：解释与问答（只读）**

| ID | 优先级 | 需求 |
|---|---|---|
| AGT-A1 | P0 | 回答针对监控数据的问题，例如"上周新增了哪些高风险问题"、"账号 X 的安全支柱为什么是 HRI"、"这个检查是什么意思，怎么修" |
| AGT-A2 | P0 | 工具只读，只读取门户的历史数据、整改条目、WA catalog 和 AWS 文档，不调用客户账号的 AWS API |
| AGT-A3 | P0 | 回答要引用来源（run ID、发现键、BP ID），没有依据时如实说明 |
| AGT-A4 | P0 | 所有用户能查询的账号范围相同（Q5）。工具层按调用者的门户角色决定能用哪些工具，例如查看者用不了 4B 的生成方案工具。这在工具层强制执行，不依赖提示词 |
| AGT-A5 | P1 | 多轮对话，对话记录可查询、可删除 |
| AGT-A6 | P0 | 管理员在门户里填写 OpenAI 兼容 endpoint 的 URL、模型 ID 和 API key。API key 保存后不再显示明文。保存时测试连通性和工具调用，不通过不能保存 |

**4B：生成整改方案或 IaC 改动**

| ID | 优先级 | 需求 |
|---|---|---|
| AGT-B1 | P0 | 针对一个或一组发现生成整改方案：步骤、影响、回滚方法，以及 CLI、CloudFormation、CDK 或 Terraform 片段 |
| AGT-B2 | P0 | 方案保存为"变更提案"，写明目标账号、Region、资源和风险等级，附校验结果（cfn-lint、cfn-guard、`validate-template`） |
| AGT-B3 | P0 | 中国区的方案必须标注分区验证状态，与现有规则一致：`Verified in target partition` 或 `Partition-neutral` |
| AGT-B4 | P0 | 这一阶段不执行任何写操作 |

**4C：审批后执行**

| ID | 优先级 | 需求 |
|---|---|---|
| AGT-C1 | P0 | 默认关闭，按账号或环境单独开启 |
| AGT-C2 | P0 | 执行者不是智能体。审批通过的提案交给独立的执行流水线，由按账号部署的整改角色执行。智能体本身没有写权限 |
| AGT-C3 | P0 | 双人原则：提交人不能审批自己的提案；执行前再次展示变更预览 |
| AGT-C4 | P0 | 优先使用 CloudFormation 变更集，先预览后执行，可以回滚 |
| AGT-C5 | P0 | 执行失败立即停止，写操作不自动重试；全程审计 |
| AGT-C6 | P1 | 执行完成后，对目标账号重新运行相关检查，确认问题已修复 |

## 6. 非功能需求

- **安全**
  - 扫描默认使用只读角色（`ServiceScreenerRole`）。客户也可以沿用已有权限，如 `OrganizationAccountAccessRole`，由客户选择。
  - S3 和 DynamoDB 加密，可选客户管理的 KMS 密钥。
  - 门户只在内网访问：使用内部 ALB，不创建任何公网入口。
  - 报告含账号 ID 和未修复的问题，按机密数据处理。
  - 模型 API key 保存在 AgentCore Identity 或 Secrets Manager 中，不写进代码、环境变量明文或日志。
  - MCP server 用 IAM 认证，通过 Identity Center permission set 授权。用户经 AWS 公共服务端点访问，和平时用 AWS CLI 一样，不要求走 VPC 终端节点（Q10）。门户"只在内网访问"的要求只针对门户本身。
- **网络**：门户要从客户内网访问，所以必须部署在内网能到达的 VPC 里。部署参数接受已有的 VPC 和子网 ID。AgentCore Runtime 用 VPC 模式接入同一个 VPC。访问 AWS API 和模型 endpoint 的出站路径（VPC 终端节点、NAT 或客户已有出口）在详细设计中确定。
- **HTTPS**：部署参数接受客户的域名和 ACM 证书 ARN（在 ACM 申请或导入均可）。
- **数据外发**：发给模型的内容包括账号 ID、资源名和发现详情。当前不做脱敏，以后再讨论。门户在配置 endpoint 的地方明确提示这一点。通过 MCP 从 harness 访问时，这些数据会发给用户 harness 使用的模型，管理员控制不了模型选择。
- **分区一致**：同一套 CDK 能部署到 `aws` 和 `aws-cn`，所有 ARN 和端点都从 Region 推导。
- **可靠性**：入库幂等，同一次运行重复入库不产生重复数据；扫描失败不影响已有历史；Fargate Spot 中断后可以续扫。
- **成本**：没有扫描时，按需组件（Batch、Lambda、DynamoDB 按需模式）几乎不产生费用。门户后端和内部 ALB 是主要的常驻成本，估算见第 12 节。
- **可验证**：每个阶段都有自动化测试，并在两个测试账号（`bjs` 中国区、`global`）上端到端验证，包括只读角色的路径。

## 7. 总体方案

### 7.1 架构

```mermaid
flowchart LR
  subgraph Scan[扫描面]
    SCH[EventBridge Scheduler] --> BAT[AWS Batch / Fargate Spot<br/>run_org_scan / run_batch]
    BAT -->|AssumeRole 只读| MEM[(成员账号<br/>ServiceScreenerRole)]
    BAT --> RAW[(S3 原始产物<br/>runs/run-id/...)]
  end
  subgraph Data[数据面]
    RAW --> ING[入库 Lambda]
    ING --> DB[(DynamoDB<br/>运行 / 发现状态 / 趋势)]
    ING --> ALR[告警 Lambda] --> NTF[SNS 邮件 / Webhook]
  end
  subgraph Portal[门户]
    U[运维人员] -->|内网| ALB[内部 ALB] --> APP[门户后端<br/>ECS Fargate + Cloudscape]
    APP <-->|SAML| IDC[IAM Identity Center]
    APP --> DB
    APP --> RAW
  end
  subgraph MCP[只读 MCP server 阶段 2]
    SK[(构建时固化的 Skill 包<br/>SKILL.md + references + scripts)] --> MS
    H[harness 用户<br/>Kiro / Claude Code / Codex] -->|stdio| PX[mcp-proxy-for-aws<br/>用 Identity Center 凭证签名] -->|SigV4| MS[AgentCore Runtime<br/>只读工具 + Skills over MCP]
    MS --> DB
    MS --> RAW
  end
  subgraph Agent[门户内智能体 阶段 4]
    APP -->|SigV4 调用| RT[AgentCore Runtime<br/>Strands Agent]
    RT -->|MCP，SigV4| MS
    RT -->|API key 来自 AgentCore Identity| LLM[OpenAI 兼容 endpoint]
  end
  subgraph Exec[执行面 阶段 4C]
    APP -->|审批通过| SFN[Step Functions] --> CFN[CloudFormation 变更集<br/>整改角色]
  end
```

各部分职责：

- **扫描面**：沿用现有 scheduler 的 EventBridge Scheduler 和 Batch 组件。容器入口改为调用 skill 启动脚本，产物按 run ID 写入 S3。
- **数据面**：S3 产生新运行产物时触发入库 Lambda。它读取 `remediation-report.json` 和 `summary-report.json`，更新发现状态和趋势，再交给告警 Lambda。
- **门户**：门户后端作为 SAML 服务提供方接入 Identity Center，从 DynamoDB 和 S3 读数据。ALB 本身不支持 SAML，所以登录由后端实现。
- **MCP server**：只读 MCP server 部署在 AgentCore Runtime，从 DynamoDB 和 S3 读数据。harness 用户通过本地的 `mcp-proxy-for-aws` 接入，它用用户的 Identity Center 凭证做 SigV4 签名。同一个 server 通过 Skills over MCP 扩展发布构建时固化的 `aws-service-screener` Skill：工具回答“能查什么”，Skill 说明“怎样做扫描、summary 和 WA review”。MCP 只分发文件，Runtime 不执行 Skill 脚本。
- **门户内智能体**：Strands Agent 部署在另一个 AgentCore Runtime。门户后端用自己的 IAM 角色调用它，同时传入已登录用户的门户角色。智能体通过 MCP 调用同一个 MCP server，按角色决定能用哪些工具；需要工作流指导时，从同一个 Skills 扩展读取已批准的 Skill，Skill 不改变工具层的角色限制。
- **执行面**（4C）：审批通过的提案由 Step Functions 编排，用目标账号里的整改角色创建并执行 CloudFormation 变更集。

### 7.2 关键选择

**历史数据存储**

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. DynamoDB 存状态和趋势，S3 存原始产物（采用） | 无服务器，按需计费；门户常用查询（某账号的当前发现、某发现的历史）延迟低；两个分区都有 | 临时性的分析查询不方便 |
| B. S3 + Glue + Athena | SQL 灵活，数据量大也没问题 | 门户查询延迟高，按扫描量计费，组件更多 |
| C. Aurora PostgreSQL | SQL 灵活，一致性好 | 常驻成本和运维负担 |

采用 A。以后需要做分析时，可以在 S3 原始产物上加 Athena，不影响 A。

**门户后端托管**

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. ECS Fargate + 内部 ALB（采用） | SAML 登录需要服务端会话，容器实现最直接；和扫描共用 VPC | 有常驻成本 |
| B. Lambda + API Gateway 私有 API | 没有请求时几乎零成本 | SAML 回调、会话和静态资源托管要拼接多个组件 |

**Identity Center 接入**

| 方案 | 现状 |
|---|---|
| A. 客户管理的 SAML 2.0 应用（采用） | 中国区 Identity Center 有 `custom-saml` 应用提供方（已查到，见第 8 节）。流程成熟，组信息可以通过 SAML 属性传给门户 |
| B. 客户管理的 OAuth 2.0 应用 | 中国区有 `custom`（OAUTH）应用提供方，但网页登录流程和令牌校验方式还没有验证 |

**智能体工具接入**

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. 独立的 MCP server，部署在 AgentCore Runtime（采用） | harness 和门户内智能体共用一套工具；IAM 认证，直接用 Identity Center 凭证，不需要另找 OAuth 身份提供方（中国区没有 Cognito 用户池）；中国区已实测可用（第 8 节） | 用户本地要装 `uv`，运行 `mcp-proxy-for-aws` |
| B. AgentCore Gateway（MCP）+ Lambda | 每个工具一个 Lambda，权限可以按工具拆分；Gateway 入站认证也支持 `AWS_IAM` | 组件多；中国区还没有用 `mcp-proxy-for-aws` 测过 Gateway |
| C. 工具直接写在 Strands 代码里 | 简单 | harness 用不了；智能体的 IAM 角色要拿到所有工具的权限 |

**Skill 分发**

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. Skills over MCP 标准扩展，保留本地安装作为回退（采用） | 工具和 Skill 一起版本化、一起授权；客户端按需读取 `SKILL.md` 和 supporting files；文件清单带 digest，能发现版本变化；门户内智能体和外部 harness 共用同一份内容 | 扩展和客户端支持仍在 Beta，必须固定版本并做端到端验证；不能替代客户端原有的 Skill 执行环境 |
| B. 只保留本地安装 | 兼容面最广，现有安装和验证流程不变 | 工具与 Skill 分开发版，容易版本漂移；每个客户端都要单独安装和升级 |
| C. 自定义工具返回 Skill 压缩包或全文 | 旧客户端也容易调用 | 没有标准发现、按需加载和完整性语义；容易把大段指令一次性塞进上下文，也难以做版本审批 |

采用 A，B 保留为兼容路径，不做 C。Skills over MCP 只定义传输，不改变 Agent Skills 的目录格式，也不把 Skill 脚本变成服务端能力。

**对话记录**：AgentCore Memory 在中国区很可能没有提供（见第 8 节），所以对话记录存在 DynamoDB，由门户后端管理。Global 也这样做，保证两个分区行为一致。

**模型接入**：使用 Strands 的 OpenAI 模型提供方，`base_url`、模型 ID 和 API key 由管理员配置。模型必须支持工具调用（function calling）和流式输出。中国区没有 Bedrock 运行时，所以必须走 OpenAI 兼容 endpoint。

### 7.3 部署在管理账号的影响

- Organizations 的账号和 OU 在本账号内读取，不需要跨账号。
- 成员账号的扫描角色要信任管理账号里扫描任务的 IAM 角色。用 `ServiceScreenerRole` 时，把任务角色加进模板的信任来源列表（MON-12）；任务角色在栈里用固定名称，便于写进列表。客户沿用 `OrganizationAccountAccessRole` 时，它默认信任整个管理账号，只需要给任务角色 `sts:AssumeRole` 权限。
- 管理账号本身没有成员角色，由扫描任务用自己的任务角色直接扫描。
- Identity Center 组织实例默认由管理账号管理，门户的 SAML 应用可以直接在这个账号创建。
- AWS 建议管理账号只放必要的资源。部署账号做成参数，以后要改到委托管理员账号时，不需要改代码。

### 7.4 数据模型（初稿）

| 实体 | 主键 | 主要字段 |
|---|---|---|
| 扫描计划 | 计划 ID | 目标（组织/OU/账号）、分区、Region、服务、框架、频率、通知渠道 |
| 运行 | run ID | 计划 ID、开始/结束时间、状态、扫描器版本、WA catalog `sha256`、各账号结果、产物的 S3 位置 |
| 发现 | 账号 + Region + 服务 + 检查 ID + 资源 ID | 严重度、WA BP ID、状态、首次发现、最近发现、修复时间、最近一次评估的 run ID |
| 趋势点 | 范围（组织/OU/账号）+ run ID | 各严重度计数、HRI/MRI 计数、覆盖缺口数 |
| 例外 | 例外 ID | 服务、检查 ID、资源 ID、理由、申请人、审批人、到期时间 |
| 变更提案（4B/4C） | 提案 ID | 关联发现、目标、IaC 内容、校验结果、分区验证状态、审批记录、执行记录 |

`remediation-report.json` 的每个条目已经带有 `service`、`check_id`、`severity`、`bp_ids` 和受影响资源，可以直接派生出发现键。

## 8. 中国区与 Global 的差异

2026-12-01 用 `bjs` 测试账号做了只读 API 调用和 DNS 查询，结果如下。

| 服务 | cn-north-1 | cn-northwest-1 | 对方案的影响 |
|---|---|---|---|
| EventBridge Scheduler | 可用 | 可用 | 扫描面不用改 |
| AWS Batch、Fargate Spot | 可用 | 可用 | 扫描面不用改 |
| Athena | 可用 | 可用 | 方案 B 可行 |
| AgentCore Runtime、Gateway、Identity | 可用，账号里已有一个运行中的 Runtime（PUBLIC 网络模式）和一个 READY 状态的 Gateway | API 正常返回（空列表） | 智能体可以部署在中国区 |
| AgentCore Runtime VPC 网络模式 | 可用：控制台"创建运行时"页面提供 VPC 选项，可以选 VPC、子网和安全组（用户截图，所选 VPC 在 cn-north-1） | 可用（用户确认） | Runtime 接入门户所在的 VPC |
| AgentCore Code Interpreter | 可用 | 未查 | 4B 可以用它运行 IaC 校验 |
| AgentCore Memory | 管理员角色调用 `ListMemories` 返回 AccessDenied（"Unable to determine service/operation name to be authorized"）；控制台左侧导航也没有 Memory 入口 | `ListMemories` 同左 | 很可能未提供，改用 DynamoDB |
| SNS 邮件订阅 | 可用（用户确认） | 可用（用户确认） | 告警邮件沿用 SNS |
| Bedrock 运行时 | 无（DNS 不解析） | 无 | 模型走 OpenAI 兼容 endpoint |
| Cognito 用户池 | 无（DNS 不解析） | 无 | 认证用 Identity Center |
| IAM Identity Center | 实例在 cn-north-1，有 `custom-saml` 和 `custom`（OAUTH）应用提供方 | 不适用 | SAML 方案可行 |
| AgentCore VPC 终端节点服务 | 有 `bedrock-agentcore`、`bedrock-agentcore-control`、`bedrock-agentcore.gateway` | 同左 | 当前不用（Q10 选择走公共服务端点）；以后要限制为只走内网时可以用 |
| `mcp-proxy-for-aws` 连接 Runtime 上的 MCP server | 可用，管理员凭证和 Identity Center 凭证都通过，实测见下文 | 未测 | 阶段 2 方案可行 |

门户只在内网访问，所以不涉及中国区的 ICP 备案。

**`mcp-proxy-for-aws` 中国区实测（2026-12-01，`bjs` 账号，cn-north-1）**

做法：用代码包（S3 上的 zip，Python 3.12）在 AgentCore Runtime 上部署了一个只有一个 `echo_identity` 工具的临时 MCP server（MCP 协议、PUBLIC 网络、默认 IAM 认证），本地用 `uvx mcp-proxy-for-aws-cli@latest`（2.0.0）接入，凭证为 `bjs` profile。测试后 Runtime、IAM 角色、S3 桶和日志组都已删除。

| 测试 | 结果 |
|---|---|
| 带 `--region cn-north-1` | 通过：初始化成功，列出工具，调用工具返回 `"aws_region": "cn-north-1"`，中文参数原样返回 |
| 签名区域故意写错（`--region cn-northwest-1`） | 403 "Credential should be scoped to a valid region"，说明签名确实被校验 |
| 调用不存在的 Runtime | 404 "No endpoint or agent found"，说明签名已通过、错误来自资源不存在 |
| 不带 `--region`，也没有 `AWS_REGION` 环境变量 | 失败："Could not determine AWS region from endpoint"。原因是代理只从 `*.bedrock-agentcore.<region>.amazonaws.com` 形式的地址推断 Region，不认 `.amazonaws.com.cn`。服务名按主机名第一段推断为 `bedrock-agentcore`，碰巧正确 |

结论：中国区可以用，但必须显式传 `--region`（或设置 `AWS_REGION`），建议同时传 `--service bedrock-agentcore`。这个推断问题可以向 `aws/mcp-proxy-for-aws` 提 issue 或 PR。

**Identity Center 凭证路径实测（2026-12-01，`bjs-sso` profile，测试用户，permission set `ServiceScreenerOrgOperator`）**

重新部署了同样的临时 server，多加了一个返回请求头的工具（凭证类的头打码）。测试后 Runtime、IAM 角色、S3 桶和日志组都已删除。

| 测试 | 结果 |
|---|---|
| 没有任何授权 | 403：`AWSReservedSSO_ServiceScreenerOrgOperator_.../<用户名> is not authorized to perform: bedrock-agentcore:InvokeAgentRuntime on resource: ...runtime/<id> because no identity-based policy allows ...` |
| 只在 Runtime 上加资源策略，允许这个 SSO 角色调用 | 仍然 403，这次报的资源是 `...runtime/<id>/runtime-endpoint/DEFAULT` |
| Runtime 和 DEFAULT 端点上都加资源策略 | 通过：初始化、列出工具、调用工具都成功 |
| 管理员凭证调用 | 通过 |
| server 收到的请求头 | 两种凭证收到的头一样，只有 `x-amzn-requestid`、`x-amzn-trace-id`、`baggage`、`mcp-session-id`、`mcp-protocol-version`、`content-type`、`accept`、`host`，没有调用者身份 |

**CloudTrail 实测（2026-12-01，`bjs` 账号，cn-north-1）**

建了一个临时 trail，只记录 `AWS::BedrockAgentCore::Runtime` 类型的数据事件。用 `bjs-sso`（测试用户）和管理员 profile 各调用两轮，每轮一个 MCP 会话。测试后 trail、桶和 Runtime 都已删除。

| 项 | 结果 |
|---|---|
| 是否默认记录 | 否。`InvokeAgentRuntime` 是数据事件，CloudTrail 事件历史里没有，必须在 trail 上开启 |
| 中国区能否开启 | 能。高级事件选择器 `resources.type = AWS::BedrockAgentCore::Runtime` 被接受。每个选择器的 `resources.type` 只能写一个值，Runtime 和 RuntimeEndpoint 不能写在一起 |
| 记录粒度 | 每个 HTTP 请求一条。一个会话（初始化、初始化通知、列出工具、两次工具调用）记了 5 条 |
| 调用者身份 | 记录了。`userIdentity.arn` 是 `assumed-role/AWSReservedSSO_ServiceScreenerOrgOperator_.../<用户名>`，能看出 Identity Center 用户名；管理员调用记为 `adm_role/...` |
| 资源 | 同时记录 Runtime 和 `runtime-endpoint/DEFAULT` 两个 ARN |
| 调了哪个工具、参数 | 不记录。`requestParameters` 为空，响应内容记为 `HIDDEN_DUE_TO_SECURITY_REASONS` |
| 其他字段 | 响应状态码（200、202）、`mcpSessionId`、`runtimeSessionId`、来源 IP、User-Agent（能看出是 `mcp-proxy-for-aws/2.0.0`） |
| 能否和 server 日志对应 | 请求 ID 对不上：CloudTrail 的 `requestID` 和 server 收到的 `x-amzn-requestid` 不同。会话 ID 对得上：4 个会话的 `mcpSessionId` 都等于 server 收到的 `mcp-session-id` |
| 延迟 | 调用后约 5 到 6.5 分钟出现在 S3 |
| 费用 | 数据事件北京每条 0.0000065 元（每 10 万条 0.65 元），us-east-1 每条 0.000001 美元。按每月 2000 次工具调用、每次约 2.5 条事件估算，每月不到 0.1 元 |

会话 ID 是客户端请求头里带的，同一个会话 ID 理论上可以被另一个用户拿来用。这时 CloudTrail 会在同一个会话 ID 下记录两个不同的用户，所以审计时能发现，但会话 ID 不能用来做授权。

结论：

- Identity Center 用户可以通过代理使用 MCP server。授权必须同时覆盖 Runtime 和它的端点（MCP-2）。
- 资源策略可以作为授权方式，不必改 permission set。
- server 不知道调用者是谁。"谁调用的"从 CloudTrail 查，"调了什么"从 server 日志查，两者用 MCP 会话 ID 对应（MCP-6）。另外，用户可以用代理的 `--header` 自己加请求头，所以请求头里的身份信息不能用来做授权。

另外，Skills over MCP 不能沿用“只要 Runtime 支持 MCP 就能工作”的假设。2026-12-02 核对：[SEP-2640](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2640) 已 Final，但[扩展规范](https://github.com/modelcontextprotocol/ext-skills/blob/main/specification/beta/skills.mdx)仍处 Beta。官方 Python SDK 的扩展实现已合并但尚未发布，FastMCP 4.2、TypeScript SDK 2.4.0 等已有 Beta 实现，具体以[实现清单](https://github.com/modelcontextprotocol/ext-skills/blob/main/docs/implementations.md)为准。实现语言和框架在详细设计中固定版本，先在 AgentCore Runtime 上做代码包冒烟测试。Claude Code、Claude 和 VS Code 已有 Beta 支持，不能据此推断 Kiro、Codex 或其它 harness 已支持。

还需要验证：

- 从中国区 VPC 访问 `docs.aws.amazon.com` 刷新 WA catalog 是否稳定。不稳定时，可以改用仓库里已校验的 catalog，并在报告中标注 catalog 日期。
- 在容器里，`run_org_scan.py` 能否用任务角色作为源凭证。
- Identity Center 自定义 SAML 应用对 ACS URL 有什么要求，例如是否必须是 HTTPS。SAML 断言由浏览器转发，内网地址本身不是问题。
- 测试环境还没有客户域名和证书，门户接入 Identity Center 的测试方法在详细设计中确定。
- 告警 Lambda 从中国区调用企业微信、钉钉、飞书和 Slack 的 Webhook 是否都能连通，尤其是 Slack。
- 通过 permission set（而不是资源策略）授权的路径。
- cn-northwest-1 上的 MCP server。
- AgentCore Runtime 和 `mcp-proxy-for-aws` 对 MCP `2026-07-28`、扩展能力协商、`skills/list`、`skills/get` 和 `resources/read` 的完整支持，两个分区都测。只验证了工具调用不代表 Skills 扩展可用。
- Kiro、Claude Code、Codex、VS Code 对 Skills over MCP 的实际支持，包括发现、按需读取、digest 校验、版本更新后的重新授权，以及扩展不可用时的工具回退。只把实测通过的客户端写进接入示例。
- MCP 分发的 Skill 在客户端缓存目录中运行时，相对路径、脚本权限和完整仓库依赖是否都满足；不能假设缓存目录可以替代原仓库。

## 9. 分阶段交付与验收

| 阶段 | 内容 | 验收标准 |
|---|---|---|
| 1 持续监控 | MON-1 至 MON-11 | 在中国区和 Global 各部署一次；同一计划连续扫描两次，两次之间人为制造一个新问题、修复一个旧问题；趋势摘要和告警正确显示"新增 1、已修复 1"；某项检查因权限不足没有执行时，不被算作已修复；只读角色路径通过 |
| 2 MCP server | MCP-1 至 MCP-11 | 在中国区和 Global 各部署一次；Kiro、Claude Code、Codex 中至少两个用 Identity Center profile 接入，能列出工具、查询发现和趋势、分页读取整改报告；没有授权的 permission set 调用被拒绝；返回内容与 S3 原始产物一致。另选至少两个实测支持 Skills 扩展的客户端，验证发现、按需加载、digest 校验和版本更新；Skill 文件与部署包一致，Runtime 不执行脚本；扩展不可用时工具仍正常，并能回退到本地安装的 Skill |
| 3 门户 | PRT-1 至 PRT-7 | Identity Center 用户登录后只能使用其角色允许的功能；总览、趋势、发现历史的数字与 S3 中的原始产物一致；例外从申请、审批到下一次扫描生效完整走通；审计记录完整；切换语言后所有页面的界面文字都随之切换，测试检查没有遗漏未翻译的文字；门户没有公网入口 |
| 4A 问答 | AGT-A1 至 AGT-A6 | 一组固定问题的回答都引用了正确的 run ID 或发现键；查看者调用不到超出其角色的工具；在两个分区各接一个 OpenAI 兼容 endpoint 通过测试；Runtime 以 VPC 模式运行 |
| 4B 整改方案 | AGT-B1 至 AGT-B4 | 对一组样例发现生成的 IaC 都通过校验；中国区方案都带分区验证标注；智能体角色没有任何写权限（用 IAM 策略模拟验证） |
| 4C 审批执行 | AGT-C1 至 AGT-C6 | 在测试账号上完成"提案、审批、变更集预览、执行、重新扫描确认修复"；提交人无法审批自己的提案；执行失败时停止且不重试 |

## 10. 待决问题

**已定（2026-12-01）**

| # | 问题 | 决定 |
|---|---|---|
| Q1 | 部署在哪个账号？ | Organizations 管理账号（影响见 7.3） |
| Q2 | 历史数据保留多久？ | 一个月 |
| Q3 | 除了 SNS 邮件，还需要哪些告警渠道？ | 企业微信、钉钉、飞书、Slack |
| Q4 | 门户只在内网访问，还是需要公网访问？ | 只在内网访问。域名和 ACM 证书在客户部署时由客户提供，当前阶段不需要 |
| Q5 | 是否需要按 Identity Center 组限制可见的账号或 OU？ | 不限制，所有门户用户都能看到全部账号和 OU |
| Q6 | 模型 endpoint 怎么配置？发给模型的数据是否脱敏？ | 管理员填写 OpenAI 兼容 endpoint 的 URL 和 API key。暂不脱敏，以后再讨论 |
| Q7 | 默认扫描频率和成本预算是多少？ | 默认每两周一次，管理员在配置界面调整。暂不设预算，成本估算见第 12 节 |
| Q9 | 切换到中文时，检查内容是否也显示中文？ | 不翻译，检查标题、问题说明和整改文字保持英文 |
| Q10 | MCP server 是否只允许从内网访问？ | 不限制。走 AWS 公共服务端点，靠 IAM 认证，和平时用 AWS CLI 一样 |

**待决**

Q8 是阶段 4C（人工审批后由智能体发起整改执行）的问题，到 4C 之前决定即可。

| # | 问题 | 选项 |
|---|---|---|
| Q8 | 审批通过的整改用什么方式执行？ | A. 只用 CloudFormation 变更集：执行前能看到差异，失败自动回滚；但只能改 CloudFormation 管理的资源，手工创建的资源要先导入堆栈。B. 再加 SSM Automation 运行手册：每一步都有执行记录；但中国区 AWS 自带的 `AWSConfigRemediation-*` 运行手册在两个 Region 各只有 2 个（2026-12-01 查询），多数要自己写。C. 再加直接调用 AWS API 或 CLI：什么资源都能改；但没有自带的预览和回滚，要我们自己实现执行前检查和回滚步骤 |

## 11. 风险

| 风险 | 应对 |
|---|---|
| AgentCore 在中国区的功能可能只是 Global 的子集（Memory 已经不同） | 方案不依赖 Memory；每个用到的 AgentCore 功能都在两个分区上做冒烟测试 |
| 不同 OpenAI 兼容 endpoint 的工具调用能力不一致 | 定义模型的最低能力要求，并提供一套兼容性测试 |
| 发现数据不脱敏发给模型 | 门户在配置 endpoint 处提示；脱敏方案以后再讨论 |
| 历史只保留一个月，按默认每两周扫描一次，趋势图上只有 2 到 3 个点，看不出长期变化 | 在门户上说明保留期；需要更长趋势时，可以只延长趋势点的保留期，发现明细仍保留一个月 |
| 工作负载放在管理账号，管理账号的权限面变大 | 门户和智能体的角色按最小权限配置；部署账号做成参数，以后可以迁到委托管理员账号 |
| 大组织扫描耗时长（`bjs` 一个账号扫北京和宁夏就要 20 到 55 分钟） | 设置 Batch 作业超时，账号级并发，支持续扫 |
| `mcp-proxy-for-aws`、MCP SDK 和 Skills 扩展更新快（SDK 2.x 改过 server 接口；代理不认中国区地址；Skills 扩展仍在 Beta） | 固定 SDK、扩展和代理版本；接入示例用版本锁定的 `mcp-proxy-for-aws-cli`；中国区示例带 `--region`；只列实测通过的客户端；扩展不可用时保留工具和本地 Skill 安装两条路径 |
| 远程 Skill 被修改后可能向客户端注入危险指令 | Skill 只从受评审的仓库版本构建，不动态生成；记录文件 digest，客户端按版本批准；不把报告、凭证或本机安装元数据打入包；Runtime 不执行 Skill 脚本 |
| 开发机和客户机器上不一定有 Docker | 栈里附带 CodeBuild 项目构建扫描器和门户后端的镜像。MCP server 用 AgentCore 的代码包部署（arm64 zip），不需要镜像，已实测可行（第 8 节） |
| 新旧两套定时扫描并存，维护量增加 | 旧的 `usecases/scheduler/` 只修安全问题，不加功能，README 写明弃用和迁移方法。它 2026-11 加固过的做法（收件人域名白名单、配置写入者限制、配置审计 trail、最小权限）在新目录里沿用 |

## 12. 成本估算

价格来自 AWS Price List API（2026-12-01 查询；中国区用 cn-northwest-1 的价目表端点，Global 用 us-east-1），都是按需目录价，不含折扣和税。中国区按人民币、Global 按美元分开列，不做汇率换算。计算脚本按下面的假设逐项计算。

**假设**

- 每月 730 小时；每两周扫描一次，即每月约 2.17 次。
- 扫描任务沿用现有作业定义：2 vCPU、4 GB 内存、30 GB 临时存储（其中 20 GB 免费）。每个账号按 0.5 小时计。2026-11-30 在本机测试时，单个账号用时 6 到 54 分钟，资源多的账号用时长。
- Fargate Spot 的价格不在价目表里，所以扫描按 Fargate 按需价计算，是上限。实际用 Spot 会更便宜。
- 门户后端 1 个 Fargate 任务（0.5 vCPU、1 GB），全天运行。需要高可用时用 2 个任务，这一项翻倍。
- 内部 ALB 按平均 1 个 LCU 计。内部工具流量小，实际通常更低。
- 6 个 Secrets Manager 密钥：模型 API key 和 4 个 Webhook 地址，另留 1 个给门户会话签名。
- 智能体每月 500 轮对话，每轮按 1 vCPU、2 GB 运行 2 分钟、调用 5 次工具计。
- 每个账号每次扫描写 DynamoDB 1 万个写请求单位，存 20 MB 产物到 S3，数据保留一个月。
- 不含：模型 endpoint 的 token 费用（由客户的模型服务商收取）、可选的 KMS 客户管理密钥、CloudTrail 数据事件、SNS 邮件、跨 Region 数据传输。这些项要么很小，要么不由 AWS 收取。

**常驻费用**（与账号数无关）

| 常驻项（每月） | 北京 cn-north-1（人民币） | 宁夏 cn-northwest-1（人民币） | us-east-1（美元） |
|---|---:|---:|---:|
| 门户后端 Fargate（0.5 vCPU / 1 GB，1 个任务） | 161 | 111 | 18.0 |
| 内部 ALB（按 1 LCU） | 166 | 166 | 22.3 |
| Secrets Manager（6 个密钥） | 17 | 17 | 2.4 |
| CloudWatch Logs（每月 2 GB） | 14 | 13 | 1.1 |
| 智能体 AgentCore（每月 500 轮对话） | 18 | 18 | 2.7 |
| 小计 | 377 | 326 | 46.4 |
| 可选：新建 1 个 NAT 网关（每月 10 GB 流量） | 316 | 274 | 33.3 |

门户和智能体所在的私有子网要能访问 AWS API 和模型 endpoint。客户 VPC 已有出口（NAT、代理或专线）时不需要新建 NAT 网关，这一项为 0。

**随账号数变化的费用和合计**

| 按扫描账号数（每月） | 北京 cn-north-1（人民币） | 宁夏 cn-northwest-1（人民币） | us-east-1（美元） |
|---|---:|---:|---:|
| 10 个账号：扫描相关费用 | 13 | 10 | 1.5 |
| 50 个账号：扫描相关费用 | 60 | 44 | 6.8 |
| 200 个账号：扫描相关费用 | 235 | 173 | 26.8 |
| 10 个账号：合计（不含 NAT） | 389 | 335 | 47.9 |
| 50 个账号：合计（不含 NAT） | 436 | 370 | 53.2 |
| 200 个账号：合计（不含 NAT） | 611 | 499 | 73.2 |

扫描相关费用包括扫描任务（Fargate 和公网 IPv4 地址）、DynamoDB、S3 和 Lambda。其中扫描任务占 73% 到 85%，账号越多占比越高。

**只部署阶段 1**（没有门户、ALB 和智能体，只有扫描、入库、告警）

| 只部署阶段 1（每月） | 北京 cn-north-1（人民币） | 宁夏 cn-northwest-1（人民币） | us-east-1（美元） |
|---|---:|---:|---:|
| 10 个账号 | 38 | 34 | 4.1 |
| 50 个账号 | 85 | 68 | 9.4 |
| 200 个账号 | 260 | 197 | 29.4 |

结论：

- 主要成本是门户上线后的常驻部分。门户后端和内部 ALB 占常驻费用的 85% 以上：北京每月约 327 元，宁夏约 278 元，us-east-1 约 40 美元。
- 扫描本身很便宜。按需价下每个账号每次扫描在北京约 0.46 元、宁夏约 0.33 元、us-east-1 约 0.05 美元。
- 同样的配置，宁夏比北京便宜，主要因为 Fargate 单价低。
- 趋势计数保留一年，所占存储很小：200 个账号一年约 12 MB，北京每月不到 0.03 元。
- 阶段 2 的 MCP server 按用量计费，上表没有计入。按每月 2000 次工具调用、每次占用 1 vCPU 和 2 GB 30 秒计，北京和宁夏每月约 18 元，us-east-1 约 2.7 美元。Skills over MCP 不新增常驻组件；`skills/list`、`skills/get` 和文件读取带来的额外请求在详细设计中按实际调用量复核。
- 需要更准确的数字时，用 AWS 定价计算器或部署后的 Cost Explorer 核对。
