# 阶段 4：门户内智能体详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.1，待评审。4C 依赖待决问题 Q8，本文按 Q8 选项 A（只用 CloudFormation 变更集）写，B、C 只留扩展点 |
| 日期 | 2026-12-07（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.1，[阶段 2](./monitoring-phase2.zh-CN.md)，[阶段 3](./monitoring-phase3.zh-CN.md) |
| 范围 | 4A 解释与问答（AGT-A1 至 A6）、4B 生成整改方案（AGT-B1 至 B4）、4C 审批后执行（AGT-C1 至 C6） |
| 代码位置 | 智能体 `usecases/monitoring/agent/`，执行流水线 `usecases/monitoring/remediation/`，门户页面在 `cloudscape-ui/src/portal/agent/` |

## 1. 需求对应

| 需求 | 实现位置 |
|---|---|
| AGT-A1 回答监控数据问题 | 3、4 |
| AGT-A2 只读工具，不调用客户账号 API | 4.1 |
| AGT-A3 引用来源 | 4.3 |
| AGT-A4 按门户角色限制工具，在工具层强制 | 3.3 |
| AGT-A5 多轮对话、可查可删（P1） | 3.4 |
| AGT-A6 模型 endpoint 配置和连通性测试 | 5 |
| AGT-B1 至 B4 整改方案 | 6 |
| AGT-C1 至 C6 审批后执行 | 7 |

## 2. 已定的设计决定

| 项 | 决定 |
|---|---|
| 框架 | Strands Agents SDK（Python），版本锁定；模型用 Strands 的 OpenAI 模型提供方，`base_url` 指向客户的 OpenAI 兼容 endpoint |
| 运行环境 | AgentCore Runtime，VPC 网络模式，接入门户所在的 VPC 和私有子网；代码包部署（arm64 zip） |
| 调用方 | 只有门户后端的任务角色能调用这个 Runtime（资源策略） |
| 工具 | 阶段 2 的只读 MCP server（经 SigV4）+ 智能体本地的少量只读工具（文档检索、IaC 校验）。没有任何写 AWS 的工具 |
| 写操作 | 智能体不写任何东西。对话、提案由门户后端保存；执行由独立的 Step Functions 流水线和目标账号的整改角色完成 |
| 对话记录 | DynamoDB（AgentCore Memory 在中国区不可用，两个分区一致） |
| 模型 API key | Secrets Manager `service-screener-monitor/agent/model-api-key`，智能体执行角色只读这一个密钥 |
| 4C 执行方式 | CloudFormation 变更集（Q8 选项 A） |

## 3. 架构

```mermaid
flowchart LR
  U[门户用户] --> APP[门户后端]
  APP -->|InvokeAgentRuntime<br/>payload: 用户、角色、模式、会话| AG[智能体 Runtime<br/>Strands, VPC 模式]
  AG -->|SigV4 MCP| MS[阶段 2 MCP server]
  AG -->|HTTPS| LLM[OpenAI 兼容 endpoint]
  AG -->|只读| DOC[AWS 文档<br/>白名单主机]
  AG -->|校验 IaC| VAL[Validator Lambda<br/>cfn-lint, cfn-guard]
  APP --> CONV[(Conversations / Proposals)]
  APP -->|审批通过| SFN[Step Functions<br/>执行流水线]
  SFN -->|AssumeRole| RR[目标账号<br/>ServiceScreenerRemediationRole]
  RR --> CFN[CloudFormation 变更集]
  SFN -->|trigger = verify| DISP[阶段 1 Dispatcher]
```

### 3.1 调用协议

门户后端调用 Runtime 的 payload：

```json
{
  "conversation_id": "conv-…",
  "user": {"id": "portal:<IdC 用户 ID>", "roles": ["viewer", "operator"]},
  "mode": "qa",
  "messages": [{"role": "user", "content": "上周新增了哪些高风险问题？"}],
  "context": {"plan_id": "org-china-default", "finding_ids": []},
  "locale": "zh-CN"
}
```

- `mode` 为 `qa`（4A）或 `proposal`（4B）。门户后端按用户角色决定能否传 `proposal`。
- Runtime 只接受门户任务角色的调用，所以 payload 里的用户和角色可信；门户以外的调用方（包括用户自己的 harness）调不到这个 Runtime。
- 回答以流式事件返回（文本片段、工具调用开始和结束、最终的结构化结果），门户用 SSE 转给浏览器。

### 3.2 历史消息

门户后端保存完整对话，每次调用把最近 N 轮（按 token 预算截断，默认 24k token）连同新消息传给 Runtime。Runtime 无状态，不保存对话。

### 3.3 按角色限制工具（AGT-A4）

- 智能体每次请求按 `mode` 和 `roles` 构造工具集，不在提示词里描述权限：

  | 工具组 | 查看者 | 运维 | 审批人 | 管理员 |
  |---|---|---|---|---|
  | MCP 只读工具（阶段 2 全部） | ✓ | ✓ | ✓ | ✓ |
  | `search_aws_docs`、`fetch_aws_doc` | ✓ | ✓ | ✓ | ✓ |
  | `validate_iac`、`draft_proposal`（4B） | | ✓ | | ✓ |

- 不在工具集里的工具根本不注册给模型。模型返回了未注册的工具名时，Strands 拒绝调用并记录。
- MCP server 不区分调用者，所以 MCP 层不做角色检查；阶段 2 的工具全部只读，这样做不会扩大权限。
- 4C 的审批和执行没有任何智能体工具，只在门户界面里操作。

### 3.4 对话记录（AGT-A5）

| 表 | 键 | 内容 |
|---|---|---|
| Conversations | PK `USER#<用户 ID>`，SK `CONV#<创建时间>#<ID>` | 标题、模式、创建和更新时间 |
| Messages | PK `CONV#<ID>`，SK `<序号>` | 角色、内容、工具调用摘要（工具名、参数、来源），引用列表 |

- 用户只能看和删自己的对话。删除同时删 Messages，并写审计（只记 ID）。
- 保留期跟发现明细一致：31 天（TTL）。门户上注明。

## 4. 4A：解释与问答

### 4.1 工具（AGT-A2）

- 阶段 2 的 MCP 工具：智能体执行角色经 SigV4 调用（写进 MCP Runtime 的资源策略）。用 Strands 的 MCP 客户端，传输层用 `mcp-proxy-for-aws` 的 Python 签名库，固定版本。
- `search_aws_docs(query)`、`fetch_aws_doc(url)`：只允许 `docs.aws.amazon.com` 和 `docs.amazonaws.cn`，HTTPS，重定向不离开白名单（沿用 `frameworks/WA/catalog.py` 的做法），单页返回 32 KB 以内的正文。中国区访问 `docs.aws.amazon.com` 不稳定时，工具返回明确的不可用错误。
- 智能体执行角色没有客户成员账号的 AssumeRole 权限，没有任何 DynamoDB 或 S3 权限（数据都经 MCP 取）。

### 4.2 系统提示

- 说明数据范围（阶段 1 的保留期、R-ID 只在同一次运行内有效、`not_evaluated` 不等于已修复）。
- 要求每个事实性结论附来源；没有依据就说没有。
- 检查内容保持英文（Q9），解释可以用用户的语言（`locale`）。
- 提示词和工具说明从同一个 Skill 包里的 `references/monitoring-mcp.md` 摘取，和 harness 用户看到的规则一致（需求方案 7.1）。

### 4.3 引用（AGT-A3）

- 最终结果是结构化的：`answer`（Markdown）和 `citations`（列表，每项为 `run_id`、`finding_id`、`bp_id`、`s3_key` 或文档 URL 之一）。用 Strands 的结构化输出实现。
- 门户后端校验每条引用：`run_id` 和 `finding_id` 在表里存在，文档 URL 在白名单里，且这次对话的工具调用确实返回过这个来源。校验不过的引用标为"未验证"，不删除；整段回答没有任何通过校验的引用时，门户显示"这条回答没有可核对的来源"。
- 引用在界面上是链接，指向门户的运行、发现或 BP 页面。

### 4.4 评测

`agent/evals/` 放一组固定问题和期望的引用（按阶段 1 测试数据构造）。CI 用一个可替换的模型 endpoint 跑，检查：引用命中期望、没有编造的 ID、查看者调用不到 4B 工具。验收时在两个分区各接一个真实 endpoint 跑一遍（需求方案第 9 节）。

## 5. 模型配置（AGT-A6）

- 管理员页面填写 `base_url`、模型 ID、API key、可选的请求超时和最大 token。非密钥部分存 Settings 表，API key 写 Secrets Manager（门户角色有 `PutSecretValue`，没有 `GetSecretValue`）。保存后只显示 key 的末 4 位。
- 保存前的连通性测试由门户后端调用智能体 Runtime 的 `mode = selftest`，Runtime 用待保存的配置（key 通过一个临时密钥版本传递，测试结束后若不保存则删除该版本）：
  1. 普通对话请求，返回非空文本；
  2. 带一个测试工具的请求，模型必须返回对该工具的调用，参数符合 schema；
  3. 流式请求能收到增量内容。
  三项都通过才保存。失败时显示是哪一项、HTTP 状态码和平台返回的错误信息（不含 key）。
- endpoint 地址：只允许 HTTPS；拒绝解析到链路本地地址（`169.254.0.0/16`）和元数据地址。是否允许内网地址由部署参数 `AllowPrivateModelEndpoint` 决定（客户自建模型服务常在内网）。
- 配置页面明确提示：发给模型的内容包含账号 ID、资源名和发现详情，当前不脱敏（需求方案第 6 节）。
- 模型最低能力：工具调用、流式输出、至少 32k 上下文。兼容性测试就是上面三项，另提供 `agent/compat_test.py` 给客户在部署前自测。

## 6. 4B：生成整改方案

### 6.1 流程

1. 运维在发现详情或发现列表里选一个或一组发现（同一账号、同一 Region），点"生成整改方案"。
2. 门户以 `mode = proposal` 调智能体，`context.finding_ids` 带上所选发现。
3. 智能体用 MCP 工具读发现、检查说明、整改命令模板和 BP，用 `draft_proposal` 产出结构化提案，用 `validate_iac` 校验，校验不过时修改后重试（最多 3 轮）。
4. 门户后端收到提案后再校验一次（不信任智能体给的校验结果），保存为"变更提案"。

智能体只返回提案内容，不写表（AGT-B4）。

### 6.2 提案结构（AGT-B1、B2）

| 字段 | 说明 |
|---|---|
| `proposal_id`、`created_by`、`created_at` | 由门户后端填写 |
| `finding_ids` | 关联发现 |
| `target` | `partition`、`account_id`、`region`、受影响资源 |
| `summary`、`steps`、`impact`、`rollback` | 文本 |
| `risk_level` | `low`、`medium`、`high`；后端按规则校正：涉及 IAM、网络入口、删除、加密切换的一律不低于 `medium` |
| `artifacts` | 列表，每项 `type`（`cli`、`cloudformation`、`cdk`、`terraform`）和内容 |
| `execution` | 4C 可执行时：`stack_name`、`template`、`parameters`，以及是新建栈还是更新已有栈 |
| `validation` | 每个 artifact 的 cfn-lint、cfn-guard、`ValidateTemplate` 结果 |
| `partition_status` | `Verified in target partition` 或 `Partition-neutral`（AGT-B3） |
| `status` | `draft`、`submitted`、`approved`、`rejected`、`executing`、`succeeded`、`failed`、`expired` |

存 Proposals 表（PK `proposal_id`，GSI 按状态和账号），一直保留，内容大的 artifact 存 S3 `proposals/<id>/`。

### 6.3 校验

- `Validator` Lambda（容器镜像，含 `cfn-lint` 和 `cfn-guard`，版本锁定），输入模板文本，输出结构化结果。cfn-guard 规则集在 `remediation/guard/`，至少包括：不允许 `0.0.0.0/0` 入站、不允许 `"*"` Action 加 `"*"` Resource、S3 必须阻止公共访问、IAM 角色不能信任其他组织。
- `ValidateTemplate` 由门户后端在部署账号调用（只读 API）。
- CDK 和 Terraform 片段只做语法检查（`cdk synth` 和 `terraform validate` 在 Validator 里不可用时标"未校验"），4C 只执行 CloudFormation 模板。
- **分区标注**：模板里的 ARN、服务主体、端点不硬编码分区（检查 `arn:aws:`、`amazonaws.com` 字面量），且所用资源类型在目标分区的 CloudFormation 资源规范里存在时标 `Partition-neutral`；在目标分区做过 4C 执行或 `ValidateTemplate` 成功时标 `Verified in target partition`。都不满足时不能提交审批。

## 7. 4C：审批后执行

### 7.1 开关（AGT-C1）

- 默认关闭。管理员在 Settings 里按账号开启，记录开启人和时间。没有开启的账号，提案只能停在 `draft`。
- 只在目标账号部署了整改角色后才能开启（门户检查角色存在）。

### 7.2 整改角色（AGT-C2）

新模板 `usecases/monitoring/remediation/remediation-role.yml`，用 StackSet 部署到开启 4C 的成员账号，和只读的 `ServiceScreenerRole` 分开：

| 角色 | 信任 | 权限 |
|---|---|---|
| `ServiceScreenerRemediationRole` | 只信任部署账号的 `ServiceScreenerRemediationExecutor`（Step Functions 用的角色），`aws:PrincipalOrgID` | `cloudformation:CreateChangeSet`、`DescribeChangeSet`、`ExecuteChangeSet`、`DeleteChangeSet`、`DescribeStacks`、`DescribeStackEvents`、`GetTemplate`，资源限 `stack/ssr-*`；`iam:PassRole` 只给 `ServiceScreenerRemediationCfnRole`，条件 `iam:PassedToService = cloudformation.amazonaws.com` |
| `ServiceScreenerRemediationCfnRole` | 只信任 `cloudformation.amazonaws.com` | 客户按需授予要整改的资源类型的权限；模板提供一个保守的默认集，明确不含 IAM 用户、Organizations、账号设置 |

- 栈名统一前缀 `ssr-`，整改只动这些栈里的资源。
- 智能体、门户后端都不能 AssumeRole 到整改角色。

### 7.3 审批（AGT-C3）

- 运维把提案从 `draft` 提交为 `submitted`。审批人审批，后端强制审批人不等于 `created_by` 和提交人。
- 审批页面显示提案全文、校验结果、分区标注，以及执行前预览（7.4 第 2 步的变更集），审批人确认的是这份预览。
- 审批有效期 24 小时，过期变为 `expired`。

### 7.4 执行流水线（AGT-C4、C5）

Step Functions 标准工作流，由门户后端在审批通过后启动，输入只有 `proposal_id`：

1. 读提案，检查状态是 `approved`、账号已开启 4C、审批未过期，并比对模板 SHA-256 和审批时记录的一致。
2. AssumeRole 到目标账号的整改角色，`CreateChangeSet`，等待完成，读取变更列表，写回提案。
3. 回调门户（任务令牌）：审批人在门户再次确认变更集。变更集和审批时预览的不一致（新增或删除了资源变更）时自动拒绝。等待最长 24 小时。
4. `ExecuteChangeSet`，轮询栈事件直到完成。
5. 成功：提案 `succeeded`；失败：提案 `failed`，记录栈事件，**立即停止，不重试写操作**。CloudFormation 自身的回滚照常发生，流水线不做额外的写操作。
6. 每一步写门户审计（PRT-6），Step Functions 执行历史保留。

Step Functions 的所有写步骤 `Retry` 为空；只读的 `Describe*` 步骤可以重试。

### 7.5 执行后验证（AGT-C6，P1）

执行成功后，流水线调阶段 1 的 Dispatcher，`trigger = verify`，参数带账号和提案关联的服务、Region，只扫这些。Dispatcher 增加对 `verify` 的支持：不需要计划锁，账号和服务由参数决定，`plan_id` 记为提案所属计划。运行完成后，门户在提案上显示关联发现是否变为 `resolved`。

### 7.6 Q8 的扩展点

- 选项 B（SSM Automation）：在提案 `execution` 里增加 `type = ssm_automation`，流水线增加对应分支，整改角色增加 `ssm:StartAutomationExecution` 限定到批准的文档。
- 选项 C（直接调 API）：不在本设计范围。需要自己实现预览和回滚，等 Q8 决定后另写设计。

## 8. 部署

- 部署参数：`EnableAgent`（默认 `false`）、`EnableRemediation`（默认 `false`）、`AgentSubnetIds`、`AllowPrivateModelEndpoint`。
- 智能体 Runtime：VPC 模式，安全组只出 443；出站到模型 endpoint、AWS 文档、AgentCore、Secrets Manager、Lambda（Validator）。模型 endpoint 在公网时需要 NAT 或客户出口。
- 新表：Conversations、Messages、Proposals。Step Functions 状态机、Validator Lambda、`ServiceScreenerRemediationExecutor` 角色。
- 成员账号：开启 4C 的账号部署 `remediation-role.yml`（StackSet，只选这些账号）。

## 9. 测试

### 9.1 自动化测试

- **工具隔离**：查看者模式下工具集里没有 4B 工具；模型（用脚本化的假模型）请求未注册工具时被拒绝。
- **引用校验**：编造的 `run_id`、`finding_id`，未在工具结果里出现过的来源，都被标为未验证。
- **模型配置**：三项连通性检查各自失败时不保存；API key 不出现在日志、错误信息和 Settings 表里；元数据地址被拒。
- **提案**：风险等级校正；分区字面量检测；cfn-guard 规则对样例模板的通过和失败；智能体给出"校验通过"但实际不过时，后端以自己的结果为准。
- **权限**：用 IAM 策略模拟（`SimulatePrincipalPolicy`，或解析 CDK 模板）证明智能体执行角色没有任何写权限，门户角色不能 AssumeRole 到整改角色。
- **审批**：自己审批被拒；审批过期；模板 SHA-256 变化后流水线第 1 步拒绝。
- **流水线**：用 Step Functions Local 或模拟：变更集与预览不一致时拒绝；执行失败时停止且没有重试写步骤；成功后触发 `verify` 运行。

### 9.2 真实账号验收

1. 4A：固定问题集在两个分区各接一个 OpenAI 兼容 endpoint，回答都引用了正确的 run ID 或发现键；Runtime 以 VPC 模式运行。
2. 4B：对一组样例发现（日志组保留期、S3 公共访问、安全组开放端口）生成的 CloudFormation 都通过校验，中国区方案都带分区标注。
3. 4C：在测试账号完成"提案、审批、变更集预览、二次确认、执行、重新扫描确认修复"；提交人无法审批；人为让一次执行失败（例如去掉整改 CFN 角色的一项权限），流水线停止且不重试。

## 10. 实现时需要验证的点

- AgentCore Runtime VPC 模式在两个分区对代码包部署的支持，以及从 VPC 内经 SigV4 访问 PUBLIC 模式的 MCP Runtime 的路径（需要 `bedrock-agentcore` 终端节点或 NAT）。
- Strands 的 MCP 客户端配合 SigV4 签名传输的方式和版本。
- Strands OpenAI 提供方对各家 OpenAI 兼容 endpoint 的流式工具调用兼容性（不同厂商的 `tool_calls` 增量格式不同）。
- 中国区 CloudFormation 资源规范的获取方式（用于分区标注）。
- `cfn-guard` 和 `cfn-lint` 在 Lambda 容器镜像里的体积和冷启动时间。
- Q8 的最终决定。

## 11. 不在本阶段

- 发给模型的数据脱敏（需求方案第 6 节，以后再讨论）。
- 由智能体直接执行任何写操作。
- Terraform 和 CDK 的自动执行（只生成和做语法检查）。
- 导入非 CloudFormation 管理的资源。提案针对这类资源时只给 CLI 步骤，4C 不执行。
