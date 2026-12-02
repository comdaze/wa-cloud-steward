# 阶段 1：持续监控详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.1，待评审 |
| 日期 | 2026-12-01（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.0 |
| 范围 | 阶段 1：定时扫描、发现入库、趋势、告警、例外。不含 MCP server、门户和智能体 |
| 代码位置 | 新目录 `usecases/monitoring/`，旧 `usecases/scheduler/` 标为弃用 |

需求背景和取舍见需求方案。本文只写实现细节。

## 1. 需求对应

| 需求 | 实现位置 |
|---|---|
| MON-1 扫描计划 | 第 4.1 节 |
| MON-2 调用 skill 启动脚本、刷新凭证 | 第 4.2 节 |
| MON-3 run ID、扫描器版本、WA catalog 版本 | 第 4.3 节 |
| MON-4 发现入库和生命周期 | 第 5 节 |
| MON-5 趋势保留一年、明细保留一个月 | 第 5.4、5.5 节 |
| MON-6 WA catalog 同步 | 第 4.2 节 |
| MON-7 每次扫描发汇总、漏扫和到期告警 | 第 7 节 |
| MON-8 邮件和 Webhook 渠道 | 第 7.2 节 |
| MON-9 例外 | 第 8 节 |
| MON-10 重试和标记栈 | 第 4.5 节 |
| MON-11 无门户时的趋势摘要 | 第 7.4 节 |
| MON-12 角色信任多个来源 | 已在 `df39ac6` 实现并实测，见第 4.4 节 |

优先级沿用需求方案：P1（MON-9、MON-10、MON-11）可以在 P0 验收后补齐。

## 2. 架构

```mermaid
flowchart LR
  SCH[EventBridge Scheduler] --> DISP[Dispatcher Lambda]
  DISP --> RUNS[(Runs 表)]
  DISP --> BATCH[AWS Batch / Fargate Spot<br/>scan-runner 容器]
  BATCH -->|AssumeRole| TGT[(成员/管理账号<br/>ServiceScreenerRole)]
  BATCH -->|PutObject| S3[(S3 原始产物<br/>runs/run-id/...)]
  S3 -->|run.json 最后写入| ING[Ingest Lambda]
  ING --> RUNS
  ING --> FND[(Findings 表)]
  ING --> TREND[(Trend 表)]
  ING --> ALR[Alert Lambda]
  ALR --> NOTIFY[SNS 邮件 / 企微 / 钉钉 / 飞书 / Slack]
  WD[Watchdog Lambda 每 5 分钟] --> RUNS
  WD --> ALR
  CFG[(Plans 表)] -.->|Streams 同步 Scheduler| SYNC[PlanSync Lambda]
```

各组件：

- **Plans 表、PlanSync Lambda**：存扫描计划，Streams 把变更同步成 EventBridge Scheduler 的 schedule，沿用旧 `ssv2_configUpdater` 的模式，包括校验、DLQ、失败停在坏记录前。
- **Dispatcher Lambda**：Scheduler 的目标。生成 run ID，写运行记录，提交 Batch 任务。它让"有没有启动"有据可查。
- **scan-runner 容器**：拉起扫描器和上传产物，不直接访问 DynamoDB。
- **Ingest Lambda**：由 `run.json` 触发，解析报告，更新发现状态和趋势，写运行结果，触发告警。
- **Alert Lambda**：按计划发汇总告警和例外到期告警。
- **Watchdog Lambda**：每 5 分钟检查长时间没有完成的运行。

## 3. 目录与部署

### 3.1 目录

```text
usecases/monitoring/
├── README.zh-CN.md
├── image/
│   ├── Dockerfile
│   └── entrypoint.py          # 代替 shell：生成清单、上传、写 run.json
├── src/
│   ├── infra/                # CDK app（Python）
│   ├── shared/monitor/       # 计划校验、发现键、生命周期、评估读取
│   └── lambda/
│       ├── dispatcher/
│       ├── ingest/
│       ├── alert/
│       ├── watchdog/
│       └── plan_sync/
└── tests/
```

复用旧 scheduler 的代码时复制到新目录并改测试，不由新代码 import 旧目录，避免两套互相牵制。

### 3.2 栈和参数

- 栈名默认 `ServiceScreenerMonitoring`，`aws` 和 `aws-cn` 各部署一套，互不依赖。
- 必填参数：`OrganizationId`、`ConfigWriterArns`、`AllowedEmailDomains`、`ScannerGitRef`。`ScannerGitRef` 是构建镜像的仓库提交，镜像 tag 也是它。
- 可选参数：`VpcId` 和子网（不填则创建只有公网子网的 VPC，和旧 scheduler 一样用公网 IP 访问 AWS API，出站只开 443，无入站）；`AlarmWebhookSecrets`；`LogRetentionDays`。
- ECR 仓库和 CodeBuild 项目由栈创建。CodeBuild 从仓库源码构建扫描镜像和未来门户用的镜像，客户不需要本地 Docker。
- 构建时机：`deploy.sh` 先部署 ECR/CodeBuild，再启动构建并等待成功，然后把镜像 digest 作为参数部署其余栈。这样部署失败不会被一个半成品镜像拖住，也不需要 CDK 自定义资源等待。
- 镜像按 digest 引用，不按可变 tag。同一 digest 用于扫描和记录的扫描器版本。

### 3.3 网络

- 扫描任务只需要访问 AWS API。默认放公网子网、分配公网 IP，安全组只允许出站 443，不开放入站。
- 客户要求不出公网时，传私网子网并提供 NAT 或相应 VPC 终端节点，详细清单在 README 列出。
- 门户的内部 ALB 是阶段 3 的内容，不在本栈。

## 4. 扫描

### 4.1 扫描计划

Plans 表：`plan_id`（PK）+ `revision`（数字）。每次修改让 revision 加一，运行记录保存当时的计划快照。

```json
{
  "plan_id": "org-china-default",
  "revision": 3,
  "enabled": true,
  "target": {
    "type": "organization",
    "organization_id": "o-example",
    "organizational_units": [],
    "include_accounts": [],
    "exclude_accounts": [],
    "role_name": "ServiceScreenerRole",
    "include_management_account": true
  },
  "partition": "aws-cn",
  "regions": ["cn-north-1", "cn-northwest-1"],
  "services": "DEFAULT",
  "frameworks": "DEFAULT",
  "schedule": {"expression": "rate(14 days)", "timezone": "Asia/Shanghai"},
  "max_concurrent_accounts": 2,
  "scan_timeout_hours": 24,
  "notifications": {
    "emails": ["ops@example.com"],
    "webhooks": ["wecom-ops", "dingtalk-security"]
  },
  "exceptions_enabled": true
}
```

- `target.type` 还有 `accounts`（账号清单，每行账号 ID、profile、partition、regions）和 `account`（单账号）。单账号也走扫描任务角色直接扫描，不跨账号。
- `schedule.expression` 只允许 `rate(n days/hours)` 和 `cron(...)`，频率下限 1 小时，上限 30 天，默认 `rate(14 days)`。
- `services` 为 `DEFAULT` 或列表；`frameworks` 同理。
- `partition` 必须和 `regions` 推导出的分区一致，同一计划不能跨 `aws` 和 `aws-cn`。
- `scan_timeout_hours` 是 Watchdog 的判断依据，默认 24 小时，上限 72 小时。账号多的大组织要按账号数和并发数调大。
- 计划修改只能由 `ConfigWriterArns` 里的身份写入（表资源策略强制），PlanSync 校验失败的记录写入 DLQ 并报警，不应用。

### 4.2 扫描任务角色和容器里的凭证

扫描任务角色 `ServiceScreenerMonitorScanTask`（名称固定，便于写进成员角色信任列表）的权限：

- `organizations:DescribeOrganization`、`ListAccounts`、`ListParents`（只限本账号）。
- `sts:AssumeRole` 到 `arn:<partition>:iam::*:role/<role_name>`，并用 `aws:PrincipalOrgID` 条件限定本组织。
- 本次运行前缀的 `s3:PutObject`，以及必要时列出本前缀。
- `cloudformation:CreateStack/DeleteStack` 不需要，因为标记栈由成员角色创建。
- 不附加 `ReadOnlyAccess`。管理账号也通过它自己的 `ServiceScreenerRole` 扫描，成员角色和管理账号角色都信任这个任务角色。

容器里生成基础 AWS config：

```ini
[profile monitor-source]
credential_source = EcsContainer
```

组织清单的 `profile` 填 `monitor-source`。`run_org_scan.py` 已经会生成每个账号的 AssumeRole profile（`source_profile = monitor-source`、可刷新凭证、3600 秒续期），不需要改凭证逻辑。

组织目标默认包含管理账号：`run_org_scan.py` 用 `management_account=assume-role`，栈在部署时用同一个角色模板在管理账号创建 `ServiceScreenerRole`，信任这个任务角色。只部署组织成员、不扫管理账号的客户可以关掉 `include_management_account`。

每次扫描前先运行 `python -m frameworks.WA.catalog` 刷新 WA catalog，再把 `sha256` 和 `retrieved_at` 写进本次运行记录。刷新失败不停止扫描，改用仓库里已校验的 catalog，并在运行记录和告警里标记 `wa_catalog_refresh_failed`，避免把"框架没更新"当成"状态没变化"。

### 4.3 运行目录和运行记录

S3 布局（覆盖旧的按日期覆盖问题）：

```text
runs/<run_id>/
├── run.json                       # 最后写入，触发入库；失败也写
├── run-summary.json               # run_batch/run_org_scan 的运行摘要
├── organization-plan.json         # 组织目标才有
├── scan-plan.json                 # 计划快照，含 revision、partition、regions、services
└── <output_name>/
    ├── api-full.json
    ├── api-evaluation.json        # 本次新增，见 5.2
    ├── summary-report.json
    ├── remediation-report.json
    ├── summary-report.md / .zh-CN.md
    ├── remediation-report.md / .zh-CN.md
    ├── report.zip
    └── scan.log
```

失败账号另外上传 `.scanner-work/`，用于续扫和诊断；成功账号不上传，节省存储。

`run_id` 形如 `<UTC 时间到微秒>-<8 位随机>`，沿用现在的格式。S3 前缀不复用，写前检查 `run.json` 不存在；同一 run_id 只用于续扫，不重新开始一次新扫描。

Runs 表 `run_id`（PK）：

- `plan_id`、`plan_revision`、`status`（`RUNNING`、`SUCCEEDED`、`FAILED`、`TIMED_OUT`）
- `started_at`、`completed_at`、`raw_expires_at`（明细和原始产物 31 天后删除）
- `scanner_git_ref`、`scanner_image_digest`、`wa_catalog`（`sha256`、`retrieved_at`、64 个字符的版本摘要）
- `partition`、`regions`、`services`、`frameworks`
- `accounts`：每账号 `account_id`、`output_name`、`status`、`duration_seconds`、`error`、产物前缀
- `account_set_hash`：参与账号集合的哈希，趋势图用来标注账号增减
- `trigger`（`schedule`、`manual`、`resume`）

`run.json` 由容器在最后写入，包含运行状态、每账号结果、上面的版本信息，以及每个文件的 SHA-256。入库时先校验文件存在和哈希，再写数据。

### 4.4 成员和管理账号角色

沿用 MON-12 的列表形式信任：

- 组织目标：客户更新 StackSet，把任务角色加进 `SourceRoleArnPattern`，同时保留 Identity Center 操作员角色。
- 管理账号：栈里用同一个 `service-screener-role.yml` 建一个独立栈，参数只信任任务角色。
- 信任列表只写任务角色的完整 ARN，不加通配符。

### 4.5 失败、续扫、标记栈

- 单账号失败不中断其他账号，`run-summary.json` 记录错误。
- 续扫：`resume_run_id` 指向原运行，沿用原 `output_name` 和 `.scanner-work`，只对 `FAILED`/`TIMED_OUT` 的账号重跑。`run.json` 写入同一 run_id，入库按 run_id 幂等。
- 容器被 Spot 回收：Watchdog 发现运行超时或 Batch 任务结束但没有 `run.json`，把运行标为 `FAILED`，保留已上传的文件和 `.scanner-work`。
- 标记栈：扫描仍按现有规则创建空 `ssv2-*` 栈。运行失败后，Watchdog 在告警里列出这个 run 创建的标记栈；删除需要客户确认，不由系统自动删。
- 超时：`scan_timeout_hours` 内没有 `run.json` 就标记 `TIMED_OUT` 并告警。定时器只告警一次，恢复后补发。

## 5. 发现入库和生命周期

### 5.1 发现键

```
finding_id = sha256("{account_id}|{region}|{service}|{check_id}|{resource}") 的前 32 位
```

`resource` 优先用 `remediation-report.json` 里 `affected_resources[].resource`；为空时用 `受影响条目 ID + "::" + region` 作为聚合键，避免把不同条目的同名资源混在一起。检查标题变化不影响键，所以不会造成"新增一条、修复一条"。

### 5.2 扫描侧新增的评估文件

只靠 `api-full.json` 判断不了某个检查这次有没有执行：资源通过检查时通常不写结果，检查报错时也可能没有任何结果。

在扫描器里新增 `api-evaluation.json`：

```json
{
  "schema_version": 1,
  "account_id": "111122223333",
  "services": {
    "ec2": {
      "us-east-1": {
        "status": "completed",
        "checks": {"EBSEncryptionByDefault": "evaluated"},
        "resources": {
          "EC2::i-0123": {"not_evaluated": ["EC2SomeCheck"]}
        }
      }
    }
  }
}
```

实现方式：

- `Evaluator.run` 已经记录每个 `_check*` 方法是否成功。成功时用现有的 `checkIdsWrittenBy` 得到它能写的检查 ID，记为已评估；失败时记为未评估。这样不需要改每个驱动。
- 按资源记录，因为一个检查可能在资源 A 成功、资源 B 失败。
- `checkIdsWrittenBy` 返回空列表时（结果键不能静态确定），记为 `unknown`。入库时按未评估处理，不误判为已修复。
- 非驱动检查（Trusted Advisor、自定义页面）由服务级运行结果标记。服务整体失败或只有部分成功时，相关服务检查记为未评估。
- 现有 `coverage_gaps` 继续保留，用于展示"这次没查什么"；评估文件用于生命周期判断，两者分开。

### 5.3 生命周期

Findings 表：

- `finding_id`（PK）`= "F#" + 哈希`，`sk = "STATE"`：当前状态。
- `finding_id = "F#" + 哈希`，`sk = "RUN#<run_id>"`：这次运行的观察（只在状态变化或被抑制时写）。
- STATE 字段：`account_id`、`region`、`service`、`check_id`、`resource`、`severity`、`bp_ids`、`status`（`open`、`resolved`、`suppressed`）、`first_seen_at`、`last_seen_at`、`resolved_at`、`reopened_count`、`last_run_id`、`last_evaluated_run_id`。
- GSI：`account_id + status` 用于账号查询；`status + severity` 用于汇总。

处理规则（每个账号每份报告）：

1. 报告里每个发现：
   - 新发现：写 STATE 和 RUN 观察，`first_seen_at = now`，`status = open`。
   - 已有且这次评估过：更新 `last_seen_at`、严重度、`last_evaluated_run_id`；如果原来是 `resolved`，改回 `open`，`reopened_count + 1`，写 RUN 观察。
   - 已有但这次未评估：不更新状态，写 RUN 观察 `not_evaluated`。
2. STATE 里属于这个账号、但在报告里没有的发现：
   - 只有同时满足以下条件才标记 `resolved`：`last_evaluated_run_id` 属于这次运行（也就是它的检查这次评估过），且这次报告里没有它。
   - 检查这次没有评估、评估结果 `unknown`，或服务整体失败：保持 `open`，不写 `resolved`。
   - 资源已经不存在：该资源所属检查在这次评估过时，同样标记 `resolved`。
3. 例外命中的发现：`status = suppressed`，保留 `first_seen_at`，不参与告警计数，但趋势里单独计数。
4. 重跑同一个 run_id：所有写入以 `run_id` 为幂等键，先检查 RUN 观察是否存在，存在就跳过。

### 5.4 趋势

Trend 表：`scope`（PK，`ORG#<org>`、`OU#<ou>`、`ACCT#<account>`）+ `sk = "RUN#<run_id>"`。`expires_at = started_at + 365 天`（DDB TTL 允许几天误差，界面按 `started_at` 判断一年范围）。

每次运行生成组织、OU、账号三个层级的计数：

- 总数，按严重度 H/M/L/I，按服务，按 WA 支柱，HRI/MRI 数，覆盖缺口数，未评估发现数，抑制数。
- `scanner_git_ref`、`wa_catalog.sha256`、`account_set_hash`，用于趋势图标注。

趋势只存计数。超过一个月的明细已经删除，界面（阶段 3）只能看数字。

### 5.5 原始数据保留

- S3：整个 `runs/` 前缀 31 天过期，避免续扫和重试跨月。
- Findings 的 RUN 观察和 STATE 的明细字段：`expires_at = started_at + 31 天`。STATE 本身保留到该发现删除或一年后归档，避免一个月没扫描时丢状态。具体：STATE 不设 TTL，只有当发现已经 resolved 并且 `resolved_at` 超过 31 天时才删除；open/suppressed 的发现一直保留。
- Trend：一年。
- 运行记录：一年，和趋势一致。

## 6. 入库流程

1. S3 事件只接受 `runs/<run_id>/run.json`。其他文件不触发。
2. 校验 `run_id` 格式和运行记录存在；校验 `run.json` 里的 SHA-256。
3. 先写运行记录的 `ingest_status = in_progress`。崩溃后可重试，重复执行不重复计数。
4. 逐账号读取 `remediation-report.json`、`summary-report.json`、`api-full.json`、`api-evaluation.json`。缺文件或格式错误：这个账号标记 `INGEST_FAILED`，运行状态按失败处理，已入库的账号不回滚。
5. 更新发现、趋势，写 `ingest_status = done`。
6. 触发 Alert Lambda。

入库只读本次运行的前缀，不依赖其他运行的文件。

## 7. 告警

### 7.1 告警内容

每次扫描结束，每个计划只发一条汇总：

- 标题：`[Service Screener] <plan_id>：新增高风险 3、已修复 5、失败账号 1、未评估 12`。
- 正文：按账号、服务、严重度计数；新增高风险发现列表（检查 ID、服务、账号、资源数，不列资源名）；失败和部分失败账号；覆盖缺口变化；扫描器版本和 WA catalog 是否变化；报告和趋势摘要链接。
- 没有变化也发，标题写"无变化"。没有消息就代表监控可能有问题，Watchdog 补漏。

另一种告警：

- Watchdog：运行超时或未启动、入库失败、PlanSync 失败。
- 例外：到期前 7 天和到期当天。

所有告警只带计数和链接，不带资源名。详细资源只在访问受控的 S3 报告里。

### 7.2 渠道

- 邮件：SNS 主题，按计划创建或复用，订阅地址受 `AllowedEmailDomains` 限制，沿用旧 scheduler 的做法。
- Webhook：计划里写渠道名，Alert Lambda 从 Secrets Manager 读地址和签名密钥。
  - 企业微信：群机器人 Webhook。
  - 钉钉：加签机器人。
  - 飞书：签名校验机器人。
  - Slack：Incoming Webhook。
- 每个渠道独立发送、独立重试（最多 3 次，指数退避），一个渠道失败不影响其他渠道，失败写 CloudWatch 指标和日志。
- 平台消息长度限制：超过限制时截断列表并附链接。
- 中国区能否连通这四个平台，尤其是 Slack，在部署验证时测一次，失败的渠道在日志里明确提示。

### 7.3 告警去重和恢复

- 用 `run_id + channel` 做幂等键，避免 Lambda 重试发两条。
- 同一个运行的重入库不重复告警。
- 漏扫告警在运行恢复后发一条恢复通知。

### 7.4 趋势摘要（MON-11，P1）

每次运行写 `runs/<run_id>/trend-summary.json` 和 `.md`：本次计数、和上次对比、按账号和服务的 Top 变化。邮件链接到它。

## 8. 例外（MON-9，P1）

- 例外表：`exception_id`（PK）、`plan_id`、`service`、`check_id`、`resource_id`（可选，空表示整个检查）、`reason`、`requested_by`、`approved_by`、`status`（`pending`、`active`、`expired`、`rejected`）、`expires_at`。
- 审批：阶段 1 用 CLI 审批；阶段 3 门户里做。提交人和审批人不能是同一个 IAM 身份。
- 生效：Dispatcher 提交任务前，把这个计划当前有效的例外导出为 suppression JSON，放到本次运行目录，传给扫描器的 `--suppress-file`。
- 扫描器改动：`run_scan.py`、`run_batch.py`、`run_org_scan.py` 增加可选 `--suppress-file`，传给 `main.py`。老的 `main.py --suppress_file` 参数和文件格式不变；文件里未知键和空资源列表仍然按现有规则忽略并警告。
- 抑制结果不进入 `api-full.json` 的发现，所以趋势里只按计数展示，不参与告警。
- 到期：自动变为 `expired`，下一次扫描恢复正常。

## 9. 权限

| 角色 | 权限 |
|---|---|
| 扫描任务角色 | 第 4.2 节，最小权限 |
| 目标账号 `ServiceScreenerRole` | 现有只读模板，不改权限 |
| Dispatcher Lambda | 读计划、写运行记录、提交本栈 Batch 任务、`iam:PassRole` 给任务角色 |
| Ingest Lambda | 读本次运行前缀、写运行/发现/趋势表、触发 Alert |
| Alert Lambda | 读计划和 Secret、SNS Publish（仅本计划主题）、写日志 |
| Watchdog | 读运行和 Batch 状态、写运行状态、触发 Alert |
| PlanSync | 读写计划表、管理本栈 schedule | 

所有角色不跨账号持有写权限。成员账号的写操作只有扫描自己的标记栈。

## 10. 测试

### 10.1 单元和集成测试

- 计划校验：错误频率、跨分区 Region、缺 organization_id、非法 webhook 名、未知字段。
- `api-evaluation.json`：一个检查在资源 A 成功、资源 B 抛错时，A 的发现能修复，B 的发现不会被修复。
- 生命周期：新增、持续、修复、重新出现、删除资源、检查未评估、抑制、同一 run 重入库。
- 发现键：检查标题变了不产生新键。
- `run_org_scan` 生成的 config 能在容器里用 `monitor-source` 解析任务角色凭证。
- 告警：一次运行只发一条，渠道失败隔离，中文/英文标题，资源名不出现在消息里。
- CDK 在 `aws`、`aws-cn` 两个分区合成；IAM 策略用 Access Analyzer `validate-policy`。
- cfn-guard 规则继续通过。

### 10.2 真实账号验收

在中国区和 Global 各部署一套，用只读角色路径：

1. 计划包含组织和单账号，手动触发第一次运行，产物齐全，`run.json` 最后写入。
2. 制造一个新问题（例如新建一个未加密、无公共访问阻止的测试桶），第二次运行后，趋势显示新增，告警标题和正文正确，趋势摘要生成。
3. 修复问题，第三次运行后显示已修复。
4. 故意让一个检查因权限不足不执行，它之前的发现不能被标记为已修复。
5. 让一个账号扫描失败，只重试这个账号，其他账号结果不变。
6. 模拟容器中断，Watchdog 产生超时告警，标记栈被列出但没有自动删除。
7. 删除测试资源，确认 S3 31 天生命周期、DDB TTL、趋势一年、明细一个月。
8. 邮件、企业微信、钉钉、飞书、Slack 分别验证；中国区连通性问题单独记录。

## 11. 实施顺序

1. 扫描侧：`api-evaluation.json`、启动脚本的 `--suppress-file`、容器基础凭证的实测。跑完整测试和真实扫描。
2. 栈骨架：ECR/CodeBuild、S3、DDB、Plans、PlanSync、Dispatcher、Watchdog，能定时跑通扫描并上传。
3. 入库和生命周期：Ingest、Findings、Trend、评估判断。先用测试夹具，再真实扫描。
4. 告警：SNS 邮件和 4 个 Webhook、趋势摘要。
5. P1：例外、续扫和标记栈清单。
6. 两个测试组织端到端验收，写部署和迁移文档。

## 12. 不在本阶段做的事

- MCP server、门户、智能体。
- 跨分区汇总、跨账号集中部署。
- 自动删除标记栈。
- 扫描器检查项的中文翻译。

## 13. 需要实现时验证的技术点

这些不需要改变需求，详细设计评审后由实现验证：

- 容器里 `credential_source = EcsContainer` 能否作为 `run_org_scan.py` 的 `source_profile`。
- 非驱动检查的评估标记覆盖哪些服务，是否需要逐个补。
- 四个 Webhook 平台在中国区的连通性和消息格式。
- CodeBuild 在中国区构建并推送 ECR 的耗时。
- `run_summary` 里账号结果字段和本文运行记录的映射。
