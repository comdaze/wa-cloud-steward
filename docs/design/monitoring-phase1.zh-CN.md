# 阶段 1：持续监控详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.3，待评审 |
| 日期 | 2026-12-10（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.0 |
| 范围 | 阶段 1：定时扫描、发现入库、趋势、告警、例外。不含 MCP server、门户和智能体 |
| 代码位置 | 新目录 `usecases/monitoring/`，旧 `usecases/scheduler/` 标为弃用 |
| 修订 | v0.2 根据评审修改：按账号拆分 Batch 数组任务；修正"已修复"判断；容器凭证改为 `credential_source` 加 `role_arn`；发现状态跨计划共享、例外对所有计划生效；当前状态一直保留；补充漏扫检测、资源删除、范围变化、乱序入库、Webhook 白名单等。v0.3 按实现（`a3f87cd`）更新：Finalizer 改用完成租约，写明崩溃后的恢复（5.7、5.8）；告警改为在最终写入之后发送；Watchdog 增加重驱 Finalizer、补发欠发的告警和处理计划锁（6.1）；Webhook 发送失败的分类和重试（6.2、6.3）；Runs 表新增字段（4.5）；补充"已修复"判断的已知限制（5.4） |

需求背景和取舍见需求方案，本文只写实现。

## 1. 需求对应

| 需求 | 实现位置 |
|---|---|
| MON-1 扫描计划 | 4.1 |
| MON-2 调用 skill 启动脚本、可刷新凭证 | 4.2、4.3 |
| MON-3 run ID、扫描器版本、WA catalog 版本 | 4.5 |
| MON-4 发现入库和生命周期 | 5 |
| MON-5 趋势一年、明细一个月 | 5.6、5.9 |
| MON-6 WA catalog 同步 | 4.4 |
| MON-7 每次扫描发汇总、漏扫和到期告警 | 6 |
| MON-8 邮件和 Webhook | 6.2 |
| MON-9 例外 | 7 |
| MON-10 重试和标记栈 | 4.6 |
| MON-11 无门户时的趋势摘要 | 6.4 |
| MON-12 角色信任多个来源 | 已在 `df39ac6` 实现并实测，见 4.3 |

P1（MON-9、MON-10、MON-11）可以在 P0 验收后补齐。

## 2. 已定的设计决定

| 项 | 决定 |
|---|---|
| 执行粒度 | Dispatcher 先做组织发现，再提交 Batch 数组任务，每个账号一个子任务 |
| 发现状态 | 一个发现（账号、Region、服务、检查 ID、资源）只有一份状态，所有计划共享 |
| 例外范围 | 例外属于整个部署，对所有计划生效，必须写明账号 |
| 趋势 | 按"计划 + 范围"记录，不同计划的曲线互不干扰 |
| 当前状态 | 一直保留，每次扫描后更新；原始报告和每次运行的观察记录保留一个月；趋势计数保留一年 |

## 3. 架构

```mermaid
flowchart LR
  SCH[EventBridge Scheduler<br/>失败进 DLQ] --> DISP[Dispatcher Lambda<br/>组织发现、加锁、生成清单]
  DISP --> RUNS[(Runs 表)]
  DISP -->|1 个 prepare 任务| PREP[刷新 WA catalog]
  DISP -->|数组任务 dependsOn prepare| CHILD[每账号一个子任务<br/>Fargate Spot]
  CHILD -->|AssumeRole| TGT[(目标账号<br/>ServiceScreenerRole)]
  CHILD -->|result.json 最后写| S3[(S3 runs/run-id/)]
  S3 -->|每账号一次| ING[Ingest Lambda]
  ING --> FND[(Findings 表)]
  ING --> RUNS
  BEV[Batch 父任务结束事件] --> FIN[Finalizer Lambda]
  ING --> FIN
  FIN --> TREND[(Trend 表)]
  FIN --> ALR[Alert Lambda]
  ALR --> NOTIFY[SNS 邮件 / 企微 / 钉钉 / 飞书 / Slack]
  WD[Watchdog Lambda 每 15 分钟] --> RUNS
  WD --> ALR
  WD -->|重驱未完成的运行| FIN
  PLANS[(Plans 表)] -->|Streams| SYNC[PlanSync Lambda] --> SCH
```

| 组件 | 职责 |
|---|---|
| Plans 表、PlanSync | 存扫描计划；Streams 把变更同步成 Scheduler 的 schedule。沿用旧 `ssv2_configUpdater` 的校验、DLQ 和"坏记录不阻塞后续"的做法 |
| Dispatcher | Scheduler 的目标。加计划锁、组织发现、生成每账号清单和例外文件、提交 prepare 任务和数组任务、写运行记录 |
| prepare 任务 | 刷新 WA catalog 一次，供本次运行所有账号共用 |
| 子任务（scan-runner） | 扫描一个账号，上传产物，最后写 `result.json`。不访问 DynamoDB |
| Ingest | 每个账号的 `result.json` 触发一次，更新该账号的发现状态 |
| Finalizer | 所有账号入库完成且 Batch 父任务结束后运行：补记没有结果的账号、计算趋势、判断范围变化、触发告警 |
| Alert | 发汇总告警、Watchdog 告警、例外到期告警 |
| Watchdog | 检测没有按时启动、超时未完成、入库卡住的运行；重驱没有完成的 Finalizer，补发欠发的告警，释放没有人会释放的计划锁（5.8、6.1） |

## 4. 扫描

### 4.1 扫描计划

Plans 表：`plan_id`（PK），带 `revision`，每次修改加一，运行记录保存计划快照。

```json
{
  "plan_id": "org-china-default",
  "revision": 3,
  "enabled": true,
  "target": {
    "type": "organization",
    "organizational_units": [],
    "include_accounts": [],
    "exclude_accounts": [],
    "role_name": "ServiceScreenerRole",
    "include_management_account": true
  },
  "regions": ["cn-north-1", "cn-northwest-1"],
  "services": "DEFAULT",
  "frameworks": "DEFAULT",
  "schedule": {"expression": "rate(14 days)", "timezone": "Asia/Shanghai"},
  "account_timeout_hours": 3,
  "notifications": {"emails": ["ops@example.com"], "webhooks": ["wecom-ops"]}
}
```

- `target.type`：
  - `organization`：本部署所在组织，可按 OU、包含、排除账号过滤。组织 ID 不写在计划里，Dispatcher 用 `DescribeOrganization` 读取，和部署参数 `OrganizationId` 比对。
  - `accounts`：账号 ID 列表，统一用 `role_name` AssumeRole，账号必须属于本组织。
  - 单账号就是只有一个账号的 `accounts`。所有目标都通过目标账号里的 `ServiceScreenerRole` 扫描，任务角色本身没有读取资源的权限。
- `regions` 必须属于部署所在分区，分区从部署 Region 推导，不在计划里写。
- `schedule.expression` 只允许 `rate(...)` 和 `cron(...)`，间隔 1 小时到 30 天，默认 `rate(14 days)`。
- `account_timeout_hours`：单个子任务的超时（Batch `timeout`），默认 3 小时，上限 12 小时。整次运行的超时由 Watchdog 按账号数和并发计算（6.1）。
- 并发：Batch 数组任务没有"单个数组最多同时跑几个"的设置。并发由计算环境的 `maxvCpus` 控制，每个子任务 2 vCPU，默认 `maxvCpus=16`，即最多同时扫 8 个账号，所有计划共用。部署参数可调。
- 只有 `ConfigWriterArns` 里的身份能写计划（表资源策略强制）。PlanSync 校验失败的记录进 DLQ 并告警，不应用。

### 4.2 Dispatcher

一次调用完成以下步骤，任何一步失败都写运行记录并告警：

1. **加锁**：条件写 `LOCK#<plan_id>`，已有运行中的同计划运行则放弃本次，并告警"上一轮未完成"。锁在运行完成（Finalizer，5.8）、超时（Watchdog，6.1）或启动失败（Dispatcher 当场释放）时释放；Watchdog 还处理过期锁和已结束运行留下的锁（6.1）。Watchdog 只检查启用的计划（6.1）。
2. **组织发现**：复用 `skills/aws-service-screener/scripts/_org_discovery.discover()`（传 `profile_name=None`，用 Lambda 角色的默认凭证），得到账号、状态和祖先 OU。只扫 ACTIVE 账号，按计划过滤。
3. **生成清单**：`runs/<run_id>/accounts.json`，数组下标对应账号，含账号 ID、角色 ARN、Region、服务、祖先 OU。
4. **生成例外文件**：每个账号一份 `runs/<run_id>/accounts/<account_id>/suppressions.json`，只含该账号的有效例外（第 7 节）。
5. **提交任务**：先提交 prepare 任务，再提交数组任务（`arrayProperties.size` = 账号数，`dependsOn` prepare）。只有一个账号时提交单个任务，Batch 数组至少要 2 个。
6. **写运行记录**：`RUNNING`，记下 Batch 任务 ID、账号总数、计划快照、`next_expected_at`（下一次应启动时间，用于漏扫检测）。

Lambda 超时 15 分钟。`ListParents` 每个账号一次，几百个账号在几分钟内完成；超过上千个账号时改为 Step Functions，届时再定。

### 4.3 凭证

**子任务**：容器入口按清单生成一个 profile，直接在 profile 里写容器凭证来源和目标角色：

```ini
[profile target]
role_arn = arn:aws-cn:iam::111122223333:role/ServiceScreenerRole
credential_source = EcsContainer
role_session_name = service-screener-<run_id 后 8 位>
duration_seconds = 3600
region = cn-north-1
```

然后运行 `run_scan.py --profile target`。botocore 用任务角色凭证 AssumeRole，并在到期前自动续期（本地模拟容器凭证端点验证过这条路径：先取容器凭证，再调用 AssumeRole）。`run_batch` 现有的身份校验会确认拿到的是预期账号和分区。不需要改 `run_org_scan.py`，子任务也不用它。

注意：`credential_source` 必须和 `role_arn` 写在同一个 profile 里。单独写 `credential_source` 的 profile 不能当 `source_profile`，botocore 会报 "source profile must have credentials"（已本地验证）。

**任务角色** `ServiceScreenerMonitorScanTask`（固定名称，写进成员角色的信任列表）：

- 信任 `ecs-tasks.amazonaws.com`，条件 `aws:SourceAccount` 为本账号。
- `sts:AssumeRole` 到 `arn:<partition>:iam::*:role/<role_name>`，条件 `aws:ResourceOrgID` 为本组织。
- `s3:GetObject` 读 `runs/*/accounts.json`、`runs/*/catalog/*`、`runs/*/accounts/*/suppressions.json`；`s3:PutObject` 写 `runs/*/accounts/*`。IAM 无法把写权限限定到"本次运行"，只能限定到 `runs/` 下的账号目录。
- 没有 `ReadOnlyAccess`，没有 Organizations 权限，没有 `cloudformation:*`（标记栈由目标账号的角色创建）。

**目标账号**：

- 成员账号：客户更新 StackSet，把任务角色的完整 ARN 加进 `SourceRoleArnPattern`，保留 Identity Center 操作员角色。
- 管理账号：栈用同一个 `service-screener-role.yml` 部署一个独立栈，只信任任务角色。
- 信任列表里写任务角色的完整 ARN，不加通配符。

**Dispatcher 角色**：`organizations:DescribeOrganization`、`ListAccounts`、`ListParents`；读计划和例外；写运行记录和锁；写 `runs/*` 清单和例外文件；`batch:SubmitJob` 只限本栈的队列和任务定义。

### 4.4 WA catalog

prepare 任务用扫描镜像运行 `python -m frameworks.WA.catalog`，校验后上传到 `runs/<run_id>/catalog/`。子任务启动时下载并覆盖镜像里的 catalog，所以同一次运行的所有账号用同一版框架。

刷新失败不停止运行：prepare 任务上传镜像里自带的已校验 catalog，并标记 `wa_catalog_refresh_failed`，运行记录和告警里都显示，避免把"框架没更新"误读为"状态没变化"。中国区访问 `docs.aws.amazon.com` 是否稳定在验收时确认（第 12 节）。

### 4.5 运行目录和运行记录

```text
runs/<run_id>/
├── plan.json                       # 计划快照
├── accounts.json                   # 数组下标 -> 账号
├── catalog/                        # 本次运行使用的 WA catalog
└── accounts/<account_id>/
    ├── suppressions.json           # 本账号有效例外
    ├── api-full.json
    ├── api-evaluation.json         # 新增，见 5.2
    ├── summary-report.json / .md / .zh-CN.md
    ├── remediation-report.json / .md / .zh-CN.md
    ├── report.zip
    ├── scan.log
    └── result.json                 # 最后写入，触发入库；失败也写
```

- 账号目录用账号 ID，不用 `output_name`，入库和权限都按账号定位。
- `result.json`：状态（`SUCCEEDED`、`FAILED`）、错误摘要、扫描器版本、catalog `sha256`、各文件 SHA-256、开始和结束时间、Batch 尝试次数。哈希用来发现上传不完整或损坏，防不了有写权限的人篡改。
- 容器入口用 `try/finally` 保证正常退出时一定写 `result.json`。被 Spot 回收或被强制结束时写不出来，由 Finalizer 处理（4.6）。
- `run_id` 沿用现有格式：UTC 时间到微秒加 8 位随机。

Runs 表（`run_id` PK）：`plan_id`、`plan_revision`、`status`（`RUNNING`、`SUCCEEDED`、`PARTIAL`、`FAILED`、`TIMED_OUT`）、`trigger`、`started_at`、`completed_at`、`batch_job_ids`、`accounts_total`、`accounts_ingested`、`accounts_failed`、`scanner_git_ref`、`scanner_image_digest`、`wa_catalog`（`sha256`、`retrieved_at`、`refresh_failed`）、`regions`、`services`、`frameworks`、`account_set_hash`、`next_expected_at`。每账号结果写成单独的项（`run_id` + `ACCT#<id>`），避免运行记录超过 400 KB。保留一年。

完成相关的字段（5.8）：`finalize_owner`（完成租约的持有者，带 Lambda 请求 ID）、`finalize_lease_until`（租约结束时间）、`finalizing_at`（当前租约的开始时间）、`finalized`（只在最终写入时置为 `true`）、`final_alert`（`pending` 或 `sent`，只出现在 `a3f87cd` 起的代码结束的运行上）。同一张表里还有 Watchdog 的 watch 项 `WD#<plan_id>#lock`（`{run_ids: [...]}`），记录欠发的"锁过期"告警（6.1）。

### 4.6 失败、重试、标记栈

- **Spot 回收**：子任务的 Batch `retryStrategy` 最多 2 次，只在 Spot 回收、容器拉取失败这类基础设施原因时重试（`evaluateOnExit` 匹配状态原因）。扫描器本身报错不重试，避免重复写操作和重复标记栈。重试从头扫这一个账号。
- **子任务没有结果**：Batch 父任务结束后，Finalizer 对没有 `result.json` 的账号查 `DescribeJobs`，记为 `FAILED`，原因写 Batch 的状态原因。
- **手动重试**（MON-10，P1）：对一次运行的失败账号发起重试，生成新的 run_id，`trigger = retry`，`retry_of = <原 run_id>`，只含失败账号。不复用原 run_id，避免和乱序规则冲突（5.4）。
- **标记栈**：扫描照常在目标账号创建空 `ssv2-*` 栈。失败账号的告警里列出可能留下的标记栈。删除需要客户确认，系统不自动删除。

## 5. 发现入库和生命周期

### 5.1 发现键

```
finding_id = sha256("{account_id}|{region}|{service}|{check_id}|{resource}")
```

- `resource` 取 `remediation-report.json` 的 `affected_resources[].resource`。实测它和 `api-full.json` 的资源键完全一致（6994 条全部匹配），没有空值。
- 不用 `R-xxx` 编号：同一账号两次运行，454 个编号里只有 213 个指向同一项检查，编号每次重排。
- 资源确实为空时（以后出现），用 `check_id` 作为资源段，表示账号级问题。
- 检查标题、严重度变化不影响键。

### 5.2 扫描侧新增的评估文件

`api-full.json` 只记录失败的结果，看不出一项检查有没有执行。新增 `api-evaluation.json`：

```json
{
  "schema_version": 1,
  "account_id": "111122223333",
  "services": {
    "ec2": {
      "us-east-1": {
        "inventory_complete": true,
        "resources": {
          "EC2::i-0123": {"evaluated": ["EBSEncryptionByDefault"], "not_evaluated": [], "unknown": false}
        }
      }
    }
  }
}
```

- **按资源记录检查是否执行**：在 `Evaluator.run` 里实现。每个 `_check*` 方法成功时，用现有 `checkIdsWrittenBy` 得到它可能写的检查 ID，记为 `evaluated`；方法报错时记为 `not_evaluated`。`checkIdsWrittenBy` 返回空列表（结果键不能静态确定）时，这个资源记 `unknown: true`。不需要改每个驱动。方法自己吞掉错误时的差距见 5.4 的已知限制。
- **资源键**：要用和 `api-full.json` 相同的资源键（如 `EC2::i-0123`）。资源键在 Service 层生成，实现时确认 Evaluator 能拿到同一个值（第 12 节）。
- **从 checkpoint 恢复的资源**：只有全部检查成功的资源才会被 checkpoint，所以恢复时记为全部 `evaluated`。
- **资源清单是否完整**：`inventory_complete` 按服务和 Region 记录。列出资源的调用全部成功才是 `true`；分页中途失败、AccessDenied、服务在该分区不可用都记 `false`。在 Service 基类的资源列举处实现。当前实现在驱动吞掉列举错误时做不到这一点，见 5.4 的已知限制。
- **非驱动检查**（Trusted Advisor、自定义页面）：服务级记录，页面生成失败时整个服务记 `inventory_complete: false`。
- 现有 `coverage_gaps` 保留，用于报告里展示"这次没查什么"。评估文件只给入库用。

### 5.3 当前状态和观察记录

Findings 表：

| 项 | 键 | 内容 |
|---|---|---|
| 当前状态 | PK `F#<finding_id>`，SK `STATE` | `account_id`、`region`、`service`、`check_id`、`resource`、`severity`、`bp_ids`、`status`、`status_reason`、`first_seen_at`、`last_seen_at`、`resolved_at`、`reopened_at`、`reopened_count`、`last_observed_started_at`、`last_run_id` |
| 观察记录 | PK `F#<finding_id>`，SK `RUN#<run_id>` | 本次运行的结论（新增、仍存在、已修复、重新出现、未评估、抑制、超出范围）。只在状态变化时写，31 天后过期 |

- `status`：`open`、`resolved`、`suppressed`、`out_of_scope`。
- `status_reason`：例如 `fixed`、`resource_gone`、`exception:<exception_id>`、`no_plan_covers`、`account_left_org`。
- GSI `ByAccount`：PK `account_id`，SK `finding_id`，只投影判断所需字段。入库时一次查出一个账号的全部当前状态。
- 去掉 v0.1 的 `status + severity` GSI：汇总在 Finalizer 里算好，阶段 1 用不到，且会形成热点分区。

### 5.4 每个账号的入库规则

对一个账号的一份结果，先读：本次 `remediation-report.json`（失败项）、`api-evaluation.json`（评估情况）、`suppressions.json`（本次生效的例外）、该账号的全部当前状态。

**乱序保护**：每条状态有 `last_observed_started_at`。本次运行的 `started_at` 早于它时，不改这条状态，只写观察记录。条件写入保证并发下也成立。这同时处理两个计划先后扫同一账号、入库顺序颠倒的情况。

**规则（按顺序判断）**：

1. **报告里有的发现**
   - 没有状态：新建，`open`，`first_seen_at = 本次`。
   - 原来 `open`：更新 `last_seen_at`、严重度。
   - 原来 `resolved` 或 `out_of_scope`：改回 `open`，记 `reopened_at`，`reopened_count + 1`。
2. **报告里没有、但命中本次例外**：例外指定资源时只匹配该资源，不指定资源时匹配该账号这项检查的全部发现。状态改为 `suppressed`，`status_reason = exception:<id>`。抑制的失败项不会出现在报告里，所以这一步必须在第 3 步之前。
3. **报告里没有、未命中例外、原来是 `open` 或 `suppressed`**：
   - 这个资源的这项检查在本次 `evaluated` 里：`resolved`，原因 `fixed`。
   - 这个资源不在本次评估文件里，且所属服务和 Region `inventory_complete = true`：`resolved`，原因 `resource_gone`。
   - 其他情况（检查报错、`unknown`、清单不完整、本次没扫这个 Region 或服务、账号扫描失败）：状态不变，写观察记录 `not_evaluated`。
4. **账号扫描失败**（`result.json` 为失败或没有结果）：不执行第 3 步，所有状态不变。

例外到期后，扫描器不再抑制，第 1 步会把仍然存在的问题改回 `open`，已经修好的由第 3 步改为 `resolved`。

**已知限制（未修复，待处理）**：第 3 步依赖评估文件（5.2）如实区分"查过"和"没查成"。当前扫描侧做不到，列举或检查失败时，发现可能被判为已修复：

- 服务驱动列举资源时捕获错误后不再抛出（例如多个服务的 `_logClientError` 只打印错误，拒绝访问时什么都不记），`advise()` 正常返回，`inventory_complete` 仍为 `true`（`Screener.py`：只有 `advise()` 抛错或记了检查方法以外的缺口时才是 `false`）。没列出来的资源按第 3 步记为 `resource_gone`。
- 检查方法自己捕获异常、不再抛出时，Evaluator 按执行成功处理，它的检查 ID 记入 `evaluated`（`services/Evaluator.py` 的 `evaluationRecord`）。消失的发现按第 3 步记为 `fixed`。
- 趋势和汇总告警里的"已修复"数同时包含 `fixed` 和 `resource_gone`（`usecases/monitoring/src/shared/monitor/lifecycle.py` 的 `account_counts`），列举故障会被播报成修复。

下一次正常扫描会把仍然存在的发现重新打开（第 1 步），并在那次运行里计为新增。在这之前，受影响发现的状态，以及包含它们的趋势和告警计数，都是错的。

### 5.5 范围变化

由 Finalizer 在每次运行后执行：

- 账号不在本次组织发现结果里（离开组织或已关闭）：该账号的 `open`、`suppressed` 状态改为 `out_of_scope`，原因 `account_left_org`。
- 所有启用的计划合起来都不再覆盖某个账号、Region 或服务：对应状态改为 `out_of_scope`，原因 `no_plan_covers`。
- `out_of_scope` 的发现不计入告警和趋势。以后再扫到，按 5.4 第 1 步重新打开。

### 5.6 保留期

| 数据 | 保留 |
|---|---|
| 当前状态（STATE） | 一直保留，每次扫描后更新（含 `resolved`、`out_of_scope`） |
| 观察记录（RUN#） | 31 天（DynamoDB TTL） |
| S3 `runs/` | 31 天（生命周期规则） |
| 运行记录 | 一年 |
| 趋势 | 一年 |

当前状态只有一条一个发现，即使几年下来，`resolved` 的条目也只是数量增加，查询按账号走 GSI，不影响性能。超过一个月的发现在门户上只能看到当前状态和首次、最近发现时间，看不到当时的报告。

### 5.7 入库流程

1. S3 事件只接受 `runs/<run_id>/accounts/<account_id>/result.json`，进 SQS，由 Ingest Lambda 消费，按账号并发处理。单账号的 `api-full.json` 最大约 9.4 MB、约 7000 条资源引用，一次调用能处理完；Lambda 内存 3 GB，超时 15 分钟。
2. 校验 run_id 和账号属于运行记录，校验文件哈希。
3. 按 5.4 更新状态，写账号级结果，`accounts_ingested` 原子加一。
4. 幂等：账号级结果项 `run_id + ACCT#<id>` 用条件写，SQS 重投不会重复入库。重投的消息对应已入库的账号时，只要运行仍是 `RUNNING` 或汇总告警仍欠发（`final_alert=pending`），就再调一次 Finalizer，由 Finalizer 自己复查完成条件（`usecases/monitoring/src/lambda/ingest/handler.py` 的 `process_account`）。这样，第一次投递写好了账号结果、但调用 Finalizer 失败时，重投会把运行完成。
5. 同一条消息接收 3 次仍失败后进 DLQ，Watchdog 发 DLQ 告警（6.1）。这时账号没有结果项，但它的 `result.json` 已经存在，所以 Batch 结束时 Finalizer 不会把它记为失败（4.6 只补记没有 `result.json` 的账号）。运行一直是 `RUNNING`，过了截止时间（6.1 的预计时长，可能是几个小时）才由 Watchdog 把该账号记为失败（`run timed out`），运行标为 `TIMED_OUT`。截止前处理 DLQ 并重新驱动消息，运行可以正常完成。

### 5.8 完成判断（Finalizer）

两个条件都满足才算完成：Batch 父任务（或单个任务）结束，以及每个账号都已入库或已记为失败。Batch 结束事件、每次入库、Ingest 重投（5.7）和 Watchdog（6.1）都会尝试完成。

Batch 结束事件先补记没有结果的账号（4.6）。之后的完成在 RUN 项的**完成租约**下执行（`usecases/monitoring/src/shared/monitor/lease.py`，`usecases/monitoring/src/lambda/finalizer/handler.py` 的 `finalize`）：

1. 取得租约：条件写 `finalize_owner`（调用方加 Lambda 请求 ID，如 `finalizer:<请求 ID>`）、`finalize_lease_until`（15 分钟后）和 `finalizing_at`（开始时间）。只有运行仍是 `RUNNING`，并且租约空闲、已结束或由同一请求 ID 持有时，才能取得。
2. 执行 5.5，写趋势点（5.9）和趋势摘要（6.4）。每一步都是按键写入或条件写入，重做不会多出结果。
3. 最终写入：一次条件写入运行状态（全部成功为 `SUCCEEDED`，部分失败为 `PARTIAL`，全部失败为 `FAILED`）、各项计数、`finalized=true` 和 `final_alert=pending`。条件是租约仍由自己持有；不满足（租约已被别的调用接管）时，这次调用到此结束，不释放锁也不发告警。
4. 释放计划锁，把汇总告警交给 Alert Lambda（异步调用），成功后记 `final_alert=sent`。

"只执行一次"的含义：同一时刻只有一个执行者；每一步都能安全重做；汇总告警按 `run_id|渠道|类型` 去重（6.3）。所以重复执行不会产生第二个可见结果。

**失败后的恢复**：

- 最终写入之前抛出异常：先释放租约再抛出，由 Lambda 异步重试（Finalizer 配置为 2 次）重做。
- 超时或进程被杀：Lambda 用同一请求 ID 重试，可以立即取回租约；其他调用要等租约结束才能接管。这依赖"Lambda 异步重试沿用同一请求 ID"（第 12 节）。不成立时，被杀的完成要等租约结束后由 Watchdog 接管。
- 最终写入之后失败（锁没释放、调用 Alert 失败）：之后任何一次针对这个运行的调用（Lambda 重试、Ingest 重投、Watchdog）都会补做释放锁和发告警。汇总告警按最终写入的内容重建，每次补发的内容相同。调用 Alert 失败不会让运行停在 `RUNNING`，也不会占住计划锁。
- 旧代码留下的运行：没有完成的（`finalized=false`）照常完成。旧代码先写 `finalized=true` 再干活，崩溃后留下 `status=RUNNING, finalized=true`；这类运行在 `finalizing_at` 超过 15 分钟后由 Finalizer 或 Watchdog 接管，没过截止时间的完成，过了的标为超时。旧代码已经结束的运行不受影响，也不补发告警。

### 5.9 趋势

Trend 表：PK `PLAN#<plan_id>#<scope>`，SK `RUN#<started_at>#<run_id>`。`scope` 为 `ORG`、`OU#<ou_id>`、`ACCT#<account_id>`。365 天 TTL，界面按 `started_at` 判断范围。

- 只统计本计划这次覆盖的账号、Region 和服务，所以同一账号在不同计划下各有一条曲线，不会在全量和部分之间跳动。
- 计数：按严重度、服务、WA 支柱，HRI/MRI 数，覆盖缺口数，未评估发现数，抑制数，新增数，已修复数。
- 失败账号：沿用该账号在本计划上一次成功运行的计数，标记 `carried_forward`，趋势点标记 `partial`。这样失败不会让总数看起来下降。
- OU：每个 OU 统计其下所有账号，包括子 OU 里的账号，账号计入每一级祖先 OU。
- 标注：`scanner_git_ref`、`wa_catalog.sha256`、`account_set_hash` 和上一个点不同时，在趋势点上标出。

## 6. 告警

### 6.1 内容

每次运行结束，每个计划一条汇总：

- 标题：`[Service Screener] <plan_id>：新增高风险 3、已修复 5、失败账号 1`；没有变化写"无变化"。
- "新增"按计划计算：本次报告里出现、且 `first_seen_at` 或 `reopened_at` 晚于本计划上一次运行开始时间的发现，不论是哪个计划先发现的。
- 正文：按账号、服务、严重度的计数；新增高风险的检查 ID、服务、账号、资源数；失败账号及原因摘要；覆盖缺口和未评估数的变化；扫描器版本、WA catalog 是否变化及是否刷新失败；趋势是否为 `partial`。
- 只带计数和链接，不带资源名。链接指向 S3 控制台的对象页面（中国区用 `console.amazonaws.cn`），打开要登录；不用预签名 URL，避免把报告访问权限发进群聊。

另外三类告警：

- **漏扫**：Watchdog 发现计划的 `next_expected_at` 加 1 小时宽限后仍没有新运行。同时给 Scheduler 配置 DLQ 和重试，调用失败也会告警。
- **超时和卡住**：运行超过预计时长（`ceil(账号数 ÷ 并发) × account_timeout_hours + 2 小时`）没有完成；入库 DLQ 有消息；计划锁过期且没有对应的运行（Dispatcher 拿锁后中断）。
- **例外到期**：到期前 7 天和到期当天。

Watchdog（`usecases/monitoring/src/lambda/watchdog/handler.py`）每 15 分钟一轮，每个启用的计划只看最近 20 个运行（`runs_for_plan(limit=20)`）。停用的计划不检查：Dispatcher 只在 `trigger = schedule` 时跳过停用的计划，在停用计划上手动触发或重试的运行卡住后，它的超时和锁要等计划重新启用才会被处理。除了发上面的告警，Watchdog 还做这些恢复动作：

- **重驱 Finalizer**（`check_unfinalized`）：对两类运行再调一次 Finalizer。一类是已完成但仍是 `RUNNING` 的运行：Batch 已结束，每个账号都有结果，没有有效的完成租约，没过截止时间。另一类是已结束、但汇总告警还欠发的运行。这一条兜住 Lambda 重试和 SQS 重投都用尽的情况（5.8）。
- **超时**（`check_timeouts`）：使用和 Finalizer 相同的完成租约。先给没有结果的账号补记 `run timed out`，再把 `TIMED_OUT`、`finalized` 和欠发的超时告警一起写入，然后释放计划锁，最后发超时告警并记为已发。某一步失败时释放租约，下一轮重做；超时告警发不出去时保持欠发，下一轮补发。
- **计划锁**（`check_lock`）：锁对应的运行已经结束，立即释放，不发"卡住"告警。锁已过期且没有对应的运行，先在 watch 项 `WD#<plan_id>#lock` 记下欠发的告警，再释放锁，最后发告警；发不出去的由下一轮补发。锁对应的运行仍是 `RUNNING` 时，交给超时处理。
- 每个检查单独执行，一个检查失败（例如调用 Alert 失败）不影响其他检查。整轮结束后才抛出异常，让 Lambda 重试这一轮。

### 6.2 渠道

- **邮件**：SNS 主题，每个计划一个，订阅地址受 `AllowedEmailDomains` 限制，主题策略只允许 Alert Lambda 发布。沿用旧 scheduler 的做法。
- **Webhook**：计划里写渠道名，地址和签名密钥存在 Secrets Manager（前缀 `service-screener-monitor/webhook/`）。Alert Lambda 只允许以下主机，其他地址直接拒绝并告警：
  - 企业微信 `qyapi.weixin.qq.com`
  - 钉钉 `oapi.dingtalk.com`（加签）
  - 飞书 `open.feishu.cn`（签名校验）
  - Slack `hooks.slack.com`
- 每个渠道独立发送，SNS 发布和 Webhook 发送在同一次调用里最多尝试 3 次（指数退避），失败写 CloudWatch 指标和日志，不影响其他渠道（`usecases/monitoring/src/lambda/alert/handler.py`）。读取 Webhook 密钥失败不在调用内重试，按下面第二类处理。失败分两类：
  - **拒绝**：Webhook 配置不合规（类型不支持、主机不在白名单等）、解析到非公网地址、响应是重定向。不重试，计入指标 `AlertRejected`。
  - **可能自行恢复的失败**：其他所有错误，包括网络错误、平台返回错误、SNS 发布失败，以及发送时 DNS 解析失败（`WebhookUnresolved`）。计入 `AlertDeliveryFailed`。门户保存渠道时，解析失败仍按拒绝处理（阶段 3 设计 6.4）。
- 有渠道发生可能自行恢复的失败时，Alert Lambda 在所有渠道都试完之后抛出异常（`AlertDeliveryError`），由 Lambda 异步重试（Alert 配置为 2 次）补发还没发出的渠道；已发出的渠道按 6.3 去重。因此 Alert Lambda 的 `Errors` 指标也计入投递失败。
- 残余风险：Alert Lambda 没有失败目标（DLQ）。函数报错时 Lambda 只重试 2 次（间隔 1 分钟和 2 分钟，见 [How Lambda handles errors and retries with asynchronous invocation](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html)），故障持续超过约 3 分钟时，这次告警在重试用尽后丢失；去重键没有被占用，但没有任何组件会再发它。
- 超过平台消息长度时截断列表，附链接。
- Alert Lambda 需要出公网访问这些平台。中国区连通性，尤其是 Slack，在验收时逐个确认。

### 6.3 去重

- 幂等键 `run_id + channel + 告警类型`（没有运行的告警用 `event_id` 代替 `run_id`，两者都没有时用告警类型加当前小时），发送前占用。发出成功的渠道，Lambda 重试时不会重复发送。任何一次发送失败都会释放已占的键，不重试的拒绝也一样，所以失败的渠道以后还能再发。
- 漏扫告警每次事件只发一次，恢复后发一条恢复通知；超时告警每个运行只发一次；DLQ 告警在 DLQ 有消息期间一般只发一次，清空后发一条恢复通知。Watchdog 发漏扫、恢复和 DLQ 告警时，先发告警，再写入或清除 watch 标记，调用 Alert 失败时下一轮再发。漏扫告警和它的恢复通知的 `event_id` 每次相同，由去重键挡住重复；DLQ 告警和它的恢复通知的 `event_id` 含发送时间，告警发出后写标记失败时会重复一条。例外到期提醒在调用 Alert 失败时释放已占的去重键，下一轮再发。
- 手动重试（`trigger = retry`）的运行单独发一条汇总，标题注明"重试 <原 run_id>"。

### 6.4 趋势摘要（MON-11，P1）

Finalizer 写 `runs/<run_id>/trend-summary.json` 和 `.md`：本次计数、和本计划上一次对比、变化最大的账号和服务。邮件链接到它。它跟随 `runs/` 31 天过期，长期趋势在 Trend 表里。

## 7. 例外（MON-9，P1）

- **例外表**：`exception_id`、`account_id`（必填）、`service`、`check_id`、`resource_id`（可选）、`reason`、`requested_by`、`approved_by`、`status`（`pending`、`active`、`rejected`、`expired`）、`expires_at`（必填，最长 1 年）。
- **范围**：对本部署的所有计划生效。现有扫描器匹配例外时不看账号和 Region，所以 Dispatcher 给每个账号单独生成例外文件，只放该账号的例外，以此实现按账号生效。不支持按 Region 限定，例外对该账号的所有 Region 生效。
- **审批**：阶段 1 用 CLI 脚本，提交和审批写入 DynamoDB 并由 CloudTrail 记录；提交人和审批人不能是同一个 IAM 身份（比较会话的 `PrincipalArn`）。阶段 3 搬到门户。阶段 3 起批准还要求双方的 Identity Center 规范身份都存在且不同（阶段 3 设计 6.3）。这些检查只在 CLI 和门户的代码里，表策略不检查写入的内容，残余风险见阶段 3 设计 6.3。
- **生效**：只有 `active` 且未到期的例外导出到本次运行。
- **扫描器改动**：`run_scan.py` 增加 `--suppress-file`，经 `run_batch.build_scan_command` 传给 `main.py --suppress_file`。文件格式和现有规则不变（未知键、空资源列表忽略并警告）。`run_batch.py`、`run_org_scan.py` 的同名选项这次不加。
- **到期**：Watchdog 把到期的例外改为 `expired`，下一次扫描恢复正常判断（5.4）。

## 8. 安全

- **S3 桶**：阻止公共访问、强制 TLS、默认加密（可选客户管理的 KMS 密钥）、开启版本控制和访问日志、生命周期 31 天。桶策略只允许本栈的角色访问。报告含账号 ID 和未修复的问题，按机密数据处理。
- **DynamoDB**：加密，开启 PITR。计划表和例外表的写入只允许 `ConfigWriterArns` 和对应 Lambda，资源策略强制。配置表写入由 CloudTrail 数据事件记录（沿用旧 scheduler 的审计 trail）。
- **Webhook**：主机白名单（6.2）；密钥只在 Alert Lambda 里读取，不写日志。
- **告警**：不含资源名，不含预签名 URL。
- **日志**：Lambda 和扫描日志只记计数和 ID，不记发现详情和资源名。扫描日志 `scan.log` 在 S3 里，和报告同等对待。
- **网络**：默认创建只有公网子网的 VPC，子任务分配公网 IP，安全组只放行出站 443，没有入站。客户要求不出公网时，传入私网子网并提供 NAT 或所需的 VPC 终端节点（README 列清单）。
- **镜像**：CodeBuild 从指定提交构建，按 digest 引用，记录在运行记录里。
- **权限**：各角色见 4.3 和第 9 节。目标账号只有只读访问，唯一的写操作是扫描器的空标记栈。

## 9. 权限一览

| 角色 | 权限要点 |
|---|---|
| 子任务角色 | 4.3：AssumeRole 到组织内的目标角色；读写 `runs/` 下指定文件；无其他权限 |
| 目标账号 `ServiceScreenerRole` | 现有只读模板，不改权限，只在信任列表加任务角色 |
| Dispatcher | Organizations 读取；读计划、例外；写运行记录、锁、`runs/` 清单；提交本栈 Batch 任务；调用 Alert |
| Ingest | 读 `runs/*/accounts/*`；读写 Findings 表；写运行记录的账号项；消费本栈 SQS；调用 Finalizer 和 Alert |
| Finalizer | 读运行记录和 Findings；写 Trend、运行记录、Findings 状态（范围变化）；`batch:DescribeJobs`；调用 Alert |
| Alert | 读计划和指定前缀的 Secret；向本栈 SNS 主题发布 |
| Watchdog | 读计划、运行记录、例外；更新运行和例外状态；读三个 DLQ 的消息数（`sqs:GetQueueAttributes`）；调用 Alert；调用 Finalizer（只有对 Finalizer 函数的 `lambda:InvokeFunction`，函数名来自环境变量 `FINALIZER_FUNCTION`） |
| PlanSync | 读计划表 Streams；管理本栈 schedule 组里的 schedule；`iam:PassRole` 只给 Scheduler 调用 Dispatcher 的角色；调用 Alert |

## 10. 目录与部署

```text
usecases/monitoring/
├── README.zh-CN.md
├── image/
│   ├── Dockerfile
│   └── entrypoint.py         # prepare 和子任务两种模式
├── src/
│   ├── infra/               # CDK app（Python）
│   ├── shared/monitor/      # 计划校验、发现键、生命周期规则、评估文件读取
│   └── lambda/{dispatcher,ingest,finalizer,alert,watchdog,plan_sync}/
├── scripts/                 # 例外提交和审批 CLI、手动触发、重试
└── tests/
```

- 旧 scheduler 的代码需要时复制过来改，不跨目录 import。
- `aws` 和 `aws-cn` 各部署一套，栈名默认 `ServiceScreenerMonitoring`。
- 必填参数：`OrganizationId`、`ConfigWriterArns`、`AllowedEmailDomains`、`ScannerGitRef`。
- 可选参数：VPC 和子网、`MaxVcpus`（默认 16）、KMS 密钥、日志保留天数。
- 部署顺序：`deploy.sh` 先部署 ECR 和 CodeBuild，启动构建并等待成功，再用镜像 digest 部署其余资源，最后部署管理账号的 `ServiceScreenerRole` 栈。成员账号的 StackSet 更新由客户按组织扫描指南操作。
- 旧 `usecases/scheduler/README.md` 加弃用说明和迁移方法。

## 11. 测试

### 11.1 自动化测试

- **计划校验**：间隔超限、Region 不属于部署分区、未知字段、Webhook 渠道不存在、`accounts` 里有组织外账号。
- **评估文件**：同一检查在资源 A 成功、资源 B 报错，A 的发现能被修复，B 的不能；`checkIdsWrittenBy` 为空时记 `unknown`；从 checkpoint 恢复的资源记为已评估；列举中途失败时 `inventory_complete = false`。
- **生命周期**：5.4 和 5.5 每条规则各一个用例，包括：新增、持续、修复、资源删除、清单不完整不修复、检查报错不修复、账号失败不修复、重新出现、例外命中整个检查、例外指定资源、例外到期、账号离开组织、计划不再覆盖。
- **乱序**：先入库较新的运行，再入库较旧的，状态不回退。
- **多计划**：计划 A 有例外、计划 B 每天扫同一账号，状态保持 `suppressed`，计划 B 不报新增。
- **发现键**：检查标题变化不产生新键；`R-xxx` 编号变化不影响键。
- **完成判断**：Batch 结束事件先到或最后一个账号入库先到，运行都只完成一次；没有 `result.json` 的账号被记为失败。迟到的重复调用只补做最终写入之后还欠着的步骤（再释放一次锁；汇总告警仍欠发时补发），已经发过的汇总不会再发；一个调用持有完成租约时，另一个调用不执行完成的各步。
- **崩溃恢复**（`usecases/monitoring/tests/test_recovery.py`）：Finalizer 在每一步失败后由重试完成；被杀后由同一请求 ID 的重试接管，其他调用要等租约结束；调用 Finalizer 失败后由 SQS 重投完成；Watchdog 重驱和超时处理的中途失败；调用 Alert 失败时运行照常结束、锁照常释放、告警后补；旧代码留下的数据。
- **告警**：一次运行每个渠道只发一条；非白名单主机被拒绝；消息里没有资源名和预签名 URL；"新增"按计划计算；发送时 DNS 解析失败在同一次调用里重试、不消耗去重键，失败的渠道由 Lambda 重试补发、已发出的不重发（`usecases/monitoring/tests/test_alert_plan_sync.py`）。
- **凭证**：子任务生成的 profile 在模拟容器凭证端点下走 AssumeRole。
- **CDK**：`aws` 和 `aws-cn` 都能合成；IAM 策略过 Access Analyzer `validate-policy`；cfn-guard 规则通过；Watchdog 能调用的函数只有 Alert 和 Finalizer，完成租约不短于 Finalizer 和 Watchdog 的 Lambda 超时（`usecases/monitoring/tests/test_infra.py`）。

### 11.2 真实账号验收

中国区和 Global 各部署一套，使用只读角色路径：

1. 组织计划和单账号计划各手动触发一次，每个账号一个子任务，产物齐全，`result.json` 最后写入。
2. 在一个测试账号新建一个不设保留期的 CloudWatch 日志组（触发 `SetRetentionDays`，无风险）。第二次运行显示新增，告警标题和正文正确。
3. 给日志组设置保留期，第三次运行显示已修复；删除日志组，确认原因为 `resource_gone`。
4. 临时收紧目标角色的一项读取权限，让某项检查报错，它原有的发现保持 `open`。
5. 强制结束一个子任务，其他账号正常入库，运行为 `PARTIAL`，趋势点为 `partial` 且总数不下降，告警列出失败账号和可能的标记栈。
6. 停用 Scheduler 一个周期，Watchdog 发漏扫告警。
7. 两个计划覆盖同一账号，加一条例外，验证状态不来回切换。
8. 邮件和四个 Webhook 各验证一次；中国区不通的渠道单独记录。
9. 确认 S3 生命周期、DynamoDB TTL 生效。

## 12. 实现时需要验证的点

- 新建或修改计划后马上扫一次：2026-12-07 实测，EventBridge Scheduler 的 `rate(...)` 计划一建好就会立刻触发第一次。所以 `plan put` 一个新计划会马上启动一次扫描，这时手动触发会因为计划锁返回 `LOCKED`。这符合"上一轮未完成则放弃"的设计，但 README 要写明；不想立刻扫的话，用 `cron(...)` 或先把 `enabled` 设为 `false`。

- 配置写入的审计 trail（第 8 节）：2026-12-07 在两个测试账号（均为 Isengard 管理的 AWS 内部账号，global 和 `bjs`）部署时，CloudTrail 拒绝 DynamoDB 数据事件选择器（`UnsupportedOperationException: The AWS::DynamoDB::Table data resource type is not supported`）；同一个 trail 记录 S3 数据事件正常。判断为内部账号的限制。trail 已拆到单独的 `ServiceScreenerMonitoringAudit` 栈，失败时不影响监控栈。这一项要在客户账号（非内部账号）里验收。

- Evaluator 能否拿到和 `api-full.json` 相同的资源键；不能时在 Service 层记录评估结果。
- 各服务资源列举的位置，`inventory_complete` 能否统一在基类实现，还是要逐个服务补。
- Fargate Spot 回收时 Batch 的状态原因文本，用于 `evaluateOnExit` 只对基础设施原因重试。
- 中国区访问 `docs.aws.amazon.com` 刷新 catalog 的稳定性。
- 四个 Webhook 平台在中国区的连通性和消息格式。
- CodeBuild 在中国区构建并推送 ECR 的耗时，以及每个子任务拉取镜像的耗时（按账号拆分后每个账号都要拉一次）。
- Lambda 异步重试是否沿用同一请求 ID。5.8 的完成租约按请求 ID 认出"自己的重试"。依据是 AWS re:Post 知识库：返回错误或超时、且请求 ID 相同的重复调用，说明是 Lambda 在重试（[How do I prevent duplicate Lambda function invocations?](https://repost.aws/knowledge-center/lambda-function-duplicate-invocations)）。本地无法验证，部署后在 CloudWatch 日志里确认。不成立时，被杀的完成要等租约结束（15 分钟）后由 Watchdog 接管。

## 13. 实施顺序

1. **扫描侧**：`api-evaluation.json`、`run_scan.py --suppress-file`。跑完整测试和一次真实扫描。
2. **栈骨架**：ECR、CodeBuild、S3、DynamoDB、Plans、PlanSync、Dispatcher、prepare 和子任务、Watchdog。能定时扫描并上传结果。
3. **入库**：Ingest、Finalizer、生命周期规则、趋势。先用测试数据，再接真实扫描。
4. **告警**：SNS 邮件、四个 Webhook。
5. **P1**：例外、手动重试、趋势摘要。
6. **验收**：两个测试组织按 11.2 逐项验证，写部署和迁移文档。

## 14. 不在本阶段

- MCP server、门户、智能体。
- 跨分区汇总。
- 自动删除标记栈。
- 按 Region 限定的例外。
- 检查项的中文翻译。
