# 持续监控（阶段 1）

按计划定时扫描组织内的账号，把发现入库，记录趋势，发送告警，并支持例外。设计见 [阶段 1 详细设计](../../docs/design/monitoring-phase1.zh-CN.md)。本目录取代 `usecases/scheduler/`（已弃用）。

## 组成

| 组件 | 位置 | 作用 |
|---|---|---|
| 扫描镜像 | `image/` | `entrypoint.py prepare` 刷新 WA catalog；`entrypoint.py scan` 扫描一个账号，最后写 `result.json` |
| Dispatcher | `src/lambda/dispatcher` | 加计划锁、组织发现、写清单和例外文件、提交 Batch prepare 任务和数组任务 |
| Ingest | `src/lambda/ingest` | 每个账号的 `result.json` 触发一次，按 5.4 的规则更新发现状态 |
| Finalizer | `src/lambda/finalizer` | Batch 结束且所有账号入库后运行一次：补记失败账号、范围变化、趋势、趋势摘要、汇总告警 |
| Alert | `src/lambda/alert` | SNS 邮件和企业微信、钉钉、飞书、Slack Webhook，按 `run_id + 渠道 + 类型` 去重 |
| Watchdog | `src/lambda/watchdog` | 每 15 分钟：漏扫、超时、DLQ、过期锁、例外到期 |
| PlanSync | `src/lambda/plan_sync` | Plans 表 Streams 同步成 Scheduler schedule 和 SNS 主题；坏记录进 DLQ 并告警 |
| 共享逻辑 | `src/shared/monitor` | 计划校验、调度表达式、发现键、生命周期、趋势、告警文本、例外、DynamoDB 访问 |
| CDK | `src/infra` | `ServiceScreenerMonitoringImage`（ECR、CodeBuild）和 `ServiceScreenerMonitoring` 两个栈 |
| CLI | `scripts/monitor.py` | 计划、手动触发、重试、例外提交和审批 |

扫描侧的两处改动在仓库根目录：

- `api-evaluation.json`：按资源记录哪些检查执行了（`utils/EvaluationReport.py`、`services/Evaluator.py`、`Screener.py`）。入库只在检查确实执行过时才判"已修复"。
- `run_scan.py --suppress-file`：把例外文件传给 `main.py --suppress_file`，格式和规则不变。

## 部署

每个分区各部署一套（`aws` 和 `aws-cn`）。在部署账号（通常是组织管理账号）里运行：

```bash
export AWS_REGION=cn-north-1
export ORGANIZATION_ID=o-xxxxxxxxxx
export CONFIG_WRITER_ARNS=arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_Ops_*
export ALLOWED_EMAIL_DOMAINS=example.com
# 中国区：基础镜像和 PyPI 用可访问的镜像源
export BASE_IMAGE=111122223333.dkr.ecr.cn-north-1.amazonaws.com.cn/mirror/python:3.12-slim
export PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple
usecases/monitoring/deploy.sh
```

`deploy.sh` 依次：部署 ECR 和 CodeBuild；把 `SCANNER_GIT_REF`（默认当前提交，工作区必须干净）打包上传并构建镜像；用镜像 digest 部署监控栈；在本账号部署只信任扫描任务角色的 `ServiceScreenerRole` 栈（`DEPLOY_MANAGEMENT_ROLE=false` 跳过，`ROLE_SOURCE_PATTERNS` 可保留 Identity Center 操作员角色）。

需要 Python 3.10+、Node.js（`npx aws-cdk@2`）、AWS CLI，以及已 bootstrap 的 CDK 环境（`npx aws-cdk@2 bootstrap`）。

可选参数：

| 变量 | 默认 | 说明 |
|---|---|---|
| `REPORT_READER_ARNS` | 同 `CONFIG_WRITER_ARNS` | 桶策略允许读报告的身份（还需身份策略授予 `s3:GetObject`） |
| `TARGET_ROLE_NAMES` | `ServiceScreenerRole` | 任务角色可以 AssumeRole 的目标角色名 |
| `MAX_VCPUS` | `16` | 每个子任务 2 vCPU，即最多同时扫 8 个账号，所有计划共用 |
| `KMS_KEY_ARN` | 无 | 桶和表使用客户管理的 KMS 密钥 |
| `VPC_ID`、`SUBNET_IDS` | 新建只有公网子网的 VPC | 用私网子网时设 `SUBNETS_ARE_PUBLIC=false`，并提供 NAT 或下文的 VPC 终端节点 |
| `LOG_RETENTION_DAYS` | `365` | Lambda 和扫描日志保留天数 |
| `CONFIG_AUDIT_TRAIL` | `true` | 在单独的 `ServiceScreenerMonitoringAudit` 栈里为计划表和例外表的写入创建 CloudTrail 数据事件 trail。有的账号不接受 DynamoDB 数据事件选择器（`The AWS::DynamoDB::Table data resource type is not supported`），这时只有这个栈失败，`deploy.sh` 打印警告，监控栈不受影响 |

### 成员账号

更新 `ServiceScreenerRole` StackSet，把 `deploy.sh` 最后打印的任务角色 ARN（`arn:<partition>:iam::<部署账号>:role/ServiceScreenerMonitorScanTask`）加进 `SourceRoleArnPattern`，保留原来的操作员角色模式。方法见 [组织扫描指南](../organization-scan/README.zh-CN.md) 的"信任多个源角色"。

### 私网子网需要的终端节点

`sts`、`s3`（网关）、`ecr.api`、`ecr.dkr`、`logs`，以及扫描器访问的各服务端点。WA catalog 刷新需要访问 `docs.aws.amazon.com`，不通时 prepare 任务使用镜像自带的 catalog，并在告警里标出"刷新失败"。

## 使用

```bash
M=usecases/monitoring/scripts/monitor.py
python3 $M plan validate usecases/monitoring/scripts/examples/plan.org-china.json --allowed-email-domains example.com
python3 $M plan put usecases/monitoring/scripts/examples/plan.org-china.json --allowed-email-domains example.com
python3 $M run trigger org-china-default
python3 $M run status <run_id>
python3 $M run retry <run_id>          # 只重扫失败账号，生成新的 run_id
```

计划字段见设计 4.1。`schedule.expression` 只允许 `rate(...)` 和 `cron(...)`，间隔 1 小时到 30 天；cron 不支持 `L`、`W`、`#`。邮件订阅需要收件人点击确认邮件。

### Webhook

每个渠道一个 Secrets Manager 密钥，名称 `service-screener-monitor/webhook/<渠道名>`，值为 JSON：

```json
{"type": "dingtalk", "url": "https://oapi.dingtalk.com/robot/send?access_token=...", "secret": "SEC..."}
```

`type` 为 `wecom`、`dingtalk`、`feishu`、`slack`。地址只允许 `qyapi.weixin.qq.com`、`oapi.dingtalk.com`、`open.feishu.cn`、`hooks.slack.com`，其他主机直接拒绝。钉钉和飞书填 `secret` 时自动签名。计划里写渠道名，PlanSync 会检查密钥是否存在。

### 例外

```bash
python3 $M exception submit --account 111122223333 --service cloudwatch --check SetRetentionDays \
  --reason "日志组由应用自己清理" --expires 2027-06-30 [--resource Log::app]
python3 $M exception approve exc-xxxxxxxxxxxx     # 必须是另一个 IAM 身份
python3 $M exception list
```

例外对所有计划生效，对该账号所有 Region 生效，最长一年。到期前 7 天和到期当天告警；到期后下一次扫描恢复正常判断。

## 数据

| 数据 | 位置 | 保留 |
|---|---|---|
| 报告和产物 | S3 `runs/<run_id>/` | 31 天 |
| 发现当前状态 | Findings 表 `F#<id>` / `STATE` | 一直保留 |
| 每次运行的观察记录 | Findings 表 `F#<id>` / `RUN#<run_id>` | 31 天 |
| 运行记录、账号结果 | Runs 表 | 一年 |
| 趋势 | Trend 表 `PLAN#<plan>#<ORG|OU#..|ACCT#..>` | 一年 |

告警只含计数、检查 ID 和需要登录的控制台链接，不含资源名，不用预签名 URL。

## 和设计的差异与实现取舍

- **清单完整性**（设计 12 第 2 点）：`inventory_complete` 在 `Screener.scanByService` 里按服务和 Region 统一判断：`advise()` 抛出异常，或本 Region 记录了"检查方法报错"以外的覆盖缺口，都记为不完整。风险：如果某个服务在列举资源时自己捕获了错误并返回空列表，这里看不出来，原有发现会被误判为 `resource_gone`。发现这类服务时，在它的列举处调用 `ServiceAvailability.record_gap`。
- **资源键**（设计 12 第 1 点）：资源键在各服务的 `advise()` 里生成，Evaluator 拿不到，所以评估结果放进 `getInfo()['evaluation']`，由 `Screener` 按同一个键写入。服务直接构造的账号级结果没有评估记录，记为 `unknown`。
- **unknown 的含义**：只有"报错的检查方法写哪些检查 ID 无法确定"或结果可能经别名写入时才记 `unknown`；成功但无法确定 ID 的方法只是不计入 `evaluated`，它的发现保持"未评估"。
- **Spot 回收的状态原因**（设计 12 第 3 点）：`evaluateOnExit` 按 `Your Spot Task was interrupted*`、`Host EC2*`、`CannotPullContainerError*`、`ResourceInitializationError*` 重试，其他直接结束。验收时按实际文本调整 `src/infra/monitoring/stack.py` 的 `RETRY_ON`。
- **账号范围变化**：账号离开组织在每次运行后检查；"所有计划都不再覆盖"只在启用计划的覆盖范围变化后（按哈希判断）重新计算，避免每次全量扫描 Findings 表。`services: DEFAULT` 视为覆盖所有服务。
- **例外到期告警**发给所有启用计划的渠道。

## 测试

```bash
python3 -m pip install -r usecases/monitoring/src/infra/requirements-dev.txt -r requirements.txt
python3 -m pytest usecases/monitoring/tests tests/test_monitoring_evaluation.py
```

自动化测试覆盖设计 11.1：计划校验、评估文件、生命周期每条规则、乱序、多计划、发现键、完成判断、告警去重和白名单、凭证路径、两个分区的 CDK 合成。IAM Access Analyzer `validate-policy` 和 cfn-guard 需要在有凭证的环境里对 `cdk synth` 结果运行。真实账号验收按设计 11.2 逐项进行。

## 从旧 scheduler 迁移

1. 部署本栈，按上文更新成员账号的 StackSet 信任。
2. 把旧 DynamoDB 配置逐条改写成计划（`crossAccounts.json` 的账号列表对应 `target.type = accounts`），用 `plan put` 写入。
3. 两边并行一个周期，确认告警和趋势正常后，删除旧 `ServiceScreenerAutomationStack`。旧桶里的历史报告不会迁移。
