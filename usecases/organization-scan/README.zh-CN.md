# 使用 Organizations StackSets 批量部署 ServiceScreenerRole

本方案在一个 AWS Organizations 组织内只维护一个 IAM Identity Center 扫描操作员，然后用 CloudFormation StackSets 将专用的 `ServiceScreenerRole` 部署到目标 OU 的所有成员账号。每个 Organization 单独执行一次；一个 service-managed StackSet 不能跨 Organizations。

> 本目录中的脚本默认只做身份、组织和模板验证并打印计划。只有显式添加 `--apply` 才会修改 AWS。模板会创建 IAM Role，首次部署必须经过组织和安全负责人审批。

> 本方案是推荐的最小权限做法，不是组织扫描的前提。如果组织已经在管理账号使用管理员 Permission Set、在成员账号使用 `OrganizationAccountAccessRole`，可以跳过本文全部部署步骤：在组织清单里设置 `role_name=OrganizationAccountAccessRole`，用该管理员 profile 作为源即可。两种方式扫描的调用和覆盖范围相同；区别是管理员会话泄露时能修改或删除资源，也没有本方案里拒绝读取数据的策略。受邀加入组织的账号可能没有 `OrganizationAccountAccessRole`，管理账号默认也没有，详见仓库 README 的“组织扫描”章节。

## 文件

```text
usecases/organization-scan/
├── README.zh-CN.md
├── deploy-stackset.sh
├── service-screener-role.guard
└── service-screener-role.yml
```

- `service-screener-role.yml`：部署到成员账号的最小权限目标角色。
- `service-screener-role.guard`：验证角色信任、只读策略和标记栈写权限边界。
- `deploy-stackset.sh`：创建或更新 service-managed StackSet，并向指定根/OU 创建或更新实例。
- 脚本不会保存访问密钥、SSO token、ExternalId 或临时凭证。

## 架构

```text
Organization 管理账号或 CloudFormation StackSets 委托管理员
│
├─ IAM Identity Center Permission Set: ServiceScreenerOrgOperator
│  ├─ organizations:DescribeOrganization/ListAccounts/ListParents
│  └─ sts:AssumeRole -> */role/ServiceScreenerRole
│
└─ Service-managed CloudFormation StackSet
   ├─ OU-A / Account-1 / ServiceScreenerRole
   ├─ OU-A / Account-2 / ServiceScreenerRole
   └─ OU-B / Account-3 / ServiceScreenerRole
```

Scanner 登录组织源 Profile 后，对每个目标账号即时调用 `sts:AssumeRole`。目标角色的权限是 AWS 托管 `ReadOnlyAccess`、两个它漏掉的只读动作、创建/删除空 `ssv2-*` CloudFormation 标记栈的权限，以及一条拒绝读取数据的策略。

## 安全设计

### 信任边界

目标角色不直接信任整个互联网、任意 AWS 账号或任意组织角色。信任策略同时要求：

1. 调用者来自指定源账号。
2. `aws:PrincipalArn` 匹配指定的源角色之一，通常是 Identity Center Permission Set 角色。
3. `aws:PrincipalOrgID` 等于目标 Organization ID。

`SourceRoleArnPattern` 可以填一个或多个源角色模式（最多 5 个），例如同时信任 Identity Center 操作员角色和定时扫描任务的角色。每个模式都应尽量具体，只将 Identity Center 角色末尾自动生成的随机后缀替换为 `*`；模式里不能有逗号，因为模板用逗号分隔多个值。不要传入：

```text
arn:aws-cn:iam::<source-account>:role/*
```

IAM Identity Center 在 Permission Set 的全部账号分配被删除后，可能删除对应 `AWSReservedSSO_*` 角色；以后重新分配时角色 ARN 后缀会变化。因此模板使用源账号 root 作为 Principal，并用 `aws:PrincipalArn` 限制实际角色模式。这是 AWS 文档建议的可恢复信任方式：

- https://docs.amazonaws.cn/en_us/singlesignon/latest/userguide/referencingpermissionsets.html

### 目标权限

模板附加：

```text
arn:${AWS::Partition}:iam::aws:policy/ReadOnlyAccess
```

`${AWS::Partition}` 会在中国区解析成 `aws-cn`。唯一额外写权限限定到本账号的 Scanner 标记栈：

```text
arn:aws-cn:cloudformation:*:<target-account>:stack/ssv2-*/*
```

`ReadOnlyAccess` 不包含扫描器要调用的两个只读动作，模板在 `ServiceScreenerExtraReads` 里单独授予：

- `glue:GetConnections`（Glue 连接的 SSL 等检查），限定本账号的 catalog 和 connection。AWS 不把它放进 `ReadOnlyAccess`，因为返回内容可能含连接密码。扫描器调用时总是带 `HidePassword=true`，但 IAM 无法强制这一点，所以拿到该角色的人理论上能读到 Glue 连接密码。不接受这一点的组织可以删掉这条语句，相关检查会显示为"未评估"。
- `cur:DescribeReportDefinitions`（是否配置了成本和使用情况报告）。该动作不支持资源级权限，只能用 `*`。

`ServiceScreenerDenyDataReads` 拒绝 `ReadOnlyAccess` 里扫描器用不到的数据读取（如 `s3:GetObject`、`dynamodb:Scan`、`sqs:ReceiveMessage`）。

成员账号无法读取组织的 SCP（Organizations 只允许管理账号或委托管理员账号读取），所以 SCP 相关检查在成员账号里显示为"未评估"，需要在管理账号评估。

模板不授予：

- `AdministratorAccess`
- `iam:PassRole`
- 任意 IAM 写操作
- 任意资源上的 `Action: "*"`
- `cloudformation:*`

标记栈模板为空，不创建业务资源。CloudFormation 和 CloudTrail 会保留操作审计记录。

### 为什么只部署一个 Region

IAM Role 是账号级全局资源，但 StackSet instance 按 Region 创建。模板使用稳定角色名 `ServiceScreenerRole`，所以同一账号只能选择一个部署 Region。推荐统一使用：

```text
cn-north-1
```

即使角色只通过 `cn-north-1` 的 Stack instance 创建，它仍可扫描 `cn-north-1` 和 `cn-northwest-1`。

全球区（aws 分区）的 Organization 用同一个模板和脚本：`--region` 传一个商业区域（例如 `us-east-1`），脚本按区域推导分区，并要求 Profile 和 `--source-role-arn-pattern` 都在 `aws` 分区。下文示例都以中国区为例，全球区把 `arn:aws-cn:` 换成 `arn:aws:`、区域换成商业区域即可。

## 前置条件

每个 Organization 都需要：

1. 已启用 AWS Organizations。
2. 已启用 IAM Identity Center Organization instance。
3. 一个管理账号或 CloudFormation StackSets 委托管理员 Profile，下文称 `org-a-management-admin`，只用于部署和核对角色。它不同于第一步的扫描源 Profile `org-a-screener`，后者权限很小，不能部署 StackSet。
4. AWS CLI v2。
5. 有权限启用 StackSets trusted access、创建 StackSet、部署 Stack instances 和创建命名 IAM Role。
6. 明确的目标根/OU ID。
7. Identity Center 源账号 ID、Organization ID 和 Permission Set 角色 ARN 模式。

service-managed StackSets 的官方说明：

- https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html
- https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html
- https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-manage-auto-deployment.html

## 第一步：准备 Identity Center 源 Permission Set

建议命名：

```text
ServiceScreenerOrgOperator
```

运行组织扫描的用户只需要这个 Permission Set。它不需要 AdministratorAccess、`ReadOnlyAccess` 或任何 AWS 托管策略，只需要下面这条 inline policy（`organizations:ListParents` 只在清单按 OU 过滤时用到）：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DiscoverOrganizationAccounts",
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeOrganization",
        "organizations:ListAccounts",
        "organizations:ListParents"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AssumeMemberScannerRoles",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws-cn:iam::*:role/ServiceScreenerRole"
    }
  ]
}
```

全球区把 `arn:aws-cn:` 换成 `arn:aws:`。如果已有受控账号清单，建议把第二条改为明确的目标账号 ARN。SCP 也必须允许所需 Organizations、STS、只读服务 API 和标记栈 API；SCP 只限制权限，不会主动授予权限。

这个 Permission Set 不能做的事：读取源账号本身的资源、部署或修改 StackSet、Assume `OrganizationAccountAccessRole` 等其他角色。因此扫描的读权限全部来自成员账号里的 `ServiceScreenerRole`。之后的 WA 评审只读本地扫描文件，不需要任何 AWS 权限。

由 Identity Center 管理员在 Identity Center 所在账号（管理账号或 Identity Center 委托管理员）创建并分配。`<instance-arn>` 来自 `aws sso-admin list-instances`，`<user-id>` 来自 `aws identitystore list-users`：

```bash
aws sso-admin create-permission-set \
  --profile org-a-management-admin --region cn-north-1 \
  --instance-arn <instance-arn> \
  --name ServiceScreenerOrgOperator \
  --description "Service Screener organization scan source" \
  --session-duration PT1H
aws sso-admin put-inline-policy-to-permission-set \
  --profile org-a-management-admin --region cn-north-1 \
  --instance-arn <instance-arn> \
  --permission-set-arn <permission-set-arn> \
  --inline-policy file://service-screener-org-operator.json
aws sso-admin create-account-assignment \
  --profile org-a-management-admin --region cn-north-1 \
  --instance-arn <instance-arn> \
  --permission-set-arn <permission-set-arn> \
  --target-type AWS_ACCOUNT --target-id 111122223333 \
  --principal-type USER --principal-id <user-id>
```

只分配到一个源账号，通常是管理账号或委托管理员账号，不要分配到成员账号。分配完成后，Identity Center 才会在源账号里创建 `AWSReservedSSO_ServiceScreenerOrgOperator_<后缀>` 角色，第二步要用到它的 ARN。

在扫描机器的 `~/.aws/config` 配置 SSO 会话和源 Profile：

```ini
[sso-session org-a]
sso_start_url = https://start.home.awsapps.cn/directory/<目录ID或别名>
sso_region = cn-north-1
sso_registration_scopes = sso:account:access

[profile org-a-screener]
sso_session = org-a
sso_account_id = 111122223333
sso_role_name = ServiceScreenerOrgOperator
region = cn-north-1
```

`sso_start_url` 填 Identity Center 设置页里的 AWS 访问门户 URL：中国区格式为 `https://start.home.awsapps.cn/directory/<目录ID或别名>`，全球区为 `https://d-xxxxxxxxxx.awsapps.com/start` 或 `https://<别名>.awsapps.com/start`。`sso_region` 填 Identity Center 实例所在 Region。登录并确认身份：

```bash
aws sso login --sso-session org-a
aws sts get-caller-identity --profile org-a-screener
```

## 第二步：收集部署参数

### Organization ID

```bash
aws organizations describe-organization \
  --profile org-a-management-admin \
  --query 'Organization.Id' \
  --output text
```

格式：

```text
o-xxxxxxxxxx
```

### 管理账号或源账号 ID

```bash
aws sts get-caller-identity \
  --profile org-a-management-admin \
  --query Account \
  --output text
```

### 目标根和 OU ID

```bash
aws organizations list-roots \
  --profile org-a-management-admin \
  --query 'Roots[].Id' \
  --output text

aws organizations list-organizational-units-for-parent \
  --profile org-a-management-admin \
  --parent-id r-xxxx \
  --query 'OrganizationalUnits[].[Id,Name]' \
  --output table
```

### Identity Center 源角色 ARN 模式

由有 IAM 读取权限的管理员查找：

```bash
aws iam list-roles \
  --profile org-a-management-admin \
  --query "Roles[?contains(RoleName, 'AWSReservedSSO_ServiceScreenerOrgOperator_')].[Arn,RoleName]" \
  --output table
```

示例实际 ARN：

```text
arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_abcd1234
```

传给脚本时仅替换最后的随机后缀：

```text
arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*
```

请以账号中实际 Role ARN 为准；不同 Identity Center Region 的路径可能不同。例如实例在 `cn-north-1` 的中国区组织，路径含 `/cn-north-1/`；实例在 `us-east-1` 的全球区组织，路径为 `role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_ServiceScreenerOrgOperator_*`，不含 Region。模式写错时 Stack 能部署成功，但扫描时 AssumeRole 会返回 `AccessDenied`。

### 信任多个源角色

成员角色可以同时信任几个源角色，例如人工扫描用的 Identity Center 操作员角色和定时扫描任务的角色。重复传 `--source-role-arn-pattern` 即可，最多 5 个，每个都必须是源账号里的具体角色：

```bash
./deploy-stackset.sh \
  <相同组织参数> \
  --source-role-arn-pattern \
    'arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*' \
  --source-role-arn-pattern \
    'arn:aws-cn:iam::111122223333:role/<定时扫描任务角色名>'
```

已部署的 StackSet 要加来源时，按第七步更新，并且把要保留的模式全部传入：更新会用这次传入的列表替换原来的值，漏传的模式会失去信任。只填一个值的旧部署不受影响，模板升级后仍然有效。

## 第三步：本地检查脚本和模板

```bash
cd usecases/organization-scan
chmod +x deploy-stackset.sh
bash -n deploy-stackset.sh
./deploy-stackset.sh --help
```

模板大小检查：

```bash
wc -c service-screener-role.yml
```

模板远小于 CloudFormation inline template 的 51,200 字节限制。

执行 CloudFormation schema 和最佳实践检查：

```bash
cfn-lint --format json \
  --template service-screener-role.yml \
  --regions cn-north-1 cn-northwest-1
```

执行本方案的安全边界检查：

```bash
cfn-guard validate \
  --rules service-screener-role.guard \
  --data service-screener-role.yml \
  --type CFNTemplate \
  --output-format json \
  --show-summary all
```

最后对目标 partition 的 CloudFormation 服务执行只读模板验证：

```bash
aws cloudformation validate-template \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --template-body file://service-screener-role.yml
```

这三层检查用途不同：`cfn-lint` 检查资源 schema 和模板规则，`cfn-guard` 检查本方案声明的安全不变量，CloudFormation API 检查目标中国区服务能否接受模板。任何一层失败都不应继续部署。

## 第四步：只读验证和部署计划

默认不修改 AWS。它会执行：

- `sts:GetCallerIdentity`
- `organizations:DescribeOrganization`
- `organizations:DescribeAccount`
- `cloudformation:ValidateTemplate`
- 参数、partition、Organization ID 和 OU ID 本地校验

```bash
./deploy-stackset.sh \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --organization-id o-example1234 \
  --source-role-arn-pattern \
    'arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*' \
  --ou-id ou-abcd-production \
  --ou-id ou-abcd-development
```

确认输出中的：

- Caller ARN
- Organization ID
- 源账号 ID
- StackSet 名称
- 目标 OU
- 单一目标 Region
- 全部源角色 ARN 模式（每个一行 `Source role:`）
- 并发与失败容忍度

计划末尾必须显示：

```text
Plan only. Re-run with --apply after review. No AWS resources were changed.
```

## 第五步：首次部署

首次启用 StackSets Organizations trusted access 是组织级变更。经审批后，在 Organizations 管理账号运行：

```bash
./deploy-stackset.sh \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --organization-id o-example1234 \
  --source-role-arn-pattern \
    'arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*' \
  --ou-id ou-abcd-test \
  --activate-organizations-access \
  --apply
```

建议先部署到测试 OU。验证完成后，再对生产 OU 执行同一脚本，并将新 OU 作为 `--ou-id` 传入。首次向新 OU 添加实例继续使用默认：

```text
--stack-set-action create
--instance-action create
```

如果 trusted access 已由组织管理员启用，省略：

```text
--activate-organizations-access
```

### 使用委托管理员

trusted access 必须由管理账号启用。之后委托管理员使用：

```bash
--call-as DELEGATED_ADMIN
```

不要让委托管理员执行 `--activate-organizations-access`；脚本会拒绝这个组合。

如果部署调用者账号与 Identity Center Scanner 源角色所在账号不同，必须显式传入：

```bash
--source-account-id <Identity-Center-source-account-id>
```

脚本会通过 Organizations `DescribeAccount` 确认该源账号属于当前组织，并验证 ARN pattern 中的账号 ID 与参数一致。

## 第六步：验证部署结果

```bash
aws cloudformation list-stack-instances \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --stack-set-name ServiceScreenerRole \
  --call-as SELF \
  --output table
```

委托管理员改用：

```text
--call-as DELEGATED_ADMIN
```

必须检查：

- `Status` 是否为 `CURRENT`
- 是否存在 `FAILED` 或 `INOPERABLE`
- 目标账号中角色信任策略参数是否正确
- 目标角色是否只有 `ReadOnlyAccess`、`ServiceScreenerExtraReads`、`ServiceScreenerDenyDataReads` 和标记栈 inline policy

验证一个目标账号：

```bash
aws sts assume-role \
  --profile org-a-screener \
  --role-arn arn:aws-cn:iam::444455556666:role/ServiceScreenerRole \
  --role-session-name service-screener-validation \
  --duration-seconds 900
```

不要将返回的临时凭证写入仓库、CSV、日志或聊天记录。

## 第七步：更新模板或参数

先运行不带 `--apply` 的计划：

```bash
./deploy-stackset.sh \
  <相同组织参数> \
  --stack-set-action update \
  --instance-action update
```

审核后执行：

```bash
./deploy-stackset.sh \
  <相同组织参数> \
  --stack-set-action update \
  --instance-action update \
  --apply
```

脚本会等待 StackSet operation 完成；失败时打印每个 Stack instance 的操作结果。

## 自动部署新账号

StackSet 配置为：

```text
Enabled=true
RetainStacksOnAccountRemoval=false
```

因此：

- 新账号加入目标 OU后，自动创建 `ServiceScreenerRole`。
- 账号移出目标 OU后，自动删除 Stack 和目标角色。

如果组织要求离开 OU 后保留角色，必须评审风险后修改 AutoDeployment 配置；默认不保留，避免脱离治理的账号继续信任源角色。

## 管理账号处理

service-managed StackSet 不会像普通成员账号一样自动覆盖 Organizations 管理账号。若需要扫描管理账号，推荐在管理账号单独部署同一模板，参数与 StackSet 相同，不要通过该组织 StackSet 重复创建固定名称角色：

```bash
aws cloudformation deploy \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --template-file service-screener-role.yml \
  --stack-name ServiceScreenerRole-management \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    SourceAccountId=111122223333 \
    OrganizationId=o-example1234 \
    'SourceRoleArnPattern=arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*'
```

要信任多个源角色时，把模式用逗号连起来写在同一个值里，例如 `'SourceRoleArnPattern=<模式1>,<模式2>'`。

然后在组织清单里设置 `management_account=assume-role`。第一步的 Permission Set 已允许 Assume 任意账号的 `ServiceScreenerRole`，包括管理账号自己，所以不需要再加权限。管理账号这样得到的权限与成员账号完全相同，也包括拒绝读取数据的策略。以后用第七步更新 StackSet 参数时，这个独立 Stack 要另外更新。

也可以另建一个 Permission Set，附加 `ReadOnlyAccess` 和 `skills/aws-service-screener/references/iam-permissions.md`“Same-account scan”列出的额外权限，分配到管理账号，再把管理账号当作普通批量清单的一行扫描。这种方式没有模板里的数据读取拒绝策略，需要自行补上。

## 多 Organizations

每个 Organization 重复以上流程，并使用独立参数：

```text
Organization ID
管理/源账号 ID
Identity Center source role ARN pattern
目标 OU
源 Profile
```

一个 Organization 的 service-managed StackSet 不能把 Stack instances 部署到另一个 Organization。多个组织可以共用模板版本，但必须分别审批和执行。

## 与 Service Screener 集成

小规模组织可生成 `crossAccounts.json`：

```json
{
  "general": {
    "IncludeThisAccount": false,
    "RoleName": "ServiceScreenerRole",
    "ExternalId": ""
  },
  "accountLists": {
    "444455556666": {},
    "777788889999": {}
  }
}
```

`IncludeThisAccount` 保持 `false`：`org-a-screener` 本身没有读权限，扫描源账号只会得到大量拒绝。需要扫描管理账号时，见上一节。

然后运行：

```bash
python main.py \
  --profile org-a-screener \
  --regions cn-north-1,cn-northwest-1 \
  --crossAccounts 1 \
  --resume 0
```

账号较多时使用组织扫描 runner。它从 Organizations 发现账号，并在每个账号任务开始时才即时 AssumeRole：

```csv
enabled,profile,organization_id,partition,regions,management_account_id,role_name,organizational_units,management_account
true,org-a-screener,o-exampleorga,aws-cn,cn-north-1;cn-northwest-1,111122223333,ServiceScreenerRole,,exclude
```

```bash
python3 skills/aws-service-screener/scripts/run_org_scan.py --manifest ./organizations.csv --discover-only
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --manifest ./organizations.csv \
  --acknowledge-empty-marker-stack --continue-on-error
```

清单字段、输出和失败重试（`--resume-batch`）见仓库 README 的“组织扫描”章节。

## 一小时角色会话与长时间扫描

Identity Center Permission Set 角色再次 Assume `ServiceScreenerRole` 属于 role chaining。无论目标角色的 `MaxSessionDuration` 设置多大，单次目标会话最多为 3,600 秒。因此模板有意设置：

```yaml
MaxSessionDuration: 3600
```

不要通过将它改成 4 或 12 小时来处理长扫描；STS 会拒绝 role chaining 中超过一小时的 `DurationSeconds`。正确机制是即时获取和自动刷新。

### 批次总时长超过一小时

只要每个账号在 worker 真正启动时才 AssumeRole，批次本身可以运行数小时：

```text
00:00 Account A 开始 -> 新凭证
00:40 Account A 完成
00:40 Account B 开始 -> 新凭证
01:20 Account B 完成
01:20 Account C 开始 -> 新凭证
```

不要在批次开始时为所有账号提前获取一小时凭证。

### 单账号扫描超过一小时

单账号 worker 必须使用可刷新的 AssumeRole credential provider。到期前，SDK 使用仍然有效的 Identity Center 源会话再次 AssumeRole，然后继续签名后续 API 请求。不要把 STS 响应中的固定 `AccessKeyId`、`SecretAccessKey` 和 `SessionToken` 复制进新的静态 Boto3 Session。

当前可用的安全方式是使用 shared-config assume-role Profile：

```ini
[profile org-a-screener]
sso_session = org-a
sso_account_id = 111122223333
sso_role_name = ServiceScreenerOrgOperator
region = cn-north-1

[profile scan-account-b]
source_profile = org-a-screener
role_arn = arn:aws-cn:iam::444455556666:role/ServiceScreenerRole
role_session_name = service-screener
duration_seconds = 3600
region = cn-north-1
```

Boto3/Botocore 从 `scan-account-b` Profile 构造 refreshable provider；现有 profile-based batch launcher可以直接使用该 Profile。

### 旧 `--crossAccounts 1` 模式的限制

当前 `CrossAccountsValidator` 会在扫描开始时 Assume 所有目标角色，将返回的三项临时凭证保存在内存中，再为各账号创建静态 Boto3 Session。这个模式没有 refreshable provider，因此：

- 后排账号可能在开始前凭证已经过期。
- 单账号超过一小时可能在中途收到 `ExpiredToken`。
- 增加目标角色 `MaxSessionDuration` 无法解决 Identity Center role chaining 限制。

因此旧 `crossAccounts.json + --crossAccounts 1` 只适合账号少、每个账号能在一小时内完成的人工扫描，不应用于大型组织。

### 组织批量模式必须满足的实现要求

`skills/aws-service-screener/scripts/run_org_scan.py` 按以下方式满足这些要求：

1. 只用源 Profile 调用 Organizations，不提前 Assume 任何成员账号。
2. 每个账号 worker 启动时，才通过生成的 `source_profile` + `role_arn` profile 获取目标会话。
3. Botocore 把该 profile 解析为 AssumeRole 的 refreshable credential provider，不保存固定的 STS 字段。
4. Botocore 在到期前 15 分钟开始刷新，10 分钟内强制刷新，因此长扫描不会用到过期凭证。Runner 没有另外实现 `ExpiredToken` 重试；只有时钟严重偏差或源会话失效时才会出现该错误。
5. 每个失败账号保留独立的 checkpoint 工作目录。最外层 SSO 会话失效后，重新登录并执行 `--resume-batch`，只恢复未完成的账号。
6. 生成的 config 只含 profile 定义，文件权限 0600，运行结束后删除。临时凭证不会写入 CSV、manifest、环境变量、日志或报告。

### Identity Center 源会话失效

目标角色凭证每小时刷新仍依赖源 Identity Center 会话。扫描前应执行：

```bash
aws sso login --sso-session org-a
aws sts get-caller-identity --profile org-a-screener
```

如果最外层 SSO 会话彻底失效，自动刷新会失败。人工任务应重新登录后从账号 checkpoint 恢复；不要要求用户粘贴临时访问密钥。

### 无人值守扫描

定时或夜间任务不应依赖人工 Identity Center 登录。推荐：

```text
CI/CD OIDC 或运行环境角色
  -> Organization scanner source role
  -> 成员账号 ServiceScreenerRole
```

平台负责轮换源身份，目标账号仍使用每小时自动刷新的 AssumeRole 凭证。把这个运行环境角色作为另一个源角色加进 `SourceRoleArnPattern`（见“信任多个源角色”），人工扫描用的 Identity Center 角色可以继续保留。

## 回滚与卸载

删除 Stack instances 或 StackSet 会删除目标 IAM Role，可能立即中断正在运行的扫描。必须先确认没有扫描进程使用角色，并通过变更审批。

推荐顺序：

1. 停止新扫描。
2. 确认当前扫描已结束，空 `ssv2-*` 标记栈已清理。
3. 使用 `delete-stack-instances`，明确选择是否保留 Stack。
4. 检查所有实例删除完成。
5. 再删除 StackSet。
6. 只有确认没有其他 service-managed StackSet 依赖时，才考虑关闭 Organizations trusted access。

本文不提供自动卸载脚本，避免误删整个组织的访问角色。

## 常见问题

### `AccessDenied` on `sts:AssumeRole`

依次检查：

1. 源 Permission Set 是否允许目标 Role ARN。
2. 目标 Role Principal 的源账号是否正确。
3. `SourceRoleArnPattern` 里是否有一个模式匹配实际 `aws:PrincipalArn`。更新 StackSet 时是否漏传了原来的模式。
4. `OrganizationId` 是否属于当前组织。
5. SCP 是否拒绝 `sts:AssumeRole`。

### Stack instance 出现 `FAILED`

```bash
aws cloudformation list-stack-set-operation-results \
  --profile org-a-management-admin \
  --region cn-north-1 \
  --stack-set-name ServiceScreenerRole \
  --operation-id <operation-id> \
  --call-as SELF \
  --output table
```

常见原因：

- 目标账号已有同名 `ServiceScreenerRole`
- 同一账号部署了两个 Region
- SCP 拒绝创建 IAM Role 或附加策略
- Source role ARN pattern 或 Organization ID 参数不合法
- StackSets trusted access 未启用

### `StackInstancesNotEmptyException`

先删除 Stack instances，确认操作完成，再删除 StackSet。不要直接关闭 trusted access 或手工删除 StackSets service-linked role。

### Scanner 无法创建标记栈

检查目标角色中的 inline policy、Stack 名称是否以 `ssv2-` 开头，以及 SCP 是否允许 `cloudformation:CreateStack` 和 `DeleteStack`。不要扩大为 `cloudformation:*`。

## 审计建议

- CloudTrail 记录 `AssumeRole`、StackSets 和成员账号 CloudFormation 操作。
- 在扫描汇总中记录 Organization ID、OU 和目标账号，但不要记录临时凭证。
- 定期检查 StackSet drift 和 failed instances。
- Permission Set 和模板变更必须经过代码评审。
- 不要把 `ExternalId` 当作内部组织访问的主要边界；明确 Principal、`aws:PrincipalArn` 和 `aws:PrincipalOrgID` 才是核心限制。

## 参考资料

- [Create StackSets with service-managed permissions](https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html)
- [Activate trusted access for StackSets](https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html)
- [Manage automatic deployments](https://docs.amazonaws.cn/en_us/AWSCloudFormation/latest/UserGuide/stacksets-orgs-manage-auto-deployment.html)
- [Reference IAM Identity Center permission-set roles safely](https://docs.amazonaws.cn/en_us/singlesignon/latest/userguide/referencingpermissionsets.html)
- [STS AssumeRole and role-chaining duration](https://docs.amazonaws.cn/en_us/STS/latest/APIReference/API_AssumeRole.html)
- [Assume-role credential provider](https://docs.amazonaws.cn/en_us/sdkref/latest/guide/feature-assume-role-credentials.html)

以上 AWS 文档内容已重新表述以符合引用要求。
