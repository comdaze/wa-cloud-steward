[English](./README.md)

# Service Screener for AWS Global and China

面向 AWS commercial `aws` partition 全球区域和 AWS China `aws-cn` partition 北京、宁夏区域的资源扫描、风险汇总与完整 Well-Architected Review 工具。

本项目基于 [AWS Samples Service Screener v2](https://github.com/aws-samples/service-screener-v2)，增加了：

- `aws-cn` partition、北京和宁夏区域适配
- 单账号和 CSV 多账号批量扫描
- HTML、Excel、JSON 和独立 Markdown 总结报告
- 实时 AWS Well-Architected Framework 目录
- Cloud Foundations 与六大 WA 支柱完整清单
- 架构、流程和业务访谈问卷
- Full、Quick、Pillar 和 Lens Review
- 可供 Kiro 及 Agent Skills 兼容 harness 调用的 `/aws-service-screener` Skill
- 完整 BP 覆盖、证据引用、风险矩阵和中国区适用性验证

> **安全提示：扫描报告包含账号 ID、资源名称和未修复安全发现。报告只能保存在受控环境中，不得部署到公网。**

## 首先安装 Skill

仓库只维护一个厂商中立的标准 Agent Skills 包：

```text
skills/aws-service-screener/
```

克隆完整仓库后，优先使用当前 harness 自带的 Skill 安装器或导入界面，并选择这个目录。复制到哪个发现目录、如何注册和如何升级，由 harness 自己管理。

- **Claude Code：**通过 Claude 的 Skill 机制安装或注册本地 `skills/aws-service-screener/`。
- **Codex：**使用原生 Skill installer，指定本地目录或仓库中的 Skill 路径。
- **WorkBuddy：**使用 **Upload Skill** 或本地 Skill 导入，选择标准 Skill 包。
- **Kiro：**安装为项目级/用户级 Skill，或由 custom agent 引用标准 `SKILL.md`。
- **其他 harness：**只要支持 Agent Skills `SKILL.md` 格式，就导入同一个目录。

Skill 会调用仓库代码，因此不能只安装 Skill 后删除或隐藏完整仓库。Harness 必须能通过文件系统和终端访问完整 checkout。

### 可选 fallback 安装器

如果 harness 没有方便的原生安装能力，可以使用项目提供的兼容安装助手：

```bash
python3 scripts/install_skill.py --target kiro --scope project
python3 scripts/install_skill.py --target claude --scope project
python3 scripts/install_skill.py --target codex --scope project
python3 scripts/install_skill.py --target workbuddy --scope project

# 其他发现目录
python3 scripts/install_skill.py \
  --target custom \
  --destination /path/to/harness/skills
```

使用 `--scope user` 可安装为当前用户全局 Skill；使用 `--replace` 更新此前由该助手安装的副本。助手会写入 `_install.json`，让复制后的 Skill 能定位完整仓库。默认目录如下：

| Harness | 项目级安装目录 | 用户级安装目录 |
|---|---|---|
| Kiro | `.kiro/skills/aws-service-screener` | `~/.kiro/skills/aws-service-screener` |
| Claude Code | `.claude/skills/aws-service-screener` | `~/.claude/skills/aws-service-screener` |
| Codex | `.agents/skills/aws-service-screener` | `~/.agents/skills/aws-service-screener` |
| WorkBuddy | `workbuddy/skills/aws-service-screener` | `~/.workbuddy/skills/aws-service-screener` |

发现目录可能随 harness 版本变化。应优先采用该 harness 的最新原生文档；路径不同可以使用 `--destination`。参考 [Kiro Skills](https://kiro.dev/docs/skills.md)、[Claude Agent Skills](https://platform.claude.com/docs/en/agent-sdk/skills)、[Codex Skills](https://developers.openai.com/codex/skills) 和 [WorkBuddy Skills](https://intl.cloud.tencent.com/ind/document/product/1316/84503)。

安装后重新启动或新建 harness session，再通过该 harness 的正常 Skill 界面按名称调用。Kiro 中使用：

```text
/aws-service-screener
```

示例：

```text
使用 bjs profile 扫描北京和宁夏，不执行整改。
```

```text
使用 accounts.csv 批量扫描全部 enabled 账号，失败后继续，不执行整改。
```

```text
对最新扫描结果执行完整 WA Review；分析可用 IaC，缺少证据时标为 Cannot Determine。
```

## 自己手工执行扫描

如果你只想在终端自行执行 Scanner，**不需要安装 Agent Skill**。按以下顺序操作即可。

### 1. 克隆并准备环境

```bash
git clone https://github.com/comdaze/service-screener-agent-skill.git
cd service-screener-agent-skill
umask 077

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/unzip_botocore_lambda_runtime.py
python3 skills/aws-service-screener/scripts/check_dependencies.py
```

仓库是私有仓库，需要预先配置 GitHub 认证。

### 2. 准备 AWS profile

优先使用临时凭证或联合身份 profile。Profile 必须解析到准备扫描的目标账号。不要把凭证写入仓库或批量 CSV。

```bash
aws configure list-profiles
aws sts get-caller-identity --profile PROFILE --region REGION
```

AWS 中国区返回的 ARN 必须以 `arn:aws-cn:` 开头；commercial AWS 返回 `arn:aws:`。

### 3. 配置扫描权限

Profile 对应的角色需要：

- 当前 partition 的 AWS 托管 `ReadOnlyAccess`
- `cloudformation:CreateStack`
- `cloudformation:DeleteStack`

不需要 AdministratorAccess。两个 CloudFormation 权限只用于 Scanner 的临时空 `ssv2-*` 标记栈。这是推荐的最小权限配置；如果你更愿意用已有的更大权限角色（包括 AdministratorAccess），也可以扫描。详见 [AWS 权限](#aws-权限)。

### 4. 执行扫描

AWS 中国区，北京和宁夏：

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile PROFILE \
  --regions cn-north-1,cn-northwest-1 \
  --acknowledge-empty-marker-stack
```

Commercial AWS 示例：

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile PROFILE \
  --regions us-east-1,us-west-2 \
  --acknowledge-empty-marker-stack
```

Launcher 会自动使用 `.venv`。在 macOS 上会自动选择顺序模式，避免进程池挂起。完整账号扫描可能需要几十分钟或更长时间。

### 5. 查看报告

每次运行都在 `reports/` 下生成独立目录，`reports/latest` 指向最近一次运行，历史报告不会被覆盖。`<account-dir>` 为 `<account-id>-<profile>`：

```text
reports/latest/run-summary.md
reports/latest/<account-dir>/html/index.html
reports/latest/<account-dir>/summary-report.zh-CN.md
reports/latest/<account-dir>/remediation-report.zh-CN.md
```

`run-summary.md` 末尾说明了每份报告的用途。整改时，如果做过 WA 评审，先看 `wa-review/wa-review.zh-CN.md` 决定修复顺序，再点评审里的 R 编号跳到 `remediation-report.zh-CN.md`，查修复方法和受影响资源。没做 WA 评审时，按整改报告各支柱的高风险问题（HRI）开始。

本地打开 HTML：

```bash
open reports/latest/<account-dir>/html/index.html       # macOS
xdg-open reports/latest/<account-dir>/html/index.html   # Linux desktop
```

不要把报告上传到公开网站。临时标记栈会自动删除；删除失败时 Scanner 会返回错误，并在日志中给出栈名称。CloudFormation 检查会跳过标记栈；如果发现不止一个，会给出警告，说明有之前的扫描没删掉的标记栈。

## 目录

- [自己手工执行扫描](#自己手工执行扫描)
- [工作方式](#工作方式)
- [安装](#安装)
- [AWS 权限](#aws-权限)
- [单账号扫描](#单账号扫描)
- [多账号批量扫描](#多账号批量扫描)
- [报告产物](#报告产物)
- [Well-Architected Review](#well-architected-review)
- [Agent Skill](#agent-skill)
- [常用参数](#常用参数)
- [限制与结果解释](#限制与结果解释)
- [开发与验证](#开发与验证)

## 工作方式

项目包含两个互补部分。

### Service Screener

使用 AWS SDK 调用 `Describe`、`Get`、`List` 等 API，确定性地盘点资源并运行配置检查。适合：

- 扫描实际 AWS 账号
- 定期重复检查
- 定位受影响资源
- 比较整改前后结果
- 为 WA Review 提供 `Verified live` 证据

### Well-Architected Review

结合 Scanner 结果、代码、IaC、架构说明和访谈答案，对当前 AWS WA 目录执行完整评估。适合：

- 判断每个 BP 的实施状态
- 识别需要架构、流程和业务访谈的项目
- 分析跨支柱权衡
- 生成风险排序和整改计划

Scanner 的 `PASS` 只能作为支持证据，不能单独证明整个 WA BP 已实施。

## 安装

### 前提条件

| 组件 | 用途 | 版本 |
|---|---|---|
| macOS 或 Linux（含 EC2） | 全部功能。AWS 中国区没有 CloudShell | Windows 未测试 |
| Python | Scanner 和 Skill 启动脚本 | 3.10 或更高。3.9 仍能运行，但 boto3 已于 2026-04-29 停止支持 3.9 |
| `requirements.txt` 中的 Python 包 | Scanner | 见下表 |
| Node.js 和 npm | Cloudscape UI（默认开启） | Node `^20.19.0 \|\| >=22.12.0`（见 `cloudscape-ui/.nvmrc`）。使用 `--no-cloudscape` 时不需要 |
| AWS CLI v2 | `aws sso login`、StackSet 部署脚本 | 推荐安装 |
| git | 克隆和更新仓库 | 较新版本即可 |
| cfn-lint、cfn-guard | 仅用于校验组织 StackSet 模板 | 已测试 cfn-lint 1.61.0、cfn-guard 3.3.0 |
| AWS 凭证 | 扫描 | 每个账号一个 shared-config profile；AWS 中国区需要独立的 `aws-cn` 凭证 |

Python 包（`requirements.txt`）：

| 包 | 用途 |
|---|---|
| `boto3`（≥1.35） | 所有 AWS API 调用 |
| `packaging` | 引擎版本比较（ElastiCache） |
| `XlsxWriter`、`openpyxl` | `workItem.xlsx` 和 Findings 页面 |
| `requests` | 需要访问公共端点的服务检查 |
| `multiprocess` | macOS 上的进程池 |
| `python-dateutil` | IAM 凭证时长检查 |
| `feedparser`、`bleach` | 内容增强（`--beta`） |
| `simple-term-menu` | `scripts/organizationAccountsInit.py` 的账号选择菜单 |
| `netaddr` | 上游声明的依赖，当前代码未导入 |
| `pytest`、`hypothesis`、`beautifulsoup4` | 仅用于测试 |

Cloudscape 依赖（`cloudscape-ui/package-lock.json`，用 `npm ci` 安装）：

- React 18 和 `react-router-dom`；
- `@cloudscape-design/components` 和 `@cloudscape-design/global-styles`；
- `recharts`；
- Vite 8 和 `vite-plugin-singlefile`，用于构建单文件报告。

Vite 的原生打包组件只能在上面列出的 Node 版本上安装。

网络访问：

- 所扫描 partition 的 AWS 服务端点；
- `docs.aws.amazon.com`，用于 WA catalog 漂移检查和实时 WA 评审；
- npm registry，首次构建 Cloudscape 时需要。在中国大陆可以用 `npm config set registry https://registry.npmmirror.com` 加速。

### 检查前提条件

`scripts/check_dependencies.py` 检查以上全部内容，不安装也不修改任何东西。它可以用任意 Python 3.8+ 运行，检查 Python 包时使用项目 `.venv` 的解释器，也就是启动脚本实际使用的那个：

```bash
python3 skills/aws-service-screener/scripts/check_dependencies.py
python3 skills/aws-service-screener/scripts/check_dependencies.py --profile bjs --region cn-north-1 --network
python3 skills/aws-service-screener/scripts/check_dependencies.py --no-cloudscape   # Node.js 变为可选
python3 skills/aws-service-screener/scripts/check_dependencies.py --build-cloudscape --json
```

每个失败或警告项都会给出修复命令。有必需项失败时，脚本以状态 1 退出。`--profile` 只调用 STS `GetCallerIdentity`；`--network` 只向上面两个公共地址发送 HTTPS GET 请求。

### 安装 Python 环境

```bash
git clone https://github.com/comdaze/service-screener-agent-skill.git
cd service-screener-agent-skill

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/unzip_botocore_lambda_runtime.py
```

私有仓库需要先配置 GitHub SSH 或 HTTPS 认证。

### Cloudscape UI

Skill 启动脚本默认生成 Cloudscape，并始终同时生成 AdminLTE 报告（`index-legacy.html`）。扫描时会自动安装和构建前端；如需提前准备：

```bash
cd cloudscape-ui
npm ci
npm run build
cd ..
```

缺少 Node.js 或构建失败时，扫描仍会成功，`index.html` 为 AdminLTE 首页，运行汇总会标出 Cloudscape 未生成。使用 `--no-cloudscape`（或清单中 `cloudscape=false`）可跳过构建。

## AWS 权限

### 使用已有报告

以下操作不调用 AWS，不需要 IAM 权限：

- 重新生成 Summary
- Full/Quick/Pillar/Lens Review
- 验证或渲染 WA Review

实时刷新 WA 目录只需要访问公开的 `docs.aws.amazon.com`。

### 扫描一个账号

推荐使用专用临时或联合身份角色，只授予下面的权限。这是最佳实践，不是硬性要求：已有的更大权限角色（包括 `AdministratorAccess`）也能扫描。两种情况下 Scanner 发出的读调用相同，权限越大，只是会话泄露时的影响越大。

需要：

1. AWS 托管 `ReadOnlyAccess`

```text
AWS China:    arn:aws-cn:iam::aws:policy/ReadOnlyAccess
Commercial:   arn:aws:iam::aws:policy/ReadOnlyAccess
```

2. 临时空 CloudFormation 标记栈权限

```text
cloudformation:CreateStack
cloudformation:DeleteStack
```

Scanner 创建一个名为 `ssv2-*` 的空栈用于审计。模板不会创建实际资源。扫描结束后在 `finally` 中请求删除；如果删除 API 调用失败，扫描返回失败。

部分检查可能受以下因素限制：

- 目标区域没有对应 API
- 中国区暂不支持某项功能
- Support Plan 不包含某项 API
- SCP、permissions boundary 或显式 Deny

遇到这些情况应记录为覆盖不足，不应扩大权限直到检查“变绿”。

详细说明见：

```text
skills/aws-service-screener/references/iam-permissions.md
```

### 跨账号

使用 assume-role profile 时：

- 源身份只对具体目标扫描角色拥有 `sts:AssumeRole`
- 目标角色配置可信主体和必要的 ExternalId
- 目标角色使用 `ReadOnlyAccess` 加临时标记栈权限
- 不允许 `sts:AssumeRole` 的 Resource 为 `*`
- 不要把 Access Key、Secret Key、Session Token 或 ExternalId 写入批量 CSV

## 单账号扫描

推荐通过项目 Skill launcher 运行。它会自动选择项目虚拟环境，并在 macOS 上默认使用顺序模式，避免进程池挂起。

### 扫描北京和宁夏全部默认服务

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --acknowledge-empty-marker-stack
```

### 只扫描指定服务

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --services ec2,s3,iam,rds,lambda \
  --frameworks WA \
  --acknowledge-empty-marker-stack
```

### HTML 界面选项

Cloudscape 默认开启。`--beta` 是独立开关，开启后会：

- 在 AdminLTE 服务页上显示 GenAI 按钮；
- 启用内容增强，即扫描时联网抓取 AWS 最佳实践内容。

```bash
# 只生成 AdminLTE，不构建 Node.js 前端
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --no-cloudscape \
  --acknowledge-empty-marker-stack

# Cloudscape 加 beta 功能
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --beta \
  --acknowledge-empty-marker-stack
```

直接运行 `python main.py` 时，Cloudscape 和上游一样跟随 `--beta`；也可以显式指定 `--cloudscape 1` 或 `--cloudscape 0`。

### 直接运行 Scanner

```bash
source .venv/bin/activate
python -u main.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --resume 0 \
  --sequential 1
```

直接运行同样受全局扫描锁保护。

## 多账号批量扫描

批量扫描不要求 AWS Organizations。每个账号可以使用：

- 独立 AWS profile
- 已在 `~/.aws/config` 配置好的 assume-role profile

Organizations 适合大规模场景，可用于账号/OU 清单、StackSets 统一角色部署和集中安全治理，但不是运行批量扫描的前置条件。

需要在一个 Organization 的目标 OU 中批量创建最小权限 `ServiceScreenerRole` 时，使用经过中国区 CloudFormation 验证的 [Organizations StackSets 部署方案](./usecases/organization-scan/README.zh-CN.md)。方案包含默认只读预检的部署脚本、自动覆盖新账号、更新、验证、回滚和故障排查步骤。

Identity Center 角色再次 AssumeRole 属于 role chaining，单次目标会话最多一小时。[组织扫描](#组织扫描) runner 会按账号即时 AssumeRole，并使用可自动刷新的凭证。旧 `--crossAccounts 1` 会缓存固定 STS 凭证，不适合排队时间或单账号扫描超过一小时的场景。

### 批量清单

复制示例：

```bash
cp skills/aws-service-screener/assets/accounts.example.csv accounts.csv
chmod 600 accounts.csv
```

字段：

| 字段 | 必需 | 说明 |
|---|---:|---|
| `enabled` | 否 | 是否执行该行 |
| `profile` | 是 | AWS shared-config 或 assume-role profile |
| `account_id` | 是 | 预期 12 位账号 ID |
| `partition` | 是 | `aws` 或 `aws-cn` |
| `regions` | 是 | 分号分隔的区域 |
| `services` | 否 | `DEFAULT` 或分号分隔的服务 |
| `frameworks` | 否 | `DEFAULT`、`WA` 等 |
| `beta` | 否 | GenAI 按钮和内容增强（默认 `false`） |
| `cloudscape` | 否 | 是否生成 Cloudscape UI（默认 `true`） |
| `disable_custom_pages` | 否 | 是否关闭 TA/COH 等自定义页面 |
| `worker_counts` | 否 | 单账号内部 worker 数 |
| `output_name` | 否 | 该账号的批次目录名 |
| `organization_id` | 否 | 仅作为报告元数据 |
| `organizational_unit` | 否 | 仅作为报告元数据 |
| `notes` | 否 | 备注 |

示例：

```csv
enabled,profile,account_id,partition,regions,services,frameworks,beta,disable_custom_pages,worker_counts,output_name,organization_id,organizational_unit,notes
true,bjs-prod,111122223333,aws-cn,cn-north-1;cn-northwest-1,DEFAULT,DEFAULT,false,false,4,china-prod,o-example,ou-example-prod,Production account
true,bjs-dev,444455556666,aws-cn,cn-north-1;cn-northwest-1,ec2;s3;iam;lambda,WA,false,true,2,china-dev,o-example,ou-example-dev,Development account
```

CSV 只允许预定义字段，并拒绝常见凭证字段。

### 校验清单

`--dry-run` 不调用 AWS：

```bash
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --dry-run
```

### 执行批量扫描

```bash
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --max-concurrent-accounts 2 \
  --acknowledge-empty-marker-stack \
  --continue-on-error
```

默认同时扫描两个账号。可根据本机 CPU/内存和 AWS API 容量调整 `--max-concurrent-accounts`，设为 `1` 即逐账号执行。

批量扫描会：

1. 使用项目 venv 中的 boto3 解析 profile
2. 验证实际 STS Account 和 ARN partition
3. 将预期账号和 partition 传入 Scanner 再次验证
4. 为每个账号隔离 `__fork`、报告、缓存、日志和 `output.zip`，成功后删除
5. 同时执行最多 `--max-concurrent-accounts` 个账号
6. 验证 Summary 中的账号和区域
7. 只在验证通过后发布该账号报告

输出结构（单账号、批量和组织扫描相同）：

```text
reports/
├── latest -> <run-id>
└── <run-id>/
    ├── run-summary.json / run-summary.md
    ├── organization-plan.json            # 只有组织扫描才有
    └── <output-name>/                    # 单账号扫描为 <account-id>-<profile>
        ├── html/index.html               # 解压好的 HTML 报告，可直接打开
        ├── report.zip                    # 同一份报告，便于分享
        ├── summary-report.json / .md / .zh-CN.md
        ├── remediation-report.json / .md / .zh-CN.md
        ├── api-full.json
        ├── scan.log
        └── wa-review/                    # 由 wa_review.py 生成
```

运行 ID 包含微秒时间戳和随机后缀，已存在的显式 `--output-dir` 会被拒绝。运行目录权限为 0700，文件为 0600。失败的账号会保留 `.scanner-work/`，用于排查和断点续扫。

## 组织扫描

组织扫描对每个 AWS Organization 只使用一个源 profile，通常是管理账号或委托管理员账号中的 Identity Center Permission Set。Runner 会先用 Organizations 发现账号，然后在每个成员账号的扫描任务启动时才 AssumeRole 到成员角色（`role_name`，默认为 `ServiceScreenerRole`）。

权限方案二选一：

- **推荐（最小权限）**：部署 `ServiceScreenerRole`，源 Permission Set 只给最小权限，见下文。
- **沿用已有权限**：如果组织已经在管理账号使用管理员 Permission Set、在成员账号使用 `OrganizationAccountAccessRole`，在清单里设置 `role_name=OrganizationAccountAccessRole`，用这个管理员 profile 作为源即可，不需要部署任何东西。Organizations 只在它创建的账号里自动建这个角色，受邀加入的账号可能没有，扫描会报 AccessDenied；管理账号默认也没有这个角色。

推荐方案的前提：

- 成员账号已部署 `ServiceScreenerRole`，可以使用 [Organizations StackSets 部署方案](./usecases/organization-scan/README.zh-CN.md)。
- 源 Permission Set 只需要 `organizations:DescribeOrganization`、`organizations:ListAccounts`，按 OU 过滤时还需要 `organizations:ListParents`，以及对成员 `ServiceScreenerRole` 的 `sts:AssumeRole`。

### 组织清单

```bash
cp skills/aws-service-screener/assets/organizations.example.csv organizations.csv
chmod 600 organizations.csv
```

| 字段 | 必需 | 说明 |
|---|---:|---|
| `profile` | 是 | 该组织的源 profile |
| `organization_id` | 是 | 预期 Organization ID，会与 `DescribeOrganization` 结果核对 |
| `partition` | 是 | `aws` 或 `aws-cn` |
| `regions` | 是 | 分号分隔的区域 |
| `management_account_id` | 否 | 预期管理账号，填写后会核对 |
| `role_name` | 否 | 成员账号角色名，默认为 `ServiceScreenerRole`；沿用已有权限时可填 `OrganizationAccountAccessRole` |
| `organizational_units` | 否 | 根 ID 或 OU ID，包含子 OU；为空时扫描整个组织 |
| `include_accounts` | 否 | 只扫描这些账号；不存在或非 ACTIVE 的账号会直接报错 |
| `exclude_accounts` | 否 | 排除这些账号 |
| `management_account` | 否 | `exclude`（默认）或 `assume-role` |
| `services`、`frameworks`、`beta`、`cloudscape`、`disable_custom_pages`、`worker_counts` | 否 | 与账号批量清单含义相同 |
| `output_prefix` | 否 | 账号输出目录前缀，默认为 Organization ID |

管理账号默认排除，因为 service-managed StackSets 和 Organizations 都不会在管理账号创建成员角色。如果在管理账号单独部署了同名角色，设置 `management_account=assume-role`。也可以把管理账号作为普通批量清单的一行扫描，profile 可以是它自己的只读 Permission Set，也可以是已有的管理员源 profile。

### 校验、预览和执行

```bash
aws sso login --sso-session org-a

# 只校验清单，不调用 AWS
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --manifest ./organizations.csv --dry-run

# 只调用 STS 和 Organizations 只读 API，打印将扫描和跳过的账号
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --manifest ./organizations.csv --discover-only

# 执行
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --manifest ./organizations.csv \
  --max-concurrent-accounts 2 \
  --acknowledge-empty-marker-stack \
  --continue-on-error
```

`--max-concurrent-accounts` 是所有组织合计的账号并发数。

### 凭证与一小时限制

Runner 为每个账号生成一个 assume-role profile：

```ini
[profile service-screener-o-exampleorga-444455556666]
source_profile = org-a-screener
role_arn = arn:aws-cn:iam::444455556666:role/ServiceScreenerRole
role_session_name = service-screener-<batch>
duration_seconds = 3600
```

这些 profile 写在一份临时的 AWS config 副本中，文件权限为 0600，运行结束后删除，其中不含任何密钥或 token。Botocore 会把它们解析为可自动刷新的 AssumeRole 凭证，因此：

- 不会在开始时一次性 Assume 所有账号，排队的账号不会提前过期。
- 单账号扫描超过一小时时，凭证会在到期前自动续期，前提是源 Identity Center 会话仍然有效。

### 输出与重试

输出目录与账号批量扫描相同，另外多出：

- `organization-plan.json`：冻结的账号计划，记录每个组织选中和跳过的账号及原因。
- `run-summary.md`：多出 Organizations 汇总、跳过账号列表和需要重试的账号列表。

源 SSO 会话过期等原因导致部分账号失败时，重新登录后只重跑未成功的账号。存在 checkpoint 的账号会从断点继续：

```bash
aws sso login --sso-session org-a
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --resume-batch reports/<run-id> \
  --acknowledge-empty-marker-stack
```

## 报告产物

Skill 启动脚本（`run_scan.py`、`run_batch.py`、`run_org_scan.py`）把每个账号发布到 `reports/<run-id>/<account-dir>/`，结构见“执行批量扫描”一节。HTML 页面位于 `html/aws/<account-id>/`，下表中的报告文件同时复制到账号目录。直接运行 `python main.py` 保持上游行为，仍写入 `adminlte/aws/<account-id>/` 和 `output.zip`。

主要文件：

| 文件 | 用途 |
|---|---|
| `index.html` | HTML 首页 |
| `<service>.html` | 服务级检查结果 |
| `WA.html` | 当前 WA 目录和自动证据映射 |
| `workItem.xlsx` | Excel 工作项 |
| `api-full.json` | 完整检查和受影响资源证据 |
| `summary-report.md` | 独立、适合人工阅读的总结（英文） |
| `summary-report.zh-CN.md` | 同一份总结的中文版，检查项标题保留英文 |
| `remediation-report.md` / `.zh-CN.md` | 按 AWS Well-Architected Tool 改进计划的格式组织：各支柱下列出高风险（HRI）和中风险（MRI）最佳实践，并链接官方实施指南；每个最佳实践下，每类未通过检查对应一份整改意见（问题说明、变更影响、命令模板、按区域统计的受影响数）；具体资源列在附录中。包含资源标识 |
| `summary-report.json` | Harness 可读取的稳定总结结构，`coverage_gaps` 列出未能执行的检查 |
| `report-ui.json` | 记录生成了哪种 HTML 界面（Cloudscape 和/或 AdminLTE） |
| `slow_checks.log` | 慢检查记录 |
| `error.txt` | 非致命内部错误，若存在 |

`summary-report` 不在顶层 finding 中复制资源名称。资源级明细只保留在 `api-full.json`。

成功完成并生成 Summary/WA 产物后，相关权限为：

```text
reports/<run-id>/   0700
账号报告文件         0600
wa-review/*         0600
```

扫描在 Summary 生成前中断时，早期临时文件可能受当前 shell 的 `umask` 控制。处理敏感账号时建议先运行 `umask 077`；批量输出和成功生成的 Summary/WA 产物会再次强制收紧权限。

打开报告：

```bash
open reports/latest/<account-dir>/html/index.html       # macOS
xdg-open reports/latest/<account-dir>/html/index.html   # Linux desktop
```

重新生成 Summary 和整改报告，不调用 AWS：

```bash
source .venv/bin/activate
python -m utils.SummaryReport reports/latest/<account-dir>/api-full.json
python -m utils.RemediationReport reports/latest/<account-dir>/api-full.json
```

## Well-Architected Review

WA Review 支持：

| 模式 | 范围 |
|---|---|
| `full` | 冻结目录中的全部 Question 和 BP |
| `quick` | 全部 Question，不生成 BP ledger |
| `pillar` | 指定支柱的全部 Question 和 BP |
| `lens` | 外部获取并验证的 Lens manifest |

默认从官方实时 TOC 获取并冻结目录：

```text
https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json
```

离线模式只能使用仓库内经过验证的：

```text
frameworks/WA/catalog.json
```

### 准备 Full Review

```bash
python3 skills/aws-service-screener/scripts/wa_review.py prepare \
  --summary-report reports/latest/<account-dir>/summary-report.json \
  --api-full reports/latest/<account-dir>/api-full.json \
  --repository /path/to/workload/repository \
  --workload-name "Workload name" \
  --workload-description "Business purpose and architecture scope" \
  --business-criticality high \
  --mode full \
  --output-dir reports/latest/<account-dir>/wa-review
```

生成：

```text
wa-review/
├── corpus-source.json
├── review-packet.json
├── interview-questionnaire.md
├── interview-answers.template.json
└── wa-review.template.json
```

填写访谈答案后，以 `--interview-answers` 重新准备 packet：

```bash
cp reports/latest/<account-dir>/wa-review/interview-answers.template.json \
   reports/latest/<account-dir>/wa-review/interview-answers.json
chmod 600 reports/latest/<account-dir>/wa-review/interview-answers.json

python3 skills/aws-service-screener/scripts/wa_review.py prepare \
  --summary-report reports/latest/<account-dir>/summary-report.json \
  --api-full reports/latest/<account-dir>/api-full.json \
  --repository /path/to/workload/repository \
  --interview-answers reports/latest/<account-dir>/wa-review/interview-answers.json \
  --workload-name "Workload name" \
  --workload-description "Business purpose and architecture scope" \
  --business-criticality high \
  --mode full \
  --output-dir reports/latest/<account-dir>/wa-review
```

### 证据状态

每个 Question/BP 只能使用：

```text
Implemented
Partially Implemented
Not Implemented
Not Applicable
Cannot Determine
```

证据来源只能使用：

```text
Verified live
Observed in code/IaC
User stated
Not observed within declared scope
Cannot determine
```

规则：

- 没有证据时使用 `Cannot Determine`
- `Not Implemented` 必须有明确负面证据
- 代码证据必须引用 frozen repository 中的有效行号
- Scanner 证据必须引用 packet 中存在的 service/check ID
- 访谈证据必须引用已绑定且非空的回答
- Question 状态和风险不能低于其 BP rollup
- 每个有风险的 BP 必须被 Finding 覆盖
- 中国区整改必须是 `Verified in target partition` 或 `Partition-neutral`

### 验证和渲染

Harness 填写 `wa-review.json` 后：

```bash
python3 skills/aws-service-screener/scripts/wa_review.py validate \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json

python3 skills/aws-service-screener/scripts/wa_review.py render \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json \
  --output reports/latest/<account-dir>/wa-review/wa-review.md
# 同时生成 wa-review.zh-CN.md；每个发现都列出整改步骤、验证方法和回滚方案
```

评审中的 R 编号会渲染成指向整改报告对应条目的链接。渲染时还会用 `remediation-report.json` 重建同语言的整改报告 Markdown，在开头注明修复顺序以 WA 评审为准。两份报告保持分开：评审决定优先级且不含资源名，整改报告列出每类问题的修复方法和资源清单。

Validator 会拒绝：

- 缺失、重复、多出或非规范 ID
- 缩减 frozen corpus
- 修改 bundled catalog 或外部 Lens manifest
- 非法状态、风险或证据来源
- 不存在的代码文件、行号、Scanner check 或访谈答案
- 与 BP 不一致的 Question/Finding
- 未覆盖的风险 BP
- 风险矩阵不一致
- 未验证的中国区整改建议
- 绑定的整改报告中不存在的 R 编号，以及 `prepare` 之后重新生成过的整改报告（R 编号可能已变化）

## Agent Skill

标准 Skill 位置：

```text
skills/aws-service-screener/
```

仓库根目录本身不是所有 harness 都能自动发现的 Skill 路径。请先按 README 开头运行 `scripts/install_skill.py`，然后重启对应 harness。安装副本会记录完整仓库路径，并把请求路由到 scan、batch、summary 或 review 工作流。没有单独批准时，Skill 不会执行整改。

Skill 使用标准 `SKILL.md` 包结构，但不同 harness 有各自的发现目录。完整仓库仍然是运行时依赖，不能只复制 Skill 文件夹后删除仓库。

## 常用参数

### 服务和框架

```bash
python main.py --regions cn-north-1 --services s3
python main.py --regions cn-north-1,cn-northwest-1 --services rds,iam
# 仅用于 commercial aws partition；aws-cn 必须显式指定区域
python main.py --regions ALL --services ALL

# AWS 中国区
python main.py --profile bjs --regions cn-north-1,cn-northwest-1 --services ALL
python main.py --regions cn-north-1 --frameworks WA
```

默认服务列表见：

```text
utils/ArguParser.py
```

### 标签过滤

```bash
python main.py \
  --regions cn-north-1 \
  --tags 'env=prod%department=platform,security'
```

### Suppression

```bash
python main.py \
  --regions cn-north-1 \
  --services s3 \
  --suppress_file ./suppressions.json
```

示例：

```json
{
  "metadata": {
    "version": "1.0",
    "description": "Approved exceptions"
  },
  "suppressions": [
    {
      "service": "s3",
      "rule": "BucketReplication"
    },
    {
      "service": "s3",
      "rule": "BucketVersioning",
      "resource_id": ["Bucket::example-name"],
      "reason": "Documented exception with expiry"
    }
  ]
}
```

详见 [Suppressions](./docs/Suppressions.md)。

### 关闭自定义页面

```bash
python main.py \
  --regions cn-north-1 \
  --services ec2,s3,rds \
  --disable-custom-pages 1
```

这会跳过 Trusted Advisor、Cost Optimization Hub、Findings 聚合和 Modernize 页面，适合快速检查或 CI。

### 恢复中断扫描

```bash
# 强制恢复；scope 必须与 checkpoint 一致
python main.py --regions cn-north-1 --services sagemaker --resume 1

# 强制重新开始
python main.py --regions cn-north-1 --services sagemaker --resume 0
```

如果不指定 `--resume`，Scanner 发现匹配的未完成 checkpoint 时会交互询问。后台或 batch 任务应显式使用 `--resume 0` 或 `1`。

### 并发

```bash
# 独立账号之间并行（默认值：2）
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --max-concurrent-accounts 4 \
  --acknowledge-empty-marker-stack

# 单个账号内按服务并行
python main.py --regions cn-north-1 --workerCounts 4
python main.py --regions cn-north-1 --sequential 1
```

`--max-concurrent-accounts` 控制账号级并发。每个账号使用独立工作目录，中间证据和报告压缩包不会相互覆盖。`workerCounts` 单独控制账号内的服务级并发；两者的组合决定本机资源占用和 AWS API 请求量。

## 限制与结果解释

- Service Screener 是指导工具，不是合规认证或漏洞利用验证工具。
- Finding 数是失败检查类型或 check-resource 引用数，不等于唯一漏洞数。
- 一个资源可能命中多条检查。
- `PASS` 不证明完整 WA BP 已实施。
- AWS-owned key、AWS-managed key 和 customer-managed key 应按数据分类选择；“未使用 CMK”不总等于“未加密”。
- Multi-AZ、跨区域复制、MFA Delete、Object Lock、365 天日志保留、Lambda DLQ/Tracing 和 Arm64 不适合机械地应用到所有资源。
- 账号级扫描不能自动识别 workload 边界、业务关键级别、RTO/RPO、成本目标和风险接受。
- 中国区服务、API 和功能与 commercial AWS 存在差异；未执行检查必须报告为覆盖不足。
- 中国区不提供的服务，其检查列在 `summary-report.zh-CN.md` 的“覆盖缺口”中，不作为发现。例如 Amazon Bedrock 控制面、Cognito 用户池、Amazon Macie 和 Route 53 Domains。
- 中国区成本页面：
  - Trusted Advisor 需要商业版或企业版支持计划。
  - Cost Optimization Hub 在中国区不提供，因此始终记为覆盖缺口。
  - 可以改用 Cost Explorer 的规格调整建议和 Savings Plans 建议，以及 Compute Optimizer。
- 报告中的 CLI、SSM、IaC 和策略建议都需要 owner 审批、测试、监控和回滚计划。

## 故障排查

### macOS 扫描停滞

使用 Skill launcher，或直接指定：

```bash
python main.py --regions cn-north-1 --sequential 1
```

### 扫描锁冲突

出现 “Another Service Screener process” 时，说明另一个扫描正在使用同一工作目录。直接扫描默认使用仓库根目录，因此直接扫描之间仍然互斥；批量扫描为每个账号分配独立工作目录，可以并行。等待冲突扫描结束，或为已授权的独立扫描指定不同的 `--work-dir`，不要删除锁文件。

### Profile 指向错误账号

批量扫描会在创建标记栈前验证 Account 和 partition。修正 `~/.aws/config` 或 CSV，不要绕过验证。

### Marker stack 删除失败

扫描会返回失败。检查 `cloudformation:DeleteStack` 权限和 CloudFormation 事件，再清理确认属于 Scanner 的空 `ssv2-*` 栈。

### 中国区 API 不可用

查看扫描日志。区域不支持、API 被禁用和权限不足是不同情况，不要通过授予管理员权限来隐藏产品可用性差异。

## 开发与验证

运行测试：

```bash
source .venv/bin/activate
python -m pytest -q
```

验证 Framework 和 Reporter：

```bash
python scripts/validate_frameworks.py
python scripts/validate_reporter.py
```

刷新 WA catalog：

```bash
python -m frameworks.WA.catalog
```

构建 Cloudscape UI：

```bash
cd cloudscape-ui
npm ci
npm run test:run
npm run build
```

上游同步基线和排除项见 [UPSTREAM.md](./UPSTREAM.md)。

## 安全、贡献与许可

- 使用前阅读 [DISCLAIMER](./docs/DISCLAIMER.md)
- 贡献指南：[CONTRIBUTING.md](./CONTRIBUTING.md)
- 行为准则：[CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- 开发指南：[DevelopmentGuide.md](./docs/DevelopmentGuide.md)
- License：Apache-2.0
