# 阶段 3：门户详细设计

| 项 | 内容 |
|---|---|
| 状态 | 草案 v0.3，待评审 |
| 日期 | 2026-12-10（北京时间） |
| 上游 | [监控智能体门户需求方案](./monitoring-portal.zh-CN.md) v1.1，[阶段 1](./monitoring-phase1.zh-CN.md)，[阶段 2](./monitoring-phase2.zh-CN.md) |
| 范围 | PRT-1 至 PRT-7：登录和角色、视图、报告、配置、双语、审计、通知渠道 |
| 代码位置 | 后端 `usecases/monitoring/portal/backend/`，前端在现有 `cloudscape-ui/` 上扩展（`cloudscape-ui/src/portal/`），CDK 加在 `usecases/monitoring/src/infra/` |
| 修订 | v0.2 根据评审修改：SAML 登录状态改存服务端并补会话固定、开放重定向、CSRF、登出和 IdP 发起的处理；报告改为只服务沙箱内的单文件 HTML，zip 不再整体解压；权限矩阵对齐需求第 4 节；两人规则用 Identity Store 用户 ID 跨门户和 CLI 比较；审计改为只追加；补全 VPC 终端节点、CSP、i18n 和测试；联网核实了 Identity Center 和 Cloudscape 的相关行为（第 12 节列出仍未核实的点）。v0.3 按实现（`a3f87cd`）更新：NameID 改为用户邮箱，AuthnRequest 不带 `NameIDPolicy`，查用户时先按用户名、再按邮箱（4.1、4.2、9、10.1、10.2、12）；测试环境可选的公网入口写成明确的例外（2、3.1、4.3、9、10.1、10.2）；例外的两人规则只在应用层执行，列为残余风险（6.3） |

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
| 入口 | 内部 ALB，只开 443，用客户的域名和 ACM 证书。没有公网入口（测试环境的例外见 3.1） |
| 登录 | 后端作为 SAML 2.0 SP，接入 Identity Center 客户管理的 SAML 应用，只支持 SP 发起（4.1）。库用 `python3-saml`（依赖 `xmlsec1`，在镜像里安装），版本锁定 |
| 组和角色 | SAML 断言只用于确认身份。Identity Center 的 SAML 属性映射没有组属性（已核实，见第 12 节），组从 Identity Store API 读取，再按 Settings 里的映射算出门户角色 |
| 规范身份 | 全部"谁做的"统一用 Identity Store 的 `UserId`。NameID 是用户的邮箱，登录时用 `GetUserId` 换成 `UserId`（4.2） |
| 会话 | 服务端会话存 DynamoDB，Cookie 只带随机会话 ID，表里只存它的哈希 |
| 身份传递 | 门户后端用自己的任务角色访问 AWS。操作者记 `UserId`，不用 IAM 身份 |
| 镜像构建 | 扩展阶段 1 的 CodeBuild 项目，构建门户镜像，按 digest 部署 |

## 3. 架构

```mermaid
flowchart LR
  U[浏览器<br/>客户内网] -->|HTTPS 443| ALB[内部 ALB<br/>客户证书]
  ALB --> APP[门户容器 ECS Fargate<br/>FastAPI + 静态前端]
  U <-->|SAML 重定向| IDC[IAM Identity Center<br/>SAML 应用]
  APP -->|GetUserId / ListGroupMembershipsForMember| IDS[Identity Store API]
  APP --> DDB[(阶段 1 表<br/>+ Sessions / Audit / Settings)]
  APP --> S3[(报告桶 runs/)]
  APP -->|InvokeFunction| DISP[Dispatcher<br/>手动触发、重试]
  APP -->|InvokeAgentRuntime 阶段 4| AG[智能体 Runtime]
  CT[CloudTrail trail<br/>MCP Runtime 数据事件] --> S3T[(trail 桶)] --> AUD[AuditIngest Lambda] --> DDB
```

### 3.1 网络

- 部署参数：`PortalVpcId`、`PortalSubnetIds`（私有子网，至少两个 AZ）、`PortalAllowedCidrs`（客户内网网段，写进 ALB 安全组）、`PortalDomainName`、`PortalCertificateArn`、`IdentityStoreId`、`IdentityStoreRegion`（4.2）。
- ALB 安全组只放行 `PortalAllowedCidrs` 的 443；任务安全组只放行来自 ALB 安全组的 8080。这是默认配置，测试环境的例外见本节最后一条。
- Identity Center 实例只在一个 Region（需求第 8 节：cn-north-1）。门户建议部署在同一 Region。部署在别的 Region 时，`identitystore` 的调用要出到实例所在 Region，不能用本 VPC 的终端节点，只能经 NAT 或对端 VPC 的终端节点。
- 出站：客户 VPC 没有出口时，栈按参数 `CreateVpcEndpoints=true` 创建下表的终端节点。
- 中国区终端节点服务名有两种前缀，不能只靠 `com.amazonaws.<region>.<service>` 拼。2026-12-07 用 `bjs` 账号 `describe-vpc-endpoint-services` 查到（cn-north-1、cn-northwest-1 相同）：

  | 前缀 | 服务 |
  |---|---|
  | `cn.com.amazonaws.<region>.` | `lambda`、`sts`、`ecr.api`、`ecr.dkr`、`s3`（接口）、`sqs`、`states`、`cloudformation`、`monitoring` |
  | `com.amazonaws.<region>.` | `identitystore`、`kms`、`secretsmanager`、`scheduler`、`logs`、`dynamodb`、`s3`（网关）、`ecs`、`sso`、`bedrock-agentcore`、`bedrock-agentcore-control` |

  CDK 用 `ec2.InterfaceVpcEndpointAwsService`（它按分区处理前缀），不要手写服务名；部署前用 `describe-vpc-endpoint-services` 做一次检查。

| 类型 | 服务 | 用途 | 条件 |
|---|---|---|---|
| 网关 | `s3` | 报告、导出，以及 ECR 镜像层 | 关联任务子网的路由表 |
| 网关 | `dynamodb` | 全部表 | 关联任务子网的路由表 |
| 接口 | `ecr.api`、`ecr.dkr` | 拉取镜像 | 总是 |
| 接口 | `logs` | 容器日志 | 总是 |
| 接口 | `secretsmanager` | IdP 元数据、SP 密钥、Webhook 密钥 | 总是 |
| 接口 | `sts` | 任务角色凭证和跨账号调用 | 总是 |
| 接口 | `lambda` | 调 Dispatcher、Alert 测试 | 总是 |
| 接口 | `scheduler` | 读计划的 schedule 状态（6.3） | 总是 |
| 接口 | `sqs` | 读 PlanSync DLQ（6.3） | 总是 |
| 接口 | `kms` | 表、桶、密钥使用客户管理的 KMS 密钥时 | 阶段 1 的 `KMS_KEY_ARN` 非空 |
| 接口 | `identitystore` | 登录和刷新角色 | 门户与 Identity Center 同 Region 时（两个中国区 Region 都提供，2026-12-07 已查） |
| 接口 | `bedrock-agentcore` | 调智能体 | 阶段 4 |

- 终端节点配置：每个接口终端节点放在 `PortalSubnetIds`，开启私有 DNS（VPC 要开启 DNS 解析和 DNS 主机名）；单独一个终端节点安全组，只允许任务安全组访问 443。
- 服务名和 DNS 名从分区推导，不手写。中国区服务名以 `describe-vpc-endpoint-services` 返回的为准，部分服务的前缀可能与 Global 不同，CDK 提供覆盖参数（12）。
- 成本：接口终端节点按"每个节点、每个 AZ、每小时"计费。按 us-east-1 公开价（约 0.01 美元/小时，未在本次核价）估算，11 个节点 × 2 个 AZ 每月约 160 美元，中国区价格不同，部署时核价。客户 VPC 已经有 NAT 时，选 NAT（`CreateVpcEndpoints=false`）通常更便宜，代价是出站走公网路径，要由客户的出口策略放行上述服务域名。
- DNS：客户把 `PortalDomainName` 指向 ALB（私有托管区或企业 DNS），栈输出 ALB 的 DNS 名称。
- ALB 访问日志写到栈创建的 S3 桶（参数 `EnableAlbAccessLogs`，默认 `true`），用于事后追查登录失败和异常访问。
- **测试环境例外（不得用于生产）**：门户栈有三个默认关闭的开关，供没有客户内网、没有 NAT 的测试账号使用（`usecases/monitoring/src/infra/monitoring/portal_stack.py`；下面是部署时的环境变量名，见 `usecases/monitoring/portal/DEPLOY.zh-CN.md`）：
  - `PORTAL_INTERNET_FACING=true`：ALB 改为 internet-facing；子网有到互联网网关的路由时，从公网可以连到它（入站仍只放行 `PortalAllowedCidrs`）。与第 2 节的"没有公网入口"、需求方案的"只在客户内网访问"和 10.2 第 8 项都不符。
  - `PORTAL_ALLOW_HTTP=true`：增加 80 端口的 HTTP 监听器，ALB 安全组同时对 `PortalAllowedCidrs` 放行 80。这个监听器直接转发到门户，不是跳转到 HTTPS，页面以明文传输，与第 2 节"只开 443"不符。服务器本身不拒绝 HTTP 请求，也不检查请求经 HTTPS 还是 HTTP 到达。浏览器不会在 HTTP 请求里发送带 `Secure` 的会话和登录 Cookie（`__Host-` 前缀），ACS 地址也是 `https://`，所以用浏览器登录和操作仍要走 HTTPS。4.3 的 `Host`、`Origin` 和 CSRF 令牌检查是防跨站请求的，不是传输检查：持有会话 Cookie 的脚本或代理可以自己带上这些请求头，经 80 端口明文发出任何请求（包括修改类请求），会话 Cookie 和 CSRF 令牌也随之以明文传输。
  - `PORTAL_PUBLIC_TASKS=true`：Fargate 任务分配公网 IP，与 10.2 第 8 项（没有公网 IP）不符。能不能从公网直接连到任务，取决于任务安全组（见下）。

  2026-12-08 在 global 测试账号验证登录时，用的就是 internet-facing 的 ALB（`docs/retros/portal-idc-saml-login.zh-CN.md`）。使用条件：只在测试账号里用；`PortalAllowedCidrs` 只放测试者自己的公网地址（`/32`）；测试结束后改回默认。这些条件没有代码强制：代码不会阻止在生产环境打开这些开关，只拒绝以 `0.0.0.0/` 开头的网段（`PortalConfig.validate`），所以生产部署前要确认三个开关都是默认值。另有两个部署辅助开关：`PORTAL_LISTENERS_ENABLED=false` 临时去掉监听器，用于内部 ALB 和 internet-facing ALB 互换（一个目标组不能同时挂在两个 ALB 上）；`PORTAL_TASK_SECURITY_GROUP_ID` 复用已有的任务安全组。栈自己创建的任务安全组只放行来自 ALB 的 8080；复用已有安全组时，栈只往里加一条入站规则（来自 ALB 的 8080），不检查原有的规则。原有规则如果放行了别的来源，任务就能绕过 ALB 被直接访问（打开 `PORTAL_PUBLIC_TASKS` 时可能来自公网），4.3 里"来源 IP 取 `X-Forwarded-For` 最后一项"的前提也就不成立。

### 3.2 新增的表

| 表 | 键 | 内容 | 保留 |
|---|---|---|---|
| Sessions | `pk`：`SESS#<sha256(session_id)>`、`AUTHN#<AuthnRequest ID>`、`ASRT#<断言 ID>` | 会话：`UserId`、显示名、门户角色、CSRF 令牌、创建时间、最近访问时间、`expires_at`；登录状态：返回路径、绑定 Cookie 的哈希；断言：重放标记 | TTL 删除，但代码一律检查 `expires_at`（4.3） |
| Audit | PK `DAY#<yyyy-mm-dd>`，SK `<时间>#<事件 ID>#<phase>`；GSI `ByActor`（`actor`、`time`）；GSI `BySession`（`mcp_session_id`、`time`） | 事件类型、操作者、对象、`phase`（`intent`、`result`、`reconcile`）、结果、前后值摘要 | 一年，启用 PITR 和删除保护 |
| Settings | `key` | 角色映射、通知渠道名单、模型配置的非密钥部分（阶段 4） | 一直保留 |

IAM 和表策略（不依赖表上的资源策略措辞，以任务角色的权限为准）：

| 表 | 任务角色允许 | 说明 |
|---|---|---|
| Plans | `GetItem`、`Query`、`PutItem`、`UpdateItem`、`DeleteItem` | 读写都经门户；删除计划先写审计（7.1） |
| Exceptions | `GetItem`、`Query`、`PutItem`、`UpdateItem` | 不给删除 |
| Sessions、Settings | 读写和删除 | |
| Audit | 只有 `PutItem`、`Query`、`TransactWriteItems` 里的 `PutItem` | 没有 `UpdateItem`、`DeleteItem`；表上再加显式 Deny（7.1） |

## 4. 登录和角色（PRT-1）

### 4.1 SAML

| 项 | 值 |
|---|---|
| SP Entity ID | `https://<PortalDomainName>/saml/metadata` |
| ACS URL | `https://<PortalDomainName>/saml/acs`（HTTP-POST 绑定） |
| Application start URL | `https://<PortalDomainName>/saml/login`（让访问门户里的应用图标也走 SP 发起，见下） |
| NameID | 应用属性 `Subject` 映射为 `${user:email}`，格式 `emailAddress`（2026-12-08 实测可登录，见 `docs/retros/portal-idc-saml-login.zh-CN.md`）。SP 元数据声明的 NameID 格式也是 `emailAddress`（`usecases/monitoring/portal/backend/portal/saml.py`）。NameID 不是 `UserId`（4.2） |
| AuthnRequest | 不带 `NameIDPolicy`：带上时 Identity Center 拒绝登录（2026-12-08 实测，同一份复盘），NameID 格式由应用的 `Subject` 映射决定 |
| 属性 | `email` = `${user:email}`，`name` = `${user:name}` |
| IdP 元数据 | 客户在 Identity Center 创建应用后下载，部署时作为参数 `IdpMetadataSecretArn`（Secrets Manager）传入 |
| SP 密钥 | 部署时生成，存 Secrets Manager。Identity Center 不校验 AuthnRequest 的签名，所以不签 AuthnRequest，SP 密钥只用于元数据和将来的断言加密 |

**只支持 SP 发起。**

1. 未登录访问任何页面时，跳到 `/saml/login?next=<相对路径>`。后端生成 AuthnRequest，把 `{AuthnRequest ID, 返回路径, 绑定值的哈希}` 写进 Sessions 表（`AUTHN#<ID>`，TTL 10 分钟，一次性）。
2. `RelayState` 只放这个 ID，不放任何可被篡改的内容；同时下发绑定 Cookie `__Host-portal_login`（随机值，`Secure`、`HttpOnly`、`SameSite=None`、`Max-Age=600`）。`SameSite=Lax` 的 Cookie 不会随 Identity Center 域发来的跨站 POST 一起发送，所以状态不能放在 Lax Cookie 里；服务端状态加上 `SameSite=None` 的绑定 Cookie，既能到达 ACS，也能防登录 CSRF（攻击者用自己的断言登录受害者浏览器）。
3. `/saml/acs` 校验：签名、受众、`InResponseTo` 必须等于库里 `AUTHN#<ID>` 且条件删除成功（保证只用一次）、绑定 Cookie 的哈希与记录一致、有效期（允许 2 分钟时钟偏差）、断言 ID 未被用过（`ASRT#<ID>`，TTL 10 分钟）。没有 `InResponseTo` 的断言（IdP 发起）一律拒绝并写 `login_denied`。
4. 校验通过后：**重新生成会话 ID**（不沿用任何登录前的 Cookie），写会话，下发会话 Cookie，删除绑定 Cookie，303 跳到返回路径。
5. 返回路径只接受本站相对路径：必须以单个 `/` 开头，不允许 `//`、`\`、控制字符或带协议；不通过则回首页。
6. `/saml/acs` 是跨站 POST，不带 CSRF 令牌，在 CSRF 检查中单独豁免；其他修改类请求都检查（4.3）。

**IdP 发起**：Identity Center 默认可以从访问门户的应用图标直接向 ACS 发送未经请求的断言（IdP 发起）。这种断言没有 `InResponseTo`，门户拒绝它；用 Application start URL 指向 `/saml/login`，图标点击就变成 SP 发起，用户感觉不到区别。

### 4.2 组到角色

登录成功后，后端：

1. 用 NameID 调 `identitystore:GetUserId`（`IdentityStoreId`，`AlternateIdentifier.UniqueAttribute`）得到 `UserId`：先按 `AttributePath=userName` 查；查不到、并且 NameID 含 `@` 时，再按 `AttributePath=emails.value` 查（`usecases/monitoring/portal/backend/portal/roles.py` 的 `IdentityDirectory.user_id`）。`GetUserId` 只接受这两个属性路径（第 12 节）。不要把 NameID 直接当 `MemberId`。
   - 前提：Identity Store 里每个邮箱只属于一个用户，并且没有哪个用户的 `userName` 等于另一个用户的邮箱。代码先按 `userName` 查：如果用户 A 的 `userName` 恰好是用户 B 的邮箱，B 登录时会被识别成 A。两个用户邮箱相同时 `GetUserId` 怎样返回，没有核实（第 12 节）。
2. 调 `ListGroupMembershipsForMember`（`MemberId.UserId`），得到组 ID。
3. 按 Settings 里的映射算出角色。

- 客户端用 `IdentityStoreRegion` 和 `IdentityStoreId` 两个部署参数；它们是 Identity Center 实例的属性，不能从门户所在 Region 推导。
- 规则（单一来源）：**角色映射以 Settings 表为准**，管理员在 `/settings` 修改（需求第 4 节）；部署参数 `ViewerGroupIds`、`OperatorGroupIds`、`ApproverGroupIds`、`AdminGroupIds` 只在 Settings 里还没有映射时作为初始值写入一次。
- 有效权限是各角色的并集，**任何角色都隐含查看者**：只在审批人组或管理员组的用户也能看总览和报告。

  | 门户角色 | 来源 | 说明 |
  |---|---|---|
  | 查看者 | 映射里的 `viewer` 组，或任一其他角色 | |
  | 运维 | `operator` 组 | |
  | 审批人 | `approver` 组 | 可以和运维叠加 |
  | 管理员 | `admin` 组 | 只管门户配置（4.4） |

- **防锁定**：保存映射前校验 `admin` 组非空，且调用者本人在新的 `admin` 组里；否则 400。映射变更写审计（`settings_update`，含新旧映射）。应急：部署参数 `RoleMappingOverride=true` 时，用部署参数覆盖 Settings 并写审计，用完改回 `false`。
- 不在任何映射组里的用户登录后看到"没有权限"页面，不建会话。
- 组成员关系每 15 分钟刷新一次（会话里记 `roles_checked_at`）。**刷新失败时拒绝，不继续沿用旧角色**：`GetUserId` 或 `ListGroupMembershipsForMember` 出错、被限流或超时，该请求返回 503，会话保留；连续失败超过 15 分钟的宽限（即旧角色最多再用到 `roles_checked_at` + 15 分钟）后，所有请求按无权限处理。用户被移出组后，最长 15 分钟内失去对应权限；用户在 Identity Center 被删除时 `GetUserId` 失败，同样失去访问。
- 已知风险：被禁用或离职但仍在组内的用户，门户会话最长保持到绝对超时（默认 8 小时，可调小）；门户读不到 Identity Center 的会话状态。需要更严的客户把 `PortalAbsoluteTimeoutMinutes` 调到 60 到 120。
- 用组 ID 而不是组名映射：组名可以被改，ID 不变。管理员页面显示组名（`DescribeGroup`）。
- 为什么不用 SAML 属性传组：官方文档列出的可映射属性都是 `${user:...}` 用户属性，没有组；AWS re:Post 的回答也说明 `${user:groups}` 不被支持（第 12 节已核实）。所以组一律走 Identity Store API。

### 4.3 会话

- 会话 Cookie：`__Host-portal_session`，`Secure`、`HttpOnly`、`SameSite=Lax`，值为 256 位随机数。库里只存 `sha256(session_id)`。
- 空闲超时 30 分钟，绝对超时 8 小时，都可由部署参数调整。**过期以代码检查为准**：每个请求读到会话后先比较 `expires_at` 和 `last_access`，DynamoDB TTL 只用来清理，删除最长可能延迟 48 小时。`last_access` 每分钟最多写一次（条件更新：只有超过 60 秒才写），避免每个请求一次写入。
- **登出**：`POST /saml/logout`（要求 CSRF 令牌，`GET` 不处理）删除会话和 Cookie，然后显示"已退出门户"页面。Identity Center 不支持客户管理应用的 SAML 单点登出：它不会向 SAML 应用发送登出请求，也不处理来自外部 IdP 的单点登出（第 12 节已核实）。所以登出只结束门户会话；页面提示"Identity Center 登录仍有效，需要完全退出请在访问门户中退出"，并给出访问门户的链接。不要在设计里依赖 Identity Center 的登出地址。
- 所有修改类请求（POST、PUT、DELETE）要求请求头 `X-CSRF-Token` 等于会话里的令牌（豁免：`/saml/acs`，4.1），并且：
  - `Origin`（没有则取 `Referer`）必须等于 `https://<PortalDomainName>`；`Host` 必须等于 `PortalDomainName`，否则 403。
  - 请求体只接受 `application/json`。
- 登录限速：`/saml/login`、`/saml/acs` 按来源 IP 限速（每分钟 20 次，超出 429）；ACS 校验失败按 IP 累计，超过阈值暂时拒绝。默认单个任务，计数放内存；`PortalDesiredCount` 大于 1 时每个任务各计各的，这是已知的粗略做法（shortcut：限速不跨任务共享，需要更严时改用 DynamoDB 计数）。
- 响应头：
  - `Content-Security-Policy`：`default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`。Cloudscape 在运行时给元素写内联 `style` 属性，而 CSP 的 nonce 管不到样式属性，所以 `style-src` 需要 `'unsafe-inline'`；脚本仍然只允许同源，没有内联脚本。`frame-src 'self'` 用来在门户内嵌入报告 iframe（6.2）。
  - `Strict-Transport-Security`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: same-origin`。
  - 报告路径（`/reports/.../html`）使用单独的一套头（6.2）。
- 来源 IP 取 ALB 追加在 `X-Forwarded-For` 最后的一项，不信客户端自己带的值（任务安全组只放行 ALB，所以这一项可信；复用已有任务安全组时这一前提要另外确认，见 3.1）。

### 4.4 权限矩阵

后端每个 API 声明需要的角色，由一个装饰器统一检查，前端只据此隐藏按钮。判断时先算有效权限（4.2：并集，任何角色隐含查看者）。矩阵与需求第 4 节一致：管理员只管门户配置。

| 操作 | 查看者 | 运维 | 审批人 | 管理员 |
|---|---|---|---|---|
| 看总览、趋势、发现、报告 | ✓ | ✓ | ✓ | ✓ |
| 导出发现 CSV | ✓ | ✓ | ✓ | ✓ |
| 下载 `scan.log` | | ✓ | | |
| 管理扫描计划、手动触发、重试 | | ✓ | | |
| 提交例外 | | ✓ | | |
| 审批例外（不能审批自己的） | | | ✓ | |
| 通知渠道、角色映射、模型配置 | | | | ✓ |
| 查看审计 | | | ✓ | ✓ |

- "运维及以上"指运维。需求没有给管理员运维权限，同一个人既要配置门户又要管理计划时，在两个组里都加上。
- 只有审批人、管理员能查看审计：需求第 5.3 节只要求记录，没有规定谁能看，这是设计取值，评审时确认（12）。
- 需求第 4 节里"查看者可向智能体提问"属于阶段 4，本阶段不实现（11）。

## 5. 后端 API

所有接口在 `/api/v1/` 下，返回 JSON。列表接口统一用 `cursor` 和 `limit`，游标签名方式与阶段 2 相同。

| 接口 | 方法 | 角色 | 说明 |
|---|---|---|---|
| `/me` | GET | 任意 | 用户、角色、CSRF 令牌（不含语言偏好，语言只存浏览器，8.1） |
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
| `/reports/{run}/{account}/{name}` | GET | 查看者（`scan.log` 为运维） | 报告文件（6.2） |
| `/exceptions` | GET、POST | 查看者、运维 | 列表、提交 |
| `/exceptions/{id}/decision` | POST | 审批人 | 批准或拒绝 |
| `/settings/*` | GET、PUT | 管理员 | 角色映射、通知渠道 |
| `/audit` | GET | 审批人、管理员 | 按时间、操作者、会话查询 |
| `/saml/login`、`/saml/acs`、`/saml/logout`、`/saml/metadata` | GET、POST、POST、GET | 无需登录 | 4.1、4.3 |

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
- 导出：CSV 在后端生成，写到 `exports/<UserId>/<时间>.csv`（S3 生命周期 1 天），通过后端下载接口返回，不用预签名 URL。每次导出写审计，导出行数上限 5 万行。

### 6.2 报告（PRT-3）

**可下载范围**：后端代理读取 S3 对象再返回，浏览器不直接访问 S3。限定为阶段 1 的 `ACCOUNT_ARTIFACTS` 和 `trend-summary.*`，名称不在列表里返回 404。其中 `scan.log` 可能含账号细节和凭证错误信息，只给运维（4.4）；其余文件对查看者开放。

**HTML 报告：只服务一个自包含的单文件页面。** 方案对比：

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. 同源，只服务 `report.zip` 里的入口页 `index.html`，不提供子资源，加沙箱和严格 CSP（采用） | 不需要第二个域名和证书；和仓库里的 `vite-plugin-singlefile` 做法一致；沙箱内没有门户 Cookie 可用 | 入口页不是自包含时，页面会缺资源；此时只能下载 zip（12） |
| B. 独立来源（如 `reports.<域名>`）加一次性令牌 | 可以服务多文件报告 | 客户要多配一个域名和证书，要做令牌签发、绑定用户、过期和回收 |

采用 A。响应头（只用于 `/reports/{run}/{account}/html`，覆盖 4.3 的全局头）：

- `Content-Security-Policy: sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'`。`sandbox` 且不带 `allow-same-origin`，文档是 opaque origin，读不到门户的 Cookie 和 API；`connect-src 'none'` 让它连 `fetch('/api/v1/...')` 也发不出去；不带 `allow-top-navigation`、`allow-forms`、`allow-popups`。
- `frame-ancestors 'self'`：要在门户页面里嵌 iframe，这一条路径必须从全局的 `'none'` 放宽到 `'self'`，只放宽这一个路径。门户的其他页面仍是 `'none'`。
- 门户里的 iframe 同时写 `sandbox="allow-scripts"` 属性（双重保险），`src` 指向这个路径。
- `X-Content-Type-Options: nosniff`、`Content-Disposition: inline`、`Cache-Control: private, no-store`。
- 报告内容含扫描到的资源名和标签，由账号内用户控制，按不可信内容处理，所以才用沙箱加 `connect-src 'none'`，而不是依赖报告本身干净。

**读取 `report.zip` 不整体解压**（任务只有 1 GB 内存）：

1. 把 `report.zip` 从 S3 下载到容器的临时磁盘文件（不进内存），压缩包大小上限 200 MB。
2. 用 `zipfile` 打开，只读 `index.html` 这一个条目，流式返回（块读取），不解压其余条目。
3. 限制：条目总数 ≤ 2000；入口条目声明大小 ≤ 50 MB；实际读取字节也检查，超过声明或上限立即中止；压缩比（解压大小/压缩大小）≤ 100；全部条目声明大小之和 ≤ 500 MB；拒绝符号链接（`external_attr` 指示）、绝对路径、含 `..` 的名称、重复名称。
4. 并发信号量：同时处理的 zip 请求最多 2 个，超出排队（最多等 5 秒，之后 503）。临时文件用完即删，启动时清理残留。
5. 备选：由扫描完成后的 Lambda 预解压到 S3 的 `html/` 前缀。当前不做，真有大量多文件报告需求时再做（11）。

Markdown 报告在前端渲染，原文下载也提供。渲染用 `react-markdown` 加 `rehype-sanitize`：不启用原始 HTML，不渲染图片，链接只允许 `http`、`https` 和相对路径，外链加 `rel="noopener noreferrer"`；不使用 `dangerouslySetInnerHTML`。Markdown 内容来自扫描结果（资源名等），按不可信输入处理。

### 6.3 配置（PRT-4）

- **扫描计划**：表单对应阶段 1 的计划字段，保存前调后端校验，错误逐字段显示。保存后写 Plans 表，由 PlanSync 同步到 Scheduler；页面显示 PlanSync 的结果（读 Scheduler 的 schedule 状态和 PlanSync DLQ 里该计划的最近错误）。
- **例外**：运维提交，审批人批准或拒绝。两人规则在门户和 CLI 之间要一致，做法如下：
  - 例外记录新增 `requested_by_idc_user` 和 `approved_by_idc_user`，值是 Identity Store 的 `UserId`（规范身份）。原有的 `requested_by`、`approved_by` 继续保留：门户写 `portal:<UserId>`，CLI 写 IAM 身份 ARN。
  - CLI 路径：从会话 ARN `AWSReservedSSO_<permission set>_<id>/<用户名>` 取出用户名，用 `GetUserId` 换成 `UserId`；CLI 提交和审批脚本都要补这一步（改阶段 1 的脚本和 `exceptions.py`：`create`、`decide` 增加规范身份参数）。
  - `decide` 同时比较规范身份和原字符串，任一相同就拒绝。**任何一方的规范身份缺失时，批准一律拒绝**（fail closed），例如不是经 Identity Center 登录的 IAM 身份。拒绝（reject）不受此限。
  - 并发：写入使用条件 `status = 'pending'`（`put_exception` 的 `expected_status='pending'`），两个审批人同时点击只有一个成功。
  - 阶段 1 里的例外只用 IAM 身份比较，门户上线后升级为上述规则；这是对阶段 1 代码的改动，随阶段 3 一起交付。
  - **残余风险：两人规则只在应用层执行。** 上面的检查都在门户和 CLI 的代码里（`usecases/monitoring/src/shared/monitor/exceptions.py` 的 `decide`）。例外表的资源策略只限制谁能写（阶段 1 的 `ConfigWriterArns` 加上 Watchdog 角色，`usecases/monitoring/src/infra/monitoring/stack.py` 的 `config_policy`），不检查写了什么。所以任何配置写入者都可以直接写一条 `status=active` 的例外，`approved_by_idc_user` 等字段也由写入者自己填。部署门户时，门户任务角色 `ServiceScreenerPortalTask` 也要加进写入者名单（`usecases/monitoring/portal/DEPLOY.zh-CN.md`），所以门户后端的缺陷同样能绕过规则。Dispatcher 导出例外时只看 `status` 和 `expires_at`（`exceptions.py` 的 `is_effective`），这样写入的例外在下一次运行就生效。能发现它的只有事后审计：CloudTrail 数据事件（阶段 1 第 8 节，还没有在客户账号里验收，见阶段 1 第 12 节）。门户的 Audit 表只记录经过门户的操作。当前没有检测：没有任何组件检查"`active` 但缺少 `approved_by_idc_user`"或"审批人等于提交人"的例外。`ConfigWriterArns` 应只放门户任务角色和少数运维角色。

### 6.4 通知渠道（PRT-7，P1）

- 管理员在页面上新建 Webhook 渠道：类型、名称、URL、签名密钥。后端校验主机白名单（阶段 1 的 `alerts.validate_webhook`，主机固定为各平台的域名），写入 Secrets Manager `service-screener-monitor/webhook/<名称>`。保存后显示"已配置"，不再显示 URL 和密钥。
- **名称规则**：`^[a-z0-9][a-z0-9-]{1,62}$`，后端校验后再拼密钥名，不接受 `/`、`.` 等字符。
- **删除和重建**：`DeleteSecret` 用最短的 7 天恢复期，期间同名密钥不能新建。同名重建时，后端先看密钥是否处于待删除状态；是的话 `RestoreSecret` 再 `PutSecretValue`。不用 `ForceDeleteWithoutRecovery`。
- **DNS 重绑定**：白名单只校验主机名。保存时解析一次，发送时（Alert Lambda）再解析一次：解析结果落在私有、环回、链路本地（含 169.254.169.254）或保留地址段就拒绝，连接用解析出的 IP 并保留原主机名做 SNI 和证书校验。这是对阶段 1 `alerts.py` 发送路径的补充。
- "发送测试消息"按钮调 Alert Lambda 的测试模式，只发到这一个渠道。
- 门户任务角色对这个前缀有 `CreateSecret`、`PutSecretValue`、`DescribeSecret`、`DeleteSecret`、`RestoreSecret`，没有 `GetSecretValue`。

## 7. 审计（PRT-6）

### 7.1 门户事件

| 事件 | 内容 |
|---|---|
| `login`、`login_denied`、`logout`、`session_expired` | `UserId`（登录失败时为空）、来源 IP、User-Agent |
| `plan_create`、`plan_update`、`plan_delete`、`run_trigger`、`run_retry` | 计划 ID、新旧 revision、变更字段 |
| `exception_submit`、`exception_decide` | 例外 ID、结论 |
| `export`、`report_download` | 范围、行数或文件名 |
| `settings_update`、`channel_create`、`channel_delete` | 改了哪一项（不含密钥）；角色映射变更含新旧值 |
| `agent_invoke`、`proposal_*`、`execution_*` | 阶段 4 |

**只追加**。Audit 表里的记录从不更新，一次操作写两条：

1. `intent`：操作开始前写（`PutItem`，条件 `attribute_not_exists` 防覆盖）。写失败时操作不执行，返回错误。
2. `result`：操作结束写，`ok` 或 `failed`，带同一个事件 ID。

- **配置类写入**（计划、例外审批、设置）：配置写和 `result` 记录放进同一个 `TransactWriteItems`，要么都成功，要么都不成功，不留下"配置已改但审计没有"的状态。事务失败时单独写一条 `failed` 的 `result`。
- **非 DynamoDB 的操作**（调 Dispatcher、写 Secrets Manager）：先写 `intent`，执行，再写 `result`。执行成功但写 `result` 失败，操作不会被撤销，日志里报警，由对账补记。
- **读类事件**（`report_download`、`export`）：先写 `intent` 再返回内容，不写 `result`。
- **对账**：每小时一个 Lambda 扫最近 24 小时只有 `intent` 没有 `result` 且超过 15 分钟的事件，追加一条 `reconcile` 记录标为"结果未知"（仍是新增，不改原记录）。审计页面显示这个标记。
- **权限**：任务角色只有 `PutItem`、`Query`。表上再加显式 Deny `UpdateItem`、`DeleteItem`，对象是除 TTL 服务以外的所有主体。Audit 表启用 PITR 和删除保护，保留一年，用 TTL 过期。
- 每条同时写结构化日志。

### 7.2 MCP 审计查询

- 这条链路依赖阶段 2 的 CloudTrail trail（高级事件选择器 `resources.type = AWS::BedrockAgentCore::Runtime`）。需求第 8 节已实测：trail 把数据事件投递到 S3，约 5 到 6.5 分钟后出现；事件里有 `userIdentity.arn`、`mcpSessionId`、状态码、来源 IP；`requestParameters` 为空，**没有工具名**。
- **主路径**：trail 桶的对象创建事件触发 `AuditIngest` Lambda，解析日志文件，把用户 ARN、时间、状态码、`mcpSessionId` 写进 Audit 表（`BySession` 索引用 `mcpSessionId`）。已实测可投递，不依赖 EventBridge。
- **可选的低延迟路径**：CloudTrail 官方文档称 trail 记录的事件会进入 EventBridge（文档以 S3 数据事件为例），AgentCore Runtime 数据事件和中国区是否也一样没有核实，不作为前提（12）。验证通过后可以加 EventBridge 规则直达 `AuditIngest`。
- "调了什么"只在 Runtime 日志里：阶段 2 的 server 每次调用写一行 JSON（`mcp-session-id`、方法、工具名、参数）。CloudWatch Logs 订阅过滤器把它们送到同一个 Lambda，按 `mcp-session-id` 写到同一会话下。需求第 8 节实测 4 个会话的 `mcpSessionId` 与 server 收到的 `mcp-session-id` 一致；请求 ID 对不上，所以只能用会话 ID 对应。
- 审计页面按用户或会话 ID 查询，同时显示"谁"和"调了什么"，页面注明事件有约 5 到 7 分钟延迟。会话 ID 由客户端提供，只用于对应，不用于授权；同一会话 ID 下出现两个用户时页面标红。
- **验收项**（阶段 3 必须通过，不是假设）：
  1. 在 `bjs` 和 `global` 测试账号各做一次端到端：用 Identity Center 用户调两个工具，在审计页面按用户和会话 ID 都能查到"谁"和两个工具名。
  2. 同一会话 ID 被另一个用户使用时，页面能看到两个用户。
  3. 主路径失败（trail 未开、Lambda 报错）时页面显示"审计数据不完整"，不显示空列表。
- **兜底的成本**：主路径就是 S3 方案，新增的只有一个 Lambda 和一个日志订阅。CloudTrail 数据事件费用见需求第 8 节（每月 2000 次工具调用不到 0.1 元量级），trail 存储和 Lambda 调用可忽略；真正的成本是 trail 桶的保留和 Lambda 的维护。客户已有 trail 时，参数 `CreateMcpAuditTrail=false`（阶段 2），门户只需要读到该桶的权限。

## 8. 双语（PRT-5）

### 8.1 机制

- 新增 `cloudscape-ui/src/i18n/`：`en.json`、`zh-CN.json` 两个消息目录，`I18nProvider` React context，`t(key, params)` 函数。
- Cloudscape 组件自带文字用 `@cloudscape-design/components/i18n` 的 `I18nProvider`，只引入 `all.en` 和 `all.zh-CN` 两个消息文件，不引入 `all.all`。**版本**：`package.json` 现在是 `^3.0.0`，锁文件解析为 `3.0.1147`，该版本已核实包含 `I18nProvider` 和 `zh-CN`，并且 `zh-CN` 与 `en` 的 370 个消息键完全一致。把依赖下限改成 `^3.0.1147`；更早的 3.0.x 版本没有核对。
- 语言选择**只存浏览器**：`localStorage['portal.locale']`，不存服务端，`/me` 不返回语言偏好（需求 PRT-5）。首次访问按 `navigator.languages`，以 `zh` 开头选中文，否则英文。切换后 context 更新，所有页面立即重绘，不刷新页面。
- 日期、数字用 `Intl.DateTimeFormat`、`Intl.NumberFormat`，时区用浏览器时区，悬停显示 UTC 原值。
- 检查标题、问题说明、整改文字来自扫描器，原样显示英文，不走 `t()`（Q9）。

### 8.2 和单次运行报告共用

- 现有单次运行报告的 Cloudscape 界面（`cloudscape-ui/src/components/`）改用同一个 `t()`，消息目录在构建时打进单文件 HTML。报告没有后端也能切换语言。
- 门户和报告用同一套消息键，报告专用的键放在 `report.*` 命名空间下。
- 体积：Cloudscape 的 `all.en.json` 约 42 KB，`all.zh-CN.json` 约 42 KB（未压缩，已测）。两份都打进单文件报告会增加约 84 KB 加上自己的目录；`vite build` 后记录报告 HTML 的体积变化，体积增长不可接受时，改成只内嵌当前语言，另一种语言按需加载（上线前对照现有报告的实际体积定阈值）。

### 8.3 防遗漏

- **新增依赖**：`cloudscape-ui` 现在没有 ESLint，要加 `eslint`、`@eslint/js`、`eslint-plugin-react` 和 `eslint-plugin-i18next`，加 `eslint.config.js`，并在 CI 里运行；现有源码是 `.jsx`，规则按 JSX 配置。
- 规则 `i18next/no-literal-string`：检查 JSX 文本和属性（`header`、`description`、`placeholder`、`ariaLabel`、`ariaLabels`、`label`、`title`、`alt`）。它抓不到对象字面量里的列定义、图表标签和字符串拼接，所以再加一条 `no-restricted-syntax`：属性名为 `header`、`label`、`description`、`ariaLabel` 等且值是字符串字面量或模板字符串时报错；列定义一律写成 `useColumns(t)` 这样的函数。CI 里失败即阻止合并。
- 单元测试：
  - 两个目录的键集合相同；所有 `t()` 用到的键都存在（扫描源码）。
  - **伪本地化**：生成 `en-XA` 目录（每个值加前后标记并拉长），把每个页面用它渲染一遍，DOM 文本里没有被标记包住的文字就是漏网（扫描器原文和账号 ID 等数据列在白名单里）。
  - 把每个页面在两种语言下渲染一遍，检查没有未翻译的键名。
  - 切换语言不刷新页面：在 `cloudscape-ui/src/__tests__/` 里加用例，渲染后切换 locale，断言文字变化、组件没有被重新挂载、没有发生页面跳转。

## 9. 部署

- CodeBuild 项目增加门户镜像的构建：`docker build -f usecases/monitoring/portal/Dockerfile`。Dockerfile 分两阶段：Node 20 构建前端，Python 3.12-slim 安装 `xmlsec1` 和后端依赖，复制前端产物。
- 栈增加：ECS 集群、Fargate 服务（默认 1 个任务，参数 `PortalDesiredCount`，0.5 vCPU / 1 GB）、内部 ALB（两个子网在不同 AZ；测试环境例外见 3.1）、目标组健康检查 `/healthz`、三张新表、AuditIngest 和对账 Lambda、ALB 访问日志桶、可选终端节点。
- **可用性**：默认一个任务。部署时最小健康 100%、最大 200%，新任务先起来再停旧任务，发布不中断；任务所在 AZ 故障时，ECS 在另一个 AZ 重新拉起，期间门户不可用约几分钟。门户不在扫描和入库的路径上，不可用不影响监控本身。要更高可用性设 `PortalDesiredCount=2`（会话在 DynamoDB，不依赖粘性）。
- 部署参数：`EnablePortal`（默认 `false`，阶段 1 和 2 不受影响）、3.1 和 4 里列出的参数（`IdentityStoreId`、`IdentityStoreRegion`、`PortalAbsoluteTimeoutMinutes`、`RoleMappingOverride`、`EnableAlbAccessLogs` 等）。
- 部署后的手工步骤（文档）：在 Identity Center 创建客户管理的 SAML 应用，填 ACS URL、Entity ID 和 Application start URL，配置属性映射（`Subject` 用 `${user:email}`、格式 `emailAddress`，见 4.1），分配组；下载 IdP 元数据存入 Secrets Manager；在企业 DNS 里加记录。

## 10. 测试

### 10.1 自动化测试

- **SAML**：用测试 IdP（`python3-saml` 自签名证书）生成断言：签名错误、受众错误、过期、重放、`RelayState` 不匹配、绑定 Cookie 缺失或不匹配、`InResponseTo` 缺失（IdP 发起）都被拒绝；正常断言建立会话。
- **Identity Center 兼容**：AuthnRequest 不带 `NameIDPolicy`；NameID 为邮箱时按 `emails.value` 找到用户（`usecases/monitoring/portal/tests/test_login.py` 的 `test_authn_request_is_what_iam_identity_center_accepts`、`test_login_with_identity_center_email_name_id`）。
- **登录安全**：登录前后的会话 ID 不同（会话固定）；返回路径为 `//evil.example`、`https://evil.example`、`/\evil` 时回首页；`/saml/acs` 不要求 CSRF 令牌而其他 POST 要求；`GET /saml/logout` 不登出，`POST` 登出。
- **请求检查**：`Origin` 或 `Host` 不匹配的修改请求被拒；登录限速生效；Cookie 属性正确。
- **角色**：stub Identity Store：不在任何组拒绝登录；只在审批人组的用户也能看总览；运维能改计划，管理员（不在运维组）被拒；查看者被拒（403）；组变更 15 分钟后生效；`GetUserId` 或 `ListGroupMembershipsForMember` 出错时按 4.2 fail closed；映射修改把自己移出管理员组被拒。
- **两人规则**：同一用户在门户提交、用 CLI 路径审批（ARN 的会话名映射到同一 `UserId`）被拒；规范身份缺失时批准被拒；两个审批人并发，只有一个成功。
- **会话**：空闲和绝对超时；TTL 尚未删除的过期会话被拒；`last_access` 一分钟内只写一次。
- **数据一致**：同一份 moto 数据，门户 API 和阶段 2 MCP 工具返回相同的计数。
- **报告**：
  - 不在白名单的文件名返回 404；`scan.log` 查看者 403、运维 200。
  - zip：路径穿越（`../`）、符号链接、绝对路径、重复名称被拒；zip bomb（高压缩比、条目数过多、声明大小与实际不符）被中止且内存没有明显增长；并发超过信号量时排队或 503。
  - 响应头：报告路径的 CSP 含 `sandbox` 且不含 `allow-same-origin`，`frame-ancestors 'self'`；其他页面 `frame-ancestors 'none'`；全局 CSP 含 `style-src 'self' 'unsafe-inline'`（响应头断言）。
  - **沙箱逃逸**：在真实浏览器（Playwright）里加载一个带恶意脚本的报告，脚本尝试 `fetch('/api/v1/me')`、读 `document.cookie`、访问 `window.parent.document`、向外 `fetch`、`window.top.location=...`，全部失败或拿不到数据。
- **Markdown**：含 `<script>`、`<img onerror>`、`javascript:` 链接的输入被净化。
- **导出**：上限、审计记录、文件 1 天过期。
- **审计**：每类事件都写入 `intent` 和 `result`；写 `intent` 失败时操作不执行；配置写入和 `result` 在同一事务；用任务角色直接 `UpdateItem`、`DeleteItem` 被 IAM 拒绝；人为制造只有 `intent` 的记录，对账后出现 `reconcile`。
- **通知渠道**：名称规则、同名重建（待删除状态）、解析到私有地址被拒。
- **前端**：8.3 的检查；Cloudscape 页面在两种语言下的快照测试；`vitest` 覆盖过滤、分页、表单校验。
- **CDK**：两个分区合成；ALB 是 internal，没有 0.0.0.0/0 入站；终端节点安全组只允许任务安全组；任务角色没有 `secretsmanager:GetSecretValue` 在 webhook 前缀上；Audit 表没有 `UpdateItem` 和 `DeleteItem`。3.1 的测试环境开关打开时的模板另有用例：80 端口监听器和入站、任务公网 IP、internet-facing ALB、去掉监听器、复用任务安全组（`usecases/monitoring/tests/test_portal_infra.py`）。

### 10.2 真实账号验收

1. 测试环境没有客户域名：用自签名证书导入 ACM，私有托管区解析测试域名，测试机加信任根证书。确认 Identity Center 是否接受这个 ACS URL（12）。
2. 四种角色各一个测试用户登录，逐项验证 4.4 的权限矩阵（包括只在审批人组的用户能看总览）。
3. 确认 NameID（`${user:email}`）能用 `GetUserId` 换到 `UserId`。2026-12-08 已在 global 测试账号登录成功（`docs/retros/portal-idc-saml-login.zh-CN.md`）；用外部 IdP 作身份源的情况还没有记录。
4. 总览、趋势、发现历史的数字与 S3 原始产物和阶段 2 的 MCP 返回一致。
5. 例外从提交、审批到下一次扫描生效走通；自己审批被拒；用同一人的门户身份和 CLI 身份分别提交和审批被拒。
6. 审计页面能查到登录、计划修改、例外审批，以及某个 MCP 会话的调用者和工具（7.2 的验收项）。
7. 切换语言后所有页面的界面文字随之切换。
8. 从公网访问不通（ALB internal，没有公网 IP）。这是生产配置的验收项；3.1 的 `PORTAL_INTERNET_FACING` 或 `PORTAL_PUBLIC_TASKS` 打开时，不满足这一项。
9. 把测试用户移出组，15 分钟后（刷新周期）权限下降；人为让 Identity Store 调用失败，超过宽限后访问被拒。
10. 在 Identity Center 访问门户里点应用图标，能正常登录（走 Application start URL）；未经请求的断言被拒。

## 11. 不在本阶段

- 智能体页面（阶段 4，只预留导航入口和 `/api/v1/agent/*`）；需求里"查看者可向智能体提问"随阶段 4 实现。
- 按组限制可见的账号（Q5 决定不限制）。
- 多部署（中国区和 Global）之间的单点登录或汇总。
- 多文件 HTML 报告的内嵌浏览（独立来源加一次性令牌，或扫描后预解压到 S3）。

## 12. 实现时需要验证的点

**本次已联网核实（来源）**

| 项 | 结论 | 来源 |
|---|---|---|
| (a) SAML 断言能否传组 | 文档里自定义 SAML 应用可映射的属性都是 `${user:...}` 用户属性，没有组属性；re:Post 回答称 `${user:groups}` 不被支持。结论：用 Identity Store API 读组 | [Attribute mappings](https://docs.aws.amazon.com/singlesignon/latest/userguide/attributemappingsconcept.html)，[re:Post：SSO passing Group via Assertion](https://repost.aws/questions/QULRCugKTtSqyi1SnZtW-pjQ/sso-passing-group-via-assertion) |
| (b) `${user:subject}` 的取值 | 官方文档只把它列为可映射属性，没有定义取值；re:Post 回答称内置身份源下它是登录名，不是邮箱。没有任何来源说它等于 Identity Store 的 `UserId`，所以按用户名处理，用 `GetUserId` 换 `UserId`；实际取值仍要在测试实例上确认。**已被替代**：2026-12-08 实测后 NameID 改用 `${user:email}`（格式 `emailAddress`），登录不再依赖 `${user:subject}` 的取值（4.1、4.2） | [Attribute mappings](https://docs.aws.amazon.com/singlesignon/latest/userguide/attributemappingsconcept.html)，[re:Post](https://repost.aws/questions/QU9oF-lHS_TkmSfu4RjFhuQw/send-aws-sso-username-as-a-attribute-in-saml-assertion) |
| (c) SAML 单点登出 | Identity Center 不向使用它作 IdP 的 SAML 应用发送单点登出请求，也不支持外部 IdP 发起的单点登出。登出只清门户会话 | [re:Post：SLO support](https://repost.aws/questions/QU9vsYECbvThOJ-jGD3xZV9Q/single-logout-slo-support-for-iam-identity-center-with-entra-id-sso) |
| (d) IdP 发起登录 | 访问门户里的应用图标可以发起登录；文档说明 Application start URL 用于只支持 SP 发起的应用，流程是 SP 向 Identity Center POST `SAMLRequest`。同一页说明 Identity Center 不校验 AuthnRequest 签名。所以门户只支持 SP 发起，并设置 start URL | [应用属性](https://docs.aws.amazon.com/singlesignon/latest/userguide/appproperties.html)，[SAML 2.0 说明](https://docs.aws.amazon.com/singlesignon/latest/userguide/customermanagedapps-saml2-oauth2.html) |
| (e) `identitystore` 接口终端节点 | 文档列出服务名 `com.amazonaws.{region}.identitystore`，用于身份查询类调用；中国区文档站有同一页。**2026-12-07 已用 `bjs` 账号核实**：`describe-vpc-endpoint-services` 在 cn-north-1 和 cn-northwest-1 都返回 `com.amazonaws.<region>.identitystore`；Identity Center 实例 `ssoins-6580175eae44c865`，Identity Store `d-8267236f54`，在 cn-north-1 | [AWS PrivateLink for IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/vpc-interface-endpoints.html)，[中国区文档站](https://docs.amazonaws.cn/en_us/singlesignon/latest/userguide/vpc-interface-endpoints.html) |
| (f) AgentCore 数据事件到 EventBridge | AgentCore 数据事件默认不记录，要在 trail 上显式开启；CloudTrail 文档称 trail 记录的事件会进入 EventBridge（示例是 S3）。AgentCore Runtime 数据事件和中国区是否进入 EventBridge 没有资料可查，未核实。需求第 8 节已实测的是投递到 S3 | [CloudTrail 数据事件](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)，[AgentCore Gateway 事件类型](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-event-types.html) |
| (g) Cloudscape i18n | `I18nProvider` 在 `@cloudscape-design/components/i18n`，内置 `zh-CN` 等 13 个语言；已解开锁文件里的 `3.0.1147` 的包，确认有 `all.en.json`、`all.zh-CN.json`，两者各 370 个键且键集合相同 | [Built-in internationalization](https://cloudscape.design/get-started/for-developers/internationalization/) |
| (h) `GetUserId` 的查找属性 | `UniqueAttribute` 只接受 `userName` 和 `emails.value` 两个路径。2026-12-08 实测：写成 `emails` 时报 "not a unique attribute"。门户按这两个路径依次查（4.2） | [GetUserId API](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_GetUserId.html)，`docs/retros/portal-idc-saml-login.zh-CN.md` |

**仍需验证**

- 用外部 IdP 作 Identity Center 的身份源时，`${user:email}` 作 NameID 能否登录；Identity Store 里两个用户邮箱相同时，`GetUserId` 按 `emails.value` 查会报错还是返回其中一个（4.2 的前提）。
- 控制台里自定义 SAML 应用的属性映射确实没有组属性（4.2）。
- Identity Center 自定义 SAML 应用对 ACS URL 的要求（是否必须 HTTPS、是否接受私有域名）；Application start URL 在中国区可用。
- 3.1 的接口终端节点价格（Global 和中国区）。
- CloudTrail 的 AgentCore Runtime 数据事件能否送到 EventBridge（7.2，可选路径）。
- `SameSite=None` 的绑定 Cookie 在客户使用的浏览器上能随跨站 POST 到达 ACS（4.1）；浏览器对第三方 Cookie 的限制不影响顶层跨站 POST，但要在客户的浏览器版本上实测。
- 扫描器 `report.zip` 里的 `index.html` 是否自包含；不是时，6.2 要么只提供 zip 下载，要么走 11 里的后续方案。
- 审计页面的可见角色（审批人、管理员）是设计取值，需求没有规定，评审时确认（4.4）。
- `eslint-plugin-i18next` 的属性白名单选项名和版本（8.3）。
- `python3-saml` 和 `xmlsec1` 在 `linux/amd64` 和 arm64 镜像里的构建。
- 早于 `3.0.1147` 的 Cloudscape 版本是否也包含 `I18nProvider` 和 `zh-CN`（没有核对，下限定为 `3.0.1147`）。
