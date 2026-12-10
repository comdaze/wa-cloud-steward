# 门户部署说明（阶段 3）

设计见 [monitoring-phase3.zh-CN.md](../../../docs/design/monitoring-phase3.zh-CN.md)。门户栈 `ServiceScreenerMonitoringPortal` 与阶段 1、2 的栈分开部署，只按名称读取阶段 1 的资源。

## 部署前

1. **把门户任务角色加进阶段 1 的白名单。** 角色名固定为 `ServiceScreenerPortalTask`。阶段 1 的桶策略、表资源策略和 KMS 密钥策略会拒绝所有未列出的主体，所以要把 `arn:<partition>:iam::<account>:role/ServiceScreenerPortalTask` 同时加入 `CONFIG_WRITER_ARNS` 和 `REPORT_READER_ARNS`（客户管理 KMS 密钥还要加进密钥策略），再更新阶段 1 的栈。角色在门户栈创建，阶段 1 的策略只按 ARN 字符串引用，两个栈可以按任意顺序部署，门户在两边都就绪后才能读写。
2. 构建并推送门户镜像（上下文为仓库根）：`docker build -f usecases/monitoring/portal/Dockerfile -t <ecr>/service-screener-portal .`，按 digest 引用。
3. 检查终端节点服务名（中国区两种前缀）：`aws ec2 describe-vpc-endpoint-services --region <region> --query 'ServiceNames' | grep -E 'identitystore|secretsmanager|ecr|lambda|scheduler|sqs|sts|logs|kms'`。
4. 把 IdP 元数据存入 Secrets Manager（见下），得到 `IDP_METADATA_SECRET_ARN`。

## 环境变量（`MONITORING_STAGE=portal`）

必填：`PORTAL_VPC_ID`、`PORTAL_SUBNET_IDS`（至少两个私有子网）、`PORTAL_SUBNET_AZS`（与子网同序的可用区）、`PORTAL_ALLOWED_CIDRS`（不能是 0.0.0.0/0）、`PORTAL_DOMAIN_NAME`、`PORTAL_CERTIFICATE_ARN`、`IDENTITY_STORE_ID`、`IDENTITY_STORE_REGION`、`IDP_METADATA_SECRET_ARN`、`PORTAL_IMAGE`（`...@sha256:...`）。

阶段 1 的名称（取自阶段 1 栈输出）：`BUCKET_NAME PLANS_TABLE_NAME RUNS_TABLE_NAME FINDINGS_TABLE_NAME TREND_TABLE_NAME EXCEPTIONS_TABLE_NAME DISPATCHER_FUNCTION_NAME ALERT_FUNCTION_NAME PLAN_SYNC_DLQ_URL`。

可选：`CREATE_VPC_ENDPOINTS`（默认 false，为 true 时必须给 `PORTAL_ROUTE_TABLE_IDS`）、`ENABLE_ALB_ACCESS_LOGS`（默认 true）、`PORTAL_DESIRED_COUNT`（默认 1）、`PORTAL_ABSOLUTE_TIMEOUT_MINUTES`（默认 480）、`PORTAL_IDLE_TIMEOUT_MINUTES`（默认 30）、`ROLE_MAPPING_OVERRIDE`、`VIEWER_GROUP_IDS OPERATOR_GROUP_IDS APPROVER_GROUP_IDS ADMIN_GROUP_IDS`（首次角色映射的初始值）、`KMS_KEY_ARN`、`MCP_TRAIL_BUCKET`（阶段 2 的 trail 桶，设置后审计页读取 MCP 调用）、`MCP_RUNTIME_LOG_GROUP`、`ALLOWED_EMAIL_DOMAINS`、`ORGANIZATION_ID`、`IDC_ACCESS_PORTAL_URL`。

```bash
cd usecases/monitoring/src/infra
export JSII_RUNTIME_PACKAGE_CACHE=disabled MONITORING_STAGE=portal
npx cdk synth        # 先看模板；部署由有权限的人执行
```

## 部署后的手工步骤

1. Identity Center 创建客户管理的 SAML 2.0 应用：ACS URL `https://<域名>/saml/acs`，Entity ID（SP）`https://<域名>/saml/metadata`，Application start URL `https://<域名>/saml/login`。栈输出 `PortalAcsUrl`、`PortalEntityId`、`PortalStartUrl` 给出这三个值。
2. 属性映射（2026-12-08 在 global 实测可用）：

   | 应用属性 | IAM Identity Center 属性 | 格式 |
   |---|---|---|
   | `Subject` | `${user:email}` | `emailAddress` |
   | `email` | `${user:email}` | `unspecified` |
   | `name` | `${user:name}` | `unspecified` |

   不要用 `${user:displayName}`：IAM Identity Center 没有这个属性，登录报 `Bad input`。门户先按 `userName`、再按 `emails.value` 在 Identity Store 查用户，所以 `Subject` 用邮箱或用户名都可以。
   把用户或用户组分配给该应用（默认要求分配）。
3. 下载 IdP 元数据，存入 Secrets Manager，ARN 作为 `IDP_METADATA_SECRET_ARN`。门户只使用 IdP 元数据里的 HTTP-Redirect 登录地址。
4. 企业 DNS 把 `PORTAL_DOMAIN_NAME` 指向栈输出 `PortalAlbDnsName`。
5. 首次登录前确认 `*_GROUP_IDS`（Identity Store 的组 ID，不是组名）；之后管理员在门户 `/settings` 修改映射。映射被改坏时设 `ROLE_MAPPING_OVERRIDE=true` 重新部署，恢复后改回 `false`。
6. 数据不会自动迁移：Audit 表启用了删除保护和 PITR，删除栈前要先关闭保护。

## 登录排障

先看管理账号 CloudTrail 里事件源 `sso.amazonaws.com`、事件名 `Federate` 的错误码（约有 5 分钟延迟），再看门户日志。首次接入的完整复盘见 `docs/retros/portal-idc-saml-login.zh-CN.md`。

| 页面报错 | `Federate` 错误码 | 先查 |
|---|---|---|
| `No access` | 403 | 用户是否分配到应用；`Subject` 格式与门户请求是否一致 |
| `Bad input` | 400 | 属性映射里是否有不存在的属性（如 `${user:displayName}`） |
| `Resource not found` | 404 | 是否点了 IdC 页面的 **Try again**：它重放已失效的旧请求，要从 `/saml/login` 重新进入 |
| 门户 `Temporarily unavailable` | 无 | 门户日志 `identity store failed at login`：Identity Store 调用失败（网络或权限） |
| `{"error": "bad_host"}` | 无 | 用 ALB 原始域名访问了门户，改用 `PORTAL_DOMAIN_NAME` |

门户发出的 AuthnRequest 不带 `NameIDPolicy`：IAM Identity Center 对它返回 `Bad input`，NameID 格式由应用的 `Subject` 映射决定。

测试环境可用的开关（生产保持默认）：`PORTAL_INTERNET_FACING=true`（公网 ALB，`PORTAL_ALLOWED_CIDRS` 只放自己的 `/32`）、`PORTAL_ALLOW_HTTP=true`、`PORTAL_PUBLIC_TASKS=true`（默认 VPC 无 NAT）、`PORTAL_TASK_SECURITY_GROUP_ID`（复用固定任务安全组，便于已有的 VPC 终端节点放行）。内网 ALB 与公网 ALB 互换会替换 ALB，先用 `PORTAL_LISTENERS_ENABLED=false` 部署一次，再改回 `true`。

## 已知限制

- SAML 验签使用 `signxml`（设计写的是 `python3-saml`），见 `backend/portal/saml.py` 顶部说明。
- 登录限速在任务内存里，`PORTAL_DESIRED_COUNT` 大于 1 时每个任务各计各的。
- Playwright 沙箱逃逸测试需要真实浏览器，未在此环境运行；响应头断言已在 pytest 中覆盖。
