# 复盘：门户接入 IAM Identity Center SAML 登录

日期：2026-12-08（global，us-east-1，`https://wa.openmcpskills.click`）

## 结论

登录前后卡了几个小时，原因有四个，彼此叠在一起。每次只修好一个，下一个才露出来。

| # | 症状 | 根因 | 修复 |
| --- | --- | --- | --- |
| 1 | IdC 页面 403 "No access" | AuthnRequest 带了 `NameIDPolicy Format=unspecified`，IdC 拒绝 | 不再发送 `NameIDPolicy`（`3462d87`） |
| 2 | IdC 页面 400 "Bad input" | 改成 `emailAddress` 后仍报错；另外应用属性映射用了不存在的 `${user:displayName}` | 去掉 `NameIDPolicy`；映射改成 `${user:name}` |
| 3 | 门户 503 | 用 Identity Store `GetUserId` 查用户时路径写成 `emails`，报 "not a unique attribute" | 先查 `userName`，再查 `emails.value`（`b47153f`） |
| 4 | 偶发 "Resource not found" | 浏览器点 "Try again" 重放了旧的 relayId | 不是缺陷；从门户 `/saml/login` 重新进入 |

另外两个问题拖慢了排查，但不是根因：

- ALB 一开始是 internal，笔记本连不上。改成 internet-facing 时，要先关掉 listener（`PORTAL_LISTENERS_ENABLED=false`），因为一个 target group 不能挂到两个 ALB 上。
- 用户给的 IP 是服务器出口 IP，不是笔记本的 IP，所以安全组放行的地址不对。

## 正确配置（已验证可登录）

IdC 自定义 SAML 2.0 应用：

| 应用属性 | IdC 取值 | 格式 |
| --- | --- | --- |
| `Subject` | `${user:email}` | `emailAddress` |
| `email` | `${user:email}` | `unspecified` |
| `name` | `${user:name}` | `unspecified` |

门户（SP）侧：

- AuthnRequest 不带 `NameIDPolicy`。
- 拿到 NameID 后调用 `identitystore:GetUserId`，`AlternateIdentifier.UniqueAttribute.AttributePath` 依次用 `userName`、`emails.value`。
- 用户必须直接分配给应用，或者在已分配的组里。

## 官方文档本来能省掉哪些时间

事后用 AWS MCP（`aws___search_documentation`）查了一遍：

| 根因 | 文档有没有写 | 出处 |
| --- | --- | --- |
| `GetUserId` 只接受 `userName`、`emails.value` | 有，写得很明确 | [GetUserId API](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_GetUserId.html) |
| 可用的 `${user:*}` 属性里没有 `displayName` | 有，列了 `${user:email}`、`${user:name}`、`${user:givenName}`、`${user:subject}` 等 | [Attribute mappings](https://docs.aws.amazon.com/singlesignon/latest/userguide/attributemappingsconcept.html) |
| `Subject` 用 `${user:email}` + `emailAddress` | 有，多个官方方案这样配 | [Map application attributes](https://docs.aws.amazon.com/solutions/latest/innovation-sandbox-on-aws/map-application-attributes.html) |
| AuthnRequest 里的 `NameIDPolicy` 会被拒 | 没找到 | 只能靠 CloudTrail `sso.amazonaws.com` 的 `Federate` 事件排查 |

所以四个根因里有两个半能直接从文档里查到。如果写代码前先查文档，#2 和 #3 不会出现。

其他有用的官方资料：

- [Set up your own SAML 2.0 application](https://docs.aws.amazon.com/singlesignon/latest/userguide/customermanagedapps-set-up-your-own-app-saml2.html)：自定义 SAML 应用的完整步骤。
- [How do I troubleshoot IAM Identity Center SSO login failures?](https://repost.aws/knowledge-center/iam-troubleshoot-identity-center-sso)：在访问门户里右键应用图标，选 "View SAML Response"，可以直接看断言内容。这个比猜快得多。
- [Prerequisites and considerations](https://docs.aws.amazon.com/singlesignon/latest/userguide/trustedidentitypropagation-overall-prerequisites.html)：trusted identity propagation 只支持 OAuth 2.0，不支持 SAML 2.0。如果以后门户要以用户身份访问 AWS 数据，需要改用 OAuth 2.0 应用（见 [Setting up your own OAuth 2.0 application](https://docs.aws.amazon.com/singlesignon/latest/userguide/trustedidentitypropagation-using-customermanagedapps-setup.html)）。

## 做错了什么

1. **凭记忆写配置。** 属性名 `${user:displayName}`、查询路径 `emails` 都是猜的，没有对照 API 文档。
2. **一次只看一层。** 每次只根据浏览器上的报错改一处，没有先把整条链路（AuthnRequest → IdC → 断言 → ACS → Identity Store → 组映射）逐段确认。
3. **太晚看 CloudTrail。** IdC 的 `Federate` 事件里有明确的 403/404，比页面上的 "No access" 有用得多，但很晚才去查。
4. **测试里的假 Identity Store 太宽松。** 它接受任何属性路径，所以单测没有拦下 `emails` 的错误。

## 以后怎么做

开发前：

- [ ] 用 AWS 文档（或 AWS MCP 的 `search_documentation`）确认每个属性名和 API 参数，再写代码。
- [ ] SP 发出的 AuthnRequest 保持最小：不带 `NameIDPolicy`，不带 `RequestedAuthnContext`。

排查时，按这个顺序：

1. CloudTrail：`eventSource=sso.amazonaws.com`，`eventName=Federate`，看 `errorCode`。
2. 访问门户里右键应用 → "View SAML Response"，核对 NameID 和属性。
3. 门户日志：ACS 解析、`GetUserId`、组映射各打一行。
4. 不要用 IdC 错误页的 "Try again"，它会重放旧请求。

测试：

- [ ] 假的外部服务要和真实 API 一样严格（`portal/tests/conftest.py` 的 Identity Store 现在只接受 `userName` 和 `emails.value`）。
- [ ] 回归测试：`test_authn_request_is_what_iam_identity_center_accepts`、`test_login_with_identity_center_email_name_id`。

相关文档：`usecases/monitoring/portal/DEPLOY.zh-CN.md` 的「登录排障」一节。
