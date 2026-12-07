# 阶段 2 冒烟门槛：版本与结果

日期：2026-12-07。Runtime 结果来自 cn-north-1（bjs 账号 456370280007）。us-east-1（global）**未测**：代码包上传到 S3 被安全策略拦截，需要用户手动上传，本轮跳过。cn-northwest-1 留到 11.2 验收。

## 版本（PyPI 实查并实测）

| 组件 | 版本 | 备注 |
|---|---|---|
| fastmcp（server 和 Skills 客户端） | 4.2.7 | 4.2.x 最新；含 `SkillCatalogProvider`、`Client.list_skills`、`Client.read_skill` |
| mcp（官方 Python SDK） | 2.3.0 | fastmcp 依赖；未启用自定义 handler，不需要 5.6 的备选 |
| mcp-proxy-for-aws / mcp-proxy-for-aws-cli | 2.0.0 / 2.0.0 | 同一发行物。它固定 `fastmcp==4.2.0`，与 server 的 4.2.7 不能装在同一环境，须分开安装。命令名 `mcp-proxy-for-aws` |
| Runtime | Python 3.12，arm64 代码包（17.9 MB，`smoke/build.sh`），协议 MCP，PUBLIC，IAM 认证 | 创建约 4 分钟到 READY；DEFAULT 端点自动创建 |

## 检查结果

| # | 检查 | 本机（localhost） | Runtime（cn-north-1） |
|---|---|---|---|
| 1 | `2026-07-28` 请求 | 通过 | **通过**：`server/discover` 声明 `resources` 和 `io.modelcontextprotocol/skills`；`tools/list`、`skills/list`、`skills/get`、`resources/read` 都带 `resultType`、`ttlMs`、`cacheScope`；未知 URI 返回 HTTP 400、`-32602` |
| 2 | `2025-11-25` 同一 Runtime | 通过 | **通过**：`initialize`、`tools/list`、`tools/call` 成功（SSE 响应）；`skills/list`、`skills/get` 返回 `-32601`（HTTP 200）。`resources/read` 读 `skill://` 在旧版下也可用。无效版本头 `1999-01-01`：Runtime 返回 HTTP 200 加 `-32010 Received error (400) from runtime`，不是 400 |
| 3 | 两种会话头 | server 能分别看到两个头 | **部分通过**：server 日志里只出现客户端实际发送的那个头（发 `Mcp-Session-Id` 则 `runtime_session_id` 为空，反之亦然）。两个头都不发时，Runtime 自己生成一个 UUID，放在响应的两个头里，但 server 看不到。Runtime 把客户端的值同时回显到响应的两个头。CloudTrail 字段：**未测**（内部 Isengard 账号的数据事件可能被拒，没有建 trail） |
| 4 | `/ping` | 通过 | **通过**：Runtime 日志里有周期性 `GET /ping 200`（约每几秒一次）；日志里没有"建议实现 /ping"的提示。外部 `GET` 调用地址返回 405（Runtime 只接受 POST），`/ping` 不对外开放 |
| 5 | 代理 2.0.0 | — | **失败**：代理对客户端只讲 `2025-11-25`，初始化返回的 capabilities 没有 `extensions`；`skills/list`、`skills/get` 返回 `-32601 Method not found`；带 `2026-07-28` 包络的请求被拒（`-32600`，"handshake protocol era"）。工具和 `resources/read` 经代理正常（读到的 SKILL.md 17120 字节，sha256 与清单 digest 一致） |
| 6 | Skills 客户端 | — | **通过（不经代理）**：FastMCP 4.2.7 客户端用 SigV4 直连 Runtime，`list_skills` 发现 1 个 Skill，`read_skill` 读取 17 个文件，客户端校验 size 和 sha256 全部通过。经代理的路径被检查 5 挡住 |
| 7 | 授权 403 | — | **未测**：没有第二个身份（非管理员 permission set） |
| 8 | 大小 | 无上限 | **未发现上限**：工具返回 10 MiB 文本成功，线上体积 21,294,424 字节（HTTP 200，2.9 秒）；`resources/read` 6 MiB 成功（6,388,502 字节）。工具结果同时带 `content` 和 `structuredContent`，体积约为文本的 2 倍；`resources/read` 约 1 倍。1 MB 单文件上限可保留，不是 Runtime 逼出来的 |

## 适用的回退方案（设计第 9 节）

- 检查 1、2、4 通过：不需要换成官方 SDK 加自定义 handler，FastMCP 4.2.7 可以用。
- 检查 5 失败：适用"先发布仅工具版"。经 `mcp-proxy-for-aws` 2.0.0 接入的客户端拿不到 `skills/*`，Skill 走本地安装。`skills/*` 代码保留，等代理支持 `2026-07-28` 后开启。直连 Runtime 的客户端（门户内智能体、自写客户端）可以用 Skills。这是对 MCP-9 验收的偏差，发布前要告知需求方。
- 检查 3：会话 ID 对应要靠客户端自己发送会话头（代理 2.0.0 发 `Mcp-Session-Id`，与需求方案第 8 节一致）。客户端什么都不发时，server 日志无法对应 CloudTrail，需要在 CloudTrail 一侧再验证 `runtimeSessionId`。

## 与设计冲突的发现

1. **真实 `skills/aws-service-screener/SKILL.md` 的 frontmatter `compatibility` 有 582 字符，超过规范和 FastMCP 的 500 字符上限，FastMCP 启动时直接报 `ValidationError`。** 冒烟只在打包副本里截断，规范文件没改。正式实现要缩短这个字段并升 `metadata.version`。
2. `skills/list`、`skills/get`、`resources/read` 的 `ttlMs` 是 0、`cacheScope` 是 `private`，设计 5.2 要求 3600000 和 `public`。FastMCP 未见配置入口（未深查），可能要自定义 handler。
3. 新版请求必须带 `Mcp-Method` 头（`tools/call`、`resources/read`、`skills/get` 还要 `Mcp-Name`），`_meta` 必须含 `protocolVersion` 和 `clientCapabilities`，否则 HTTP 400。11.1 的协议测试要写进去。
4. 代理 2.0.0 固定 fastmcp 4.2.0，设计 5.5 要分别记录 server 与代理两套环境。
5. Runtime 启动时会发一个不带任何头的 `POST /mcp`（日志里出现一次 `Invalid HTTP request received`），无害，但审计日志里会出现一条所有头为空的记录。
6. FastMCP 的 stdio 客户端传输把子进程放在新会话里，在 Kiro Crew 的凭证发放下拿不到凭证。这只影响本机测试方法，不影响产品。

## 脚本

`smoke/server.py`（最小 server）、`smoke/build.sh`（arm64 代码包）、`smoke/probe.py`（SigV4 原始请求，检查 1、2、4、8）、`smoke/proxy_raw.py`（检查 5）、`smoke/direct_client.py`（检查 6）、`smoke/proxy_client.py`（经代理的 FastMCP 客户端，在本环境因凭证发放而无法使用）。
