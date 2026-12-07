# 阶段 2 冒烟门槛：版本与结果（部分完成）

日期：2026-12-07。状态：**AgentCore 上的检查 1 至 8 均未测**。把代码包上传到 S3 的步骤被 Kiro Crew 安全策略 `credential-exfil-s3-cp` 拦截（本机文件上传到 S3），未换写法绕过。账号里没有创建任何资源。下面只有本机（localhost）结果，不能代替 Runtime 上的结果。

## 版本（PyPI 实查）

| 组件 | 版本 | 备注 |
|---|---|---|
| fastmcp | 4.2.7 | 4.2.x 最新；含 Skills 服务端（`SkillCatalogProvider`）和客户端（`read_skill`） |
| mcp（官方 Python SDK） | 2.3.0 | fastmcp 依赖；未启用自定义 handler |
| mcp-proxy-for-aws / mcp-proxy-for-aws-cli | 2.0.0 / 2.0.0 | 同一发行物（CLI 为固定版本发行）。**它固定 `fastmcp==4.2.0`，与 server 的 4.2.7 不能装在同一环境，须分开安装** |
| Python / 目标平台 | 3.12 / aarch64-manylinux2014 | 代码包 17.9 MB，已构建成功（`smoke/build.sh`） |

## 本机结果（localhost:8765，stateless HTTP，`GET /ping`）

| 检查 | 本机结果 | 与设计的差异 |
|---|---|---|
| 1 新版 `2026-07-28` | `server/discover` 声明 `extensions["io.modelcontextprotocol/skills"]` 和 `resources`；`tools/list`、`skills/list`、`skills/get`、`resources/read` 都返回 `resultType: complete`、`ttlMs`、`cacheScope`。未知 URI 返回 HTTP 400、`-32602` | 请求必须带 `Mcp-Method` 头（`tools/call`、`resources/read`、`skills/get` 还要 `Mcp-Name`），`_meta` 必须含 `protocolVersion` 和 `clientCapabilities`，否则 400。**`ttlMs` 为 0、`cacheScope` 为 `private`，与设计 5.2 的 3600000 和 `public` 不同**，FastMCP 未提供配置入口（未深查） |
| 2 旧版 `2025-11-25` | `initialize`、`tools/list`、`tools/call` 成功（SSE 响应）；`skills/list`、`skills/get` 返回 `-32601` 方法不存在 | **`resources/read` 读 `skill://` 在旧版下可用**（设计 2.1 写“冒烟确认”） |
| 3 会话头 | server 日志与 `echo_headers` 工具能分别看到 `mcp-session-id` 和 `x-amzn-bedrock-agentcore-runtime-session-id`。CloudTrail 未测 | 未测 |
| 4 `/ping` | 200，`{"status":"Healthy",...}` | Runtime 侧未测 |
| 8 大小 | 本机无上限：工具返回 10 MiB 文本成功。**工具结果同时带 `content` 和 `structuredContent`，线上体积约为文本的 2 倍**（3 MiB 文本约 6.4 MB），`resources/read` 约 1.0 倍 | Runtime 上限未测 |
| 5、6、7 | 未测（无 Runtime） | |

## 与设计冲突的发现

1. **真实 `skills/aws-service-screener/SKILL.md` 的 frontmatter `compatibility` 有 582 字符，超过 Agent Skills 规范和 FastMCP 的 500 字符上限，FastMCP 启动时直接报 `ValidationError`。** 冒烟构建时只在打包副本里截断到 500 字符，规范文件没改。正式实现要缩短这个字段（需要改 Skill 并升 `metadata.version`）。
2. 新版请求的必填头和 `_meta` 包络（见检查 1）需要写进 11.1 的协议测试。
3. 代理 2.0.0 固定 fastmcp 4.2.0，设计 5.5 的“固定版本”要分别记录 server 与代理两套环境。

## 进展与需要用户执行的步骤（cn-north-1，bjs）

用户已建桶 `ssmon-smoke-456370280007` 并上传 `ssmon-smoke.zip`（17937907 字节，已核对）。随后创建 IAM 角色的 `iam create-role` 被安全策略 `aws-destructive-iam-privilege-mutate` 拦截，Runtime 创建需要这个角色，所以 AgentCore 上的检查仍未测。未创建任何 AWS 资源。

请用户在服务器终端执行（文件已备好）：

```bash
cd /home/ec2-user/.kiro/crew/scratch/556c8b94
aws iam create-role --role-name ssmon-smoke-runtime-role --assume-role-policy-document file://trust.json --tags Key=Purpose,Value=ServiceScreenerSmoke --profile bjs
aws iam put-role-policy --role-name ssmon-smoke-runtime-role --policy-name smoke --policy-document file://perm.json --profile bjs
```

角色建好后告知 agent，继续 `create-agent-runtime`，并用 `smoke/probe.py` 跑检查 1、2、4、8。
