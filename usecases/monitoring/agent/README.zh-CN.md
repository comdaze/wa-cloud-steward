# 阶段 4A/4B：门户内智能体

设计见 [monitoring-phase4.zh-CN.md](../../../docs/design/monitoring-phase4.zh-CN.md) v0.3。本目录只含 4A（问答）和 4B（整改方案）。4C（审批、执行流水线、整改角色、`verify` 触发器）被待决问题 Q8 阻塞，未实现。

| 模块 | 设计章节 | 作用 |
|---|---|---|
| `invocation_token.py` | 3.1 | 调用令牌：`issue_token`（门户侧）、`verify_token`（Runtime 侧）、可注入签名器（`KmsSigner`、`LocalEcSigner`）、`request_digest` |
| `agent_runtime.py` | 3.1、3.3、6.1 | 每次请求验签、按角色建工具集、跑 Strands、产出事件流 |
| `mcp_connection.py` | 4.1 | 直连 MCP Runtime（`mcp-proxy-for-aws` 库传输）、会话头、结果只留一份、16k token 截断与 `read_more` |
| `untrusted.py` | 3.5 | `<untrusted>` 包装与转义 |
| `doc_tools.py` | 4.1 | `search_aws_docs`、`fetch_aws_doc`（主机白名单、重定向、类型与大小限制） |
| `net_guard.py` | 5.3、4.1 | 解析后 IP 校验、连接时固定 IP、不跟随重定向 |
| `model_config.py` | 5 | 模型配置校验、SSRF 安全客户端、三项自检、限流 |
| `citations.py` | 4.3 | 结构化引用、签名的文档调用记录、门户后端校验函数 `verify_answer` |
| `skill_bundle.py`、`prompts.py` | 4.2 | 构建时拷贝 Skill、冷启动 digest 比对、系统提示 |
| `proposal.py` | 6.2、6.3 | 提案结构、后端复核 `finalize`、风险校正、分区标注 |
| `evals/` | 4.4 | 评测集骨架 |
| `compat_test.py` | 5.1 | 客户部署前自测 |
| `../remediation/` | 6.3、6.4 | Validator Lambda、cfn-guard 规则、版本化模板库及 CI 检查（无执行代码） |
| `../src/infra/monitoring/agent_stack.py` | 8 | Runtime（VPC 模式）、角色、两把 KMS 签名密钥、模型密钥、Validator |

## 本地测试

```bash
uv venv -p python3.12 .venv
uv pip install --python .venv/bin/python -r agent/requirements-dev.txt "aws-cdk-lib>=2.180,<3" constructs
CFN_GUARD_BIN=/path/to/cfn-guard .venv/bin/python -m pytest usecases/monitoring/agent   # 不设 CFN_GUARD_BIN 时 2 个 guard 用例跳过
```

测试不访问网络和 AWS：模型用脚本化的假模型，MCP 用 127.0.0.1 上的假 server，模型 endpoint 和文档站点用 `httpx.MockTransport`。

## 构建和部署（不要在评审前部署）

```bash
agent/build_package.sh                      # 生成 agent/dist/package（arm64 依赖、模块、Skill 副本、模板库）
MONITORING_STAGE=agent AGENT_VPC_ID=... AGENT_SUBNET_IDS=... AGENT_PACKAGE_DIR=agent/dist/package \
  MCP_RUNTIME_ARN=... MCP_RUNTIME_URL=... PORTAL_TASK_ROLE_ARN=... cdk deploy
```

## 对阶段 2、3 的假设

- 阶段 2：工具名和参数按阶段 2 设计 4.3；`monitoring-mcp.md` 由阶段 2 新增（现在仓库里没有，提示词回退到内置的工具说明，digest 检查跳过）；MCP Runtime 的资源策略要加入栈输出 `AgentExecutionRoleArn`。
- 阶段 3：门户角色名取 `viewer`、`operator`、`approver`、`admin`；门户用 `invocation_token.issue_token` 和同一个 `request_digest` 签发；用 `session_id_for(conversation_id)` 写会话对应的审计；用 `citations.verify_answer` 校验引用（需实现 `PortalStore` 协议）；用 `proposal.finalize` 复核提案。
