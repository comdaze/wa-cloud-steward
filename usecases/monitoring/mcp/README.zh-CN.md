# 阶段 2：只读 MCP server（实现说明）

设计见 `docs/design/monitoring-phase2.zh-CN.md`。本目录的代码和测试对应该设计的第 3 至 7、10、11.1 节。

## 目录

| 路径 | 内容 |
|---|---|
| `server.py` | FastMCP 实例、`GET /ping`、审计中间件、入口 |
| `tools/*.py` | 13 个只读工具（设计 4.3） |
| `common.py`、`cursor.py`、`audit.py`、`skills.py` | 参数类型和大小上限、游标签名、审计日志、Skill 包校验 |
| `build.py` | 打 arm64 代码包和 Skill 包（5.1）；`requirements.in`/`requirements.lock` 固定依赖 |
| `skills-release.json` | `metadata.version` 对应的包 digest；改了 Skill 内容必须升版本 |
| `smoke/` | 阶段 2 开工前的冒烟脚本（保留） |
| `tests/` | `pytest usecases/monitoring/mcp/tests` |

## 构建

```bash
uv venv -p python3.12 .venv && uv pip install --python .venv/bin/python -r requirements.txt moto aws-cdk-lib constructs fastmcp==4.2.7 pytest
.venv/bin/python usecases/monitoring/mcp/build.py --out /tmp/mcp-build          # 需要 uv 和网络（装 arm64 依赖）
.venv/bin/python usecases/monitoring/mcp/build.py --out /tmp/mcp-build --skip-deps   # 只打代码和 Skill，测试用
```

升级 Skill 内容后：改 `SKILL.md` 的 `metadata.version`，再加 `--record-release` 构建一次，提交 `skills-release.json`。

## GSI 迁移（设计 3.2），每一步单独部署

`MONITORING_GSI_STEP` 由 `src/infra/app.py` 读取，`monitoring/mcp_stack.py` 的 `apply_gsi_step` 往 Findings 表加索引，
不改 `stack.py`。`DEPLOY_MCP=true ./deploy.sh` 会按 1、2a、2b、3 依次部署，每步先查索引是否已存在，并等所有索引 `ACTIVE`、回填 `updated=0`。

| 步骤 | 部署 | 然后 |
|---|---|---|
| 1 | `MONITORING_GSI_STEP=1`（新增 `ByCheck`）。先发含 `check_key` 写入的代码（Store 已改） | `python usecases/monitoring/scripts/backfill_check_key.py --table <Findings 表> --region <R>`，再跑一遍确认 `updated=0` |
| 2a | `MONITORING_GSI_STEP=2`（再新增 `ByAccountV2`），等索引 `ACTIVE` | |
| 2b | 同上并加 `MONITORING_ACCOUNT_INDEX_V2=true`（Lambda 环境变量 `ACCOUNT_STATES_INDEX=ByAccountV2`） | |
| 3 | `MONITORING_GSI_STEP=3`（与步骤 2 相同的索引，并删除旧的 `ByAccount`；Findings 表及其 Replica 配置里都去掉）。先确认 2b 已上线、没有代码读 `ByAccount` | 等索引状态稳定 |

## 部署 Runtime

`deploy.sh` 默认只部署阶段 1。设 `DEPLOY_MCP=true` 后，阶段 1 之后依次做（逻辑在 `deploy_mcp.sh`，每步幂等）：

1. GSI 迁移：步骤 1（`ByCheck`）→ 等 `ACTIVE` → `scripts/backfill_check_key.py` 直到并再确认 `updated=0` → 步骤 2a（`ByAccountV2`）→ 步骤 2b（`MONITORING_ACCOUNT_INDEX_V2=true`）→ 步骤 3（删 `ByAccount`）。
2. `mcp/build.py --out <临时目录>` 打 zip，用 `aws s3 cp` 传到镜像栈的源桶 `mcp/service-screener-monitor-mcp.zip`（桶开了版本控制），`aws s3api head-object` 取 `VersionId`。上传命令可能被安全策略拦截，此时人工上传后再继续。
3. `MONITORING_STAGE=mcp` 部署 `ServiceScreenerMonitoringMcp`；表名和桶名取自监控栈输出。再单独部署 `ServiceScreenerMonitoringMcpAudit`，失败只告警，不回滚 Runtime。
4. 重新部署监控栈，`REPORT_READER_ARNS` 加上 `ServiceScreenerMonitorMcpRuntime` 的角色 ARN（`aws iam get-role` 取得），保留用户传入的值。

```bash
DEPLOY_MCP=true \
ORGANIZATION_ID=o-xxxx CONFIG_WRITER_ARNS=… ALLOWED_EMAIL_DOMAINS=… \
MCP_INVOKER_ARNS='arn:aws-cn:iam::<账号>:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_MonitoringReader_*' \
usecases/monitoring/deploy.sh
```

`MCP_INVOKER_ARNS` 必填。其他：`MCP_CREATE_AUDIT_TRAIL`（默认 true）、`MCP_BUILD_SKIP_DEPS=true`（只用于试打包）。

手动部署时，`MONITORING_STAGE=mcp` 需要这些环境变量：

```bash
MONITORING_STAGE=mcp \
MCP_REPORT_BUCKET=<桶> MCP_PLANS_TABLE=… MCP_RUNS_TABLE=… MCP_FINDINGS_TABLE=… MCP_TREND_TABLE=… MCP_EXCEPTIONS_TABLE=… \
MCP_CODE_BUCKET=<zip 所在桶> MCP_CODE_KEY=<zip 键> MCP_CODE_VERSION_ID=<版本 ID> \
MCP_INVOKER_ARNS='…' \
cdk deploy --all
```

可选：`KMS_KEY_ARN`、`MCP_LOG_RETENTION_DAYS`（默认 365）、`MCP_CREATE_AUDIT_TRAIL`（默认 true，独立栈 `ServiceScreenerMonitoringMcpAudit`）、
`MCP_INSTALL_LATEST_SDK`（默认 false，见下）。

**手动部署后必须做**（`DEPLOY_MCP=true` 已自动完成）：把栈输出 `ExecutionRoleArn`（固定名 `ServiceScreenerMonitorMcpRuntime`）加进阶段 1 栈的
`REPORT_READER_ARNS` 并重新部署阶段 1 栈，否则桶策略 `OnlyMonitoringRolesAndReaders` 拒绝 MCP server 读报告。

## 已知限制

- 自定义资源 `PutResourcePolicy` 依赖 Lambda 运行时自带的 AWS SDK 含 `bedrock-agentcore-control`；不含时部署失败，
  改设 `MCP_INSTALL_LATEST_SDK=true`（运行时需要访问 npm，中国区可能不通）。未在真实账号验证。
- `ttlMs`/`cacheScope` 取 FastMCP 4.2.7 的默认值（0、`private`），未覆盖。
- 请求级的 Skill 文件 digest 复核没有做：启动时按清单校验整个包，运行时文件在只读代码包里。
