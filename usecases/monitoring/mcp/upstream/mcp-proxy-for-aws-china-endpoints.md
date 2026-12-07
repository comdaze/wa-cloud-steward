# Issue

## Title

Service and Region are not inferred from China Regions (`amazonaws.com.cn`) AgentCore endpoints; Gateway endpoints are signed for the wrong service

## Body

### Describe the bug
`get_service_name_and_region_from_endpoint` matches Bedrock AgentCore endpoints only when the hostname ends in `amazonaws.com`. In the AWS China Regions (cn-north-1, cn-northwest-1, partition `aws-cn`) AgentCore endpoints end in `amazonaws.com.cn`, so they fall through to the generic case, which takes the first hostname label as the service and returns no Region.

| Endpoint | Inferred service | Inferred Region |
|---|---|---|
| `https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/<arn>/invocations` | `bedrock-agentcore` (by luck: it is the first label) | none |
| `https://<gateway-id>.gateway.bedrock-agentcore.cn-north-1.amazonaws.com.cn/mcp` | `<gateway-id>` (wrong) | none |
| `https://<gateway-id>.gateway.bedrock-agentcore.us-west-2.amazonaws.com/mcp` | `bedrock-agentcore` | `us-west-2` |

Results from `mcp_proxy_for_aws.utils.get_service_name_and_region_from_endpoint` on `main` (701dac8) and in 2.0.0.

### Impact
- **Runtime:** without `--region` or `AWS_REGION`, the proxy exits with `Could not determine AWS region from endpoint ...`. Every China Regions user has to pass `--region`, unlike the other partitions.
- **Gateway:** without `--service`, requests are signed for the service named after the gateway ID. AgentCore rejects the signature, and the error does not point at the cause.

### To reproduce
```bash
uvx mcp-proxy-for-aws-cli@2.0.0 \
  "https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/<url-encoded runtime ARN>/invocations?qualifier=DEFAULT"
# -> Could not determine AWS region from endpoint ...
```
With `--region cn-north-1 --service bedrock-agentcore` the same command works: we use it against an AgentCore Runtime MCP server in cn-north-1 with IAM Identity Center credentials.

### Expected behavior
Service `bedrock-agentcore` and the Region parsed from the hostname, the same as for `amazonaws.com` endpoints.

### Environment
- mcp-proxy-for-aws-cli 2.0.0 (also reproduced on `main`)
- Python 3.12
- Regions: cn-north-1, cn-northwest-1

### Proposed fix
Add a `[*_, 'bedrock-agentcore', region, 'amazonaws', 'com', 'cn']` case next to the existing AgentCore case. PR to follow.

---

# PR

## Title

fix(utils): infer service and Region from China Regions AgentCore endpoints

## Body

## Summary

### Changes
Match `bedrock-agentcore` endpoints whose hostname ends in `amazonaws.com.cn` (the AWS China Regions), returning service `bedrock-agentcore` and the Region from the hostname, the same as for `amazonaws.com`.

Fixes #<issue number>.

### User experience
Before: China Regions users had to pass `--region` for Runtime endpoints, and `--service bedrock-agentcore` for Gateway endpoints, which were otherwise signed for a service named after the gateway ID.

After: both are inferred from the endpoint, as in the other partitions. Explicit `--region` and `--service` still take precedence.

## Testing
- Added China Regions Runtime and Gateway endpoints to `test_validate_service_name_bedrock_agentcore`, and a parametrized `test_determine_region_from_china_bedrock_agentcore_endpoint` (cn-north-1 Runtime, cn-northwest-1 Gateway).
- `uv run pytest -q tests/unit packages/proxy/tests`: 397 passed.
- `ruff check`, `ruff format --check` and `pyright` pass on the changed files.

## Checklist
- [x] Reviewed the contributing guidelines and the diff
- [x] Tested the change
- [x] Not a breaking change

By submitting this pull request, I confirm that you can use, modify, copy, and redistribute this contribution, under the terms of your choice.
