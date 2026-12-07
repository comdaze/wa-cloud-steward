# Claude Code

```bash
AWS_PROFILE=bjs-sso claude mcp add service-screener-cn -- uvx mcp-proxy-for-aws-cli@2.0.0 \
  "https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/<url 编码的 Runtime ARN>/invocations?qualifier=DEFAULT" \
  --region cn-north-1 --service bedrock-agentcore
```

Global 去掉 `.cn`，`--region us-east-1`，换成对应的 profile。
