# 审计查询样例（设计 7.3）

CloudTrail 有分钟级延迟，查询窗口的结束时间要往前留 15 分钟。server 日志里 `method` 为空的行是 Runtime
启动时发的探测请求，要过滤掉。

## 同一会话 ID 被多个用户使用（CloudTrail Lake）

```sql
SELECT COALESCE(element_at(requestParameters, 'mcpSessionId'), element_at(requestParameters, 'runtimeSessionId')) AS session_id,
       count(distinct userIdentity.arn) AS users
FROM <event data store id>
WHERE eventSource = 'bedrock-agentcore.amazonaws.com'
  AND eventName = 'InvokeAgentRuntime'
  AND eventTime > timestamp '<窗口开始>' AND eventTime < timestamp '<窗口结束>'
GROUP BY 1
HAVING count(distinct userIdentity.arn) > 1
```

字段名以 trail 里实际的 `requestParameters` 为准（设计 12：CloudTrail 一侧的 `mcpSessionId`、`runtimeSessionId`
尚未实测），上线前用一条真实事件核对。

## 谁调了什么：用会话 ID 把 CloudTrail 和 server 日志对上（CloudWatch Logs Insights，Runtime 日志组）

```text
fields @timestamp, mcp_session_id, runtime_session_id, method, tool, uri, params, error_code, duration_ms
| filter event = "mcp_call" and method != ""
| filter mcp_session_id = "<trail 里的 mcpSessionId>" or runtime_session_id = "<trail 里的 runtimeSessionId>"
| sort @timestamp asc
```

## 某个工具的调用量和错误

```text
fields tool
| filter event = "mcp_call" and method = "tools/call"
| stats count() as calls, sum(error_code != 0 and ispresent(error_code)) as errors by tool
```

`cursor` 和 `entry_id` 在日志里只有 SHA-256 前 16 位。返回内容不记录。
