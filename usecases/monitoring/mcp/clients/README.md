# 接入示例（设计 8）

这些配置**尚未在真实 Runtime 上用客户端实测**（设计 11.2）。实测通过前不要当作已验证的接入文档。

- 经 `mcp-proxy-for-aws-cli@2.0.0` 只能用工具；Skill 用本地安装（设计 9.1 检查 5）。
- `<url 编码的 Runtime ARN>`：栈输出 `RuntimeArn`，把 `:` 换成 `%3A`、`/` 换成 `%2F`。
- 中国区必须显式带 `--region` 和 `--service`；Global 示例把 `.cn` 去掉，Region 用 `us-east-1`。
- 同时管理两个分区时配置两个 server，名称区分分区。

| 文件 | 客户端 |
|---|---|
| `kiro.cn.json`、`kiro.global.json` | Kiro `.kiro/settings/mcp.json` |
| `claude-code.md` | `claude mcp add` |
| `codex.toml` | `~/.codex/config.toml` |
