# AI assistants (MCP)

The backend has an [MCP](https://modelcontextprotocol.io) server. AI assistants such as Claude Desktop, Claude Code
or Cursor can read the logs, explain blocked requests and - after you confirm - change the WAF.

- The tools mirror the [CLI](../reference/cli.md): status, sites, logs, explain, exclusions, IP lists, rate limits...
- Read-only tools are marked `readOnlyHint`. Changing tools are marked `destructiveHint`, so clients ask before
  calling them.
- Every change is written to the audit trail (`openwaf audit`).

## Local: over `docker exec` (no port)

Add this to your client's MCP config (`claude_desktop_config.json`, `.mcp.json` or `.cursor/mcp.json`) when the
client runs on the server itself:

```json
{
  "mcpServers": {
    "openwaf": {
      "command": "docker",
      "args": ["exec", "-i", "openwaf-backend", "openwaf", "mcp"]
    }
  }
}
```

From your laptop, through SSH:

```json
{
  "mcpServers": {
    "openwaf": {
      "command": "ssh",
      "args": ["user@your-server", "docker", "exec", "-i", "openwaf-backend", "openwaf", "mcp"]
    }
  }
}
```

Check it on the server (starts the MCP server, lists the tools, checks the annotations, calls `status` and `sites`;
changes nothing):

```sh
docker exec openwaf-backend openwaf mcp-check
```

## Over the network (HTTP)

Only if you enable it (`OPENWAF_MCP_HTTP=on` and a token, see
[environment variables](../reference/environment.md)). Keep it on an internal network or behind TLS:

```json
{
  "mcpServers": {
    "openwaf": {
      "type": "http",
      "url": "http://openwaf-backend:8081/mcp",
      "headers": { "Authorization": "Bearer <OPENWAF_API_TOKEN>" }
    }
  }
}
```

## Your own client (Python)

With the official Python SDK (`mcp` 2.x, snake_case attributes):

```python
import anyio
from mcp import Client, StdioServerParameters

async def main():
    server = StdioServerParameters(command="docker", args=["exec", "-i", "openwaf-backend", "openwaf", "mcp"])
    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        print({t.name: t.annotations.read_only_hint for t in tools})
        result = await client.call_tool("status", {})
        print("error" if result.is_error else result.structured_content["engine"])

anyio.run(main)
```

On the wire the annotations are `readOnlyHint` / `destructiveHint`; the Python SDK 2.x spells them
`read_only_hint` / `destructive_hint`. Failures come back as tool errors with the reason (`result.is_error`).

## Things to ask

- "Why was 203.0.113.7 blocked on shop.example.com today?"
- "Show the false positives of the last 24 hours and suggest the narrowest exclusions."
- "Add a login rate limit for shop.example.com."
