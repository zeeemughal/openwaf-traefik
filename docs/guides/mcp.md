# AI assistants (MCP)

The backend has an [MCP](https://modelcontextprotocol.io) server. AI assistants such as Claude Desktop, Claude Code
or Cursor can read the logs, explain blocked requests and - after you confirm - change the WAF.

- The tools mirror the [CLI](../reference/cli.md): status, sites, logs, explain, exclusions, IP lists, rate limits...
- Read-only tools are marked `readOnlyHint`. Changing tools are marked `destructiveHint`, so clients that honour
  these hints (most do) ask before calling them. Check your client's settings - some can auto-approve tools.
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

Prefer the `docker exec` / SSH setup above: it opens no port. MCP over HTTP is **off** unless you enable it, and it
listens on `127.0.0.1` inside the backend container unless you say otherwise, so a client in another container
needs these settings in a [`docker-compose.override.yml`](../reference/environment.md#set-backend-variables) (not
`.env`):

```yaml title="deploy/docker-compose.override.yml"
services:
  openwaf-backend:
    environment:
      - OPENWAF_MCP_HTTP=on
      - OPENWAF_API_TOKEN_FILE=/data/api-token        # the same token as the REST API; use 32+ random characters
      - OPENWAF_MCP_HOST=0.0.0.0                      # listen on every network of the backend - see the warning
      - OPENWAF_MCP_ALLOWED_HOSTS=openwaf-backend:8081  # the Host header your client sends (DNS-rebinding protection)
```

!!! warning
    `0.0.0.0` puts MCP on Traefik's network: every container there (on Dokploy: **every app**) can connect, and only
    the token protects it. Unlike the REST API, MCP does not enforce a minimum token length - use a long random token
    (`openssl rand -hex 32`). `OPENWAF_MCP_HOST=openwaf-api` instead limits it to the UI network (the client's
    container must then join that network).

The client then uses:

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
