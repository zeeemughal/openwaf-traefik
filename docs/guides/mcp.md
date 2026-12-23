# AI assistants (MCP)

The backend has an [MCP](https://modelcontextprotocol.io) server. AI assistants such as Claude Desktop, Claude Code
or Cursor can read the logs, explain blocked requests and - after you confirm - change the WAF.

- The tools mirror the [CLI](../reference/cli.md): status, sites, apps, logs, explain, exclusions, IP lists, rate
  limits, body limits...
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

## Over HTTP, through the web UI tunnel

Prefer the `docker exec` / SSH setup above: it opens no port. If your client can only speak HTTP, MCP over HTTP is
reached **through the web UI container**, over the same SSH tunnel as the UI. It is never on Traefik's network.

1. Set up the [web UI](web-ui.md#enable-it) first (API token of at least 16 characters, `OPENWAF_API_TOKEN_FILE`
   in `.env`). MCP over HTTP uses the same token.
2. Start the backend and the UI with the MCP override file:

    ```sh
    docker compose -f docker-compose.yml -f docker-compose.mcp.yml --profile backend --profile ui up -d
    ```

    [`deploy/docker-compose.mcp.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.5/deploy/docker-compose.mcp.yml)
    turns MCP over HTTP on, makes it listen on a Unix socket only the UI container can reach (no network), and
    accepts only the Host the tunnel sends (`127.0.0.1:8090`, `localhost:8090`). The UI passes `/mcp` on to the
    backend. With the dashboard on a domain ([Web UI](web-ui.md#publish-the-dashboard-on-a-domain)), `/mcp` through
    that domain answers `421` (`502` while MCP over HTTP is off): MCP stays on the tunnel.

3. On your computer, open the tunnel:

    ```sh
    ssh -N -L 8090:127.0.0.1:8090 user@your-server
    ```

4. Configure the client:

    ```json
    {
      "mcpServers": {
        "openwaf": {
          "type": "http",
          "url": "http://127.0.0.1:8090/mcp",
          "headers": { "Authorization": "Bearer <the API token>" }
        }
      }
    }
    ```

!!! note
    `/mcp` answers `502` through the UI when MCP over HTTP is off (the compose command was run without
    `docker-compose.mcp.yml`): the UI passes the request on to a socket that does not exist. Start it with the MCP file.
    Changed `OPENWAF_UI_PORT`? The URL and the accepted Host follow it (`127.0.0.1:<port>`). The Host check is
    protection against DNS rebinding in a browser, not access control: the token and the tunnel are. Run the
    `docker compose` command above with the same `-f` files for every later `up -d`, or MCP over HTTP is off again.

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
