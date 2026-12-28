# netsite

An MCP server with read-only tools for checking networks and websites. It works with any MCP client, including a local LLM running through Open WebUI.

## Tools

| Tool | What it does | Input |
|---|---|---|
| `lookup_dns` | Finds the IPv4 and IPv6 addresses for a hostname | `hostname` |
| `check_site` | Status code, load time, redirects, server, and page title | `url` |
| `check_security_headers` | Shows which common security headers are present or missing | `url` |
| `check_certificate` | Who issued the TLS certificate and when it expires | `hostname`, `port` (default 443) |
| `check_port` | Whether one TCP port is open, closed, or not responding | `host`, `port` |

## Setup

You need [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/MoShafaamry/netsite.git
cd netsite
uv sync
```

## Run it

**HTTP mode**, for web apps like Open WebUI:

```bash
uv run netsite.py --http
```

The server listens at `http://127.0.0.1:8001/mcp`.

**stdio mode**, for desktop MCP clients that start the server themselves:

```json
{
  "mcpServers": {
    "netsite": {
      "command": "uv",
      "args": ["--directory", "/full/path/to/netsite", "run", "netsite.py"]
    }
  }
}
```

## Use it with Open WebUI

1. Start netsite in HTTP mode on the same computer as Open WebUI.
2. Go to **Admin Settings > Integrations** and add a server.
3. Set the type to **MCP (Streamable HTTP)**, the URL to `http://127.0.0.1:8001/mcp`, and auth to **None**.
4. In a new chat, switch on the tool and ask: `Use the lookup_dns tool to look up example.com`

## Safety

- Every tool is read-only.
- HTTP mode has no login, so it only listens on `127.0.0.1`. Don't expose it to the internet without adding authentication.
- `check_port` only works on private addresses. To check a public host you own, add it to `MY_HOSTS` in `netsite.py`.
- Only check systems you own or have permission to test.

## Troubleshooting

- **Test that it's running:** `curl http://127.0.0.1:8001/mcp` should answer with "Missing session ID". That means the server is up.
- **The server hangs on Windows:** clicking inside the PowerShell window can pause it. Press Esc to resume.
