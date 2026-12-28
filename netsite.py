"""netsite: an MCP server with read-only network and website analysis tools."""

# ---------- 1. Imports and setup ----------
import asyncio
import ipaddress
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Annotated

import httpx2
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import BaseModel, Field

mcp = MCPServer("netsite", version="1.0.0")

USER_AGENT = "netsite-mcp/1.0"
TIMEOUT = 10.0
MAX_PAGE_BYTES = 200_000  # only read the start of a page, enough to find the title

# check_port works on private addresses (your LAN) by default.
# Add public hosts that YOU own here, for example {"mysite.com"}.
MY_HOSTS: set[str] = set()

SECURITY_HEADERS = {
    "strict-transport-security": "forces browsers to use HTTPS",
    "content-security-policy": "limits which scripts can run",
    "x-frame-options": "blocks clickjacking",
    "x-content-type-options": "stops file type guessing",
    "referrer-policy": "limits what is shared with other sites",
    "permissions-policy": "limits camera, mic and location access",
}

READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)


# ---------- 2. Data structures ----------
class DnsResult(BaseModel):
    """The IP addresses behind a hostname."""

    hostname: str = Field(description="The name that was looked up")
    ipv4: list[str] = Field(description="IPv4 addresses, empty if none")
    ipv6: list[str] = Field(description="IPv6 addresses, empty if none")


class SiteResult(BaseModel):
    """Basic facts about a web page."""

    final_url: str = Field(description="The URL after following redirects")
    status: int = Field(description="HTTP status code, e.g. 200 or 404")
    response_ms: int = Field(description="Time to load, in milliseconds")
    redirects: list[str] = Field(description="URLs passed through on the way")
    server: str = Field(description="Server software the site reports")
    title: str = Field(description="The page title")


class HeaderCheck(BaseModel):
    """One security header."""

    name: str = Field(description="Header name")
    present: bool = Field(description="True if the site sends it")
    purpose: str = Field(description="What the header does")


class HeaderReport(BaseModel):
    """All the security headers checked for a site."""

    url: str = Field(description="The URL that was checked")
    checks: list[HeaderCheck] = Field(description="One entry per header")


class CertResult(BaseModel):
    """A site's TLS certificate."""

    hostname: str = Field(description="The host that was checked")
    issuer: str = Field(description="Who issued the certificate")
    expires: str = Field(description="Expiry date, YYYY-MM-DD")
    days_left: int = Field(description="Days until it expires")
    tls_version: str = Field(description="TLS version used, e.g. TLSv1.3")


class PortResult(BaseModel):
    """Whether one TCP port accepts connections."""

    host: str = Field(description="The host that was checked")
    port: int = Field(description="The TCP port")
    state: str = Field(description="open, closed, or no response")


# ---------- 3. Helper functions ----------
def make_result(text: str, data: BaseModel) -> CallToolResult:
    """Send back readable text plus the structured data."""
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structured_content=data.model_dump(mode="json"),
    )


async def resolve(hostname: str) -> list[str]:
    """Turn a hostname into a sorted list of IP addresses."""
    try:
        loop = asyncio.get_running_loop()
        found = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise ToolError(f"Could not resolve {hostname}. Check the spelling.")
    return sorted({entry[4][0] for entry in found})


async def fetch(url: str) -> tuple[httpx2.Response, str, int]:
    """GET a page. Returns the response, the start of its text, and the time in ms."""
    if "://" not in url:
        url = "https://" + url
    if not url.startswith(("http://", "https://")):
        raise ToolError("Only http and https URLs are supported.")

    start = time.perf_counter()
    try:
        async with httpx2.AsyncClient(
            follow_redirects=True, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}
        ) as client:
            async with client.stream("GET", url) as response:
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) >= MAX_PAGE_BYTES:
                        break
    except (httpx2.HTTPError, httpx2.InvalidURL) as error:
        raise ToolError(f"Could not load {url}: {error or type(error).__name__}")
    elapsed_ms = round((time.perf_counter() - start) * 1000)
    return response, body.decode("utf-8", errors="replace"), elapsed_ms


# ---------- 4. Tools ----------
@mcp.tool(title="Look Up DNS", annotations=READ_ONLY)
async def lookup_dns(
    hostname: Annotated[str, Field(description="A hostname, e.g. example.com")],
) -> Annotated[CallToolResult, DnsResult]:
    """Find the IPv4 and IPv6 addresses for a hostname."""
    addresses = await resolve(hostname)
    result = DnsResult(
        hostname=hostname,
        ipv4=[a for a in addresses if ":" not in a],
        ipv6=[a for a in addresses if ":" in a],
    )
    return make_result(f"{hostname} resolves to: {', '.join(addresses)}", result)


@mcp.tool(title="Check Site", annotations=READ_ONLY)
async def check_site(
    url: Annotated[str, Field(description="A site or URL, e.g. example.com")],
) -> Annotated[CallToolResult, SiteResult]:
    """Check if a website is up, how fast it is, where it redirects, and its title."""
    response, page, elapsed_ms = await fetch(url)
    match = re.search(r"<title[^>]*>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
    result = SiteResult(
        final_url=str(response.url),
        status=response.status_code,
        response_ms=elapsed_ms,
        redirects=[str(r.url) for r in response.history],
        server=response.headers.get("server") or "Not reported",
        title=match.group(1).strip()[:200] if match else "No title",
    )
    text = (
        f"{result.final_url}\n"
        f"Status: {result.status}\n"
        f"Time: {result.response_ms} ms\n"
        f"Redirects: {len(result.redirects)}\n"
        f"Server: {result.server}\n"
        f"Title: {result.title}"
    )
    return make_result(text, result)


@mcp.tool(title="Check Security Headers", annotations=READ_ONLY)
async def check_security_headers(
    url: Annotated[str, Field(description="A site or URL, e.g. example.com")],
) -> Annotated[CallToolResult, HeaderReport]:
    """Check which common security headers a website sends and which are missing."""
    response, _, _ = await fetch(url)
    report = HeaderReport(
        url=str(response.url),
        checks=[
            HeaderCheck(name=name, present=name in response.headers, purpose=purpose)
            for name, purpose in SECURITY_HEADERS.items()
        ],
    )
    lines = [
        f"{'OK     ' if c.present else 'MISSING'} {c.name} ({c.purpose})"
        for c in report.checks
    ]
    return make_result("\n".join([report.url, *lines]), report)


@mcp.tool(title="Check Certificate", annotations=READ_ONLY)
async def check_certificate(
    hostname: Annotated[str, Field(description="A hostname, e.g. example.com")],
    port: Annotated[int, Field(ge=1, le=65535, description="TLS port")] = 443,
) -> Annotated[CallToolResult, CertResult]:
    """Check a site's TLS certificate: who issued it and when it expires."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(hostname, port, ssl=ssl.create_default_context()),
            timeout=TIMEOUT,
        )
    except ssl.SSLCertVerificationError as error:
        raise ToolError(f"Certificate for {hostname} is not valid: {error.verify_message}")
    except (OSError, TimeoutError, UnicodeError) as error:
        raise ToolError(f"Could not connect to {hostname}:{port}: {error or 'timed out'}")

    tls = writer.get_extra_info("ssl_object")
    cert = tls.getpeercert()
    version = tls.version()
    writer.close()

    issuer = {key: value for part in cert["issuer"] for key, value in part}
    expires = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc
    )
    result = CertResult(
        hostname=hostname,
        issuer=issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
        expires=expires.strftime("%Y-%m-%d"),
        days_left=(expires - datetime.now(timezone.utc)).days,
        tls_version=version or "Unknown",
    )
    text = (
        f"{hostname}: valid, issued by {result.issuer}, "
        f"expires {result.expires} ({result.days_left} days left), {result.tls_version}"
    )
    return make_result(text, result)


@mcp.tool(title="Check Port", annotations=READ_ONLY)
async def check_port(
    host: Annotated[str, Field(description="An IP or hostname on your own network")],
    port: Annotated[int, Field(ge=1, le=65535, description="TCP port, e.g. 22")],
) -> Annotated[CallToolResult, PortResult]:
    """Check if one TCP port is open on a host in your own network."""
    address = (await resolve(host))[0]
    if not ipaddress.ip_address(address).is_private and host not in MY_HOSTS:
        raise ToolError(f"{host} is a public address. Add it to MY_HOSTS if you own it.")

    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), timeout=3
        )
        writer.close()
        state = "open"
    except ConnectionRefusedError:
        state = "closed"
    except (OSError, TimeoutError):
        state = "no response"

    result = PortResult(host=host, port=port, state=state)
    return make_result(f"{host}:{port} is {state}", result)


# ---------- 5. Run the server ----------
def main():
    if "--http" in sys.argv:
        # For web apps like Open WebUI: http://127.0.0.1:8001/mcp
        # 127.0.0.1 means only programs on this computer can connect.
        mcp.run(transport="streamable-http", host="127.0.0.1", port=8001)
    else:
        # For desktop MCP clients that start the server themselves
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
