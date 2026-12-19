"""Core scanning logic."""

import asyncio
import re

# ports where the server waits for us to speak first
HTTP_PORTS = {80, 8000, 8008, 8080, 8888}


async def read_banner(reader, writer, port, timeout):
    """Read the first line a service sends. Returns "" if it says nothing."""
    try:
        if port in HTTP_PORTS:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout)
    except (asyncio.TimeoutError, OSError):
        return ""

    # telnet servers open with option negotiation (0xFF, command, option);
    # strip it so those bytes don't show up as junk in the banner
    data = re.sub(rb"\xff[\xfb-\xfe].", b"", data, flags=re.DOTALL)
    lines = data.decode("utf-8", errors="replace").splitlines()
    if not lines:
        return ""
    banner = lines[0]

    # for web servers the Server header says more than "200 OK"
    for line in lines[1:]:
        if line.lower().startswith("server:"):
            banner += " | " + line
            break

    # drop anything unprintable, like telnet negotiation bytes
    banner = "".join(
        ch for ch in banner if ch.isprintable() and ch != "\ufffd"
    )
    return banner.strip()


async def check_port(host, port, timeout=1.0, banners=True):
    """Check one TCP port. Returns (state, banner)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    except ConnectionRefusedError:
        return "closed", ""
    except asyncio.TimeoutError:
        return "filtered", ""
    except OSError:
        return "filtered", ""

    banner = ""
    if banners:
        banner = await read_banner(reader, writer, port, timeout)

    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return "open", banner


async def scan_ports(host, ports, timeout=1.0, concurrency=500, banners=True):
    """Check many ports at once. Returns a list of (port, state, banner)."""
    # cap how many connections are in flight so we don't run out of
    # file descriptors on a big scan
    limit = asyncio.Semaphore(concurrency)

    async def worker(port):
        async with limit:
            state, banner = await check_port(host, port, timeout, banners)
            return port, state, banner

    return await asyncio.gather(*(worker(p) for p in ports))
