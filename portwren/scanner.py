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


# ---- UDP ----------------------------------------------------------------

# UDP services often ignore an empty packet, so some ports need a real
# request. DNS and NTP are added at the bottom of this file.
UDP_PROBES = {}


class _UDPProbe(asyncio.DatagramProtocol):
    """Send one datagram, then wait to hear back (or hear an error)."""

    def __init__(self, payload, done):
        self.payload = payload
        self.done = done

    def connection_made(self, transport):
        transport.sendto(self.payload)

    def datagram_received(self, data, addr):
        if not self.done.done():
            self.done.set_result(("open", data))

    def error_received(self, exc):
        # an ICMP "port unreachable" reaches us as ConnectionRefusedError
        if self.done.done():
            return
        if isinstance(exc, ConnectionRefusedError):
            self.done.set_result(("closed", b""))
        else:
            self.done.set_result(("filtered", b""))


async def check_udp_port(host, port, timeout=1.0):
    """Check one UDP port. Returns (state, reply_bytes).

    State is "open", "closed", "filtered" or "open|filtered".
    """
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    # asyncio ignores empty datagrams, so the default probe is one zero byte
    payload = UDP_PROBES.get(port, b"\x00")
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProbe(payload, done), remote_addr=(host, port)
        )
    except OSError:
        return "filtered", b""
    try:
        return await asyncio.wait_for(done, timeout)
    except asyncio.TimeoutError:
        return "open|filtered", b""
    finally:
        transport.close()


# a plain DNS query for example.com (type A), and an NTP client request
_DNS_QUERY = (
    b"\x12\x34"                           # transaction id
    b"\x01\x00"                           # standard query, recursion desired
    b"\x00\x01\x00\x00\x00\x00\x00\x00"   # one question, nothing else
    b"\x07example\x03com\x00"             # example.com
    b"\x00\x01\x00\x01"                   # type A, class IN
)
_NTP_REQUEST = b"\x1b" + b"\x00" * 47

UDP_PROBES.update({53: _DNS_QUERY, 123: _NTP_REQUEST})

# the ports checked when you use --udp without -p
COMMON_UDP_PORTS = [
    53, 67, 68, 69, 111, 123, 137, 138, 161, 162,
    500, 514, 520, 1194, 1900, 4500, 5353,
]


def describe_udp_reply(port, data):
    """Turn the bytes a UDP service sent back into a short line of text."""
    if not data:
        return ""
    if port == 53 and len(data) >= 12 and data[:2] == b"\x12\x34":
        return f"DNS reply, {len(data)} bytes"
    if port == 123 and len(data) >= 48:
        return f"NTP reply, {len(data)} bytes"
    lines = data.decode("utf-8", errors="replace").splitlines()
    first = lines[0] if lines else ""
    first = "".join(
        ch for ch in first if ch.isprintable() and ch != "\ufffd"
    ).strip()
    return first or f"reply, {len(data)} bytes"


async def scan_udp_ports(host, ports, timeout=1.0, concurrency=100):
    """Check many UDP ports at once. Returns a list of (port, state, text)."""
    limit = asyncio.Semaphore(concurrency)

    async def worker(port):
        async with limit:
            state, data = await check_udp_port(host, port, timeout)
            return port, state, describe_udp_reply(port, data)

    return await asyncio.gather(*(worker(p) for p in ports))
