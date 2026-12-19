"""Core scanning logic."""

import asyncio
import socket


def check_port(host, port, timeout=1.0):
    """Try to connect to one TCP port and report what happened.

    Returns "open", "closed" or "filtered".
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except TimeoutError:
        return "filtered"
    except OSError:
        return "filtered"


def scan_ports(host, ports, timeout=1.0):
    """Check each port one after another. Returns a list of (port, state)."""
    results = []
    for port in ports:
        results.append((port, check_port(host, port, timeout)))
    return results


async def check_port_async(host, port, timeout=1.0):
    """Same job as check_port, but it can wait without blocking the program."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    except ConnectionRefusedError:
        return "closed"
    except TimeoutError:
        return "filtered"
    except OSError:
        return "filtered"

    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return "open"


async def scan_ports_async(host, ports, timeout=1.0, concurrency=500):
    """Check many ports at the same time. Returns a list of (port, state)."""
    # Only this many connections may be in flight at once. Without a cap,
    # a big scan would run out of file descriptors and start failing.
    limit = asyncio.Semaphore(concurrency)

    async def worker(port):
        async with limit:
            return port, await check_port_async(host, port, timeout)

    return await asyncio.gather(*(worker(p) for p in ports))
