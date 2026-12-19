"""--explain mode: check a few ports one at a time and say what happens."""

import asyncio
import time

from .risks import find_hints
from .scanner import HTTP_PORTS, read_banner
from .style import paint


def say(text):
    print(f"  {text}")


async def explain_port(host, port, timeout):
    """Check one port, narrating each step. Returns the final state."""
    print(paint(f"\nPort {port}", "bold"))
    say(f"Asking your operating system to open a TCP connection to {host}:{port}.")
    say("Behind the scenes it sends a SYN packet, which means 'can we talk?'")

    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    except ConnectionRefusedError:
        ms = (time.perf_counter() - start) * 1000
        say(f"Reply after {ms:.1f} ms: the target answered with a reset (RST).")
        say("A reset means the machine is up, but nothing is listening on this port.")
        say(paint("Result: closed", "red"))
        return "closed"
    except asyncio.TimeoutError:
        say(f"No reply at all within {timeout:g} s, so portwren gave up.")
        say("Usually a firewall is dropping the packets without answering. "
            "An offline host looks the same from here.")
        say("A closed port answers 'no'. A filtered port says nothing.")
        say(paint("Result: filtered", "yellow"))
        return "filtered"
    except OSError as err:
        say(f"Your system reported an error: {err.strerror or err}.")
        say("With no usable answer from the target, this counts as filtered.")
        say(paint("Result: filtered", "yellow"))
        return "filtered"

    ms = (time.perf_counter() - start) * 1000
    say(f"Reply after {ms:.1f} ms: SYN-ACK, and your system answered with ACK.")
    say("That exchange is the TCP three-way handshake. It only completes "
        "when something is listening, so the port is open.")

    if port in HTTP_PORTS:
        say("Web servers wait for the client to speak first, so portwren "
            "sends a small 'HEAD / HTTP/1.0' request.")
    else:
        say(f"Many services (FTP, SSH, SMTP) greet you first, so portwren "
            f"listens for up to {timeout:g} s.")

    banner = await read_banner(reader, writer, port, timeout)
    if banner:
        say(f"Banner: {banner}")
    else:
        say("Nothing came back. Some services stay quiet until you send "
            "them something they understand.")

    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    say("Closed the connection.")
    say(paint("Result: open", "green"))

    for hint in find_hints(port, banner):
        say(paint("! ", "yellow") + hint)
    return "open"


async def explain_ports(host, ports, timeout):
    counts = {"open": 0, "closed": 0, "filtered": 0}
    for port in ports:
        state = await explain_port(host, port, timeout)
        counts[state] += 1

    print(paint(
        f"\nDone: {counts['open']} open, {counts['closed']} closed, "
        f"{counts['filtered']} filtered.",
        "dim",
    ))
    print(paint("A normal scan does exactly this, hundreds of ports at a time.",
                "dim"))
