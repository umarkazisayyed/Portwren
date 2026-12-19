import asyncio
import sys
import time

from . import __version__
from .scanner import scan_ports, scan_ports_async

host = sys.argv[1]
first = int(sys.argv[2])
last = int(sys.argv[3])
slow = len(sys.argv) > 4 and sys.argv[4] == "slow"

print(f"portwren {__version__}")

start = time.perf_counter()
if slow:
    results = scan_ports(host, range(first, last + 1))
else:
    results = asyncio.run(scan_ports_async(host, range(first, last + 1)))
elapsed = time.perf_counter() - start

for port, state in results:
    if state == "open":
        print(f"{port}/tcp  open")

print(f"Scanned {last - first + 1} ports in {elapsed:.2f}s")
