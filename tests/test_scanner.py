import asyncio
import socket
import unittest

from portwren.scanner import check_port, scan_ports


def free_port():
    """Find a port that nothing is listening on."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ScannerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # a tiny local server; each test can change what it says
        self.greeting = b"220 test banner\r\n"
        self.server = await asyncio.start_server(self.greet, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    async def greet(self, reader, writer):
        writer.write(self.greeting)
        await writer.drain()
        writer.close()

    async def test_open_port_with_banner(self):
        result = await check_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(result, ("open", "220 test banner"))

    async def test_open_port_without_reading_banner(self):
        result = await check_port("127.0.0.1", self.port, timeout=2,
                                  banners=False)
        self.assertEqual(result, ("open", ""))

    async def test_closed_port(self):
        result = await check_port("127.0.0.1", free_port(), timeout=2)
        self.assertEqual(result, ("closed", ""))

    async def test_scan_many_ports_keeps_order(self):
        closed = free_port()
        results = await scan_ports("127.0.0.1", [closed, self.port],
                                   timeout=2)
        self.assertEqual(results[0], (closed, "closed", ""))
        self.assertEqual(results[1], (self.port, "open", "220 test banner"))

    async def test_control_characters_removed(self):
        self.greeting = b"ab\x01\x02cd\r\n"
        result = await check_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(result, ("open", "abcd"))

    async def test_telnet_style_bytes_leave_no_garbage(self):
        self.greeting = b"\xff\xfd\x18\xff\xfd\x20\r\n"
        result = await check_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(result, ("open", ""))

    async def test_telnet_text_survives_negotiation(self):
        self.greeting = b"\xff\xfd\x18\xff\xfd#\xff\xfd'login: \r\n"
        result = await check_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(result, ("open", "login:"))


if __name__ == "__main__":
    unittest.main()
