import asyncio
import socket
import unittest

from portwren.scanner import check_udp_port, describe_udp_reply, scan_udp_ports


def free_udp_port():
    """Find a UDP port that nothing is listening on."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DescribeReplyTests(unittest.TestCase):
    def test_dns_reply(self):
        data = b"\x12\x34\x81\x80" + bytes(20)
        self.assertEqual(describe_udp_reply(53, data), "DNS reply, 24 bytes")

    def test_ntp_reply(self):
        self.assertEqual(describe_udp_reply(123, bytes(48)),
                         "NTP reply, 48 bytes")

    def test_plain_text_reply(self):
        self.assertEqual(describe_udp_reply(9999, b"abc\r\nxyz"), "abc")

    def test_binary_reply(self):
        self.assertEqual(describe_udp_reply(9999, b"\xff\xfe"),
                         "reply, 2 bytes")

    def test_no_reply(self):
        self.assertEqual(describe_udp_reply(9999, b""), "")


class UDPScannerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # a tiny local UDP server; tests can switch its replies off
        self.replies = True
        test = self

        class Server(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                if test.replies:
                    self.transport.sendto(b"hello " + data, addr)

        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            Server, local_addr=("127.0.0.1", 0)
        )
        self.port = self.transport.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.transport.close()

    async def test_open_port(self):
        result = await check_udp_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(result, ("open", b"hello \x00"))

    async def test_closed_port(self):
        result = await check_udp_port("127.0.0.1", free_udp_port(), timeout=2)
        self.assertEqual(result, ("closed", b""))

    async def test_silent_port_is_open_or_filtered(self):
        self.replies = False
        result = await check_udp_port("127.0.0.1", self.port, timeout=0.3)
        self.assertEqual(result, ("open|filtered", b""))

    async def test_scan_keeps_order_and_describes_replies(self):
        closed = free_udp_port()
        results = await scan_udp_ports("127.0.0.1", [closed, self.port],
                                       timeout=2)
        self.assertEqual(results[0], (closed, "closed", ""))
        self.assertEqual(results[1], (self.port, "open", "hello"))


if __name__ == "__main__":
    unittest.main()
