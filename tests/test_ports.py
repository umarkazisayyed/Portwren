import unittest

from portwren.ports import parse_ports


class ParsePortsTests(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("80"), [80])

    def test_range(self):
        self.assertEqual(parse_ports("20-23"), [20, 21, 22, 23])

    def test_mixed_and_duplicates(self):
        self.assertEqual(parse_ports("80, 22,80,8000-8002"),
                         [22, 80, 8000, 8001, 8002])

    def test_all(self):
        ports = parse_ports("all")
        self.assertEqual(ports[0], 1)
        self.assertEqual(ports[-1], 65535)
        self.assertEqual(len(ports), 65535)

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")
        with self.assertRaises(ValueError):
            parse_ports("0")

    def test_backwards_range(self):
        with self.assertRaises(ValueError):
            parse_ports("100-50")

    def test_not_a_number(self):
        with self.assertRaises(ValueError):
            parse_ports("http")

    def test_empty(self):
        with self.assertRaises(ValueError):
            parse_ports("")
        with self.assertRaises(ValueError):
            parse_ports(" , ")


if __name__ == "__main__":
    unittest.main()
