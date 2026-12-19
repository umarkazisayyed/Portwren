import unittest

from portwren.risks import find_hints


class FindHintsTests(unittest.TestCase):
    def test_vsftpd_backdoor_banner(self):
        hints = find_hints(21, "220 (vsFTPd 2.3.4)")
        self.assertEqual(len(hints), 1)
        self.assertIn("CVE-2011-2523", hints[0])

    def test_telnet_port(self):
        self.assertEqual(len(find_hints(23, "")), 1)

    def test_nothing_to_report(self):
        self.assertEqual(find_hints(80, "HTTP/1.1 200 OK"), [])

    def test_shell_prompt_banner(self):
        hints = find_hints(1524, "root@metasploitable:/#")
        self.assertEqual(len(hints), 1)
        self.assertIn("shell prompt", hints[0])


if __name__ == "__main__":
    unittest.main()
