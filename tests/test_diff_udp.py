import unittest

from portwren.diff import compare_udp


def report(*pairs, udp=None):
    """A minimal report; udp is a list of (port, banner) pairs or None."""
    data = {
        "tool": "portwren",
        "open": [{"port": p, "banner": b} for p, b in pairs],
    }
    if udp is not None:
        data["open_udp"] = [{"port": p, "banner": b} for p, b in udp]
    return data


class CompareUDPTests(unittest.TestCase):
    def test_opened_closed_and_changed(self):
        old = report(udp=[(53, "DNS reply, 40 bytes"), (161, "reply, 12 bytes")])
        new = report(udp=[(53, "DNS reply, 52 bytes"), (123, "NTP reply, 48 bytes")])
        opened, closed, changed = compare_udp(old, new)
        self.assertEqual(opened, [(123, "NTP reply, 48 bytes")])
        self.assertEqual(closed, [(161, "reply, 12 bytes")])
        self.assertEqual(changed, [(53, "DNS reply, 40 bytes",
                                    "DNS reply, 52 bytes")])

    def test_no_udp_section_means_nothing_to_compare(self):
        self.assertIsNone(compare_udp(report(), report()))
        self.assertIsNone(compare_udp(report(udp=[(53, "")]), report()))

    def test_empty_udp_sections_have_no_changes(self):
        self.assertEqual(compare_udp(report(udp=[]), report(udp=[])),
                         ([], [], []))


if __name__ == "__main__":
    unittest.main()
