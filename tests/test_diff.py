import json
import os
import tempfile
import unittest

from portwren.diff import compare, load_report


def report(*pairs):
    """Build a minimal report from (port, banner) pairs."""
    return {
        "tool": "portwren",
        "open": [{"port": p, "banner": b} for p, b in pairs],
    }


class CompareTests(unittest.TestCase):
    def test_opened_and_closed(self):
        old = report((22, "SSH-2.0-OpenSSH_9.2"), (80, "HTTP/1.1 200 OK"))
        new = report((80, "HTTP/1.1 200 OK"), (443, ""))
        opened, closed, changed = compare(old, new)
        self.assertEqual(opened, [(443, "")])
        self.assertEqual(closed, [(22, "SSH-2.0-OpenSSH_9.2")])
        self.assertEqual(changed, [])

    def test_changed_banner(self):
        old = report((21, "220 (vsFTPd 2.3.4)"))
        new = report((21, "220 (vsFTPd 3.0.5)"))
        opened, closed, changed = compare(old, new)
        self.assertEqual(opened, [])
        self.assertEqual(closed, [])
        self.assertEqual(changed, [(21, "220 (vsFTPd 2.3.4)",
                                    "220 (vsFTPd 3.0.5)")])

    def test_no_changes(self):
        same = report((22, "SSH-2.0-OpenSSH_9.2"))
        self.assertEqual(compare(same, same), ([], [], []))

    def test_load_rejects_other_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "other.json")
            with open(path, "w") as f:
                json.dump({"hello": "world"}, f)
            with self.assertRaises(ValueError):
                load_report(path)


if __name__ == "__main__":
    unittest.main()
