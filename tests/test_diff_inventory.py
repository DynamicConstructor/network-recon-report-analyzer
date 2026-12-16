import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diff_inventory import compare


def host(address, *ports):
    return {"address": address, "open_services": [
        {"protocol": "tcp", "port": p, "service": "unknown"} for p in ports]}


class DiffTests(unittest.TestCase):
    def test_added_removed_and_changed_hosts(self):
        result = compare({"hosts": [host("192.0.2.1", 22), host("192.0.2.2", 80)]},
                         {"hosts": [host("192.0.2.1", 22, 443), host("192.0.2.3", 443)]})
        self.assertEqual(result["changed_hosts"], 3)
        self.assertEqual(result["changes"][0]["added_services"][0]["port"], 443)
        self.assertEqual(result["changes"][1]["state"], "removed host")
        self.assertEqual(result["changes"][2]["state"], "new host")

    def test_identical_snapshots_have_no_changes(self):
        data = {"hosts": [host("192.0.2.1", 443)]}
        self.assertEqual(compare(data, data)["changes"], [])

    def test_duplicate_hosts_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            compare({"hosts": [host("192.0.2.1"), host("192.0.2.1")]}, {"hosts": []})

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            compare({"hosts": [host("192.0.2.1", 99999)]}, {"hosts": []})
