from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

from logs import collect

ROOT = Path(__file__).resolve().parent


class ReviewTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.waf = Path(folder.name) / "waf.jsonl"
        self.nginx = Path(folder.name) / "access.jsonl"
        self.row = dict(time="2026-10-10T14:00:00+03:00", method="GET", action="pass",
                        path="/find?token=hidden", request_id="a",
                        matches=[{"id": 920273, "field": "ARGS:q"}])

    def write(self, dest, *rows):
        dest.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")

    def test_duplicates_and_multiple_matches(self):
        hit = dict(id=920300, field="REQUEST_HEADERS:Accept")
        self.row["matches"].extend([hit, hit])
        self.write(self.waf, self.row, dict(self.row, matches=self.row["matches"][::-1]))
        data = collect(self.waf)
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(len(data["events"][0]["matches"]), 2)
        self.assertEqual(data["repeats"], 1)

    def test_403_after_waf_pass(self):
        self.write(self.waf, self.row, dict(self.row, request_id="b"))
        self.write(self.nginx, dict(request_id="other", status=200),
                   dict(request_id="a", status="403", upstream_status=403))
        data = collect(self.waf, self.nginx)
        first, second = data["events"]
        self.assertEqual((first["action"], first["upstream"]), ("pass", 403))
        self.assertNotIn("status", second)
        self.assertEqual(data["onlyNginx"], 1)

    def test_conflict(self):
        self.write(self.waf, self.row, dict(self.row, action="block"))
        with self.assertRaisesRegex(ValueError, "2 .*request_id"):
            collect(self.waf)

    def test_bad_rows(self):
        for change in ({"time": "2026-01-01"}, {"action": "warn"}, {"matches": []},
                       {"request_id": ""}, {"path": "missing-slash"}, {"matches": [42]}):
            with self.subTest(change=change):
                self.write(self.waf, dict(self.row, **change))
                with self.assertRaisesRegex(ValueError, "waf.jsonl.*1"):
                    collect(self.waf)

    def test_utc_and_no_payload(self):
        self.write(self.waf, dict(self.row, body="hidden", cookie="hidden", request_id="</script>"))
        data = collect(self.waf)
        self.assertEqual(data["events"][0]["time"], "2026-10-10T11:00:00.000+00:00")
        self.assertNotIn("hidden", json.dumps(data))
        self.assertEqual(data["events"][0]["id"], "</script>")

    def test_demo(self):
        data = collect(ROOT / "examples/waf.jsonl", ROOT / "examples/nginx.jsonl")
        self.assertEqual(len(data["events"]), 173)
        self.assertEqual(sum(r["action"] == "block" for r in data["events"]), 129)
        self.assertEqual(sum(r.get("upstream") == 403 for r in data["events"]), 5)
        self.assertEqual(data["repeats"], 2)


if __name__ == "__main__":
    unittest.main()
