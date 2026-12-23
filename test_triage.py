import unittest

from logs import collect
from triage import ROOT, render


class ReportTests(unittest.TestCase):
    def test_log_cannot_close_data_element(self):
        html = render({"events": [{"id": "</script><p>foo</p>"}]})
        self.assertNotIn("</script><p>foo", html)
        self.assertIn(r"\u003c/script\u003e", html)

    def test_standalone(self):
        html = render(collect(ROOT / "examples/waf.jsonl"))
        self.assertNotIn("__EVENTS__", html)
        self.assertNotIn("<script src=", html)
        self.assertIn('"hasNginx":false', html)
        self.assertIn("Локальный отчёт", html)
