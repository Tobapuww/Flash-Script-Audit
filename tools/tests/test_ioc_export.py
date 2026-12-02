#!/usr/bin/env python3
"""Offline unit tests for tools/ioc_export.py (no samples, no network)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import ioc_export  # noqa: E402

IOC_PATH = ROOT / "ioc" / "C2-IOC.txt"


class IocExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = ioc_export.parse_ioc(IOC_PATH.read_text(encoding="utf-8"))
        cls.values = {i.value for i in cls.items}

    def test_known_webhook_and_token_are_extracted(self):
        self.assertIn(
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=88905f6d-cbe4-4451-b0d0-2e8b9f47ad1c",
            self.values,
        )
        self.assertIn(
            "https://oapi.dingtalk.com/robot/send?access_token=c7eabea399c426c3f65167a94ead4bec8803cdb0d32a98b654a35bc8cccc879f",
            self.values,
        )
        self.assertIn("62a0c68a-3b39-49a9-a43f-184f93104d46", self.values)

    def test_false_c2_section_is_excluded(self):
        for false_indicator in ("124.237.178.35", "223.5.5.5", "www.baidu.com"):
            self.assertFalse(
                any(false_indicator in value for value in self.values), false_indicator
            )

    def test_sample_hashes_are_not_mistaken_for_tokens(self):
        tokens = {i.value for i in self.items if i.type == "webhook_token"}
        self.assertFalse(any(v.startswith("a662874d") for v in tokens))

    def test_no_duplicates_and_templated_url_normalized(self):
        keys = [(i.type, i.value) for i in self.items]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertFalse(any("?bot=" in value for value in self.values))
        self.assertTrue(any(i.type == "qq_group_id" and i.value == "1125102735" for i in self.items))

    def test_all_formatters_render(self):
        for name, formatter in ioc_export.FORMATTERS.items():
            output = formatter(self.items, IOC_PATH)
            self.assertTrue(output.strip(), name)


if __name__ == "__main__":
    unittest.main()
