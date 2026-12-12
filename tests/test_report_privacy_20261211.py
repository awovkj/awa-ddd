"""Synthetic canaries across staged report outputs, with no target I/O."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from awa_ddd import engine, reporting_legacy
from awa_ddd.report_privacy import scan_report_material
from awa_ddd.store import EngineError, Project


class PublicationGuardTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        engine.create_project(self.root, {"project_id": "privacy", "target": "https://example.invalid/"})
        self.project = Project(self.root, "privacy")
        self.addCleanup(self.project.close)
        self.output = self.root / "delivery"

    def test_manifest_attachments_and_document_values_block_the_whole_batch(self):
        token = "a01b" * 16
        for filename, text in (
            ("report.md", token + " 13900000000"),
            ("reproduction/header.http", "Authorization: Bearer " + token),
            ("reproduction/cookies.http", "Cookie: sid=<AWA_COOKIE_1>; other=" + token),
            ("reproduction/body.xml", '<sample><姓名>测试甲</姓名></sample>'),
            ("reproduction/body.json", json.dumps({"note": json.dumps({"学号": "SYNTH-01"})})),
            ("reproduction/request.http", r'content-type: application/json' + '\r\n\r\n' + r'{"alias":"x\u0040example.invalid"}'),
            ("executive.md", '| 姓名 | 项数 |\n| --- | --- |\n| 测试甲 | 1 |'),
        ):
            with self.subTest(filename=filename), self.assertRaises(EngineError) as error:
                reporting_legacy.publish_report_batch(self.project, self.output, files={filename: text.encode()}, manifest={})
            self.assertEqual("report_privacy", error.exception.code)
            self.assertNotIn(token, str(error.exception.details))
            self.assertFalse(self.output.exists())
        with self.assertRaises(EngineError) as error:
            reporting_legacy.publish_report_batch(self.project, self.output, files={"report.md": b"ok"},
                                                   manifest={"note": "private@example.invalid"})
        self.assertEqual("report_privacy", error.exception.code)
        self.assertFalse(self.output.exists())

    def test_normal_metadata_and_exact_placeholders_publish_with_file_digest(self):
        files = {"summary.json": json.dumps({"name": "quarterly review", "分析": "范围", "sha256": "a01b" * 16,
                                            "工号": "[已脱敏]"}, ensure_ascii=True).encode(),
                 "report.md": (
                     "Authorization: Bearer <AWA_AUTH_TOKEN_1>\n"
                     "Cookie: sid=<AWA_COOKIE_2>\n"
                     "curl --header 'authorization: <AWA_AUTH_TOKEN_1>' --data-binary @request.json\n"
                     "The credential is invalid; replace it before replay.\n"
                 ).encode()}
        self.assertEqual(3, scan_report_material(files, manifest_bytes=b"{}")['files_scanned'])
        result = reporting_legacy.publish_report_batch(self.project, self.output, files=files, manifest={})
        manifest = json.loads(result["manifest"].read_bytes())
        self.assertEqual("privacy", manifest["project_id"])
        self.assertEqual(hashlib.sha256(result["manifest"].read_bytes()).hexdigest(), result["manifest_sha256"])

    def test_status_sentences_are_narrowly_allowed_while_structured_values_block(self):
        allowed = {"report.md": (
            b"The credential is invalid; replace it before replay. "
            b"password: <AWA_PASSWORD_1>\n")}
        self.assertEqual(1, scan_report_material(allowed)["files_scanned"])
        for text in (
            b"password=real-secret",
            b"The token is synthetic-secret",
            b"Cookie: sid=real-cookie",
            b'{"credential":"invalid"}',
            b'{"password":"invalid"}',
            b'{"full_name":"valid"}',
            b"credential: invalid",
            b"password: invalid",
            b"full name: valid",
            b"| password | note |\n| --- | --- |\n| invalid | example |",
            b"password: <AWA_PASSWORD_1>leak",
            b"password: <AWA_PASSWORD_1>.leak",
            b"password: .real-secret",
        ):
            with self.subTest(text=text), self.assertRaises(EngineError) as error:
                scan_report_material({"report.md": text})
            self.assertEqual("report_privacy", error.exception.code)

    def test_v1_both_checks_executive_claims_before_exposing_technical_report(self):
        with patch.object(reporting_legacy, "_executive_markdown", return_value="仅供参考，全部完成。"), self.assertRaises(EngineError) as error:
            reporting_legacy.build_report(self.project, self.output, stage="draft", profile="both")
        self.assertEqual("report_claim", error.exception.code)
        self.assertFalse(self.output.exists())

    def test_ambiguous_paths_and_uninspectable_json_do_not_publish(self):
        for member, data in (("manifest.json", b"{}"), ("sub//file.md", b"x"), ("nul.txt", b"x"),
                             ("summary.json", b'{"status": 1, "status": 2}')):
            with self.subTest(member=member), self.assertRaises(EngineError):
                reporting_legacy.publish_report_batch(self.project, self.output, files={member: data}, manifest={})
            self.assertFalse(self.output.exists())
