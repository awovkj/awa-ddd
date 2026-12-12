"""Synthetic DSH v4 statistics tests; no historical log is required."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "session_v4_stats.py"
SPEC = importlib.util.spec_from_file_location("session_v4_stats", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def call(call_id, name, arguments):
    return {
        "type": "tool/call",
        "seq": 2,
        "time": 1,
        "data": {
            "turn": 1,
            "step": 1,
            "callId": call_id,
            "name": name,
            "arguments": arguments,
        },
    }


def result(call_id):
    return {
        "type": "tool/result",
        "seq": 3,
        "time": 2,
        "data": {
            "turn": 1,
            "step": 1,
            "message": {
                "role": "tool",
                "source": {"kind": "tool", "callId": call_id},
                "toolCallId": call_id,
                "content": [{"type": "text", "text": "kali-linux in result text"}],
                "isError": False,
            },
        },
        "surfaceOp": "append",
    }


class SessionStatsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, events, *, session_id="session-test", version=4):
        path = self.root / name
        records = [
            {
                "type": "session",
                "version": version,
                "id": session_id,
                "createdAt": 1,
                "cwd": str(self.root),
            },
            *events,
        ]
        path.write_text(
            "".join(
                json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
                for record in records
            ),
            encoding="utf-8",
        )
        return path

    def test_counts_calls_results_reprojections_and_awa_prefix(self):
        path = self.write(
            "session.jsonl",
            [
                call("a", "pwsh", '{"command":"wsl -d kali-linux -- true"}'),
                call("a", "pwsh", '{"command":"wsl -d kali-linux -- true"}'),
                call("b", "awa_external", '{"action":"tool.probe"}'),
                call("c", "other", '{"command":"echo kali-linux"}'),
                result("a"),
                result("a"),
                result("b"),
            ],
        )
        summary = MODULE.inspect_source(path)
        self.assertNotIn(str(self.root), json.dumps(summary, ensure_ascii=False))
        self.assertNotIn("path", summary)
        self.assertEqual(3, summary["calls"])
        self.assertEqual(3, summary["result_events"])
        self.assertEqual(2, summary["unique_results"])
        self.assertEqual(1, summary["result_reprojections"])
        self.assertEqual(0, summary["orphan_results"])
        self.assertEqual(1, summary["unresulted_calls"])
        self.assertEqual(1, summary["awa_calls"])
        self.assertEqual(1, summary["explicit_kali_calls"])
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), summary["sha256"])

    def test_same_call_id_in_different_sessions_is_counted_twice(self):
        first = self.write("first.jsonl", [call("same", "awa_project", "{}")])
        second = self.write(
            "second.jsonl", [call("same", "awa_project", "{}")], session_id="other"
        )
        summary = MODULE.compute([first, second])
        self.assertEqual(2, summary["totals"]["calls"])
        self.assertEqual("supported-export", summary["mode"])

    def test_rejects_wrong_header_version(self):
        path = self.write("session.jsonl", [], version=3)
        with self.assertRaisesRegex(MODULE.StatsError, "version must equal 4"):
            MODULE.inspect_source(path)

    def test_rejects_nonobject_result_message_and_missing_call_arguments(self):
        invalid_message = result("a")
        invalid_message["data"]["message"] = "not-an-object"
        path = self.write("bad-message.jsonl", [call("a", "pwsh", "{}"), invalid_message])
        with self.assertRaisesRegex(MODULE.StatsError, "data.message must be an object"):
            MODULE.inspect_source(path)

        missing_arguments = call("a", "pwsh", "")
        del missing_arguments["data"]["arguments"]
        path = self.write("bad-call.jsonl", [missing_arguments])
        with self.assertRaisesRegex(MODULE.StatsError, "data.arguments"):
            MODULE.inspect_source(path)

    def test_rejects_mismatched_result_call_ids(self):
        event = result("b")
        event["data"]["message"]["source"]["callId"] = "a"
        path = self.write("mismatch.jsonl", [call("a", "pwsh", "{}"), event])
        with self.assertRaisesRegex(MODULE.StatsError, "source.callId must equal"):
            MODULE.inspect_source(path)

    def test_orphan_and_unresulted_calls_are_explicit(self):
        path = self.write(
            "partial.jsonl", [call("missing", "pwsh", "{}"), result("orphan")]
        )
        summary = MODULE.inspect_source(path)
        self.assertEqual(1, summary["calls"])
        self.assertEqual(1, summary["result_events"])
        self.assertEqual(1, summary["orphan_results"])
        self.assertEqual(1, summary["unresulted_calls"])
        self.assertEqual(0, summary["calls"] - summary["unique_results"])

    def test_reprojected_orphan_is_counted_once_by_result_identity(self):
        path = self.write(
            "orphan.jsonl", [result("orphan"), result("orphan"), result("other")]
        )
        summary = MODULE.inspect_source(path)
        self.assertEqual(3, summary["result_events"])
        self.assertEqual(2, summary["unique_results"])
        self.assertEqual(1, summary["result_reprojections"])
        self.assertEqual(2, summary["orphan_results"])
        self.assertEqual(0, summary["unresulted_calls"])

    def test_identical_session_export_is_counted_once_in_global_totals(self):
        first = self.write("first.jsonl", [call("same", "awa_project", "{}")])
        second = self.root / "second.jsonl"
        second.write_bytes(first.read_bytes())
        summary = MODULE.compute([first, second])
        self.assertEqual(1, summary["totals"]["calls"])
        self.assertEqual(1, summary["totals"]["awa_calls"])
        self.assertEqual(1, summary["totals"]["unresulted_calls"])
        self.assertEqual(0, summary["totals"]["result_events"])
        self.assertEqual(1, len(summary["sources"]))

    def test_same_path_repeated_does_not_duplicate_results(self):
        path = self.write(
            "repeat.jsonl", [call("a", "awa_project", "{}"), result("a")]
        )
        summary = MODULE.compute([path, path])
        self.assertEqual(1, summary["totals"]["calls"])
        self.assertEqual(1, summary["totals"]["result_events"])
        self.assertEqual(1, summary["totals"]["unique_results"])
        self.assertEqual(0, summary["totals"]["result_reprojections"])
        self.assertEqual(1, len(summary["sources"]))

    def test_rejects_conflicting_duplicate_call(self):
        path = self.write(
            "conflict.jsonl",
            [call("a", "pwsh", "{}"), call("a", "awa_external", "{}")],
        )
        with self.assertRaisesRegex(MODULE.StatsError, "conflicting call data"):
            MODULE.inspect_source(path)

    def test_input_is_not_modified(self):
        path = self.write(
            "stable.jsonl",
            [call("a", "pwsh", '{"command":"wsl -d kali-linux -- true"}')],
        )
        before = path.read_bytes()
        MODULE.compute([path])
        self.assertEqual(before, path.read_bytes())

    def test_source_set_digest_is_order_independent_and_deterministic(self):
        first = self.write("a.jsonl", [call("a", "awa_project", "{}")])
        second = self.write(
            "b.jsonl", [call("b", "awa_external", "{}")], session_id="other"
        )
        forward = MODULE.compute([first, second])
        self.assertEqual(
            forward["source_set_sha256"], MODULE.compute([first, second])["source_set_sha256"]
        )
        self.assertEqual(
            forward["source_set_sha256"], MODULE.compute([second, first])["source_set_sha256"]
        )

    def test_source_set_digest_does_not_depend_on_file_location(self):
        first = self.write("original.jsonl", [call("a", "awa_project", "{}")])
        moved = self.root / "moved" / "renamed.jsonl"
        moved.parent.mkdir()
        moved.write_bytes(first.read_bytes())
        original_summary = MODULE.compute([first])
        moved_summary = MODULE.compute([moved])
        self.assertEqual(
            original_summary["source_set_sha256"],
            moved_summary["source_set_sha256"],
        )

    def test_historical_mode_is_identified_by_content_hashes(self):
        sources = [
            {"path": "moved-" + str(index), "bytes": index, "sha256": digest,
             "session_id": "s" + str(index)}
            for index, digest in enumerate(sorted(MODULE.HISTORICAL_SHA256))
        ]
        self.assertTrue(MODULE._is_historical_recompute(sources))
        self.assertFalse(MODULE._is_historical_recompute(sources[:-1]))

    def test_cli_requires_explicit_paths(self):
        with self.assertRaises(SystemExit):
            with open(self.root / "stdout.txt", "w", encoding="utf-8") as output:
                import contextlib
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    MODULE.main([])


if __name__ == "__main__":
    unittest.main()
