"""Static shell/PTC outbound classification never executes or mutates the host."""
from __future__ import annotations

import base64
import unittest

from awa_ddd import outbound_policy


SCOPE = ["http://fixture.invalid"]
EXCLUDE = ["http://fixture.invalid/private"]


class OutboundPolicyTests(unittest.TestCase):
    def test_local_file_read_is_allowed(self):
        decision = outbound_policy.evaluate_command(
            "Get-Content C:\\fixtures\\request.json", scope=SCOPE, exclude=EXCLUDE)
        self.assertEqual("allow", decision.decision)
        self.assertFalse(decision.network_intent)
        self.assertEqual(0, decision.requests_sent)

    def test_unauthorized_network_and_write_are_blocked(self):
        decision = outbound_policy.evaluate_command(
            "curl.exe -X POST https://outside.invalid/api -d @body.json",
            scope=SCOPE, exclude=EXCLUDE, allow_mutation=False)
        self.assertEqual("block", decision.decision)
        self.assertIn("url_out_of_scope", decision.reasons)
        self.assertIn("write_method_denied", decision.reasons)
        self.assertTrue(decision.write_intent)

    def test_excluded_prefix_is_not_allowed(self):
        decision = outbound_policy.evaluate_url(
            "http://fixture.invalid/private/item", scope=SCOPE, exclude=EXCLUDE)
        self.assertEqual("block", decision.decision)
        self.assertIn("url_out_of_scope", decision.reasons)

    def test_python_requests_write_is_detected_without_execution(self):
        decision = outbound_policy.evaluate_command(
            "python -c \"import requests; requests.post('http://fixture.invalid/api')\"",
            scope=SCOPE, allow_mutation=False)
        self.assertEqual("block", decision.decision)
        self.assertIn("write_method_denied", decision.reasons)

    def test_encoded_powershell_is_decoded_for_static_review(self):
        script = "Invoke-WebRequest http://fixture.invalid/api -Method POST"
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        decision = outbound_policy.evaluate_command(
            "powershell.exe -EncodedCommand " + encoded, scope=SCOPE, allow_mutation=False)
        self.assertEqual("block", decision.decision)
        self.assertIn("encoded_command_requires_managed_provider", decision.reasons)
        self.assertIn("encoded_write_denied", decision.reasons)

    def test_hosts_and_global_proxy_changes_are_denied(self):
        for command in (
            "powershell -Command Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts '1.2.3.4 target'",
            "netsh winhttp set proxy 127.0.0.1:8080",
            "route add 10.0.0.0 mask 255.0.0.0 10.1.1.1",
        ):
            decision = outbound_policy.evaluate_command(command, scope=SCOPE)
            self.assertEqual("block", decision.decision, command)

    def test_unknown_network_destination_is_review_not_allow(self):
        decision = outbound_policy.evaluate_command("nc -zv target.invalid 443", scope=SCOPE)
        self.assertEqual("block", decision.decision)
        self.assertIn("unmanaged_network_transport", decision.reasons)

    def test_coverage_gap_is_visible(self):
        document = outbound_policy.policy_document()
        self.assertEqual("not_installed", document["host_hook"])
        self.assertIn("host_shell_guard_unavailable", document["coverage_note"])
        self.assertEqual(0, document["requests_sent"])


if __name__ == "__main__":
    unittest.main()
