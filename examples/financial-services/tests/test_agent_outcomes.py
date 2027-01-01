"""How the agent reads each kind of tool outcome, through its real run(),
against a fake gateway: a policy refusal (the tool-error form and the earlier
HTTP 403 form), a tool's own failure, a gateway-reported upstream failure, and
success. A step that did not return its evidence leaves it unknown, and the
agent never recommends approval on unknown evidence."""

from __future__ import annotations

import contextlib
import io
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
sys.modules.setdefault("httpx", types.ModuleType("httpx"))  # not installed in CI; faked below

import credit_risk_agent as agent  # noqa: E402

OK = {
    "finance.document_reader": {"legal_name": "Example GmbH", "lei": "X"},
    "finance.sanctions_screening": {"cdd_status": "clear"},
    "finance.credit_bureau_lookup": {"bonitaetsindex": 180, "assessment": "good"},
    "finance.exposure_aggregation": {"breaches_concentration_limit": False, "aggregate_exposure_eur": 1_000},
    "finance.risk_model": {"internal_rating": "BBB", "pd_1y": 0.01, "ifrs9_stage": 1},
    "finance.risk_report_writer": {"written": True},
}
META = {"call_id": "c", "session_id": "s1"}
STEP = "finance.exposure_aggregation"  # the step whose outcome each test sets


def refused_now(code="POLICY_DENY"):
    return {"result": {"content": [{"type": "text", "text": "Refused by policy"}], "isError": True,
                       "_cmcp": {**META, "error_code": code}}}


def refused_before():
    return {"error": {"code": -32000, "message": "Request denied by policy",
                      "data": {"error_code": "POLICY_DENY", "call_id": "c"}}}


def tool_failed():
    return {"result": {"content": [{"type": "text", "text": "aggregation service timed out"}],
                       "isError": True, "_cmcp": META}}


def gateway_fault(code, rpc_code, message):
    return {"error": {"code": rpc_code, "message": message, "data": {"error_code": code}}}


class FakeGateway:
    def __init__(self, overrides):
        self.overrides, self.calls = overrides, []

    def __call__(self, headers=None):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, url, json=None, timeout=None):
        if url.endswith("/close"):
            body = {"claim": "signed"}
        else:
            name, args = json["params"]["name"], json["params"]["arguments"]
            self.calls.append((name, args))
            body = self.overrides.get(name) or {
                "result": {"content": [{"type": "text", "text": agent.json.dumps(OK[name])}], "_cmcp": META}}
        return mock.Mock(json=lambda: body, raise_for_status=lambda: None)


def run(overrides):
    gateway, out = FakeGateway(overrides), io.StringIO()
    with mock.patch.object(agent, "httpx", mock.Mock(Client=gateway)), contextlib.redirect_stdout(out):
        agent.run("http://gw", "clean")
    writes = [args for name, args in gateway.calls if name == "finance.risk_report_writer"]
    return writes, out.getvalue()


class AgentOutcomeTests(unittest.TestCase):
    def test_full_evidence_recommends_approval(self) -> None:
        [write], _ = run({})
        self.assertEqual(write["recommendation"], "approve")

    def test_missing_exposure_evidence_never_approves(self) -> None:
        cases = {
            "tool error": (tool_failed(), "failed (tool error): aggregation service timed out"),
            "upstream failure": (refused_now("UPSTREAM_UNAVAILABLE"), "failed (UPSTREAM_UNAVAILABLE)"),
            "refusal": (refused_now(), "decision: deny (POLICY_DENY)"),
            "earlier refusal": (refused_before(), "decision: deny (POLICY_DENY)"),
        }
        for case, (response, shown) in cases.items():
            with self.subTest(case):
                [write], output = run({"finance.exposure_aggregation": response})
                self.assertEqual(write["recommendation"], "refer")
                self.assertIsNone(write["breaches_concentration_limit"])
                self.assertIn(shown, output)

    def test_a_refused_write_is_reported_not_written(self) -> None:
        _, output = run({"finance.risk_report_writer": refused_now()})
        self.assertIn("The risk report was NOT written", output)

    def test_a_gateway_fault_is_shown_as_a_failure_not_a_deny(self) -> None:
        cases = {
            "TEE_FAULT": gateway_fault("TEE_FAULT", -32603, "Internal error"),
            "MCP_INVALID_PARAMS": gateway_fault("MCP_INVALID_PARAMS", -32602, "Invalid params: x"),
        }
        for code, response in cases.items():
            with self.subTest(code):
                _, output = run({STEP: response})
                self.assertIn(f"failed ({code})", output)
                self.assertNotIn(f"deny ({code})", output)

    def test_every_refusal_code_is_shown_as_a_deny(self) -> None:
        for code in sorted(agent.REFUSAL_CODES):
            with self.subTest(code):
                _, output = run({STEP: refused_now(code)})
                self.assertIn(f"decision: deny ({code})", output)


if __name__ == "__main__":
    unittest.main()
