"""How the agent reads each kind of tool outcome, through its real run(),
against a fake gateway: a policy refusal (the tool-error form and the earlier
HTTP 403 form), a tool's own failure, a gateway-reported upstream failure, and
success. When the drug interaction check returns nothing, whether there is a
contraindication is unknown, so the agent writes no treatment plan."""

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

import clinical_decision_agent as agent  # noqa: E402

OK = {
    "ehr.patient_record_lookup": {"active_diagnoses": [{"icd10": "E11.9"}]},
    "ehr.clinical_decision_support": {"differential": [{"condition": "T2DM"}]},
    "ehr.drug_interaction_check": {"has_severe_contraindication": False, "highest_severity": "none"},
    "ehr.treatment_plan_writer": {"written": True},
}
META = {"call_id": "c", "session_id": "s1"}
STEP = "ehr.drug_interaction_check"  # the step whose outcome each test sets
WRITER = "ehr.treatment_plan_writer"


def refused_now(code="POLICY_DENY"):
    return {"result": {"content": [{"type": "text", "text": "Refused by policy"}], "isError": True,
                       "_cmcp": {**META, "error_code": code}}}


def refused_before():
    return {"error": {"code": -32000, "message": "Request denied by policy",
                      "data": {"error_code": "POLICY_DENY", "call_id": "c"}}}


def tool_failed():
    return {"result": {"content": [{"type": "text", "text": "formulary unavailable"}],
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
        agent.run("http://gw", "standard")
    writes = [args for name, args in gateway.calls if name == WRITER]
    return writes, out.getvalue()


class AgentOutcomeTests(unittest.TestCase):
    def test_a_completed_check_is_passed_to_the_writer(self) -> None:
        [write], output = run({})
        self.assertIs(write["has_severe_contraindication"], False)
        self.assertNotIn("NOT written", output)

    def test_no_plan_is_written_when_the_interaction_check_returns_nothing(self) -> None:
        cases = {
            "tool error": (tool_failed(), "failed (tool error): formulary unavailable"),
            "upstream failure": (refused_now("UPSTREAM_TOOL_ERROR"), "failed (UPSTREAM_TOOL_ERROR)"),
            "refusal": (refused_now(), "decision: deny (POLICY_DENY)"),
            "earlier refusal": (refused_before(), "decision: deny (POLICY_DENY)"),
        }
        for case, (response, shown) in cases.items():
            with self.subTest(case):
                writes, output = run({"ehr.drug_interaction_check": response})
                self.assertEqual(writes, [])
                self.assertIn(shown, output)
                self.assertIn("The treatment plan was NOT written", output)

    def test_no_plan_is_written_when_the_check_gives_no_answer(self) -> None:
        silent = {"result": {"content": [{"type": "text", "text": '{"highest_severity": "none"}'}], "_cmcp": META}}
        writes, output = run({"ehr.drug_interaction_check": silent})
        self.assertEqual(writes, [])
        self.assertIn("The treatment plan was NOT written", output)

    def test_a_refused_write_is_reported_not_written(self) -> None:
        _, output = run({WRITER: refused_now()})
        self.assertIn("decision: deny (POLICY_DENY)", output)
        self.assertIn("The treatment plan was NOT written", output)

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
