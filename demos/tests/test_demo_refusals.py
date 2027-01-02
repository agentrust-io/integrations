"""The demos tell a cMCP policy refusal from a call that succeeded or a tool
that failed on its own, in both shapes cMCP has sent a refusal in."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

DEMOS = pathlib.Path(__file__).resolve().parents[1]


def _load(relative: str) -> Any:
    path = DEMOS / relative
    spec = importlib.util.spec_from_file_location(f"demo_{path.parent.name}_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


#: A refused call, a successful one and a failed one, each with its HTTP status.
TOOL_ERROR_REFUSAL = ({"jsonrpc": "2.0", "id": 1, "result": {
    "content": [{"type": "text", "text": "Refused by policy"}], "isError": True,
    "_cmcp": {"error_code": "POLICY_DENY", "call_id": "c1"}}}, 200)
LEGACY_REFUSAL = ({"jsonrpc": "2.0", "id": 1, "error": {
    "code": -32000, "message": "Request denied by policy",
    "data": {"error_code": "POLICY_DENY", "call_id": "c1"}}}, 403)
SUCCESS = ({"jsonrpc": "2.0", "id": 1, "result": {
    "content": [{"type": "text", "text": "wrote 12 bytes"}], "_cmcp": {"session_id": "s"}}}, 200)
TOOL_FAILURE = ({"jsonrpc": "2.0", "id": 1, "result": {
    "content": [{"type": "text", "text": "file missing"}], "isError": True,
    "_cmcp": {"call_id": "c1"}}}, 200)
UPSTREAM_FAILURE = ({"jsonrpc": "2.0", "id": 1, "result": {
    "content": [{"type": "text", "text": "The tool's server failed"}], "isError": True,
    "_cmcp": {"error_code": "UPSTREAM_TOOL_ERROR"}}}, 200)
PROTOCOL_ERROR = ({"jsonrpc": "2.0", "id": 1, "error": {
    "code": -32602, "message": "Invalid params", "data": {"error_code": "MCP_INVALID_PARAMS"}}}, 200)

CASES = [(TOOL_ERROR_REFUSAL, True), (LEGACY_REFUSAL, True), (SUCCESS, False),
         (TOOL_FAILURE, False), (UPSTREAM_FAILURE, False), (PROTOCOL_ERROR, False)]


@pytest.mark.parametrize("demo", ["demo-01-cmcp-in-action/call.py",
                                  "demo-04-context-enforcement/call.py",
                                  "demo-05-compliance-domain/call.py"])
@pytest.mark.parametrize(("response", "refused"), CASES)
def test_a_call_demo_reads_a_refusal_only_as_one(demo, response, refused):
    module = _load(demo)
    body, status = response
    found = module._refusal(body)
    assert (found is not None) is refused
    if refused:
        assert found[0] == "POLICY_DENY"
    assert module._succeeded(body, status) is (response is SUCCESS)


@pytest.mark.parametrize(("response", "refused"), CASES)
def test_the_policy_swap_demo_reads_a_refusal_only_as_one(response, refused):
    module = _load("demo-02-policy-swap/run.py")
    assert (module._refusal(response[0]) is not None) is refused


@pytest.mark.parametrize("response", [SUCCESS, TOOL_FAILURE, UPSTREAM_FAILURE, PROTOCOL_ERROR])
def test_the_policy_swap_demo_stops_when_the_refusal_is_missing(
        monkeypatch, tmp_path, capfd, response):
    module, post, processes = _policy_swap_launcher(monkeypatch, tmp_path, response)

    with pytest.raises(SystemExit) as stopped:
        module.main()

    # sys.exit(message) gives a nonzero process exit, not a successful return or
    # an unrelated unpacking error after a removed denial guard.
    assert isinstance(stopped.value.code, str)
    assert "NOT REFUSED by policy" in stopped.value.code
    output = capfd.readouterr().out
    assert 'Cedar forbid rule matched' not in output
    assert 'REFUSED --' not in output
    assert post.call_count == 1
    assert not module.V2_CLAIM_PATH.exists()
    for process in processes:
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)


@pytest.mark.parametrize("response", [TOOL_ERROR_REFUSAL, LEGACY_REFUSAL])
def test_the_policy_swap_demo_continues_after_a_real_refusal(
        monkeypatch, tmp_path, capfd, response):
    module, post, processes = _policy_swap_launcher(monkeypatch, tmp_path, response)

    module.main()

    output = capfd.readouterr().out
    assert 'REFUSED --' in output
    assert 'Cedar forbid rule matched' in output
    assert post.call_count == 2
    assert module.V2_CLAIM_PATH.exists()
    assert module.subprocess.run.call_count == 3  # hashes, old-policy verify, new-policy verify
    for process in processes:
        process.terminate.assert_called_once()


@pytest.mark.parametrize("read", [TOOL_FAILURE, UPSTREAM_FAILURE, PROTOCOL_ERROR,
                                  TOOL_ERROR_REFUSAL])
def test_the_policy_swap_demo_stops_when_there_is_no_v2_claim(monkeypatch, tmp_path, capfd, read):
    """Step 4: a read that fails leaves no v2 claim to show, so the demo stops."""
    module, post, processes = _policy_swap_launcher(monkeypatch, tmp_path,
                                                    TOOL_ERROR_REFUSAL, read)

    with pytest.raises(SystemExit) as stopped:
        module.main()

    assert isinstance(stopped.value.code, str)
    assert "read_file failed, so there is no v2 claim to show" in stopped.value.code
    assert post.call_count == 2
    assert not module.V2_CLAIM_PATH.exists()
    for process in processes:
        process.terminate.assert_called_once()


#: The call demos' three calls, in order, and which of them policy must refuse.
CALL_DEMOS = {"demo-01-cmcp-in-action/call.py": 2, "demo-04-context-enforcement/call.py": 1,
              "demo-05-compliance-domain/call.py": 2}


def _call_demo(monkeypatch, tmp_path, demo, response):
    """Run a call demo's main() with only the transport faked: the call policy
    must refuse is answered by *response*, the others succeed, and the session
    close returns a claim."""
    module = _load(demo)
    answers = [SUCCESS[0]] * 3
    answers[CALL_DEMOS[demo]] = response[0]
    calls = Mock(side_effect=[(body, response[1] if body is response[0] else 200)
                              for body in answers])
    close = Mock(return_value=({"trace": {}, "gateway": {}, "signature": "sig"}, 200))
    monkeypatch.setattr(module, "WORKSPACE", tmp_path)
    monkeypatch.setattr(module, "mcp_call", calls)
    monkeypatch.setattr(module, "_post", close)
    return module, calls, close


@pytest.mark.parametrize("demo", CALL_DEMOS)
@pytest.mark.parametrize("response", [SUCCESS, TOOL_FAILURE, UPSTREAM_FAILURE, PROTOCOL_ERROR])
def test_a_call_demo_stops_when_the_refusal_is_missing(monkeypatch, tmp_path, capfd, demo,
                                                       response):
    module, calls, close = _call_demo(monkeypatch, tmp_path, demo, response)

    with pytest.raises(SystemExit) as stopped:
        module.main()

    assert stopped.value.code == 1
    output = capfd.readouterr().out
    assert "NOT REFUSED by policy" in output and "REFUSED --" not in output
    assert calls.call_count == CALL_DEMOS[demo] + 1  # stopped at the call policy must refuse
    close.assert_not_called()
    assert list(tmp_path.iterdir()) == []  # no claim written


@pytest.mark.parametrize("demo", CALL_DEMOS)
@pytest.mark.parametrize("response", [TOOL_ERROR_REFUSAL, LEGACY_REFUSAL])
def test_a_call_demo_goes_on_after_a_real_refusal(monkeypatch, tmp_path, capfd, demo, response):
    module, calls, close = _call_demo(monkeypatch, tmp_path, demo, response)

    module.main()

    assert "REFUSED --" in capfd.readouterr().out
    assert calls.call_count == 3
    close.assert_called_once()
    assert len(list(tmp_path.glob("trace-claim*.json"))) == 1


def _policy_swap_launcher(monkeypatch, tmp_path, response, read=SUCCESS):
    """Execute main() with only filesystem, process and transport boundaries faked.

    Outcome parsing, refusal guard and reporting all remain real. No services,
    ports, installed cmcp executable or external network are needed.
    """
    module = _load("demo-02-policy-swap/run.py")
    claim = tmp_path / "trace-claim.json"
    claim.write_text(json.dumps({"gateway": {"catalog": {"hash": "catalog"}}}))
    monkeypatch.setattr(module, "SCRIPT_DIR", tmp_path)
    monkeypatch.setattr(module, "CLAIM_PATH", claim)
    monkeypatch.setattr(module, "V2_CLAIM_PATH", tmp_path / "trace-claim-v2.json")
    monkeypatch.setenv("CMCP_BEARER_TOKEN", "test-only-token")
    for name in ("_assert_port_free", "_wait_for_port", "_wait_for_port_release"):
        monkeypatch.setattr(module, name, Mock())
    monkeypatch.setattr(module, "_find_cmcp", lambda: "cmcp")
    processes = [Mock(), Mock()]
    for process in processes:
        process.poll.return_value = None
    import subprocess

    monkeypatch.setattr(module, "subprocess", SimpleNamespace(
        # The real exception class: the demo's cleanup catches it.
        TimeoutExpired=subprocess.TimeoutExpired,
        Popen=Mock(side_effect=processes), run=Mock(),
        check_output=Mock(side_effect=["hash v1", "hash v1", "hash v2"])))
    post = Mock(side_effect=[response[0], read[0]])
    monkeypatch.setattr(module, "_post", post)
    v2_claim = {"trace": {"policy": {"bundle_hash": "v2"}},
                "gateway": {"catalog": {"hash": "catalog"}}}
    monkeypatch.setattr(module.urllib.request, "urlopen",
                        lambda *args, **kwargs: io.BytesIO(json.dumps(v2_claim).encode()))
    return module, post, processes


#: Every refusal code but POLICY_DENY, written out so a code dropped from the
#: demo's list fails here.
REFUSAL_CODES = (
    "POLICY_SIGNING_KEY_REVOKED", "TOOL_NOT_IN_CATALOG", "CATALOG_DRIFT_DETECTED", "CATALOG_DRIFT",
    "ATTESTATION_STALE", "RESPONSE_SIZE_EXCEEDED", "RESPONSE_INJECTION_DETECTED",
    "RESPONSE_SCHEMA_VIOLATION_STRICT", "SESSION_SENSITIVITY_POLICY_DENY",
    "SESSION_RESET_REQUIRED", "KILL_SWITCH_TRIPPED",
)


def _tool_error(code: str) -> tuple[dict[str, Any], int]:
    return ({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "Refused"}], "isError": True,
        "_cmcp": {"error_code": code, "call_id": "c1"}}}, 200)


def _rpc_error(code: str, status: int = 200) -> tuple[dict[str, Any], int]:
    return ({"jsonrpc": "2.0", "id": 1, "error": {
        "code": -32602, "message": "Refused", "data": {"error_code": code}}}, status)


@pytest.mark.parametrize(("response", "status_code", "kind", "code"), [
    (TOOL_ERROR_REFUSAL, 403, "policy_denied", "POLICY_DENY"),
    (LEGACY_REFUSAL, 403, "policy_denied", "POLICY_DENY"),
    # Every other refusal, in both shapes: a decision, with its code, not an outage.
    *[(shape(code), 403, "gateway_refused", code)
      for code in REFUSAL_CODES for shape in (_tool_error, _rpc_error)],
    # cMCP today sends catalog drift and stale attestation as a 503 JSON-RPC error.
    (_rpc_error("CATALOG_DRIFT", 503), 403, "gateway_refused", "CATALOG_DRIFT"),
    (_rpc_error("ATTESTATION_STALE", 503), 403, "gateway_refused", "ATTESTATION_STALE"),
    # A call that failed: an error.
    (TOOL_FAILURE, 502, "upstream_error", "TOOL_ERROR"),
    (UPSTREAM_FAILURE, 502, "upstream_error", "TOOL_ERROR"),
    (_tool_error("UPSTREAM_UNAVAILABLE"), 502, "upstream_error", "TOOL_ERROR"),
    (PROTOCOL_ERROR, 502, "upstream_error", "TOOL_ERROR"),
    (({"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "fault",
                                            "data": {"error_code": "TEE_FAULT"}}}, 200),
     502, "upstream_error", "TOOL_ERROR"),
])
def test_the_model_gateway_demo_maps_a_refusal_to_403_and_a_failure_to_502(
        monkeypatch, response, status_code, kind, code):
    pytest.importorskip("starlette")
    pytest.importorskip("httpx")
    from starlette.testclient import TestClient

    module = _load("demo-10-model-gateway/endpoint.py")
    monkeypatch.setattr(module, "_post", lambda url, payload, timeout=20: response)
    answer = TestClient(module.app).post(
        "/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    assert answer.status_code == status_code
    assert answer.json()["error"]["type"] == kind
    assert answer.json()["error"]["code"] == code


def test_the_model_gateway_demo_answers_a_successful_call(monkeypatch):
    pytest.importorskip("starlette")
    pytest.importorskip("httpx")
    import json

    from starlette.testclient import TestClient

    module = _load("demo-10-model-gateway/endpoint.py")
    done = ({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": json.dumps({"content": "hello"})}],
        "_cmcp": {"session_id": "s"}}}, 200)
    monkeypatch.setattr(module, "_post", lambda url, payload, timeout=20: done)
    answer = TestClient(module.app).post(
        "/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    assert answer.status_code == 200
    assert answer.json()["choices"][0]["message"]["content"] == "hello"
