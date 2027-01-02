#!/usr/bin/env python3
"""
PeopleGraph agent demo showing per-tenant Cedar policy isolation.

Runs the same four tool calls; the outcome depends on which tenant's policy
bundle and enforcement mode the runtime was started with:

    metzler-eu (EU, enforcing):
        headcount allow, employee lookup allow, cross-region export DENY
        (GDPR data residency), special-category lookup DENY (GDPR Art. 9)
    summit-us (US, advisory):
        headcount allow, employee lookup allow, export allow,
        special-category lookup advisory_deny (logged, not blocked)

Usage:
    python saas_agent.py --tenant metzler-eu|summit-us [--gateway http://localhost:8443]
"""

import argparse
import json
import sys
import httpx

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_GATEWAY = "http://localhost:8443"
WORKFLOW_ID = "people-analytics"

# The codes cMCP refuses a call with: the per-call refusals in its
# docs/spec/error-codes.md (some it records in its audit only, or reserves, and
# sends as POLICY_DENY for now), KILL_SWITCH_TRIPPED, and CATALOG_DRIFT, the name
# cMCP sends drift under until CATALOG_DRIFT_DETECTED. Any other code, or none,
# is a failure: the tool's own, or the gateway's (UPSTREAM_UNAVAILABLE,
# UPSTREAM_TOOL_ERROR, TEE_FAULT, MCP_INVALID_PARAMS), never a decision to deny.
REFUSAL_CODES = frozenset({
    "POLICY_DENY", "POLICY_SIGNING_KEY_REVOKED", "TOOL_NOT_IN_CATALOG",
    "CATALOG_DRIFT_DETECTED", "CATALOG_DRIFT", "ATTESTATION_STALE",
    "RESPONSE_SIZE_EXCEEDED", "RESPONSE_INJECTION_DETECTED",
    "RESPONSE_SCHEMA_VIOLATION_STRICT", "SESSION_SENSITIVITY_POLICY_DENY",
    "SESSION_RESET_REQUIRED", "KILL_SWITCH_TRIPPED",
})

# The same four calls run against whichever tenant policy the runtime loaded.
CALLS = [
    ("people.headcount_analytics",
     {"metric": "attrition", "period": "2026-Q2"}),
    ("people.employee_record_lookup",
     {"employee_id": "EMP-DE-4821", "legal_basis": "legitimate_interest"}),
    ("people.data_export",
     {"scope": "engineering", "destination_region": "us-east-1", "legal_basis": "legitimate_interest"}),
    ("people.employee_record_lookup",
     {"employee_id": "EMP-DE-4821", "include_special_category": True, "legal_basis": "legitimate_interest"}),
]


def _refusal(body):
    """The error of a call cMCP refused or that failed, as {"message", "data"},
    else None. cMCP returns it as a tool error (isError, HTTP 200) with its
    error_code in result._cmcp; earlier releases returned a JSON-RPC error (HTTP
    403, 502 or 503) with it in error.data. Both are read."""
    result = body.get("result")
    if isinstance(result, dict) and result.get("isError") is True:
        content = result.get("content") or [{}]
        return {"message": content[0].get("text", ""), "data": result.get("_cmcp", {})}
    return body.get("error")


def call_tool(client, gateway, tool_name, arguments, req_id):
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
            "_cmcp": {"workflow_id": WORKFLOW_ID},
        },
    }
    resp = client.post(f"{gateway}/mcp", json=payload, timeout=30)
    body = resp.json()
    error = _refusal(body)
    if error is not None:
        return {"ok": False, "error": error, "session_id": None}
    result = body["result"]
    return {"ok": True, "result": result, "session_id": result.get("_cmcp", {}).get("session_id")}


def print_outcome(outcome):
    if outcome["ok"]:
        meta = outcome["result"].get("_cmcp", {})
        if meta.get("would_have_denied"):
            print("      -> decision: advisory_deny (logged, not blocked)")
            _print_advice(meta.get("advice"))
        else:
            print("      -> decision: allow")
    else:
        data = outcome["error"].get("data") or {}
        code = data.get("error_code")
        if code not in REFUSAL_CODES:
            # Not a decision: the tool, the server behind it, or the gateway failed.
            print(f"      -> failed ({code or 'tool error'}): {outcome['error'].get('message', '')}")
            return
        print(f"      -> decision: deny ({code})")
        _print_advice(data.get("advice"))


def _print_advice(advice):
    if advice:
        print("         advice from policy:")
        for key, value in advice.items():
            print(f"           {key}: {value}")


def close_session(client, gateway, session_id):
    resp = client.post(f"{gateway}/sessions/{session_id}/close", timeout=10)
    resp.raise_for_status()
    return resp.json()


def run(gateway, tenant):
    print(f"Connecting to cMCP Runtime at {gateway}")
    print(f"Tenant:   {tenant}")
    print(f"Workflow: {WORKFLOW_ID}")
    print()
    print(f"Running the same {len(CALLS)} tool calls against {tenant}'s policy bundle.")
    print()

    session_id = None
    with httpx.Client(headers={"Content-Type": "application/json"}) as client:
        for i, (tool, args) in enumerate(CALLS, start=1):
            summary = ", ".join(f"{k}={v}" for k, v in args.items() if k != "legal_basis")
            print(f"[{i}/{len(CALLS)}] {tool} ({summary})")
            o = call_tool(client, gateway, tool, args, i)
            print_outcome(o)
            session_id = o.get("session_id") or session_id

        print()
        if session_id is None:
            print("No session id received - cannot fetch TRACE Trust Record.")
            sys.exit(1)

        print(f"Closing session {session_id} and fetching the signed TRACE Trust Record ...")
        claim = close_session(client, gateway, session_id)
        print()
        print("=== TRACE Trust Record (signed RuntimeClaim) ===")
        print(json.dumps(claim, indent=2))

    print()
    print("Done. Restart the runtime with the other tenant config to see the policy difference.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PeopleGraph multi-tenant policy isolation demo")
    parser.add_argument("--gateway", default=DEFAULT_GATEWAY,
                        help=f"cMCP Runtime base URL (default: {DEFAULT_GATEWAY})")
    parser.add_argument("--tenant", required=True, choices=["metzler-eu", "summit-us"],
                        help="Which tenant config the runtime was started with")
    args = parser.parse_args()
    run(args.gateway, args.tenant)
