"""Regenerate the example Trust Records. Everything here derives from one published seed.

    python integrations/agentic-datacenter-benchmark/examples/make_examples.py

``source/provenance.json`` is a synthetic record made for this example, in the
schema an Agentic-Datacenter benchmark run writes (``adc-provenance/v1``), with
plainly fake values: it is not the record of any run. It carries the label a
benchmark result has, ``benchmark result``, since a check accepts no other. The two Trust Records are
fixtures: a demo key derived from SEED signs them, so anyone can rebuild them, and
they claim nothing about any real workload. The online test resolves a real
published record instead, at PUBLISHED_URL.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from agentrust_trace import key_to_jwk, sign_record
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import adc_reference  # noqa: E402

SEED = b"agentic-datacenter benchmark reference demo/1"
IAT = 1795996800  # 2026-11-30T00:00:00Z
#: Where the synthetic record is cited from. Nothing is served there: the offline
#: tests serve the synthetic bytes in its place.
COMMIT = "1" * 40
RECORD_URL = (
    f"https://raw.githubusercontent.com/example-org/example-gate/{COMMIT}/"
    "results/example/provenance.json"
)
#: A real record, published by an Agentic-Datacenter run at a fixed commit; only the
#: online test resolves it.
PUBLISHED_COMMIT = "d00a805e7f661ff083e29060a7198d0853bf4075"
PUBLISHED_URL = (
    "https://raw.githubusercontent.com/agentic-datacenter/agentic-datacenter/"
    f"{PUBLISHED_COMMIT}/results/remora/benchmark-v1.7-statements-only/provenance.json"
)


def synthetic_record() -> bytes:
    """A record in the schema a benchmark run writes, with plainly fake values."""
    fake = {
        name: hashlib.sha256(f"example {name}".encode()).hexdigest()
        for name in ("check.txt", "decisions.jsonl", "report.html", "result_card.json",
                     "summary.md")
    }  # fmt: skip
    record = {
        "schema": "adc-provenance/v1",
        "product": "Agentic-Datacenter",
        "label": "benchmark result",
        "code_commit": "0" * 40,
        "card_schema_version": 6,
        "benchmark_version": {"frozen": True, **{part: "0" * 64 for part in (
            "agents", "contract_library", "oracle", "profile", "scenario_library")}},
        "files": fake,
    }
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()


def key() -> Ed25519PrivateKey:
    """The demo signing key, from the published seed."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED).digest())


def record(reference: dict[str, Any]) -> dict[str, Any]:
    """A software-only Trust Record of a governance gate, citing *reference*."""
    signer = key()
    unsigned = {
        "eat_profile": "tag:agentrust-io.com,2026:trace-v0.2",
        "iat": IAT,
        "subject": "spiffe://trust.example.org/agent/governance-gate",
        "model": {"provider": "example", "model_id": "example-model"},
        "runtime": {"platform": "software-only", "measurement": "sha256:" + "0" * 64},
        "policy": {"bundle_hash": "sha256:" + "b" * 64, "enforcement_mode": "enforce"},
        "data_class": "internal",
        "build_provenance": {"slsa_level": 1, "digest": "sha256:" + "e" * 64},
        "appraisal": {"status": "none", "verifier": "https://verifier.example.org"},
        "cnf": {"jwk": key_to_jwk(signer)},
        "references": [reference],
    }
    return sign_record(unsigned, signer)


def build() -> dict[str, dict[str, Any]]:
    """Every example Trust Record and the expected results, by name."""
    data = synthetic_record()
    cited = adc_reference.make(RECORD_URL, data)
    altered = {**cited, "digest": "sha256:" + hashlib.sha256(data + b" ").hexdigest()}
    return {
        "01-result-cited.json": record(cited),
        "02-digest-not-the-record.json": record(altered),
        "expected.json": {
            "signer_jwk": key_to_jwk(key()),
            "cases": {
                "01-result-cited.json": {"record_verifies": True, "reference": []},
                "02-digest-not-the-record.json": {
                    "record_verifies": True,
                    "reference": ["the resolved bytes are not the cited bytes"],
                },
            },
        },
    }


def main() -> None:
    """Write the examples."""
    (HERE / "source").mkdir(exist_ok=True)
    (HERE / "source" / "provenance.json").write_bytes(synthetic_record())
    for name, value in build().items():
        (HERE / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
