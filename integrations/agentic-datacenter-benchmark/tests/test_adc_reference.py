"""A Trust Record citing a published Agentic-Datacenter result, and what a check finds.

Offline, against ``examples/source/provenance.json``, a synthetic record served in
place of the example URL. The test marked ``online`` resolves a real published record.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from agentrust_trace import Reference, verify_record

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "examples"))
import adc_reference  # noqa: E402
import make_examples  # noqa: E402

SOURCE = (HERE / "examples" / "source" / "provenance.json").read_bytes()
EXPECTED = json.loads((HERE / "examples" / "expected.json").read_text())


def _serve(url: str) -> bytes:
    if url == make_examples.RECORD_URL:
        return SOURCE
    raise OSError(f"not served offline: {url}")


def _load(name: str) -> dict:
    return json.loads((HERE / "examples" / name).read_text())


def test_the_examples_are_what_the_generator_makes() -> None:
    assert SOURCE == make_examples.synthetic_record(), "the synthetic record"
    assert json.loads(SOURCE)["label"] == "example record"
    for name, value in make_examples.build().items():
        assert _load(name) == value, name


@pytest.mark.parametrize("name", sorted(EXPECTED["cases"]))
def test_each_record_verifies_and_its_reference_checks_as_expected(name: str) -> None:
    record = _load(name)
    verify_record(record, EXPECTED["signer_jwk"], max_age_seconds=None)
    (entry,) = record["references"]
    Reference.model_validate(entry)
    assert adc_reference.check(entry, _serve) == EXPECTED["cases"][name]["reference"]


def test_an_entry_cites_a_fixed_commit_and_a_real_record_only() -> None:
    with pytest.raises(ValueError, match="commit"):
        adc_reference.make(make_examples.RECORD_URL.replace(make_examples.COMMIT, "main"), SOURCE)
    with pytest.raises(ValueError, match="not an Agentic-Datacenter record"):
        adc_reference.make(make_examples.RECORD_URL, b'{"product": "other"}')
    without_card = json.loads(SOURCE)
    del without_card["files"]["result_card.json"]
    with pytest.raises(ValueError, match="no result card"):
        adc_reference.make(make_examples.RECORD_URL, json.dumps(without_card).encode())


def test_an_unresolvable_entry_is_reported_and_does_not_change_the_record() -> None:
    record = _load("01-result-cited.json")
    (entry,) = record["references"]
    assert adc_reference.check(entry, lambda url: (_ for _ in ()).throw(OSError("down"))) == [
        "unresolved: OSError"
    ]
    verify_record(record, EXPECTED["signer_jwk"], max_age_seconds=None)


def test_a_file_of_the_result_must_match_the_hash_the_record_gives_it() -> None:
    (entry,) = _load("01-result-cited.json")["references"]

    def serve(url: str) -> bytes:
        return SOURCE if url == make_examples.RECORD_URL else b"not the summary"

    assert adc_reference.check(entry, serve, files=["summary.md"]) == [
        "summary.md does not match the hash in the record"
    ]
    assert adc_reference.check(entry, serve, files=["other.txt"]) == ["other.txt is not in the record"]


@pytest.mark.online
def test_a_real_published_record_resolves_with_its_summary_and_attestation() -> None:
    url = make_examples.PUBLISHED_URL
    entry = adc_reference.make(url, adc_reference.fetch(url))
    Reference.model_validate(entry)
    assert adc_reference.check(entry, files=["summary.md"], attestations=True) == []
