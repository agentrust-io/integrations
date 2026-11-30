"""Cite a published Agentic-Datacenter benchmark result from a TRACE Trust Record.

An Agentic-Datacenter benchmark run writes, beside its result card, a record of the
code commit and of the SHA-256 of every file it made (``provenance.json``), and the
workflow that ran it attests that record with a GitHub artifact attestation. This
module makes a TRACE ``references`` entry that points at such a record by a URL fixed
to one commit, and checks an entry: the bytes it resolves to are the cited bytes, they
are an Agentic-Datacenter record that lists a result card, and any file of the result
that is resolved matches the hash the record gives it.

    python adc_reference.py make <URL of provenance.json at a commit>
    python adc_reference.py check <entry.json> [--file result_card.json] [--attestations]

What a check establishes is that the resolved bytes are the cited bytes and are the
record of a benchmark result. It does not establish that the gate behaved as the
result says, and it never changes whether the Trust Record itself verifies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any

#: The relation of the entry. ``rel`` is open in trace-v0.2; this value is not registered.
REL = "benchmark-result"
RESOLVER = "https://github.com/agentic-datacenter/agentic-datacenter"
#: A record's URL names one commit, so the bytes behind it cannot move.
RECORD_URL = re.compile(
    r"https://raw\.githubusercontent\.com/(?P<repo>[A-Za-z0-9-]+/[A-Za-z0-9._-]+)/"
    r"(?P<commit>[0-9a-f]{40})/(?P<path>(?:[A-Za-z0-9._-]+/)*)provenance\.json"
)
ATTESTATIONS = "https://api.github.com/repos/{repo}/attestations/sha256:{digest}"
MAX_BYTES = 64 * 1024 * 1024

Fetch = Callable[[str], bytes]


def fetch(url: str) -> bytes:
    """GET *url* and return at most MAX_BYTES of it."""
    request = urllib.request.Request(url, headers={"User-Agent": "adc-reference"})
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - https only
        return bytes(response.read(MAX_BYTES + 1))


def digest(data: bytes) -> str:
    """The TRACE digest string of *data*."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def make(url: str, data: bytes) -> dict[str, Any]:
    """The references entry for the record at *url*, whose bytes are *data*."""
    if not RECORD_URL.fullmatch(url):
        raise ValueError("cite a provenance.json by its raw URL at a 40-character commit")
    problems = record_problems(data)
    if problems:
        raise ValueError("; ".join(problems))
    return {"rel": REL, "id": url, "resolver": RESOLVER, "digest": digest(data)}


def record_problems(data: bytes) -> list[str]:
    """What makes *data* not the record of an Agentic-Datacenter benchmark result."""
    try:
        record = json.loads(data)
    except ValueError:
        return ["not JSON"]
    if not isinstance(record, Mapping) or record.get("product") != "Agentic-Datacenter":
        return ["not an Agentic-Datacenter record"]
    files = record.get("files")
    if not isinstance(files, Mapping) or "result_card.json" not in files:
        return ["the record lists no result card"]
    if not re.fullmatch(r"[0-9a-f]{40}", str(record.get("code_commit") or "")):
        return ["the record names no code commit"]
    if not all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in files.values()):
        return ["a file of the record has no SHA-256"]
    return []


def check(entry: Mapping[str, Any], get: Fetch = fetch, files: Sequence[str] = (),
          attestations: bool = False) -> list[str]:  # fmt: skip
    """What is wrong with *entry*; nothing when it resolves to the bytes it cites."""
    if entry.get("rel") != REL:
        return [f"rel is not {REL}"]
    url = str(entry.get("id", ""))
    match = RECORD_URL.fullmatch(url)
    if not match:
        return ["id is not the raw URL of a provenance.json at a commit"]
    try:
        data = get(url)
    except OSError as exc:
        return [f"unresolved: {type(exc).__name__}"]
    if digest(data) != entry.get("digest"):
        return ["the resolved bytes are not the cited bytes"]
    problems = record_problems(data)
    if problems:
        return problems
    listed = json.loads(data)["files"]
    base = url.rsplit("/", 1)[0]
    for name in files:
        if name not in listed:
            problems.append(f"{name} is not in the record")
            continue
        try:
            got = get(f"{base}/{name}")
        except OSError as exc:
            problems.append(f"{name} unresolved: {type(exc).__name__}")
            continue
        if hashlib.sha256(got).hexdigest() != listed[name]:
            problems.append(f"{name} does not match the hash in the record")
    if attestations:
        found = json.loads(get(ATTESTATIONS.format(repo=match["repo"], digest=digest(data)[7:])))
        if not found.get("attestations"):
            problems.append("GitHub holds no attestation of the record")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    actions = parser.add_subparsers(dest="action", required=True)
    one = actions.add_parser("make", help="Print the references entry for a record.")
    one.add_argument("url")
    two = actions.add_parser("check", help="Resolve an entry and check what it cites.")
    two.add_argument("entry", help="A file holding the entry as JSON.")
    two.add_argument("--file", action="append", default=[], help="A file of the result to check.")
    two.add_argument("--attestations", action="store_true",
                     help="Also ask GitHub whether it holds an attestation of the record.")  # fmt: skip
    args = parser.parse_args(argv)
    if args.action == "make":
        try:
            print(json.dumps(make(args.url, fetch(args.url)), indent=2))
        except (OSError, ValueError) as exc:
            print(f"adc_reference: {exc}", file=sys.stderr)
            return 2
        return 0
    with open(args.entry, encoding="utf-8") as handle:
        entry = json.load(handle)
    problems = check(entry, files=args.file, attestations=args.attestations)
    for problem in problems:
        print(problem)
    if not problems:
        print("resolved: the cited bytes, the record of a benchmark result")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
