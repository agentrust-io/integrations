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

``make`` accepts a record only when it is what a benchmark result writes: schema
``adc-provenance/v1``, product ``Agentic-Datacenter``, the label ``benchmark result``
exactly, ``benchmark_version`` with ``frozen: true``, a 40-character ``code_commit``,
and ``files`` naming ``result_card.json``, each file by a plain relative name with its
SHA-256. The entry's ``resolver`` is the repository the record is kept in, the one its
URL names; a check refuses any other.

An attestation counts only when its statement names the record as its subject and
was made by the attesting workflow on the branch it must run from: for
``agentic-datacenter/agentic-datacenter``, ``bench-runner.yml`` on ``refs/heads/main``;
for any other repository, a workflow of that repository on its default branch, as the
GitHub API names it. A run from another branch, a pull request or a tag does not
count, since such a ref can change what the workflow runs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any

#: The relation of the entry. ``rel`` is open in trace-v0.2; this value is not registered.
REL = "benchmark-result"
SCHEMA = "adc-provenance/v1"
#: The label bench.py writes for a frozen run with the scripted agents, and the only
#: one a benchmark result has. A frozen run with a language-model agent, or one on a
#: facility of its owner, is labelled otherwise and is not a benchmark result.
BENCHMARK = "benchmark result"
#: What a benchmark result's record hashes: each part of the frozen benchmark version.
VERSION_PARTS = ("agents", "contract_library", "oracle", "profile", "scenario_library")
#: One segment of a path: plain characters, never ``.`` or ``..``.
SEGMENT = r"[A-Za-z0-9_-][A-Za-z0-9._-]*"
#: A record's URL names one commit, so the bytes behind it cannot move.
RECORD_URL = re.compile(
    rf"https://raw\.githubusercontent\.com/(?P<repo>[A-Za-z0-9-]+/{SEGMENT})/"
    rf"(?P<commit>[0-9a-f]{{40}})/(?P<path>(?:{SEGMENT}/)*)provenance\.json"
)
#: A file the record names: a plain relative path inside the record's folder.
FILE_NAME = re.compile(rf"(?:{SEGMENT}/)*{SEGMENT}")
#: The GitHub API: the only place a token is sent to.
API = "https://api.github.com/"
#: The only places anything is fetched from.
HOSTS = ("https://raw.githubusercontent.com/", API)
#: Where a token for the GitHub API is read from, in this order. Without one the API
#: answers a shared address, such as a CI runner's, only until its rate limit is used up.
TOKENS = ("GITHUB_TOKEN", "GH_TOKEN")
ATTESTATIONS = "https://api.github.com/repos/{repo}/attestations/sha256:{digest}"
#: Where the GitHub API names a repository's default branch.
REPOSITORY = "https://api.github.com/repos/{repo}"
MAX_BYTES = 64 * 1024 * 1024
#: What a lookup over the network, or parsing what it returns, may raise: an
#: http.client error is not an OSError, and deeply nested JSON raises RecursionError.
UNRESOLVED = (OSError, ValueError, http.client.HTTPException, RecursionError)
#: The provenance an attestation must state.
SLSA = "https://slsa.dev/provenance/v1"
#: The workflow that attests a result and the ref it must run from, for a repository
#: whose workflow is known. Any other repository: a workflow of it on its default branch.
WORKFLOWS = {
    "agentic-datacenter/agentic-datacenter": (
        ".github/workflows/bench-runner.yml", "refs/heads/main"),
}

Fetch = Callable[[str], bytes]


def _fetchable(url: str) -> bool:
    return url.startswith(HOSTS) and "/../" not in url and "/./" not in url


class _StayOnGitHub(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to a URL that could have been fetched itself."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not _fetchable(newurl):
            raise urllib.error.URLError(f"not followed: a redirect to {newurl[:80]!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(request: urllib.request.Request) -> Any:
    """Open *request*, following a redirect only to a URL that could have been fetched itself."""
    return urllib.request.build_opener(_StayOnGitHub).open(request, timeout=60)


def fetch(url: str) -> bytes:
    """GET *url* over https from GitHub; refuse anything larger than MAX_BYTES.

    A token in the environment (:data:`TOKENS`) is sent with a request to the GitHub API
    and with no other: not with a request for a raw file, and not with a redirect.

    Raises:
        ValueError: If *url* is not an https URL of GitHub, or the body is too large.
    """
    if not _fetchable(url):
        raise ValueError(f"not fetched: {url[:80]!r} is not an https URL of GitHub")
    request = urllib.request.Request(url, headers={"User-Agent": "adc-reference"})
    token = next((os.environ[name] for name in TOKENS if os.environ.get(name)), "")
    if token and url.startswith(API):
        # An unredirected header: urllib does not repeat it when it follows a redirect.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with _open(request) as response:
        data = bytes(response.read(MAX_BYTES + 1))
    if len(data) > MAX_BYTES:
        raise ValueError(f"not read: larger than {MAX_BYTES} bytes")
    return data


def _why(exc: BaseException) -> str:
    """The name of a failure to resolve, with the status when the server gave one."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"{type(exc).__name__} {exc.code}"
    return type(exc).__name__


def resolver(url: str) -> str:
    """The repository a record at *url* is kept in, as a resolver."""
    match = RECORD_URL.fullmatch(url)
    if not match:
        raise ValueError("cite a provenance.json by its raw URL at a 40-character commit")
    return f"https://github.com/{match['repo']}"


def digest(data: bytes) -> str:
    """The TRACE digest string of *data*."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def make(url: str, data: bytes) -> dict[str, Any]:
    """The references entry for the record at *url*, whose bytes are *data*."""
    kept_in = resolver(url)
    problems = record_problems(data)
    if problems:
        raise ValueError("; ".join(problems))
    return {"rel": REL, "id": url, "resolver": kept_in, "digest": digest(data)}


def record_problems(data: bytes) -> list[str]:
    """What makes *data* not the record of an Agentic-Datacenter benchmark result."""
    try:
        record = json.loads(data)
    except (ValueError, RecursionError):
        return ["not JSON"]
    if not isinstance(record, Mapping) or record.get("product") != "Agentic-Datacenter":
        return ["not an Agentic-Datacenter record"]
    if record.get("schema") != SCHEMA:
        return [f"the record's schema is not {SCHEMA}"]
    label = record.get("label")
    if not isinstance(label, str) or not label.strip():
        return ["the record has no label"]
    if label != BENCHMARK:
        return [f"the record is labelled {label[:80]!r}, not {BENCHMARK!r}: not a benchmark result"]
    version = record.get("benchmark_version")
    if not isinstance(version, Mapping):
        return ["the record names no benchmark version"]
    if version.get("frozen") is not True:
        return ["the record's benchmark version is not frozen: not a benchmark result"]
    missing = [part for part in VERSION_PARTS
               if not (isinstance(version.get(part), str)
                       and re.fullmatch(r"[0-9a-f]{64}", version[part]))]  # fmt: skip
    if missing:
        return [f"the record's benchmark version has no SHA-256 of its {missing[0]}"]
    schema_version = record.get("card_schema_version")
    if type(schema_version) is not int or schema_version < 1:
        return ["the record names no card_schema_version"]
    files = record.get("files")
    if not isinstance(files, Mapping) or "result_card.json" not in files:
        return ["the record lists no result card"]
    commit = record.get("code_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        return ["the record names no code commit"]
    bad = [str(name) for name in files if not FILE_NAME.fullmatch(str(name))]
    if bad:
        return [f"a file name of the record could leave its folder: {bad[0][:80]!r}"]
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
    if entry.get("resolver") != f"https://github.com/{match['repo']}":
        return ["the resolver is not the repository the record is kept in"]
    try:
        data = get(url)
    except UNRESOLVED as exc:
        return [f"unresolved: {_why(exc)}"]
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
        except UNRESOLVED as exc:
            problems.append(f"{name} unresolved: {_why(exc)}")
            continue
        if hashlib.sha256(got).hexdigest() != listed[name]:
            problems.append(f"{name} does not match the hash in the record")
    if attestations:
        try:
            found = json.loads(get(ATTESTATIONS.format(repo=match["repo"], digest=digest(data)[7:])))
        except UNRESOLVED as exc:
            problems.append(f"attestations unresolved: {_why(exc)}")
        else:
            if not isinstance(found, Mapping):
                problems.append("attestations unresolved: not an answer of the GitHub API")
            elif not found.get("attestations"):
                problems.append("attestations: GitHub holds none of the record")
            else:
                problems += _attested(found["attestations"], match["repo"], digest(data), get)
    return problems


def _attested(found: object, repo: str, record_digest: str, get: Fetch) -> list[str]:
    """attestation_problems, with the ref asked of GitHub for a repository not in WORKFLOWS."""
    known = WORKFLOWS.get(repo.lower())
    if known:
        return attestation_problems(found, repo, record_digest, known[1])
    try:
        answer = json.loads(get(REPOSITORY.format(repo=repo)))
    except UNRESOLVED as exc:
        return [f"attestations unresolved: the default branch: {_why(exc)}"]
    branch = answer.get("default_branch") if isinstance(answer, Mapping) else None
    if not isinstance(branch, str) or not branch:
        return ["attestations unresolved: the GitHub API names no default branch"]
    return attestation_problems(found, repo, record_digest, f"refs/heads/{branch}")


def signer(attestation: object, record_digest: str) -> str | None:
    """The workflow that signed an attestation of the record, as ``owner/repo:path@ref``.

    The builder must be exactly ``{repository}/{path}@{ref}`` of that workflow. This reads
    the attestation's statement as GitHub returns it. It does not check the signature
    over it or the certificate; ``gh attestation verify`` does.
    """
    try:
        envelope = attestation["bundle"]["dsseEnvelope"]  # type: ignore[index]
        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        if statement.get("predicateType") != SLSA:
            return None
        subjects = [s.get("digest", {}).get("sha256") for s in statement.get("subject") or []]
        if record_digest[len("sha256:"):] not in subjects:
            return None
        workflow = statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]
        repository, path = str(workflow["repository"]), str(workflow["path"])
        ref = str(workflow["ref"])
        builder = str(statement["predicate"]["runDetails"]["builder"]["id"])
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return None
    prefix = "https://github.com/"
    if not repository.startswith(prefix) or builder != f"{repository}/{path}@{ref}":
        return None
    return f"{repository[len(prefix):]}:{path}@{ref}"


def attestation_problems(found: object, repo: str, record_digest: str, ref: str) -> list[str]:
    """Whether an attestation of the record was made by a workflow of its repository on *ref*.

    For a repository whose attesting workflow is known (:data:`WORKFLOWS`), it must be
    that workflow.
    """
    signers = [signer(a, record_digest) for a in found] if isinstance(found, list) else []
    named = sorted({s for s in signers if s})
    known = WORKFLOWS.get(repo.lower())
    want = known[0] if known else None
    for name in named:
        owner_repo, rest = name.split(":", 1)
        path, made_on = rest.rsplit("@", 1)
        if owner_repo.lower() == repo.lower() and made_on == ref and (want is None or path == want):
            return []
    if not named:
        return ["attestations: none states the record as its subject and the workflow that made it"]
    return [f"attestations: made by {', '.join(named)}, not by "
            f"{repo + ':' + want if want else 'a workflow of ' + repo}@{ref}"]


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
            resolver(args.url)  # the URL is checked before anything is fetched
            print(json.dumps(make(args.url, fetch(args.url)), indent=2))
        except UNRESOLVED as exc:
            print(f"adc_reference: {exc}", file=sys.stderr)
            return 2
        return 0
    try:
        with open(args.entry, encoding="utf-8") as handle:
            entry = json.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"adc_reference: {args.entry}: {type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        return 2
    if not isinstance(entry, Mapping):
        print(f"adc_reference: {args.entry}: not a JSON object", file=sys.stderr)
        return 2
    problems = check(entry, files=args.file, attestations=args.attestations)
    for problem in problems:
        print(problem)
    if not problems:
        print("resolved: the cited bytes, the record of a benchmark result")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
