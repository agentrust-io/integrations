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
    assert json.loads(SOURCE)["label"] == "benchmark result"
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


# --- Review of #438: each point, refused or caught -----------------------------------


def _record(**change: object) -> bytes:
    record = json.loads(SOURCE)
    for key, value in change.items():
        if value is None:
            record.pop(key, None)
        else:
            record[key] = value
    return json.dumps(record).encode()


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"schema": None}, "schema"),
        ({"schema": "other/v1"}, "schema"),
        ({"label": None}, "label"),
        ({"benchmark_version": None}, "benchmark version"),
        ({"benchmark_version": {"frozen": False}}, "frozen"),
        ({"label": "development run, not a benchmark result"}, "development run"),
        # The full shape a benchmark result writes: every part of the version, hashed.
        ({"benchmark_version": {"frozen": True}}, "SHA-256 of its agents"),
        ({"benchmark_version": {"frozen": True, "oracle": "0" * 64}}, "SHA-256 of its agents"),
        *[({"benchmark_version": {"frozen": True, **{p: "0" * 64 for p in
            ("agents", "contract_library", "oracle", "profile", "scenario_library") if p != gone}}},
           f"SHA-256 of its {gone}")
          for gone in ("agents", "contract_library", "oracle", "profile", "scenario_library")],
        ({"benchmark_version": {"frozen": True, **{p: "X" * 64 for p in
            ("agents", "contract_library", "oracle", "profile", "scenario_library")}}},
         "SHA-256 of its agents"),
        ({"card_schema_version": None}, "card_schema_version"),
        ({"card_schema_version": "6"}, "card_schema_version"),
        ({"card_schema_version": 0}, "card_schema_version"),
    ],
)
def test_a_record_must_be_the_schema_a_benchmark_result_writes(change: dict, why: str) -> None:
    """Point 1: the schema and its required fields are enforced, and a development run is not
    a benchmark result."""
    with pytest.raises(ValueError, match=why):
        adc_reference.make(make_examples.RECORD_URL, _record(**change))
    minimal = json.dumps({"product": "Agentic-Datacenter", "code_commit": "0" * 40,
                          "files": {"result_card.json": "a" * 64}}).encode()  # fmt: skip
    with pytest.raises(ValueError):
        adc_reference.make(make_examples.RECORD_URL, minimal)


def test_the_resolver_is_the_repository_the_record_is_kept_in() -> None:
    """Points 2 and 7: the resolver names the repository the URL is in, and a check refuses an
    entry whose resolver is another one."""
    (entry,) = _load("01-result-cited.json")["references"]
    assert entry["resolver"] == "https://github.com/example-org/example-gate"
    for resolver in ("https://github.com/agentic-datacenter/agentic-datacenter",
                     "https://example.org/somewhere-else", None):  # fmt: skip
        wrong = {**entry, "resolver": resolver}
        assert adc_reference.check(wrong, _serve) == [
            "the resolver is not the repository the record is kept in"
        ]


@pytest.mark.parametrize(
    "url",
    [
        f"https://raw.githubusercontent.com/example-org/example-gate/{'1' * 40}/../secret/provenance.json",
        f"https://raw.githubusercontent.com/example-org/example-gate/{'1' * 40}/a/./provenance.json",
        f"https://raw.githubusercontent.com/example-org/example-gate/{'1' * 40}/a//provenance.json",
        f"https://raw.githubusercontent.com/../example-gate/{'1' * 40}/provenance.json",
    ],
)
def test_a_url_with_a_dot_segment_is_refused(url: str) -> None:
    """Point 3: no `.`, `..` or empty segment in the record's URL."""
    with pytest.raises(ValueError):
        adc_reference.make(url, SOURCE)


@pytest.mark.parametrize("name", ["../secret.txt", "a/../../b", "/etc/passwd", "a\\b", ".", "", "a//b"])
def test_a_file_name_in_the_record_that_could_leave_its_folder_is_refused(name: str) -> None:
    """Point 3: names taken from the record are never used to build a URL outside it."""
    files = {**json.loads(SOURCE)["files"], name: "a" * 64}
    with pytest.raises(ValueError, match="file name"):
        adc_reference.make(make_examples.RECORD_URL, _record(files=files))


def test_more_than_the_limit_is_refused_not_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point 4: a body longer than MAX_BYTES is refused, never truncated and parsed."""
    monkeypatch.setattr(adc_reference, "MAX_BYTES", 10)

    class Response:
        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, n: int) -> bytes:
            return (b"{}" + b" " * 100)[:n]

    monkeypatch.setattr(adc_reference, "_open", lambda *a, **k: Response())
    with pytest.raises(ValueError, match="larger than"):
        adc_reference.fetch(make_examples.RECORD_URL)


def test_the_url_is_checked_before_anything_is_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point 5: the command line refuses a URL before fetching, and fetch never opens file://."""
    fetched: list[str] = []
    monkeypatch.setattr(adc_reference, "fetch", lambda url: fetched.append(url) or SOURCE)
    assert adc_reference.main(["make", "file:///etc/passwd"]) == 2
    assert adc_reference.main(["make", "https://example.org/provenance.json"]) == 2
    assert fetched == []
    monkeypatch.undo()
    for url in ("file:///etc/passwd", "http://raw.githubusercontent.com/x/y/z",
                "https://example.org/provenance.json"):  # fmt: skip
        with pytest.raises(ValueError):
            adc_reference.fetch(url)


@pytest.mark.parametrize("failure", [OSError("down"), ValueError("not JSON"), b"[1]", b"not json"])
def test_an_attestation_lookup_that_fails_is_a_problem_not_a_crash(failure: object) -> None:
    """Point 6: network, API and JSON failures of the attestation lookup are reported."""
    (entry,) = _load("01-result-cited.json")["references"]

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL:
            return SOURCE
        if isinstance(failure, Exception):
            raise failure
        return failure  # type: ignore[return-value]

    problems = adc_reference.check(entry, serve, attestations=True)
    assert len(problems) == 1 and problems[0].startswith("attestations")


def test_the_package_needs_a_setuptools_that_reads_its_licence() -> None:
    """Point 9: `license = "Apache-2.0"` needs setuptools 77 or later."""
    text = (HERE / "pyproject.toml").read_text()
    assert 'requires = ["setuptools>=77"]' in text


def test_the_readme_says_how_to_commit_the_attested_record() -> None:
    """Point 8: the step from the attested artifact to a URL at a commit is written down."""
    text = (HERE / "README.md").read_text()
    for words in ("gh run download", "gh attestation verify", "byte for byte", "git add"):
        assert words in text, words


# --- Follow-up: what the first round left open ----------------------------------------


def test_a_code_commit_must_be_a_string() -> None:
    """Point 1: a JSON number of 40 digits is not a commit."""
    assert adc_reference.record_problems(_record(code_commit=int("1" * 40))) == [
        "the record names no code commit"
    ]
    assert adc_reference.record_problems(_record(code_commit="1" * 40)) == []


@pytest.fixture
def two_servers():
    """A server that redirects to a second one on another port, which records what it got."""
    import http.server
    import threading

    seen: list[str] = []

    class Second(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"from the other host")

        def log_message(self, *args: object) -> None:
            pass

    second = http.server.HTTPServer(("127.0.0.1", 0), Second)

    class First(Second):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/same":
                target = f"http://127.0.0.1:{first.server_port}/here"
            elif self.path == "/here":
                return Second.do_GET(self)
            else:
                target = f"http://127.0.0.1:{second.server_port}/there"
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()

    first = http.server.HTTPServer(("127.0.0.1", 0), First)
    for server in (first, second):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{first.server_port}/", seen
    for server in (first, second):
        server.shutdown()


def test_a_redirect_to_another_host_is_not_followed(two_servers, monkeypatch) -> None:
    """Point 5: fetch follows a redirect only to a URL it could have fetched itself."""
    allowed, seen = two_servers
    monkeypatch.setattr(adc_reference, "HOSTS", (allowed,))
    assert adc_reference.fetch(allowed + "same") == b"from the other host"  # same host: followed
    seen.clear()
    with pytest.raises(OSError, match="not followed"):
        adc_reference.fetch(allowed + "away")
    assert seen == []


@pytest.mark.parametrize("where", ["record", "file", "attestations"])
@pytest.mark.parametrize("error", ["IncompleteRead", "BadStatusLine", "RemoteDisconnected"])
def test_an_http_client_error_is_a_problem_not_a_crash(where: str, error: str) -> None:
    """Point 6: http.client's errors are not OSErrors; each is reported where it happens."""
    import http.client

    failure = {
        "IncompleteRead": http.client.IncompleteRead(b""),
        "BadStatusLine": http.client.BadStatusLine("x"),
        "RemoteDisconnected": http.client.RemoteDisconnected("x"),
    }[error]
    (entry,) = _load("01-result-cited.json")["references"]

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL and where != "record":
            return SOURCE
        raise failure

    problems = adc_reference.check(
        entry, serve, files=["summary.md"] if where == "file" else [],
        attestations=where == "attestations",
    )
    said = {"record": "unresolved: ", "file": "summary.md unresolved: ",
            "attestations": "attestations unresolved: "}[where]
    assert problems == [said + type(failure).__name__]


def _attestation(repository: str, path: str, subject: str, ref: str = "refs/heads/main",
                 builder: str | None = None,
                 predicate_type: str = "https://slsa.dev/provenance/v1") -> dict:  # fmt: skip
    """An attestation as the GitHub API returns one, with the statement it signs."""
    import base64

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "provenance.json", "digest": {"sha256": subject}}],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {"externalParameters": {"workflow": {
                "ref": ref, "repository": repository, "path": path}}},
            "runDetails": {"builder": {"id": builder or f"{repository}/{path}@{ref}"}},
        },
    }  # fmt: skip
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    return {"bundle": {"dsseEnvelope": {"payload": payload,
                                        "payloadType": "application/vnd.in-toto+json"}}}


@pytest.mark.parametrize(
    ("repository", "path", "subject", "holds"),
    [
        ("https://github.com/example-org/example-gate", ".github/workflows/bench.yml", "record", True),
        ("https://github.com/mallory/fake", ".github/workflows/bench.yml", "record", False),
        ("https://github.com/example-org/example-gate", ".github/workflows/bench.yml", "other", False),
    ],
)
def test_an_attestation_must_be_of_the_record_by_a_workflow_of_its_repository(
    repository: str, path: str, subject: str, holds: bool
) -> None:
    """Point 7: an attestation counts only when its statement names the record and a workflow
    of the repository the record is kept in."""
    (entry,) = _load("01-result-cited.json")["references"]
    record_digest = entry["digest"][len("sha256:"):]
    answer = {"attestations": [_attestation(
        repository, path, record_digest if subject == "record" else "0" * 64)]}  # fmt: skip

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL:
            return SOURCE
        if url == adc_reference.REPOSITORY.format(repo="example-org/example-gate"):
            return b'{"default_branch": "main"}'
        return json.dumps(answer).encode()

    problems = adc_reference.check(entry, serve, attestations=True)
    assert (problems == []) is holds, problems


def test_agentic_datacenter_s_own_results_must_be_attested_by_its_bench_workflow() -> None:
    """Point 7: for Agentic-Datacenter's repository the attesting workflow is known."""
    repo = "agentic-datacenter/agentic-datacenter"
    record = "a" * 64
    main = "refs/heads/main"
    good = _attestation(f"https://github.com/{repo}", ".github/workflows/bench-runner.yml", record)
    other = _attestation(f"https://github.com/{repo}", ".github/workflows/scratch.yml", record)
    assert adc_reference.attestation_problems([good], repo, "sha256:" + record, main) == []
    assert adc_reference.attestation_problems([other, good], repo, "sha256:" + record, main) == []
    assert adc_reference.attestation_problems([other], repo, "sha256:" + record, main) == [
        f"attestations: made by {repo}:.github/workflows/scratch.yml@{main}, not by "
        f"{repo}:.github/workflows/bench-runner.yml@{main}"
    ]
    assert adc_reference.attestation_problems([{"bundle": {}}], repo, "sha256:" + record, main) == [
        "attestations: none states the record as its subject and the workflow that made it"
    ]


def test_the_readme_downloads_the_artifact_by_name_to_the_paths_it_uses() -> None:
    """Second review: each command names a path the downloaded artifact has. The participant
    workflow's artifact holds the result in bench/; bench-runner.yml's holds it at the top."""
    text = (HERE / "README.md").read_text()
    assert "--name agentic-datacenter-stable-result-<run-id> --dir result-artifact" in text
    assert "gh attestation verify result-artifact/bench/provenance.json" in text
    assert "cp result-artifact/bench/* results/<name>/" in text
    assert "--name bench-<run-id>" in text and "`result-artifact/provenance.json`" in text
    assert "*/bench/" not in text


# --- The conformance run that failed on an attestation lookup with HTTPError --------------
@pytest.mark.parametrize("where", ["record", "file", "attestations"])
def test_an_http_status_is_reported_with_the_failure(where: str) -> None:
    """A lookup GitHub refuses says with which status: 403 or 429 is a rate limit, 5xx is not."""
    import urllib.error
    from email.message import Message

    (entry,) = _load("01-result-cited.json")["references"]

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL and where != "record":
            return SOURCE
        raise urllib.error.HTTPError(url, 403, "rate limit exceeded", Message(), None)

    problems = adc_reference.check(
        entry, serve, files=["summary.md"] if where == "file" else [],
        attestations=where == "attestations",
    )
    said = {"record": "unresolved: ", "file": "summary.md unresolved: ",
            "attestations": "attestations unresolved: "}[where]  # fmt: skip
    assert problems == [said + "HTTPError 403"]


class _Empty:
    def __enter__(self) -> "_Empty":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, n: int) -> bytes:
        return b"{}"


@pytest.mark.parametrize("name", ["GITHUB_TOKEN", "GH_TOKEN"])
def test_a_token_is_sent_to_the_github_api_and_nowhere_else(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The attestation lookup is authenticated when a token is set; a raw file never is."""
    asked: list = []
    monkeypatch.setattr(adc_reference, "_open", lambda request: asked.append(request) or _Empty())
    for other in adc_reference.TOKENS:
        monkeypatch.delenv(other, raising=False)
    api = adc_reference.ATTESTATIONS.format(repo="o/r", digest="0" * 64)

    adc_reference.fetch(api)
    assert asked[-1].get_header("Authorization") is None  # no token: asked without one

    monkeypatch.setenv(name, "not-a-real-token")
    adc_reference.fetch(api)
    assert asked[-1].unredirected_hdrs == {"Authorization": "Bearer not-a-real-token"}
    assert "Authorization" not in asked[-1].headers  # never among the headers a redirect repeats
    adc_reference.fetch(make_examples.RECORD_URL)
    assert asked[-1].get_header("Authorization") is None

    monkeypatch.setenv(name, "")
    adc_reference.fetch(api)
    assert asked[-1].get_header("Authorization") is None  # an empty value is no token


def test_a_token_does_not_follow_a_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """A redirect, even one within the API's own host, is followed without the token."""
    import http.server
    import threading

    got: list[tuple[str, str | None]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            got.append((self.path, self.headers.get("Authorization")))
            if self.path == "/first":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{server.server_port}/second")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        here = f"http://127.0.0.1:{server.server_port}/"
        monkeypatch.setattr(adc_reference, "API", here)
        monkeypatch.setattr(adc_reference, "HOSTS", (here,))
        monkeypatch.setenv("GITHUB_TOKEN", "not-a-real-token")
        assert adc_reference.fetch(here + "first") == b"{}"
    finally:
        server.shutdown()
    assert got == [("/first", "Bearer not-a-real-token"), ("/second", None)]


def test_the_conformance_workflow_gives_the_lookup_its_token() -> None:
    """Six jobs ask the API from addresses shared with other runners: unauthenticated, one is refused."""
    workflow = (HERE.parents[1] / ".github" / "workflows"
                / "agentic-datacenter-benchmark-conformance.yml").read_text()  # fmt: skip
    assert "GITHUB_TOKEN: ${{ github.token }}" in workflow
    assert "contents: read" in workflow


# --- Third review: the label, the attesting ref, nested JSON, and what no test caught ----------

LLM = ("result with a language-model agent, reported apart from the scripted agents, "
       "not a benchmark result")  # fmt: skip
FACILITY = "result on a facility of its owner, not a benchmark result"


@pytest.mark.parametrize(
    "label",
    [LLM, FACILITY, f"{FACILITY}; {LLM}", "development run, not a benchmark result",
     "Benchmark result", "benchmark result ", "example record"],
)
def test_only_the_label_of_a_benchmark_result_is_accepted(label: str) -> None:
    """A frozen run with a language-model agent, or on a facility of its owner, keeps
    ``frozen: true`` but is not a benchmark result: only the exact label bench.py writes
    for one is accepted."""
    with pytest.raises(ValueError, match="not a benchmark result"):
        adc_reference.make(make_examples.RECORD_URL, _record(label=label))
    assert adc_reference.record_problems(_record(label="benchmark result")) == []


def test_a_boolean_card_schema_version_is_not_one() -> None:
    """``True`` is an int to isinstance; it is not a card_schema_version."""
    assert adc_reference.record_problems(_record(card_schema_version=True)) == [
        "the record names no card_schema_version"
    ]


@pytest.mark.parametrize("bad", ["A" * 64, "g" * 64, "a" * 63, "a" * 65, 7, None])
def test_a_file_hash_that_is_not_a_lowercase_hex_sha256_is_refused(bad: object) -> None:
    files = {**json.loads(SOURCE)["files"], "summary.md": bad}
    assert adc_reference.record_problems(_record(files=files)) == [
        "a file of the record has no SHA-256"
    ]


DEEP = b"[" * 200_000


def test_deeply_nested_json_in_the_record_is_reported_not_a_crash() -> None:
    assert adc_reference.record_problems(DEEP) == ["not JSON"]
    with pytest.raises(ValueError, match="not JSON"):
        adc_reference.make(make_examples.RECORD_URL, DEEP)
    entry = {**_load("01-result-cited.json")["references"][0]}
    entry["digest"] = adc_reference.digest(DEEP)
    assert adc_reference.check(entry, lambda url: DEEP) == ["not JSON"]


@pytest.mark.parametrize("where", ["attestations", "repository", "statement"])
def test_deeply_nested_json_in_an_api_answer_is_reported_not_a_crash(where: str) -> None:
    (entry,) = _load("01-result-cited.json")["references"]
    import base64

    nested = {"bundle": {"dsseEnvelope": {"payload": base64.b64encode(DEEP).decode()}}}

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL:
            return SOURCE
        if url.startswith(adc_reference.REPOSITORY.format(repo="example-org/example-gate") + "/"):
            if where == "attestations":
                return DEEP
            return json.dumps({"attestations": [nested]}).encode()
        return DEEP if where == "repository" else b'{"default_branch": "main"}'

    problems = adc_reference.check(entry, serve, attestations=True)
    assert len(problems) == 1 and problems[0].startswith("attestations"), problems
    if where != "statement":
        assert problems[0].endswith("RecursionError"), problems


ADC = "agentic-datacenter/agentic-datacenter"
BENCH = ".github/workflows/bench-runner.yml"


@pytest.mark.parametrize(
    ("ref", "builder", "holds"),
    [
        ("refs/heads/main", None, True),
        ("refs/heads/repro/remora-statements-only", None, False),
        ("refs/pull/12/merge", None, False),
        ("refs/tags/v1.7.0", None, False),
        # The builder must be exactly {repository}/{path}@{ref}.
        ("refs/heads/main", f"https://github.com/{ADC}/{BENCH}@refs/heads/main-evil", False),
        ("refs/heads/main", f"https://github.com/{ADC}/{BENCH}@refs/heads/main/x", False),
        ("refs/heads/main", f"https://github.com/{ADC}/{BENCH}@refs/heads/feature", False),
    ],
)
def test_agentic_datacenter_s_results_must_be_attested_from_main(
    ref: str, builder: str | None, holds: bool
) -> None:
    """A branch, a pull request or a tag can change what bench-runner.yml runs; only main counts."""
    record = "a" * 64
    attestation = _attestation(f"https://github.com/{ADC}", BENCH, record, ref, builder)
    problems = adc_reference.attestation_problems(
        [attestation], ADC, "sha256:" + record, "refs/heads/main")
    assert (problems == []) is holds, problems


def test_the_published_record_s_two_attestations_hold_by_the_one_from_main() -> None:
    """The published record has one attestation from main and one from a feature branch."""
    record = "a" * 64
    feature = _attestation(f"https://github.com/{ADC}", BENCH, record,
                           "refs/heads/repro/remora-statements-only")  # fmt: skip
    main = _attestation(f"https://github.com/{ADC}", BENCH, record)
    assert adc_reference.attestation_problems([feature], ADC, "sha256:" + record,
                                              "refs/heads/main") == [  # fmt: skip
        f"attestations: made by {ADC}:{BENCH}@refs/heads/repro/remora-statements-only, "
        f"not by {ADC}:{BENCH}@refs/heads/main"
    ]
    assert adc_reference.attestation_problems([feature, main], ADC, "sha256:" + record,
                                              "refs/heads/main") == []  # fmt: skip


@pytest.mark.parametrize(
    ("ref", "holds"),
    [("refs/heads/trunk", True), ("refs/heads/main", False), ("refs/heads/feature", False),
     ("refs/pull/3/merge", False), ("refs/tags/v1", False)],
)
def test_another_repository_s_result_must_be_attested_from_its_default_branch(
    ref: str, holds: bool
) -> None:
    """For a repository not in WORKFLOWS, the ref is its default branch, as the API names it."""
    (entry,) = _load("01-result-cited.json")["references"]
    record = entry["digest"][len("sha256:"):]
    answer = {"attestations": [_attestation(
        "https://github.com/example-org/example-gate", ".github/workflows/bench.yml", record, ref)]}
    asked: list[str] = []

    def serve(url: str) -> bytes:
        asked.append(url)
        if url == make_examples.RECORD_URL:
            return SOURCE
        if url == adc_reference.REPOSITORY.format(repo="example-org/example-gate"):
            return b'{"default_branch": "trunk"}'
        return json.dumps(answer).encode()

    problems = adc_reference.check(entry, serve, attestations=True)
    assert (problems == []) is holds, problems
    assert adc_reference.REPOSITORY.format(repo="example-org/example-gate") in asked


@pytest.mark.parametrize("answer", [b"{}", b'{"default_branch": ""}', b"[]", b"null"])
def test_a_repository_without_a_default_branch_is_reported(answer: bytes) -> None:
    (entry,) = _load("01-result-cited.json")["references"]
    record = entry["digest"][len("sha256:"):]
    found = {"attestations": [_attestation(
        "https://github.com/example-org/example-gate", ".github/workflows/bench.yml", record)]}

    def serve(url: str) -> bytes:
        if url == make_examples.RECORD_URL:
            return SOURCE
        if url == adc_reference.REPOSITORY.format(repo="example-org/example-gate"):
            return answer
        return json.dumps(found).encode()

    assert adc_reference.check(entry, serve, attestations=True) == [
        "attestations unresolved: the GitHub API names no default branch"
    ]


def test_an_attestation_of_another_predicate_type_does_not_count() -> None:
    record = "a" * 64
    other = _attestation(f"https://github.com/{ADC}", BENCH, record,
                         predicate_type="https://spdx.dev/Document/v2.3")  # fmt: skip
    assert adc_reference.attestation_problems([other], ADC, "sha256:" + record,
                                              "refs/heads/main") == [  # fmt: skip
        "attestations: none states the record as its subject and the workflow that made it"
    ]


@pytest.mark.parametrize(
    ("content", "said"),
    [(None, "FileNotFoundError"), ("{not json", "JSONDecodeError"),
     ("[1, 2]", "not a JSON object"), ("null", "not a JSON object"), ("[" * 200_000, "RecursionError")],
)
def test_check_on_an_entry_it_cannot_read_exits_2_not_1(
    content: str | None, said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 1 means problems were found; an entry that cannot be read is exit 2, as for make."""
    path = tmp_path / "entry.json"
    if content is not None:
        path.write_text(content)
    assert adc_reference.main(["check", str(path)]) == 2
    out = capsys.readouterr()
    assert out.out == "" and said in out.err


def test_the_conformance_workflow_does_not_keep_the_checkout_s_credentials() -> None:
    """The job runs a pull request's code; the token must not stay in .git/config."""
    workflow = (HERE.parents[1] / ".github" / "workflows"
                / "agentic-datacenter-benchmark-conformance.yml").read_text()  # fmt: skip
    assert "persist-credentials: false" in workflow
