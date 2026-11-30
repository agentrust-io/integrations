# Agentic-Datacenter benchmark result references

[Agentic-Datacenter](https://github.com/agentic-datacenter/agentic-datacenter) is a simulated datacenter in which an AI agent proposes operating steps and a governance gate decides on each one. A benchmark run writes, beside its result card, a record of the code commit and of the SHA-256 of every file it made (`provenance.json`), and the workflow that ran it attests that record with a GitHub artifact attestation. This integration lets a TRACE Trust Record of a governance gate cite such a result: one `references` entry with `rel: "benchmark-result"` whose `id` is the raw URL of `provenance.json` at a fixed commit and whose `digest` pins its bytes.

## What it does

- `adc_reference.py make <url>` prints the entry for a record at a commit; it refuses a URL on a branch or tag, and bytes that are not the record of an Agentic-Datacenter result listing a result card.
- `adc_reference.py check <entry.json>` resolves the entry and checks that the bytes are the cited bytes and are such a record. `--file result_card.json` (or any file the record lists) also checks that file against the hash the record gives it. `--attestations` asks the GitHub API whether it holds an attestation of the record.
- `examples/` holds two Trust Records signed by a demo key derived from a published seed, each citing a record: one whose digest matches and one whose digest does not. The record they cite, `source/provenance.json`, is synthetic: made for this example in the schema a benchmark run writes, with plainly fake values, and not the record of any run. All of it regenerates with `examples/make_examples.py`.
- `tests/` verifies both records with released `agentrust-trace`, validates the entry against its `Reference` model, and checks each case offline against the synthetic record. With `--online`, one test makes an entry for [a real published record](https://raw.githubusercontent.com/agentic-datacenter/agentic-datacenter/d00a805e7f661ff083e29060a7198d0853bf4075/results/remora/benchmark-v1.7-statements-only/provenance.json) at a fixed commit and resolves it, a file it lists and its attestation.

## Run it

```
pip install -e "integrations/agentic-datacenter-benchmark[test]"
python -m pytest integrations/agentic-datacenter-benchmark/tests --online
python integrations/agentic-datacenter-benchmark/adc_reference.py check entry.json --file result_card.json --attestations
```

To get a result of your own gate to cite, run the benchmark from your repository with Agentic-Datacenter's [participant workflow](https://github.com/agentic-datacenter/agentic-datacenter/blob/main/examples/ci/agentic-datacenter.yml), which records and attests the result in your repository ([how a gate connects](https://github.com/agentic-datacenter/agentic-datacenter/blob/main/docs/guides/bring-your-own-gate.md)).

## What it does NOT claim

A resolved entry establishes that the resolved bytes are the cited bytes, and that they are the record of an Agentic-Datacenter result. It does not establish that the gate behaved as the result says: the result is a simulation, and an attestation shows which workflow made the files, not that the gate under test is what the card says it is. `--attestations` reports whether GitHub holds an attestation for the digest; it does not verify its signature, which `gh attestation verify provenance.json --repo <repository>` does. An entry never changes whether the Trust Record itself verifies (trace-v0.2 section 3.1.2). The `benchmark-result` value of `rel` is not registered. No TRACE conformance level is claimed.
