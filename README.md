# AI Engineering from the Inside: labs

The lab scripts for the book [AI Engineering from the Inside](https://securityguru.ai/library/ai-engineering-from-the-inside/), by Sanjeev Jaiswal.

Every script is small, self-contained and runs on a laptop. Most use only the Python standard library. Each one prints the result the book discusses, and `captured-output/` holds the output the book shows, so you can compare your run with it.

## Run a lab

You need Python 3.10 or later. With [uv](https://docs.astral.sh/uv/):

```
uv run --with cryptography python part9/aibom_sign.py
```

Or with pip:

```
pip install -r requirements.txt
python part7/tool_authoriser.py
```

## The labs

| Lab | Script | What it shows | Book |
|---|---|---|---|
| 6.1 | `part6/serving_calc.py` | Serving arithmetic: weights, KV cache, concurrency and the decode ceiling | Chapter 18 |
| 6.1b | `part6/mlx_compare.py` | Local inference with MLX on Apple silicon, to set beside Lab 6.1 (not run for the book; check it against your `mlx-lm` version) | Chapter 18 |
| 6.2 | `part6/prefix_cache_timing.py` | A timing side channel in a shared prefix cache, and two fixes | Chapter 19 |
| 6.3 | `part6/extraction_monitor.py` | Spotting model extraction in API traffic, per key and per organisation | Chapter 20 |
| 7.1 | `part7/rag_poison_acl.py` | RAG as an untrusted channel: where the access check sits, and a poisoned document | Chapter 21 |
| 7.2 | `part7/tool_authoriser.py` | A tool-call authoriser with taint tracking, outside the model | Chapter 22 |
| 7.3 | `part7/mcp_manifest_audit.py` | A static audit of MCP tool manifests, and rug-pull detection | Chapter 23 |
| 8.1 | `part8/gateway.py` | An AI gateway pipeline: normalise, screen, clamp, budget, log | Chapter 24 |
| 8.2 | `part8/output_guard.py` | An output guard, and how to measure one | Chapter 25 |
| 9.1 | `part9/aibom_sign.py` | An AI bill of materials with a signed file manifest, and four tampers | Chapter 27 |
| 9.2 | `part9/promote.py` | A policy-as-code release gate | Chapter 28 |
| 10.1 | `part10/drift_monitor.py` | Drift monitoring on model traffic | Chapter 29 |
| 10.2 | `part10/audit_chain.py` | A hash-chained, tamper-evident audit log | Chapter 30 |

The labs for Parts 0 to 5 (Volumes 1 to 3) are printed in the book.

## Read this first

- All traffic, documents, keys and identifiers are synthetic. "examplebank", the attacker hosts, the Aadhaar-shaped numbers and the key strings are test fixtures, not real data.
- The scripts show a mechanism and how to measure it. Their thresholds and numbers are for illustration, not for production.
- Lab 9.1 writes a pickle fixture and lists its opcodes without loading it. Never load a pickle from outside your trust boundary.

## Licence

The code is MIT licensed (see `LICENSE`). The book's text is not covered by this licence.
