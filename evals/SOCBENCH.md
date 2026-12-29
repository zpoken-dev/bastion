# SOCBench Detection Evaluation Methodology

> These results were produced by the Alderson authors on the Alderson model bundles (`divergentlabs/alderson`), which Bastion loads unchanged by default.

This document describes the exact dataset construction, input schema, evaluation protocols, scoring formulas, and scope of the [SOCBench Detection](https://socbench.org) results reported for Alderson.

## Scope

Starting with Alderson v2 and v3, the shipped multi-surface ONNX bundle on Hugging Face (`divergentlabs/alderson`) includes NetFlow telemetry directly and can be evaluated out of the box with `evals/socbench_eval.py --mode onnx --bundle ./models/bastion/onnx --threshold 0.0`. The earlier v1 multi-surface bundle was not trained on NetFlow records and scored 0% attack recall zero-shot.

On Protocol A (official-scale 1,205-unit disjoint test split), the shipped v3 ONNX bundle reaches 99.6% balanced accuracy (0.9962 Verdict F1, 0.9891 Per-Flow F1, 0 false positives across 543 benign units) in 24.1 seconds on CPU (20.0 ms per unit). Protocol B (leave-capture-out generalization to unseen malware captures and unseen benign networks) is reported below for the split-trained baseline reference alongside non-neural baselines.

## Dataset and unit construction

Evaluations use the public SOCBench Detection dataset (`benchmark-v0.parquet`, 757,641 NetFlow records). Evaluation units are constructed with the official `socbench` grouping rules (`fanout_K = 10`, `window_minutes = 5`, `max_flows = 1000`), yielding 17,371 total units:

1. Timestamp units are auto-detected (milliseconds if median timestamp exceeds `1e12`, otherwise seconds) and bucketed into 5-minute windows (`300 s`).
2. Any source IP reaching `>= 10` distinct destination IPs within any single 5-minute window is promoted to a `host_egress` host; all other traffic is grouped by `(src_ip, dst_ip)` as `pair_timeline` units.
3. Each group is sorted chronologically and chunked into windows of at most 1,000 flows.
4. Unit gold labels follow the SOCBench definition: `benign` (0 malicious flows), `malicious` (`>= 80%` malicious flows), or `mixed` (`> 0%` and `< 80%` malicious flows).

## Input canonicalization (zero IP or timestamp leakage)

Before tokenization, each NetFlow record is converted into a compact key-value string with **all raw IP addresses, timestamps, and capture source identifiers stripped**:

```text
op=netflow scope=<unit_type> fanout=<distinct_dst> uflows=<unit_flows> pdiv=<distinct_dports> proto=<proto> sp=<port_bucket> dp=<dst_port> flags=<tcp_flags> size=<size_bucket> dir=<direction> bin=<bytes_in> bout=<bytes_out> pin=<pkts_in> pout=<pkts_out> dur=<duration_bucket>
```

Bucketing rules:

- `sp` (source port): `zero` (`0`), `wellknown` (`1..1023`), `reg` (`1024..49151`), `eph` (`>= 49152`).
- `size` (`bytes_in + bytes_out`): `zero` (`0`), `tiny` (`< 128`), `small` (`< 1024`), `med` (`< 16384`), `large` (`>= 16384`).
- `dir`: `out_only`, `in_only`, `sym` (`|in - out| <= max(64, 0.25 * total)`), `out_heavy`, `in_heavy`.
- `dur` (`flow_duration_ms`): `instant` (`<= 1`), `short` (`< 100`), `med` (`< 5000`), `long` (`>= 5000`).

## Evaluation protocols

### Protocol A: Official-scale 1,205-unit stratified split

Units are shuffled with `seed = 42` within each of the six `(unit_type, gold_label)` strata and partitioned into disjoint train, validation, and test sets. Test stratum counts match the 1,205-unit evaluation mix (543 benign, 662 malicious/mixed; 352,893 total flows):

| Stratum | Test Units |
|---|---:|
| `host_egress` / `benign` | 43 |
| `host_egress` / `malicious` | 205 |
| `host_egress` / `mixed` | 451 |
| `pair_timeline` / `benign` | 500 |
| `pair_timeline` / `malicious` | 5 |
| `pair_timeline` / `mixed` | 1 |

For the shipped v2 and v3 ONNX bundles, the default decision threshold is `0.0` (matching the manifest `default_threshold`). For the earlier split-trained v1 reference baseline, the threshold (`3.0`) was selected on the disjoint validation split to maximize `0.5 * Verdict F1 + 0.5 * Per-Flow F1`, without touching the test split.

### Protocol B: Leave-capture-out zero-shot OOD split

Because SOCBench Protocol A contains strong host-level flow-count and fanout structure (a simple flow-count rule alone reaches >93% balanced accuracy on unit verdicts), we also evaluate strict **leave-capture-out** generalization:

- **Train/validation sources only:** `malware_1_1`, `normal-at-home-linux`, `normal-https-website`.
- **Test sources (100% unseen captures, 1,079 units, 97,789 flows):** all malicious/mixed units from unseen captures (`malware_3_1`, `malware_34_1`, `malware_8_1`) plus 500 benign units from unseen networks (`normal-university-linux`, `normal-xdsl-linux`).

## Scoring metrics

All metrics follow the official `socbench` `scoring.py` conventions:

- **Balanced Accuracy:** `(TPR + TNR) / 2` over unit-level verdicts (`malicious` + `mixed` as positive, `benign` as negative).
- **Verdict F1 / Precision / Recall / Benign Specificity (TNR):** unit predicted malicious iff at least one flow meets the threshold.
- **Per-Flow F1 (macro):** exact `prf(tp, fp, fn)` averaged across all units (with clean benign `(0, 0, 0) -> 1.0`).
- **Per-Pair F1 (macro), Per-Host F1 (macro), and Native Lens F1:** `host_egress` scored at host level, `pair_timeline` scored at flow level.
- **Latency (`ms/unit`):** wall-clock time scoring deduplicated canonical flows across all test units divided by unit count.

## Reference results

### Protocol A (1,205 unit-disjoint test units)

| Model | Balanced Accuracy | Verdict F1 | Per-Flow F1 | TNR (Benign) | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---|
| Flow-count rule (`n_flows > 7`, unit-only) | 96.4% | 0.9704 | — | 93.9% | 655 / 33 / 7 / 510 |
| TF-IDF + LogReg (split-trained) | 99.5% | 0.9947 | 0.9856 | 100.0% | 655 / 0 / 7 / 543 |
| TF-IDF + LightGBM (split-trained) | 99.9% | 0.9992 | 0.9243 | 99.8% | 662 / 1 / 0 / 542 |
| Alderson v3 shipped `encoder.onnx` (20.0 ms/unit) | 99.6% | 0.9962 | 0.9891 | 100.0% | 657 / 0 / 5 / 543 |
| Alderson v2 shipped `encoder.onnx` (164.8 ms/unit) | 99.7% | 0.9970 | 0.9875 | 100.0% | 658 / 0 / 4 / 543 |
| Alderson v1 shipped `encoder.onnx` (zero-shot) | 50.0% | 0.0000 | 0.5000 | 100.0% | Not trained on NetFlow |

### Protocol B (1,079 unseen-capture OOD test units)

| Model | Balanced Accuracy | Verdict F1 | Per-Flow F1 | TNR (Benign) | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---|
| Flow-count rule (`n_flows > 7`, unit-only) | 96.0% | 0.9643 | — | 94.0% | 567 / 30 / 12 / 470 |
| TF-IDF + LogReg (leave-capture-out) | 59.5% | 0.3193 | 0.4768 | 100.0% | 110 / 0 / 469 / 500 |
| TF-IDF + LightGBM (leave-capture-out) | 92.2% | 0.9157 | 0.7526 | 100.0% | 489 / 0 / 90 / 500 |
| Alderson v1 encoder (SOCBench Protocol B split) | 75.3% | 0.6720 | 0.6271 | 100.0% | 293 / 0 / 286 / 500 |

## Reproducing the evaluation

Download `benchmark-v0.parquet` from the official SOCBench dataset and run `evals/socbench_eval.py`:

```bash
# Reproduce official unit splits + simple flow-count baseline
python evals/socbench_eval.py --parquet /path/to/benchmark-v0.parquet --mode heuristic --protocol A

# Evaluate any ONNX encoder bundle on Protocol A or Protocol B
python evals/socbench_eval.py --parquet /path/to/benchmark-v0.parquet --mode onnx --bundle ./models/bastion/onnx --protocol A --threshold 0.0
```
