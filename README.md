# Alderson

> Research preview. Alderson is released as-is under the Apache-2.0 license. Run it in shadow mode before enabling inline blocking on production traffic, and deploy it alongside your existing security controls. Interfaces, alert schemas, and model artifacts may change between preview releases.

Alderson is a self-hosted streaming telemetry classifier and Envoy authorization sidecar written in Rust. It runs on CPU through ONNX Runtime, so it needs no GPU or PyTorch install.

On the [SOCBench Detection](https://socbench.org) benchmark, the shipped v3 ONNX bundle reaches 99.6% balanced accuracy. It produces zero false positives across all 543 benign units. Scoring all 1,205 units takes 24.1 seconds on CPU. Balanced accuracy is defined as (TPR + TNR) / 2, and [evals/SOCBENCH.md](./evals/SOCBENCH.md) covers the exact splits and scoring script.

On held-out high-traffic HTTP traffic, v3 blocks 94.6% of attacks. Its false positive rate on that stream is 0.22%. On a 242-case Envoy authorization matrix, it blocks 91.7% of attacks. It produced one false block across 94 benign requests.

On mixed real HTTP traffic, the Rust sidecar sustains 16,512 requests per second on an Apple M5 Pro CPU. Median latency is 0.052 ms. Tail latency at p99 stays at 0.82 ms. On worst-case 128-token inputs at batch size 1, the v3 encoder finishes in 0.44 ms on four CPU threads. Single-thread latency is 0.48 ms.

The stripped Rust binary is 8.4 MB. Each tracked entity uses 2 KB of memory. Alderson connects to Envoy over v3 gRPC or HTTP external authorization, and exports OCSF v1.x Detection Findings alongside Prometheus metrics.

## Benchmarks

![SOCBench Detection benchmark](./assets/socbench_benchmark.png)

### Classification quality

Every row below evaluates the shipped v3 CPU ONNX bundle. HTTP rows measure Envoy 403 auto-blocks, while NetFlow, Cloud, Host, and Agent rows evaluate the standard ONNX sidecar. Full SOCBench scripts and protocol definitions are in [evals/SOCBENCH.md](./evals/SOCBENCH.md).

| Benchmark / Surface | Balanced Accuracy | TPR | TNR | FPR |
|---|---:|---:|---:|---:|
| SOCBench Detection Protocol A (1,205 NetFlow units) | 99.6% | 99.2% | 100.0% | 0.00% |
| High-traffic HTTP / WAF stream (16,579 benign, 336 attacks) | 97.2% | 94.6% | 99.78% | 0.22% |
| Held-out WAF payload corpus (36,959 attacks, 112 benign) | 98.2% | 98.2% | 98.2% | 1.79% |
| Envoy 403 HTTP & API matrix (242 attacks, 94 benign) | 95.3% | 91.7% | 98.9% | 1.06% |
| Adversarial SQLi evasion suite (400 mutated attacks, 94 benign) | 98.7% | 98.5% | 98.9% | 1.06% |
| SQL-in-text prose and smuggling eval (120 cases) | 100.0% | 100.0% | 100.0% | 0.00% |
| Agent / MCP tool-active injection stream | 100.0% | 100.0% | 100.0% | 0.00% |
| Cloud / IAM held-out stream | 100.0% | 100.0% | 100.0% | 0.00% |
| Host / OS held-out stream | 82.2% | 100.0% | 64.4% | 35.63% |

On held-out benign HTTP traffic from a separate 1,000-request web corpus, Alderson v3 produced zero blocks and two alert pages. Across 10,000 held-out Cloud audit events, it produced zero auto-blocks and a 1.15% alert-page rate.

### CPU throughput and latency

Measured on an Apple M5 Pro CPU running the native Rust `aldersond` binary with the default v3 bundle:

| Workload | Profile | p50 | p99 | Throughput |
|---|---|---:|---:|---:|
| Mixed real HTTP traffic (95% benign, 5% attack, Envoy mode) | 2 workers, 4 threads | 0.052 ms | 0.82 ms | 16,512 req/s |
| Worst-case full encoder (`aldersond --bench`, 64 tokens, batch 1) | 1 worker, 4 threads | 0.27 ms | 0.37 ms | — |
| Worst-case full encoder (`aldersond --bench`, 128 tokens, batch 1) | 1 worker, 4 threads | 0.44 ms | 0.58 ms | — |
| Worst-case full encoder (`aldersond --bench`, 128 tokens, batch 1) | 1 worker, 1 thread | 0.48 ms | 0.51 ms | — |
| Worst-case full encoder (`aldersond --bench`, batch 32) | 1 worker, 4 threads | — | — | 12,605 ev/s |
| Worst-case full encoder (`aldersond --bench`, batch 32) | 1 worker, 1 thread | — | — | 10,043 ev/s |

## Pipeline

```text
  Envoy Proxy (gRPC :50051) ──┐
  HTTP / SIEM / Agents (:8080)┼──► aldersond (Rust + ONNX Runtime)
                              │      ├─ 1. Safe HTTP fast-path & header/body normalization
                              │      ├─ 2. Inline syntax verification & fast pre-filter
                              │      ├─ 3. Event encoder (encoder.onnx / encoder_int8.onnx)
                              │      ├─ 4. Entity state step (state_step.onnx, 2 KB/entity)
                              │      └─ 5. Tenant calibration, evidence & OCSF/Prometheus
                              ▼
             200 OK / 403 Block  +  OCSF JSON  +  Webhooks / JSONL  +  /metrics
```

## Quickstart

### 1. Download model weights

```bash
pip install huggingface-hub
hf download divergentlabs/alderson --include "onnx/*" --local-dir ./models/alderson
```

You can also pull the bundle with the included Python helper:

```bash
pip install ./python
alderson-pull --repo divergentlabs/alderson --out ./models/alderson
```

### 2. Run the Rust sidecar

```bash
cargo build --release --manifest-path rust/aldersond/Cargo.toml

./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --precision default \
  --threads 4 \
  --workers 1 \
  --http-port 8080 \
  --grpc-port 50051 \
  --shadow
```

`--shadow` scores and alerts as usual but never denies a request, so you can watch what Alderson would block before turning enforcement on. Drop the flag to enforce. See [Operating safely](#operating-safely).

### 3. Score events

```bash
# Benign request -> allow
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /api/v1/catalog?page=2 HTTP/1.1", "entity_id": "203.0.113.10", "tenant_id": "acme"}'

# SQLi test payload -> auto_block in OCSF v1.x Detection Finding format
curl -s http://127.0.0.1:8080/v1/score \
  -H "Content-Type: application/json" \
  -d '{"raw": "GET /search?q=1'\'' UNION SELECT * FROM users-- HTTP/1.1", "entity_id": "203.0.113.99", "tenant_id": "acme", "format": "ocsf"}'

# Envoy HTTP ext_authz check: 403 when enforcing; with --shadow, 200 and "would_block": true
curl -i -X POST http://127.0.0.1:8080/v1/envoy/ext_authz \
  -H "X-Original-Method: GET" \
  -H "X-Original-Uri: /search?q=1'+UNION+SELECT+*+FROM+users--" \
  -H "X-Forwarded-For: 203.0.113.99"
```

### 4. Run with Envoy

```bash
docker compose -f deploy/docker-compose.yml up --build
./deploy/demo.sh
```

## API

| Endpoint / Service | Protocol | Description |
|---|---|---|
| `/v1/score` | POST HTTP/JSON | Score one event (`format: "ocsf"` returns OCSF class 2004) |
| `/v1/score/batch` | POST HTTP/JSON | Score a batch while preserving per-entity order |
| `/v1/envoy/ext_authz` | POST HTTP | Envoy HTTP external authorization (200 or 403) |
| `envoy.service.auth.v3.Authorization/Check` | gRPC :50051 | Native Envoy v3 external authorization over HTTP/2 |
| `/v1/feedback` | POST HTTP/JSON | Admin. Record analyst false-positive or true-positive feedback |
| `/v1/hooks` | GET HTTP/JSON | Admin. List configured hooks (secrets redacted) and delivery counts |
| `/v1/hooks/test` | POST HTTP/JSON | Admin. Send a synthetic test alert through configured hooks |
| `/healthz` | GET HTTP/JSON | Health status, active entities, state memory, and latency |
| `/metrics` | GET Prometheus | Decision counters, hook delivery stats, latency, and feedback |

## Operating safely

### Shadow mode

Start every deployment with `--shadow` (both runtimes). In shadow mode ext_authz always allows the request. Over gRPC it adds `x-alderson-shadow-would-block: true` to the upstream request when enforcement would have denied it; the HTTP ext_authz response carries `"would_block": true`. Decisions still reach your hooks, and `alderson_shadow_would_block_total` counts the would-be denials. `/healthz` reports `"enforcement": "shadow"` or `"enforce"`.

`--shadow` is unrelated to the Python runtime's `--shadow-warmup`, which collects calibration scores before alerting.

### Admin endpoints

`/v1/feedback` can allowlist entities and `/v1/hooks/test` fires alerts, so both, along with `/v1/hooks`, are admin endpoints:

- With `ALDERSON_ADMIN_TOKEN` set (or `--admin-token`), they require `Authorization: Bearer <token>` from every caller.
- Without a token they only answer loopback callers. Requests through a published Docker port come from the bridge network, so they are refused.

Scoring, ext_authz, `/healthz` and `/metrics` stay open; keep those ports on a private network. `--bind 127.0.0.1` keeps the `aldersond` listeners off the network entirely. Each admin call, allowed or denied, is logged to stderr with the caller's address.

```bash
export ALDERSON_ADMIN_TOKEN="$(openssl rand -hex 32)"
curl -s http://127.0.0.1:8080/v1/feedback \
  -H "Authorization: Bearer $ALDERSON_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme", "surface": "http_waf", "is_false_positive": true, "entity_id": "203.0.113.10"}'
```

### Feedback allowlist

False-positive feedback with an `entity_id` allowlists that entity for its tenant. Entries expire after `--allowlist-ttl-sec` (default 7 days; `0` keeps them until removed), and each tenant holds at most `--allowlist-max` entries (default 10,000; `0` turns feedback allowlisting off). True-positive feedback for the same entity removes it. The feedback response reports what happened in its `allowlist` field.

In the Python runtime, feedback can also allowlist a route template (`template_key`). A template entry silences model and behavioral alerts on that route, but a deterministic exploit-syntax match on it is still blocked.

## Alert hooks

Decisions flow through a bounded async dispatcher so slow receivers never stall inline proxy checks. Built-in sinks support HTTP webhooks and newline-delimited JSON files for log shippers such as Fluent Bit or Vector.

Webhook payloads can be formatted as OCSF Detection Findings, raw decisions, Slack messages, or PagerDuty Events v2 triggers. When a signing secret is set, each delivery includes an HMAC-SHA256 signature header over the timestamp and body. Transient network errors and 5xx responses retry with exponential backoff, and per-entity cooldowns suppress repeat floods.

Start the Rust or Python sidecar with a webhook or JSONL sink from the command line:

```bash
./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --webhook-url https://hooks.slack.com/services/T000/B000/XXXX \
  --webhook-format slack \
  --webhook-cooldown-sec 60 \
  --jsonl-output /var/log/alderson/alerts.jsonl
```

For multiple sinks with custom headers, environment variable substitution, and per-tenant or per-surface filters, pass a JSON config file modeled on `deploy/hooks.example.json`:

```bash
./rust/aldersond/target/release/aldersond \
  --bundle ./models/alderson/onnx \
  --hooks-config ./deploy/hooks.example.json
```

Verify connectivity at any time without triggering real traffic:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/hooks/test \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme"}'
```

In Python, you can also attach an in-process callback directly to the sidecar:

```python
sidecar.add_hook(lambda dec: print(dec.tier, dec.entity_id, dec.surface))
```

## Python runtime

If you prefer Python, the included runtime depends only on ONNX Runtime, Tokenizers, NumPy, and SafeTensors. It does not require PyTorch or Transformers.

```bash
pip install ./python
python -m alderson.runtime --bundle ./models/alderson/onnx --host 0.0.0.0 --port 8080 --shadow
```

The Python server takes the same `--shadow`, `--admin-token` / `ALDERSON_ADMIN_TOKEN`, `--allowlist-ttl-sec` and `--allowlist-max` options as `aldersond`.

```python
from alderson import AldersonConfig, AldersonSidecar, EventContextMeta

sidecar = AldersonSidecar(AldersonConfig(bundle_dir="./models/alderson/onnx"))
dec = sidecar.score_event(
    "op=iam:CreateAccessKey actor=IAMUser/ops status=Success",
    EventContextMeta(tenant_id="prod", entity_id="IAMUser/ops", surface="cloud_iam"),
)
print(dec.tier, dec.top_evidence)

# Atomic SafeTensors state snapshot save & restore
sidecar.save_snapshot("state.snapshot.safetensors")
```

## Evals

The `evals/` directory ships reproducible evaluation suites covering SQL-in-text false positives, Envoy UTF-8 safety, exposed-file and query-parameter regressions, visitor behavior, CloudTrail tampering, and SOCBench Detection methodology.

Run the deterministic verifier gates without model weights:

```bash
python evals/sql_in_text.py --mode syntax --strict
python evals/web_and_envoy.py --mode syntax --strict
```

Run the full Python ONNX sidecar against a downloaded bundle:

```bash
python evals/sql_in_text.py --mode python --bundle ./models/alderson/onnx --strict
python evals/web_and_envoy.py --mode python --bundle ./models/alderson/onnx --strict
```

Run both suites over HTTP (including live `/v1/envoy/ext_authz` UTF-8 boundary tests) against a running `aldersond` server:

```bash
python evals/sql_in_text.py --mode http --url http://127.0.0.1:8080 --strict
python evals/web_and_envoy.py --mode http --url http://127.0.0.1:8080 --strict
```

Reproduce SOCBench unit splits, flow-count baselines, or ONNX scoring using [evals/SOCBENCH.md](./evals/SOCBENCH.md) and `evals/socbench_eval.py`:

```bash
python evals/socbench_eval.py --parquet /path/to/benchmark-v0.parquet --mode heuristic --protocol A
```

## Containers

The Rust runtime image in `deploy/Dockerfile.rust` packages `aldersond` and ONNX Runtime in roughly 61 MB. Mounting or bundling the ONNX weights adds roughly 41 MB for a combined footprint near 102 MB. The Python ONNX container in `deploy/Dockerfile.onnx` builds to roughly 150 MB with no PyTorch or Transformers.

## Security

Model bundles ship as ONNX and SafeTensors files with no pickle artifacts. The sidecar verifies SHA-256 checksums on startup. Bearer tokens, JWTs, API keys, SSNs, and payment card numbers are redacted before scoring or alert output. Entity state, calibration tables, and feedback counters stay isolated per tenant.

The admin endpoints require a bearer token or a loopback caller (see [Admin endpoints](#admin-endpoints)). Scoring, ext_authz, health and metrics are unauthenticated, so keep the sidecar HTTP and gRPC ports on a private network. Envoy external authorization runs before your upstream responds, so keep separate rate limits on login routes and size the Envoy `timeout` and worker count for your peak traffic.

See [SECURITY.md](./SECURITY.md) to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](./LICENSE).
