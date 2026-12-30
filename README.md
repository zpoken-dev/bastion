# Bastion

> Preview. Bastion is released as-is under the Apache-2.0 license. Run it with `--shadow` before enabling inline blocking on production traffic, and deploy it alongside your existing security controls. Interfaces, alert schemas, and model artifacts may change between preview releases.

Bastion is a self-hosted streaming security classifier and Envoy authorization sidecar written in Rust. It scores HTTP requests and security telemetry (cloud audit, host, NetFlow, agent tool calls) on CPU through ONNX Runtime, so it needs no GPU or PyTorch install. A neural encoder and per-entity behavioural state are backed by deterministic SQL injection and web-attack lexers, so known exploit syntax is blocked even when the model is unsure.

Bastion is derived from [Alderson](https://github.com/divergentlabsxyz/alderson) by Divergent Labs (Apache-2.0) and runs the Alderson v3 model bundle by default. See [NOTICE](./NOTICE) for attribution.

### What Bastion changes

- **One engine.** The Python package is a thin layer over the Rust core (PyO3), so `bastiond`, `bastion serve` and `bastion.Sidecar` make the same decisions. Alderson shipped two engines that disagreed on some inputs.
- **Locked-down admin API.** Feedback and hook endpoints need a token (or a loopback caller); in Alderson anyone who could reach the port could allowlist themselves. An optional API token also protects scoring and ext_authz.
- **Safe rollout and softer responses.** `--shadow` observes without blocking. Each tier can allow, tag, throttle (429), challenge (302) or deny, instead of only 403-or-allow.
- **State that survives restarts and replicas.** `--state-file` keeps entity state and analyst decisions across restarts; `--redis-url` shares allowlists and threshold offsets across replicas.
- **Bounded feedback allowlists.** Entries expire and are capped per tenant.
- **Working containers and CI that boots them.** The images load the v3 model (ONNX Runtime 1.32), build on arm64, verify downloads, and CI starts both images and runs the evals against them.
- **Fixes**, including `/v1/score/batch` dropping exploit-syntax hits in agent tool calls (they were paged, not blocked).

## Benchmarks

![SOCBench Detection benchmark](./assets/socbench_benchmark.png)

### Classification quality

The figures in this section were measured by the Alderson authors on the Alderson v3 CPU ONNX bundle, which Bastion uses by default; [evals/SOCBENCH.md](./evals/SOCBENCH.md) has the SOCBench method. Bastion's own regression results are under [Evals](#evals). HTTP rows measure Envoy 403 auto-blocks, while NetFlow, Cloud, Host, and Agent rows evaluate the standard ONNX sidecar. Full SOCBench scripts and protocol definitions are in [evals/SOCBENCH.md](./evals/SOCBENCH.md).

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

On held-out benign HTTP traffic from a separate 1,000-request web corpus, the v3 bundle produced zero blocks and two alert pages. Across 10,000 held-out Cloud audit events, it produced zero auto-blocks and a 1.15% alert-page rate.

### CPU throughput and latency

Measured on an Apple M5 Pro CPU running the native Rust `bastiond` binary with the default v3 bundle (Alderson authors' measurement):

| Workload | Profile | p50 | p99 | Throughput |
|---|---|---:|---:|---:|
| Mixed real HTTP traffic (95% benign, 5% attack, Envoy mode) | 2 workers, 4 threads | 0.052 ms | 0.82 ms | 16,512 req/s |
| Worst-case full encoder (`bastiond --bench`, 64 tokens, batch 1) | 1 worker, 4 threads | 0.27 ms | 0.37 ms | — |
| Worst-case full encoder (`bastiond --bench`, 128 tokens, batch 1) | 1 worker, 4 threads | 0.44 ms | 0.58 ms | — |
| Worst-case full encoder (`bastiond --bench`, 128 tokens, batch 1) | 1 worker, 1 thread | 0.48 ms | 0.51 ms | — |
| Worst-case full encoder (`bastiond --bench`, batch 32) | 1 worker, 4 threads | — | — | 12,605 ev/s |
| Worst-case full encoder (`bastiond --bench`, batch 32) | 1 worker, 1 thread | — | — | 10,043 ev/s |

## Pipeline

```text
  Envoy Proxy (gRPC :50051) ──┐
  HTTP / SIEM / Agents (:8080)┼──► bastiond (Rust + ONNX Runtime)
                              │      ├─ 1. Safe HTTP fast-path & header/body normalization
                              │      ├─ 2. Inline syntax verification & fast pre-filter
                              │      ├─ 3. Event encoder (encoder.onnx / encoder_int8.onnx)
                              │      ├─ 4. Entity state step (state_step.onnx, 2 KB/entity)
                              │      └─ 5. Tenant calibration, evidence & OCSF/Prometheus
                              ▼
  allow / tag / 429 throttle / 302 challenge / 403  +  OCSF JSON  +  Webhooks / JSONL  +  /metrics
```

## Quickstart

For a step-by-step native setup (ONNX Runtime install, build, running as a macOS launchd service, API examples, evals and troubleshooting), see **[docs/README.md](./docs/README.md)**.

### 1. Download model weights

```bash
pip install huggingface-hub
hf download divergentlabs/alderson --include "onnx/*" --local-dir ./models/bastion
```

You can also pull the bundle with the included Python helper:

```bash
pip install ./python
bastion-pull --repo divergentlabs/alderson --out ./models/bastion
```

### 2. Run the sidecar

With Docker (the image downloads and checksum-verifies ONNX Runtime):

```bash
docker build -f deploy/Dockerfile.rust -t bastiond .
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:50051:50051 \
  -v "$PWD/models/bastion/onnx:/models/onnx:ro" bastiond --shadow
```

Or build it yourself (Rust 1.88+, plus ONNX Runtime 1.32+ installed or pointed to by `ORT_DYLIB_PATH`):

```bash
cargo build --release --manifest-path rust/Cargo.toml -p bastiond

./rust/target/release/bastiond \
  --bundle ./models/bastion/onnx \
  --precision default \
  --threads 4 \
  --workers 1 \
  --http-port 8080 \
  --grpc-port 50051 \
  --shadow
```

`--shadow` scores and alerts as usual but never denies a request, so you can watch what Bastion would block before turning enforcement on. Drop the flag to enforce. See [Operating safely](#operating-safely).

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

### 1. Start in shadow mode

Start every deployment with `--shadow`. ext_authz then always lets requests through. Over gRPC it adds `x-bastion-shadow-would-block: true` (and `x-bastion-shadow-action`) to the upstream request when enforcement would have stopped it; the HTTP ext_authz response carries `"would_block": true`. Decisions still reach your hooks, `bastion_shadow_would_block_total` counts the would-be stops, and `/healthz` reports `"enforcement": "shadow"`.

### 2. Choose a response per tier

Decisions come in tiers: `allow`, `watch`, `verify`, `incident_page`, `auto_block` (and `allowlisted`). Pick what ext_authz does for the three that matter:

| Flag | Default | Choices |
|---|---|---|
| `--on-verify` | `allow` | `allow`, `tag`, `throttle`, `challenge`, `deny` |
| `--on-incident-page` | `allow` | same |
| `--on-auto-block` | `deny` | same |

- `tag` lets the request through with `x-bastion-action: tag`, so the upstream can step up authentication itself.
- `throttle` lets the client through `--throttle-per-min` times a minute (default 30), then answers `429` with `Retry-After`.
- `challenge` answers `302` to `--challenge-url` (for example a CAPTCHA page) with `return_to=<original path>`.
- `deny` answers `403`.

For example, `--on-incident-page throttle --on-verify tag` slows down clients that look like they are probing without blocking anyone outright. Envoy returns these statuses and headers to the client as they are. `bastion_ext_authz_stopped_total{action=...}` counts stopped requests.

### 3. Protect the endpoints

`/v1/feedback` can allowlist entities and `/v1/hooks/test` fires alerts, so both, along with `/v1/hooks`, are admin endpoints:

- With `BASTION_ADMIN_TOKEN` set (or `--admin-token`), they require `Authorization: Bearer <token>` from every caller.
- Without a token they only answer loopback callers. Requests through a published Docker port come from the bridge network, so they are refused.

Each admin call, allowed or denied, is logged to stderr with the caller's address.

```bash
export BASTION_ADMIN_TOKEN="$(openssl rand -hex 32)"
curl -s http://127.0.0.1:8080/v1/feedback \
  -H "Authorization: Bearer $BASTION_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme", "surface": "http_waf", "is_false_positive": true, "entity_id": "203.0.113.10"}'
```

Scoring and ext_authz are open unless you set `BASTION_API_TOKEN` (or `--api-token`). Then `/v1/score`, `/v1/score/batch`, `/v1/envoy/ext_authz` and gRPC `Check` need the token in `x-bastion-api-key`; `/v1/score*` also accepts `Authorization: Bearer`. Configure Envoy to send it (`initial_metadata` for gRPC, `headers_to_add` for HTTP; see `deploy/envoy.yaml`). The header is stripped before scoring and never logged. `/healthz` and `/metrics` stay open. `--bind 127.0.0.1` keeps the listeners off the network entirely.

### 4. Keep state across restarts and replicas

- `--state-file /var/lib/bastion/bastion.state` loads per-tenant state at start and saves it every `--state-save-interval-sec` (default 60) and on shutdown, atomically. It holds entity and target behaviour state, feedback allowlists and threshold offsets. A file from a different model keeps only the allowlists and offsets.
- `--redis-url redis://redis:6379/0` (or `BASTION_REDIS_URL`) shares analyst decisions, feedback allowlists and threshold offsets, across replicas: feedback given to one replica applies on all of them within `--redis-sync-sec` (default 2). Scoring never waits on Redis, and if Redis is down each replica keeps its last copy.
- Behaviour state stays per replica. Route each client to the same replica, for example with Envoy's `ring_hash` load balancer hashed on the client address, so its history isn't split.

### Feedback allowlist

False-positive feedback with an `entity_id` allowlists that entity for its tenant. Entries expire after `--allowlist-ttl-sec` (default 7 days; `0` keeps them until removed), and each tenant holds at most `--allowlist-max` entries (default 10,000; `0` turns feedback allowlisting off). True-positive feedback for the same entity removes it. The feedback response reports what happened in its `allowlist` field.

## Alert hooks

Decisions flow through a bounded async dispatcher so slow receivers never stall inline proxy checks. Built-in sinks support HTTP webhooks and newline-delimited JSON files for log shippers such as Fluent Bit or Vector.

Webhook payloads can be formatted as OCSF Detection Findings, raw decisions, Slack messages, or PagerDuty Events v2 triggers. When a signing secret is set, each delivery includes an HMAC-SHA256 signature header over the timestamp and body. Transient network errors and 5xx responses retry with exponential backoff, and per-entity cooldowns suppress repeat floods.

Start the Rust or Python sidecar with a webhook or JSONL sink from the command line:

```bash
./rust/target/release/bastiond \
  --bundle ./models/bastion/onnx \
  --webhook-url https://hooks.slack.com/services/T000/B000/XXXX \
  --webhook-format slack \
  --webhook-cooldown-sec 60 \
  --jsonl-output /var/log/bastion/alerts.jsonl
```

For multiple sinks with custom headers, environment variable substitution, and per-tenant or per-surface filters, pass a JSON config file modeled on `deploy/hooks.example.json`:

```bash
./rust/target/release/bastiond \
  --bundle ./models/bastion/onnx \
  --hooks-config ./deploy/hooks.example.json
```

Verify connectivity at any time without triggering real traffic:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/hooks/test \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme"}'
```

## Python

The Python package runs the same Rust engine through bindings, so it makes the same decisions as `bastiond`. Scoring releases the GIL. Building from source needs a Rust toolchain; `pip` runs maturin for you.

```bash
pip install ./python
bastion serve --bundle ./models/bastion/onnx --shadow      # the bastiond server; same flags
```

```python
from bastion import Detectors, Sidecar

sc = Sidecar("./models/bastion/onnx")
dec = sc.score("op=iam:CreateAccessKey actor=IAMUser/ops status=Success",
               tenant_id="prod", entity_id="IAMUser/ops", surface="cloud_iam")
print(dec.tier, dec.top_evidence)

sc.save_state("bastion.state")                    # same format as bastiond --state-file
print(Detectors().check("GET /?id=1 OR 1=1-- HTTP/1.1"))   # lexers only, no model
```

`bastion.legacy` keeps the original pure-Python engine from Alderson (`pip install "./python[legacy]"`). It still has a few features the Rust core doesn't yet (the shadow-warm-up calibration and route-template allowlists), and will be removed once they are ported.

## Evals

The `evals/` directory ships reproducible evaluation suites covering SQL-in-text false positives, Envoy UTF-8 safety, exposed-file and query-parameter regressions, visitor behavior, CloudTrail tampering, and SOCBench Detection methodology.

Run the deterministic lexer gates of the Rust core without model weights:

```bash
python evals/sql_in_text.py --mode syntax --strict
python evals/web_and_envoy.py --mode syntax --strict
```

Run the full engine through the Python bindings against a downloaded bundle (`--mode legacy-syntax` and `--mode legacy-python` run the old Python engine):

```bash
python evals/sql_in_text.py --mode python --bundle ./models/bastion/onnx --strict
python evals/web_and_envoy.py --mode python --bundle ./models/bastion/onnx --strict
```

Run both suites over HTTP (including live `/v1/envoy/ext_authz` UTF-8 boundary tests) against a running `bastiond` server:

```bash
python evals/sql_in_text.py --mode http --url http://127.0.0.1:8080 --strict
python evals/web_and_envoy.py --mode http --url http://127.0.0.1:8080 --strict
```

Reproduce SOCBench unit splits, flow-count baselines, or ONNX scoring using [evals/SOCBENCH.md](./evals/SOCBENCH.md) and `evals/socbench_eval.py`:

```bash
python evals/socbench_eval.py --parquet /path/to/benchmark-v0.parquet --mode heuristic --protocol A
```

## Containers

`deploy/Dockerfile.rust` builds the `bastiond` image with ONNX Runtime 1.32 (x86-64 or arm64, checksum-verified). `deploy/Dockerfile.python` builds an image whose entrypoint is `bastion serve`, the same server through the Python package. Both run as an unprivileged user and keep `/var/lib/bastion` writable for `--state-file`. Mount the model bundle at `/models/onnx`.

`tests/integration/run.sh <image> <bundle>` runs live checks against an image: shared decisions across two replicas through Redis, state across a restart, the throttle and challenge actions, and the API token.

## Security

Model bundles ship as ONNX and SafeTensors files with no pickle artifacts. The sidecar verifies SHA-256 checksums on startup. Bearer tokens, JWTs, API keys, SSNs, and payment card numbers are redacted before scoring or alert output. Entity state, calibration tables, and feedback counters stay isolated per tenant.

The admin endpoints require a bearer token or a loopback caller, and scoring and ext_authz can require an API token (see [Protect the endpoints](#3-protect-the-endpoints)). Keep the sidecar ports on a private network anyway: `/healthz` and `/metrics` are always open. Envoy external authorization runs before your upstream responds, so keep separate rate limits on login routes and size the Envoy `timeout` and worker count for your peak traffic.

See [SECURITY.md](./SECURITY.md) to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](./LICENSE).
