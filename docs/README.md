# Launching and using Bastion

This guide covers building `bastiond`, running it in the foreground, running it as a background service on macOS (launchd) and talking to its API. The [main README](../README.md) describes what Bastion does, the benchmarks, alert hooks and the containers.

- [1. What you need](#1-what-you-need)
- [2. Get the model bundle](#2-get-the-model-bundle)
- [3. Install ONNX Runtime](#3-install-onnx-runtime)
- [4. Build and test](#4-build-and-test)
- [5. Run it in the foreground](#5-run-it-in-the-foreground)
- [6. Run it as a macOS service (launchd)](#6-run-it-as-a-macos-service-launchd)
- [7. Use the API](#7-use-the-api)
- [8. Run the evals](#8-run-the-evals)
- [9. Move from shadow to enforcement](#9-move-from-shadow-to-enforcement)
- [10. Troubleshooting](#10-troubleshooting)

## 1. What you need

| Requirement | Version | Notes |
|---|---|---|
| Rust toolchain | 1.88 or newer | rustup (`--profile minimal` is enough) or Homebrew `rust` |
| ONNX Runtime | 1.32.0 or newer | The v3 model needs 1.32 or later. `bastiond` loads it at run time from `ORT_DYLIB_PATH` |
| Python | 3.10+ | Only for the evals and the Python package |
| Disk | about 2 GB free while building | `rust/target` reaches about 1.7 GB; the installed binary is about 9 MB |

Docker is optional. To use it instead of a native build, see [Quickstart](../README.md#quickstart) in the main README.

## 2. Get the model bundle

```bash
pip install huggingface-hub
hf download divergentlabs/alderson --include "onnx/*" --local-dir ./models/bastion
```

The bundle lands in `models/bastion/onnx/` (`encoder.onnx`, `encoder_int8.onnx`, `state_step.onnx`, `stage1_prefilter.bin`, `tokenizer.json`, `manifest.json`). `models/` is in `.gitignore`. `bastiond` checks each file against the SHA-256 in `manifest.json` at startup and refuses to start if one doesn't match.

## 3. Install ONNX Runtime

The Rust crate is built with `ort`'s `load-dynamic` feature, so ONNX Runtime isn't linked at build time. `bastiond` opens the shared library named by `ORT_DYLIB_PATH` when it starts.

macOS arm64:

```bash
VER=1.32.0
curl -fLO "https://github.com/microsoft/onnxruntime/releases/download/v$VER/onnxruntime-osx-arm64-$VER.tgz"
shasum -a 256 "onnxruntime-osx-arm64-$VER.tgz"
# must print 8ddca23f532b9d4fbb279ba9b08dab6c0ac94fdc9aec2eb44a1db7049216c043; stop if it doesn't
mkdir -p "$HOME/.local/lib/onnxruntime-$VER"
tar xzf "onnxruntime-osx-arm64-$VER.tgz" -C "$HOME/.local/lib/onnxruntime-$VER" --strip-components=1
export ORT_DYLIB_PATH="$HOME/.local/lib/onnxruntime-$VER/lib/libonnxruntime.dylib"
```

On Linux, use the `onnxruntime-linux-x64-$VER.tgz` or `onnxruntime-linux-aarch64-$VER.tgz` archive and point `ORT_DYLIB_PATH` at `lib/libonnxruntime.so`. `deploy/Dockerfile.rust` has the checksums it uses.

## 4. Build and test

```bash
cd rust
cargo test -p bastion-core -p bastiond
cargo build --release -p bastiond
mkdir -p "$HOME/.local/bin"
cp target/release/bastiond "$HOME/.local/bin/"
cd ..
```

Once the binary is copied, you can delete `rust/target` to get the disk space back.

## 5. Run it in the foreground

```bash
export ORT_DYLIB_PATH="$HOME/.local/lib/onnxruntime-1.32.0/lib/libonnxruntime.dylib"
export BASTION_ADMIN_TOKEN="$(openssl rand -hex 32)"

bastiond \
  --bundle ./models/bastion/onnx \
  --bind 127.0.0.1 \
  --http-port 8080 \
  --grpc-port 50051 \
  --shadow \
  --threads 2 --workers 2 \
  --state-file ./bastion.state
```

Press Ctrl-C to stop it. It saves the state file on SIGINT and SIGTERM.

The flags that matter most:

| Flag | Default | What it does |
|---|---|---|
| `--bind` | `0.0.0.0` | Address both listeners use. **The default listens on every interface**; use `127.0.0.1` unless Envoy runs on another host |
| `--http-port` / `--grpc-port` | `8080` / `50051` | REST, metrics and HTTP ext_authz / Envoy gRPC ext_authz |
| `--shadow` | off | Score and alert, but never deny. Always start with this |
| `--threads` / `--workers` | `4` / `1` | ONNX Runtime threads per session / number of parallel sessions |
| `--precision` | `default` | `int8` uses `encoder_int8.onnx` (smaller and faster) |
| `--state-file` | none | Keeps entity state, feedback allowlists and threshold offsets across restarts |
| `--state-save-interval-sec` | `60` | How often state is saved (`0` saves only on shutdown) |
| `--admin-token` / `BASTION_ADMIN_TOKEN` | none | Required for `/v1/feedback` and `/v1/hooks*`. Prefer the environment variable, which keeps it out of `ps` |
| `--api-token` / `BASTION_API_TOKEN` | none | Optional. If set, scoring and ext_authz require `x-bastion-api-key` |
| `--on-verify`, `--on-incident-page`, `--on-auto-block` | `allow`, `allow`, `deny` | Per-tier response: `allow`, `tag`, `throttle`, `challenge` or `deny` |

`bastiond --help` lists every flag, including the webhook, Redis and offline-eval options.

When it starts, the log prints one summary line. Check it:

```
bastiond (default, workers=2, threads=2, hooks=0) | HTTP=127.0.0.1:8080 | Envoy ext_authz gRPC=127.0.0.1:50051 | enforcement=shadow (...) | admin auth=token | api auth=none | state file=... | shared decisions=off
```

## 6. Run it as a macOS service (launchd)

A per-user launch agent starts `bastiond` when you log in, restarts it if it exits and keeps its state across restarts.

### 6.1 Create the token, the state folder and the plist

```bash
umask 077
mkdir -p "$HOME/.config/bastion" "$HOME/Library/Application Support/Bastion" "$HOME/Library/Logs"
openssl rand -hex 32 > "$HOME/.config/bastion/admin-token"   # don't print it
chmod 600 "$HOME/.config/bastion/admin-token"
```

Write `~/Library/LaunchAgents/com.zpoken.bastiond.plist`. launchd doesn't expand `~` or `$HOME`, so every path must be absolute. The heredoc below fills them in, together with the token, when you run it. Set `REPO` to where you cloned the repo.

```bash
REPO="$HOME/projects/bastion"
PLIST="$HOME/Library/LaunchAgents/com.zpoken.bastiond.plist"
umask 077
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.zpoken.bastiond</string>
  <key>ProgramArguments</key>
  <array>
    <string>$HOME/.local/bin/bastiond</string>
    <string>--bundle</string><string>$REPO/models/bastion/onnx</string>
    <string>--bind</string><string>127.0.0.1</string>
    <string>--http-port</string><string>8080</string>
    <string>--grpc-port</string><string>50051</string>
    <string>--shadow</string>
    <string>--threads</string><string>2</string>
    <string>--workers</string><string>2</string>
    <string>--state-file</string><string>$HOME/Library/Application Support/Bastion/bastion.state</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>ORT_DYLIB_PATH</key><string>$HOME/.local/lib/onnxruntime-1.32.0/lib/libonnxruntime.dylib</string>
    <key>BASTION_ADMIN_TOKEN</key><string>$(cat "$HOME/.config/bastion/admin-token")</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/bastiond.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/bastiond.log</string>
</dict>
</plist>
EOF
chmod 600 "$PLIST"
plutil -lint "$PLIST"
```

The plist contains the admin token, so it has to stay mode 600. Don't commit it.

### 6.2 Manage the service

| Action | Command |
|---|---|
| Start (load) | `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.zpoken.bastiond.plist` |
| Restart | `launchctl kickstart -k gui/$(id -u)/com.zpoken.bastiond` |
| Stop (unload) | `launchctl bootout gui/$(id -u)/com.zpoken.bastiond` |
| Status | `launchctl print gui/$(id -u)/com.zpoken.bastiond \| grep -E 'state =\|pid ='` |
| Follow the log | `tail -f ~/Library/Logs/bastiond.log` |
| Check the listeners | `lsof -nP -a -iTCP -sTCP:LISTEN -c bastiond` |

`KeepAlive` restarts the process whenever it exits, so `kill` alone doesn't stop it. Use `bootout` instead. After editing the plist, `bootout` and then `bootstrap` it again.

On a restart the log shows the state being saved and then loaded:

```
bastiond: saved state to .../bastion.state: {"bytes":...,"entities":...,"tenants":...}
bastiond: loaded state from .../bastion.state: {"behavioural_state_kept":true,...}
```

### 6.3 Uninstall

```bash
launchctl bootout gui/$(id -u)/com.zpoken.bastiond
rm -f ~/Library/LaunchAgents/com.zpoken.bastiond.plist ~/.local/bin/bastiond ~/Library/Logs/bastiond.log
rm -rf ~/.local/lib/onnxruntime-1.32.0 ~/.config/bastion "$HOME/Library/Application Support/Bastion"
```

## 7. Use the API

All examples assume `http://127.0.0.1:8080`.

### Health and metrics (always open)

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/metrics | grep '^bastion_'
```

`/healthz` reports `"enforcement"` (`shadow` or `enforce`), `"admin_auth"` (`token` or `loopback_only`), `"allowlisted_entities"`, latency percentiles and event counts.

### Score an event

```bash
# benign: tier "allow"
curl -s http://127.0.0.1:8080/v1/score -H "Content-Type: application/json" \
  -d '{"raw": "GET /api/v1/catalog?page=2 HTTP/1.1", "entity_id": "203.0.113.10", "tenant_id": "acme"}'

# SQL injection: tier "auto_block"; add "format": "ocsf" for an OCSF Detection Finding
curl -s http://127.0.0.1:8080/v1/score -H "Content-Type: application/json" \
  -d '{"raw": "GET /search?q=1'\'' UNION SELECT * FROM users-- HTTP/1.1", "entity_id": "203.0.113.99", "tenant_id": "acme"}'
```

The tiers, from least to most severe, are `allow`, `watch`, `verify`, `incident_page` and `auto_block`. An entity allowlisted through feedback scores `allowlisted`. `/v1/score/batch` takes `{"events": [...]}` and keeps per-entity order.

### Envoy ext_authz over HTTP

```bash
curl -s -w '\nHTTP %{http_code}\n' -X POST http://127.0.0.1:8080/v1/envoy/ext_authz \
  -H "X-Original-Method: GET" \
  -H "X-Original-Uri: /search?q=1'+UNION+SELECT+password+FROM+users--"
```

In shadow mode this returns `200` with `"would_block": true` and increments `bastion_shadow_would_block_total`. When enforcing it returns `403`. Envoy can also call the gRPC service `envoy.service.auth.v3.Authorization/Check` on port 50051; `deploy/envoy.yaml` shows a full Envoy config.

### Analyst feedback (admin, needs the token)

```bash
curl -s http://127.0.0.1:8080/v1/feedback \
  -H @<(printf 'Authorization: Bearer %s\n' "$(cat ~/.config/bastion/admin-token)") \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme", "surface": "http_waf", "is_false_positive": true, "entity_id": "203.0.113.10"}'
```

Without the header (or with a wrong token) the response is `401`. Passing the header through `@<(...)` keeps the token out of your shell history and the process list. False-positive feedback allowlists the entity for 7 days (`--allowlist-ttl-sec`). Sending `"is_false_positive": false` for the same entity removes it. Every admin call, allowed or denied, is logged as an `audit:` line.

## 8. Run the evals

From the repo root, with the server running:

```bash
python3 evals/sql_in_text.py --mode http --url http://127.0.0.1:8080 --strict
python3 evals/web_and_envoy.py --mode http --url http://127.0.0.1:8080 --strict
```

**In shadow mode, `web_and_envoy.py --strict` fails the six `envoy_utf8 … padded_sqli` cases.** Those cases expect HTTP `403`, but shadow mode always answers `200`. The responses still show `"tier": "auto_block"` and `"would_block": true`, so detection works. To get a clean pass, run that eval against an enforcing instance on spare loopback ports:

```bash
bastiond --bundle ./models/bastion/onnx --bind 127.0.0.1 --http-port 18080 --grpc-port 15051 &
python3 evals/web_and_envoy.py --mode http --url http://127.0.0.1:18080 --strict
kill %1
```

Neither eval needs the model in `--mode syntax`, which runs only the deterministic lexers:

```bash
python3 evals/sql_in_text.py --mode syntax --strict
python3 evals/web_and_envoy.py --mode syntax --strict
```

## 9. Move from shadow to enforcement

1. Run in `--shadow` against real traffic and watch `bastion_shadow_would_block_total` and the log.
2. Send false-positive feedback for anything that shouldn't be stopped.
3. Optionally soften the middle tiers first, for example `--on-incident-page throttle --on-verify tag`.
4. Remove `--shadow` (in the service, edit the plist and reload it) and confirm `/healthz` reports `"enforcement": "enforce"`.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Fails at startup loading ONNX Runtime | `ORT_DYLIB_PATH` is unset or points at a missing file. It must be an absolute path to `libonnxruntime.dylib` (`.so` on Linux) |
| Model fails to load | ONNX Runtime is older than 1.32. Install 1.32.0 or later |
| SHA-256 mismatch at startup | The bundle is incomplete or was modified. Download it again; use `--skip-sha256` only for debugging |
| `Address already in use` | Another process holds 8080 or 50051. Find it with `lsof -nP -iTCP:8080 -sTCP:LISTEN` or choose other ports |
| Service keeps restarting | Read `~/Library/Logs/bastiond.log`; `launchctl print gui/$(id -u)/com.zpoken.bastiond` shows `last exit code` |
| Feedback returns `401` | The bearer token doesn't match the one the service was started with. After changing the token file, regenerate the plist and reload it |
| Listeners reachable from the network | `--bind` is missing, so it defaulted to `0.0.0.0`. Add `--bind 127.0.0.1` |
