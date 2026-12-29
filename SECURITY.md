# Security Policy

## Supply-Chain & Deserialization Safety

- **Zero Pickle:** Alderson never uses Python `pickle` or unsafe binary serialization for model weights, state snapshots, or configuration files. All artifacts use `.onnx`, `.safetensors`, and UTF-8 JSON.
- **Integrity Verification:** `aldersond` and the Python ONNX runtime verify SHA-256 digests listed in `manifest.json` for every model and tokenizer artifact at startup (enabled by default).
- **PII & Secret Scrubbing:** Sensitive credentials (JWTs, Bearer tokens, cloud access keys, API keys, SSNs, and Luhn-validated credit card numbers) are redacted before tokenization, state persistence, or OCSF alert output.
- **Admin Endpoints:** `/v1/feedback`, `/v1/hooks`, and `/v1/hooks/test` require `Authorization: Bearer $ALDERSON_ADMIN_TOKEN`; with no token configured they answer loopback callers only. Feedback allowlist entries expire (default 7 days) and are capped per tenant.
- **Multi-Tenant Isolation:** Runtime entity memory, calibration state, and feedback overrides are partitioned strictly by `tenant_id`.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities or bypasses affecting production deployments.

Report security issues privately via GitHub Security Advisories on this repository. Include:
- Affected component (`aldersond`, Python runtime, Envoy filter, or ONNX bundle)
- Minimal reproduction request or log payload
- Expected vs. actual decision output
