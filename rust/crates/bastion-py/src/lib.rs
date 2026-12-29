//! `bastion._native`: Python bindings for the Bastion engine (bastion-core) and server (bastiond).
//!
//! The Python package wraps these in typed helpers (`bastion.Sidecar`, `bastion serve`). Calls
//! release the GIL while the engine runs, so Python threads can score in parallel.

use std::path::PathBuf;
use std::sync::Arc;

use bastion_core::engine::{BastionSidecar, Detectors as CoreDetectors, ScoreEventRequest};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

fn runtime_err(e: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}

/// A loaded model bundle with its per-tenant, per-entity state.
#[pyclass(frozen, module = "bastion._native")]
struct Sidecar {
    inner: Arc<BastionSidecar>,
}

#[pymethods]
impl Sidecar {
    #[new]
    #[pyo3(signature = (bundle_dir, *, precision = "default", threads = 1, workers = 1, verify_sha256 = true, ort_dylib = None, allowlist_ttl_sec = None, allowlist_max = None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        bundle_dir: PathBuf,
        precision: &str,
        threads: usize,
        workers: usize,
        verify_sha256: bool,
        ort_dylib: Option<PathBuf>,
        allowlist_ttl_sec: Option<f64>,
        allowlist_max: Option<usize>,
    ) -> PyResult<Self> {
        let precision = precision.to_string();
        let mut sc = py
            .detach(|| {
                BastionSidecar::load(
                    &bundle_dir,
                    &precision,
                    threads.max(1),
                    workers.max(1),
                    verify_sha256,
                    ort_dylib.as_deref(),
                )
            })
            .map_err(runtime_err)?;
        if let Some(ttl) = allowlist_ttl_sec {
            sc.allowlist_ttl_sec = ttl;
        }
        if let Some(max) = allowlist_max {
            sc.allowlist_max_per_tenant = max;
        }
        Ok(Self { inner: Arc::new(sc) })
    }

    /// Scores one event given as a JSON object (the `/v1/score` request body); returns the
    /// decision as a JSON string.
    fn score_json(&self, py: Python<'_>, request_json: &str) -> PyResult<String> {
        let req: ScoreEventRequest =
            serde_json::from_str(request_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let sc = Arc::clone(&self.inner);
        let dec = py.detach(move || sc.score_event(&req)).map_err(runtime_err)?;
        serde_json::to_string(&dec).map_err(runtime_err)
    }

    /// Scores a JSON array of events, keeping per-entity order; returns a JSON array of decisions.
    fn score_batch_json(&self, py: Python<'_>, requests_json: &str) -> PyResult<String> {
        let reqs: Vec<ScoreEventRequest> =
            serde_json::from_str(requests_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let sc = Arc::clone(&self.inner);
        let decs = py.detach(move || sc.score_events_batch(&reqs)).map_err(runtime_err)?;
        serde_json::to_string(&decs).map_err(runtime_err)
    }

    /// Scores one event and returns its OCSF Detection Finding as a JSON string.
    fn score_ocsf_json(&self, py: Python<'_>, request_json: &str) -> PyResult<String> {
        let req: ScoreEventRequest =
            serde_json::from_str(request_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let sc = Arc::clone(&self.inner);
        let dec = py.detach(move || sc.score_event(&req)).map_err(runtime_err)?;
        serde_json::to_string(&dec.to_ocsf_finding()).map_err(runtime_err)
    }

    #[pyo3(signature = (tenant_id, surface, is_false_positive, entity_id = None))]
    fn record_feedback_json(
        &self,
        tenant_id: &str,
        surface: &str,
        is_false_positive: bool,
        entity_id: Option<&str>,
    ) -> String {
        self.inner
            .record_feedback(tenant_id, surface, is_false_positive, entity_id)
            .to_string()
    }

    fn health_json(&self) -> String {
        self.inner.health_json().to_string()
    }

    /// Saves per-tenant state to `path` atomically; returns counts as a JSON string.
    fn save_state_json(&self, py: Python<'_>, path: PathBuf) -> PyResult<String> {
        let sc = Arc::clone(&self.inner);
        py.detach(move || sc.save_state(&path)).map(|v| v.to_string()).map_err(runtime_err)
    }

    /// Replaces per-tenant state with a file written by `save_state_json`.
    fn load_state_json(&self, py: Python<'_>, path: PathBuf) -> PyResult<String> {
        let sc = Arc::clone(&self.inner);
        py.detach(move || sc.load_state(&path)).map(|v| v.to_string()).map_err(runtime_err)
    }

    fn prometheus_metrics(&self) -> String {
        self.inner.prometheus_metrics()
    }
}

/// The model-free checks: PII scrubbing, canonicalisation and the exploit-syntax lexers.
#[pyclass(frozen, module = "bastion._native")]
struct Detectors {
    inner: CoreDetectors,
}

#[pymethods]
impl Detectors {
    #[new]
    fn new() -> Self {
        Self {
            inner: CoreDetectors::new(),
        }
    }

    fn scrub_pii(&self, text: &str) -> String {
        self.inner.scrub_pii(text)
    }

    fn canonicalize(&self, raw: &str) -> String {
        self.inner.canonicalize(raw)
    }

    #[pyo3(signature = (canonical, hint = "auto"))]
    fn detect_surface(&self, canonical: &str, hint: &str) -> String {
        self.inner.detect_surface(canonical, hint)
    }

    /// Returns the verdict as a JSON string: `{"hit", "evidence", "sql_in_prose", "stage_flags"}`.
    #[pyo3(signature = (raw, canonical = None, surface = "http_waf", route_expected_prose = false))]
    fn check_syntax_json(
        &self,
        py: Python<'_>,
        raw: &str,
        canonical: Option<&str>,
        surface: &str,
        route_expected_prose: bool,
    ) -> PyResult<String> {
        let verdict = py.detach(|| {
            let canon = match canonical {
                Some(c) => c.to_string(),
                None => self.inner.canonicalize(raw),
            };
            self.inner.check_syntax(raw, &canon, surface, route_expected_prose)
        });
        serde_json::to_string(&verdict).map_err(runtime_err)
    }
}

/// Runs the `bastiond` server with command-line style arguments (the first item is the program
/// name). Blocks until SIGINT or SIGTERM.
#[pyfunction]
fn serve(py: Python<'_>, argv: Vec<String>) -> PyResult<()> {
    py.detach(|| bastiond::run_from_args(argv)).map_err(runtime_err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<Sidecar>()?;
    m.add_class::<Detectors>()?;
    m.add_function(wrap_pyfunction!(serve, m)?)?;
    Ok(())
}
