//! Synchronous Python entry point sharing one PID-keyed Tokio runtime.
use ::openlist_client::{Client, Config, Error, path};
use bytes::Bytes;
use pyo3::exceptions::{PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::{prelude::*, pybacked::PyBackedBytes};
use std::{sync::Mutex, time::Duration};
use tokio::runtime::{Builder, Runtime};

fn runtime() -> PyResult<&'static Runtime> {
    static RT: Mutex<Option<(u32, &'static Runtime)>> = Mutex::new(None);
    let pid = std::process::id();
    let mut slot = RT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, rt)) = slot.filter(|&(o, _)| o == pid) {
        return Ok(rt);
    }
    let mut b = Builder::new_multi_thread();
    let rt = Box::leak(Box::new(b.worker_threads(1).enable_all().build()?));
    *slot = Some((pid, rt));
    Ok(rt)
}

#[pyclass(frozen, module = "openlist_client")]
struct Uploader(Client, &'static Runtime);

#[pymethods]
impl Uploader {
    #[new]
    fn new(url: &str, token: String) -> PyResult<Self> {
        let u = url
            .parse()
            .map_err(|_| PyValueError::new_err("invalid OpenList URL"))?;
        let mut cfg = Config::with_token(u, token);
        (cfg.max_api_requests, cfg.request_timeout) = (2, Duration::from_secs(120));
        let c = Client::new(cfg).map_err(|_| PyValueError::new_err("invalid OpenList settings"))?;
        Ok(Self(c, runtime()?))
    }

    /// Send once. OSError means the outcome needs read-only reconciliation.
    fn put_bytes(&self, py: Python<'_>, path: &str, data: PyBackedBytes) -> PyResult<()> {
        let fail = || PyRuntimeError::new_err("openlist_put_failed");
        let api = |c| PyRuntimeError::new_err(format!("openlist_api_{c}"));
        let ok = |c| matches!(c, 408 | 429 | 500..=599);
        let p = path::normalize(path)
            .ok()
            .filter(|s| s != "/")
            .ok_or_else(fail)?;
        let bytes = Bytes::from_owner(data);
        py.detach(|| self.1.block_on(self.0.put_bytes(&p, bytes)))
            .map_err(|e| match e {
                Error::Http { status: s, .. } if !ok(s as i64) => {
                    PyRuntimeError::new_err("openlist_http_failed")
                }
                Error::Api { code: c, .. } if !ok(c) => api(c),
                Error::Login { code: c, .. } => api(c),
                Error::InvalidPath { .. } | Error::Busy | Error::Incomplete { .. } => fail(),
                _ => PyTimeoutError::new_err("openlist_put_unconfirmed"),
            })
    }
}

#[pymodule]
fn openlist_client(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Uploader>()
}
