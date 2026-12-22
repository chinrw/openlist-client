//! Synchronous Python entry point. Calls share the client's mutation budget.
use ::openlist_client::{Client, Config, Error};
use bytes::Bytes;
use pyo3::{
    exceptions::{PyRuntimeError, PyTimeoutError, PyValueError},
    prelude::*,
    pybacked::PyBackedBytes,
};
use tokio::runtime::{Builder, Runtime};

#[pyclass(frozen, module = "openlist_client")]
struct Uploader {
    client: Client,
    runtime: Runtime,
}

#[pymethods]
impl Uploader {
    #[new]
    fn new(url: &str, token: String) -> PyResult<Self> {
        let base = url
            .parse()
            .map_err(|_| PyValueError::new_err("invalid OpenList URL"))?;
        let mut config = Config::with_token(base, token);
        config.max_api_requests = 2;
        config.request_timeout = std::time::Duration::from_secs(120);
        let client =
            Client::new(config).map_err(|_| PyValueError::new_err("invalid OpenList settings"))?;
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        Ok(Self { client, runtime })
    }

    /// Send once. OSError means the outcome needs read-only reconciliation.
    fn put_bytes(&self, py: Python<'_>, path: &str, data: PyBackedBytes) -> PyResult<()> {
        let bytes = Bytes::from_owner(data);
        py.detach(|| self.runtime.block_on(self.client.put_bytes(path, bytes)))
            .map_err(|err| match err {
                Error::Transport { .. }
                | Error::Protocol { .. }
                | Error::RateLimited
                | Error::NotFound { .. }
                | Error::Http {
                    status: 408 | 429 | 500..=599,
                    ..
                }
                | Error::Api {
                    code: 408 | 429 | 500..=599,
                    ..
                } => PyTimeoutError::new_err("openlist_put_unconfirmed"),
                Error::Http { .. } => PyRuntimeError::new_err("openlist_http_failed"),
                Error::Api { code, .. } | Error::Login { code, .. } => {
                    PyRuntimeError::new_err(format!("openlist_api_{code}"))
                }
                _ => PyRuntimeError::new_err("openlist_put_failed"),
            })
    }
}

#[pymodule]
fn openlist_client(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Uploader>()
}
