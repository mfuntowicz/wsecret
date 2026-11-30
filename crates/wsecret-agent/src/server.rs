//! Native listener, connection workers, request deadlines and clean shutdown.

use std::io::Write;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use wsecret_core::Zeroizing;
use wsecret_ssh::proto;

use crate::backend::{CustodyConfig, CustodyRouter, CustodyStatus};
use crate::error::{Error, Result};
use crate::sys::{Accept, Listener, PipeStream, Shutdown};

/// Default total budget for one request frame or its response write.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CLIENTS: usize = 32;

/// Native server resource limits.
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    /// Total read/write deadline applied to each request/response exchange.
    pub request_timeout: Duration,
    /// Maximum simultaneously connected clients. Excess connections are closed.
    pub max_clients: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_clients: DEFAULT_MAX_CLIENTS,
        }
    }
}

/// A bound agent server. Binding is synchronous so callers never race a client
/// against listener creation.
#[derive(Debug)]
pub struct AgentServer {
    path: String,
    config: ServerConfig,
    shutdown: Shutdown,
    listener: Option<Listener>,
    custody: Option<Arc<CustodyRouter>>,
    status: CustodyStatus,
}

impl AgentServer {
    /// Bind L1 with default limits, preserving the original compatible default.
    pub fn bind(path: &str) -> Result<Self> {
        Self::bind_with_config(path, ServerConfig::default())
    }

    /// Bind L1 with explicit limits.
    pub fn bind_with_config(path: &str, config: ServerConfig) -> Result<Self> {
        Self::bind_with_custody(path, config, CustodyConfig::default())
    }

    /// Construct the selected custody backend before binding a pipe. Required
    /// enclave failures therefore fail closed before private input is accepted.
    pub fn bind_with_custody(
        path: &str,
        config: ServerConfig,
        custody: CustodyConfig,
    ) -> Result<Self> {
        let router = CustodyRouter::new(&custody)?;
        let status = router.status();
        let listener = Listener::bind(path, true)
            .map_err(|error| Error::io("creating the owner-scoped agent pipe", error))?;
        Ok(Self {
            path: path.to_string(),
            config,
            shutdown: Shutdown::new()
                .map_err(|error| Error::io("creating the agent shutdown event", error))?,
            listener: Some(listener),
            custody: Some(router),
            status,
        })
    }

    /// The explicit native endpoint this server owns.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Actual backend selected after capability and signed-image probing.
    pub fn custody_status(&self) -> CustodyStatus {
        self.status
    }

    /// Non-secret enclave address range for isolation diagnostics and tests.
    pub fn enclave_region(&self) -> Option<(usize, usize)> {
        #[cfg(windows)]
        if let Some(custody) = &self.custody {
            return custody.enclave_region();
        }
        None
    }

    /// Clone the token that cleanly stops acceptance and all in-flight I/O.
    pub fn shutdown_handle(&self) -> Shutdown {
        self.shutdown.clone()
    }

    /// Serve until [`Shutdown::request`], then disconnect clients and wipe keys.
    pub fn run(mut self) -> Result<()> {
        let store = self.custody.take().ok_or(Error::WorkerTerminated)?;
        let result = self.run_loop(&store);
        self.shutdown.request();
        // Arc drops after every worker is joined, so L1 keys are wiped and L2
        // clears/terminates before run returns, including worker failures.
        result
    }

    fn run_loop(&mut self, store: &Arc<CustodyRouter>) -> Result<()> {
        let mut listener = self.listener.take().ok_or(Error::WorkerTerminated)?;
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let result = loop {
            if self.shutdown.is_requested() {
                break Ok(());
            }
            if let Err(error) = reap_workers(&mut workers) {
                break Err(error);
            }
            match listener.accept(&self.shutdown) {
                Ok(Accept::Shutdown) => break Ok(()),
                Ok(Accept::Connected(stream)) => {
                    // Publish the next instance before doing any request work.
                    // FILE_FLAG_FIRST_PIPE_INSTANCE is deliberately initial-only:
                    // these are additional instances of this one server.
                    listener = match Listener::bind(&self.path, false) {
                        Ok(next) => next,
                        Err(error) => {
                            break Err(Error::io("creating the next agent pipe instance", error));
                        }
                    };
                    if workers.len() >= self.config.max_clients.max(1) {
                        drop(stream);
                        continue;
                    }
                    let store = Arc::clone(store);
                    let shutdown = self.shutdown.clone();
                    let timeout = self.config.request_timeout;
                    match thread::Builder::new()
                        .name("wsecret-agent-client".to_string())
                        .spawn(move || serve_connection(stream, store, shutdown, timeout))
                    {
                        Ok(worker) => workers.push(worker),
                        Err(error) => {
                            break Err(Error::io("spawning an agent client worker", error));
                        }
                    }
                }
                Err(error) => break Err(Error::io("accepting an agent client", error)),
            }
        };
        self.shutdown.request();
        // Connection workers may be waiting on a Hello prompt. Cancel the
        // enclave/Hello operation before joining them; Drop used to be the only
        // place this flag was set and therefore could never break this cycle.
        store.cancel_pending();
        let mut worker_failed = false;
        for worker in workers {
            worker_failed |= worker.join().is_err();
        }
        if worker_failed && result.is_ok() {
            Err(Error::WorkerTerminated)
        } else {
            result
        }
    }
}

fn reap_workers(workers: &mut Vec<JoinHandle<()>>) -> Result<()> {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            worker.join().map_err(|_| Error::WorkerTerminated)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn serve_connection(
    mut stream: PipeStream,
    store: Arc<CustodyRouter>,
    shutdown: Shutdown,
    timeout: Duration,
) {
    loop {
        if shutdown.is_requested() {
            return;
        }
        stream.set_deadline(deadline_after(timeout));
        let payload = match proto::read_frame(&mut stream) {
            Ok(payload) => Zeroizing::new(payload),
            Err(wsecret_ssh::Error::FrameTooLarge { .. }) => {
                // The announced body is deliberately not drained. Failure is
                // sent once, then the connection closes so those bytes cannot be
                // reinterpreted as another frame header.
                let _ignored = write_response(&mut stream, &[proto::SSH_AGENT_FAILURE], timeout);
                return;
            }
            Err(_) => return,
        };
        let response = match proto::decode_request(&payload) {
            Ok(request) => store
                .dispatch(request, Some(&shutdown))
                .unwrap_or_else(|_| failure()),
            Err(_) => failure(),
        };
        let response_timeout = if shutdown.is_requested() {
            // Cancellation still owes the caller SSH_AGENT_FAILURE. Do not let a
            // non-reading peer turn that final small write into another long join.
            stream.allow_final_response();
            Duration::from_millis(250)
        } else {
            timeout
        };
        if write_response(&mut stream, &response, response_timeout).is_err() {
            return;
        }
    }
}

fn write_response(stream: &mut PipeStream, payload: &[u8], timeout: Duration) -> Result<()> {
    let frame = proto::encode_frame(payload)?;
    stream.set_deadline(deadline_after(timeout));
    stream
        .write_all(&frame)
        .map_err(|error| Error::io("writing the agent response", error))?;
    stream
        .flush()
        .map_err(|error| Error::io("flushing the agent response", error))?;
    Ok(())
}

fn failure() -> Vec<u8> {
    vec![proto::SSH_AGENT_FAILURE]
}

fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// A running server and its join handle. Dropping it always requests shutdown
/// and joins the accept loop; loaded keys are dropped before that join returns.
#[derive(Debug)]
pub struct RunningAgent {
    shutdown: Shutdown,
    join: Option<JoinHandle<Result<()>>>,
    status: CustodyStatus,
}

impl RunningAgent {
    /// Bind and start an L1 server on a unique caller-selected endpoint.
    pub fn start(path: &str) -> Result<Self> {
        Self::start_with_config(path, ServerConfig::default())
    }

    /// Bind and start an L1 server with explicit limits.
    pub fn start_with_config(path: &str, config: ServerConfig) -> Result<Self> {
        Self::start_with_custody(path, config, CustodyConfig::default())
    }

    /// Bind and start with explicit custody/fallback policy.
    pub fn start_with_custody(
        path: &str,
        config: ServerConfig,
        custody: CustodyConfig,
    ) -> Result<Self> {
        let server = AgentServer::bind_with_custody(path, config, custody)?;
        let shutdown = server.shutdown_handle();
        let status = server.custody_status();
        let join = thread::Builder::new()
            .name("wsecret-agent-listener".to_string())
            .spawn(move || server.run())
            .map_err(|error| Error::io("spawning the agent listener", error))?;
        Ok(Self {
            shutdown,
            join: Some(join),
            status,
        })
    }

    /// Actual active custody backend and fallback state.
    pub fn custody_status(&self) -> CustodyStatus {
        self.status
    }

    /// Stop the server, join every worker and return any listener/worker error.
    pub fn stop(mut self) -> Result<()> {
        self.shutdown.request();
        self.join()
    }

    fn join(&mut self) -> Result<()> {
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        join.join().map_err(|_| Error::WorkerTerminated)?
    }
}

impl Drop for RunningAgent {
    fn drop(&mut self) {
        self.shutdown.request();
        let _ignored = self.join();
    }
}
