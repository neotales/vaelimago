//! Pure-Rust QEMU Machine Protocol (QMP) client over Unix domain sockets
//! (`#[cfg(unix)]`) with cross-platform TCP fallback (`connect_tcp`).

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use vaelimago_core::{CoreError, Result};

use crate::error::KvmError;

trait QmpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> QmpStream for T {}

/// Async QMP session connected to a running QEMU instance.
pub struct QmpClient {
    reader: BufReader<ReadHalf<Box<dyn QmpStream>>>,
    writer: WriteHalf<Box<dyn QmpStream>>,
}

impl QmpClient {
    /// Connects to a QEMU QMP Unix domain socket and negotiates `qmp_capabilities`.
    #[cfg(unix)]
    pub async fn connect(socket_path: &Path) -> Result<Self> {
        let stream = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::UnixStream::connect(socket_path),
        )
        .await
        .map_err(|_| KvmError::QmpTimeout("timed out connecting to QMP Unix socket".to_owned()))?
        .map_err(|e| KvmError::QmpConnect(format!("QMP Unix socket connect failed: {e}")))?;

        Self::from_stream(stream).await
    }

    /// Stub on non-Unix platforms where Unix domain sockets are unsupported;
    /// callers should use [`QmpClient::connect_tcp`].
    #[cfg(not(unix))]
    pub fn connect(_socket_path: &Path) -> impl std::future::Future<Output = Result<Self>> + Send {
        std::future::ready(Err(KvmError::QmpUnsupported(
            "Unix domain socket QMP transport is only supported on Unix hosts; use QmpClient::connect_tcp"
                .to_owned(),
        )
        .into()))
    }

    /// Connects to a QEMU QMP TCP endpoint (supported on Linux, macOS, and Windows)
    /// and negotiates `qmp_capabilities`.
    pub async fn connect_tcp(addr: &str) -> Result<Self> {
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .map_err(|_| {
                KvmError::QmpTimeout("timed out connecting to QMP TCP endpoint".to_owned())
            })?
            .map_err(|e| KvmError::QmpConnect(format!("QMP TCP connect failed: {e}")))?;

        Self::from_stream(stream).await
    }

    async fn from_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let boxed: Box<dyn QmpStream> = Box::new(stream);
        let (read_half, write_half) = tokio::io::split(boxed);
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        };

        // Read initial {"QMP": ...} greeting before entering command mode.
        let greeting = client.read_json_line().await?;
        if greeting.get("QMP").is_none() {
            return Err(
                KvmError::QmpProtocol(format!("unexpected QMP greeting: {greeting}")).into(),
            );
        }
        client.execute("qmp_capabilities", None).await?;
        Ok(client)
    }

    /// Executes a QMP command and waits for the `return` response (skipping async `event` lines).
    pub async fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let mut cmd = json!({ "execute": command });
        if let Some(args) = arguments {
            cmd["arguments"] = args;
        }
        let mut line =
            serde_json::to_string(&cmd).map_err(|e| KvmError::QmpProtocol(e.to_string()))?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| KvmError::QmpConnect(e.to_string()))?;
        self.writer
            .flush()
            .await
            .map_err(|e| KvmError::QmpConnect(e.to_string()))?;

        loop {
            let msg = self.read_json_line().await?;
            if msg.get("event").is_some() {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(
                    KvmError::QmpError(format!("QMP command `{command}` failed: {err}")).into(),
                );
            }
            if let Some(ret) = msg.get("return") {
                return Ok(ret.clone());
            }
        }
    }

    /// Queries VM run state (`status` field from `query-status`).
    pub async fn query_status(&mut self) -> Result<String> {
        let ret = self.execute("query-status", None).await?;
        Ok(ret
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned())
    }

    /// Sends an ACPI `system_powerdown` event to cleanly shut down the guest OS.
    pub async fn system_powerdown(&mut self) -> Result<()> {
        let _ = self.execute("system_powerdown", None).await?;
        Ok(())
    }

    /// Creates a live QCOW2 backing-overlay snapshot for `device` via `blockdev-snapshot-sync`.
    pub async fn blockdev_snapshot_sync(
        &mut self,
        device: &str,
        snapshot_file: &Path,
        format: &str,
    ) -> Result<()> {
        let args = json!({
            "device": device,
            "snapshot-file": snapshot_file.to_string_lossy(),
            "format": format,
        });
        let _ = self.execute("blockdev-snapshot-sync", Some(args)).await?;
        Ok(())
    }

    /// Forces immediate QEMU termination (`quit`).
    pub async fn quit(&mut self) -> Result<()> {
        let _ = self.execute("quit", None).await?;
        Ok(())
    }

    async fn read_json_line(&mut self) -> Result<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut line))
            .await
            .map_err(|_| KvmError::QmpTimeout("timed out reading QMP response".to_owned()))?
            .map_err(|e| KvmError::QmpConnect(e.to_string()))?;
        if n == 0 {
            return Err(CoreError::from(KvmError::QmpProtocol(
                "QMP socket closed unexpectedly".to_owned(),
            )));
        }
        serde_json::from_str(&line)
            .map_err(|e| KvmError::QmpProtocol(format!("invalid QMP JSON: {e}")).into())
    }
}
