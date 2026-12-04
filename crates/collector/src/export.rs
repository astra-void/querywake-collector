//! Export behind a bounded channel: local NDJSON (file with size-based
//! rotation, or stdout) and/or the cloud spool (`crate::cloud`). Each batch
//! is validated and encoded once and written to every configured output.

use querywake_protocol::Batch;
use querywake_protocol::codec::encode_line;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter, Stdout};
use tokio::sync::mpsc;

/// Export counters shared with the runtime for health logging.
#[derive(Debug, Default)]
pub struct ExportStats {
    pub written: AtomicU64,
    pub bytes: AtomicU64,
    /// Batches dropped because the queue stayed full past the send deadline.
    pub dropped_backpressure: AtomicU64,
    pub encode_errors: AtomicU64,
    pub write_errors: AtomicU64,
}

enum Sink {
    Stdout(BufWriter<Stdout>),
    File { path: PathBuf, file: BufWriter<File>, size: u64, max_bytes: u64, max_files: u32 },
}

impl Sink {
    async fn open(path: &str, max_bytes: u64, max_files: u32) -> std::io::Result<Self> {
        if path == "-" {
            return Ok(Sink::Stdout(BufWriter::new(tokio::io::stdout())));
        }
        let path = PathBuf::from(path);
        let file = OpenOptions::new().create(true).append(true).open(&path).await?;
        let size = file.metadata().await?.len();
        Ok(Sink::File { path, file: BufWriter::new(file), size, max_bytes, max_files })
    }

    async fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        match self {
            Sink::Stdout(w) => {
                w.write_all(line.as_bytes()).await?;
                w.write_all(b"\n").await?;
                w.flush().await
            }
            Sink::File { path, file, size, max_bytes, max_files } => {
                let len = u64::try_from(line.len()).unwrap_or(u64::MAX).saturating_add(1);
                if *size > 0 && size.saturating_add(len) > *max_bytes {
                    file.flush().await?;
                    rotate(path, *max_files).await?;
                    let f = OpenOptions::new().create(true).append(true).open(&*path).await?;
                    *file = BufWriter::new(f);
                    *size = 0;
                }
                file.write_all(line.as_bytes()).await?;
                file.write_all(b"\n").await?;
                // One flush per batch: a crash loses at most the batch in flight.
                file.flush().await?;
                *size = size.saturating_add(len);
                Ok(())
            }
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sink::Stdout(w) => w.flush().await,
            Sink::File { file, .. } => file.flush().await,
        }
    }
}

/// `path` → `path.1` → … → `path.{max_files-1}`; the oldest is removed.
async fn rotate(path: &std::path::Path, max_files: u32) -> std::io::Result<()> {
    let name = |i: u32| {
        let mut p = path.as_os_str().to_owned();
        p.push(format!(".{i}"));
        PathBuf::from(p)
    };
    if max_files <= 1 {
        return tokio::fs::remove_file(path).await;
    }
    let oldest = name(max_files.saturating_sub(1));
    if tokio::fs::try_exists(&oldest).await.unwrap_or(false) {
        tokio::fs::remove_file(&oldest).await?;
    }
    for i in (1..max_files.saturating_sub(1)).rev() {
        let from = name(i);
        if tokio::fs::try_exists(&from).await.unwrap_or(false) {
            tokio::fs::rename(&from, name(i.saturating_add(1))).await?;
        }
    }
    tokio::fs::rename(path, name(1)).await
}

/// Handle used by samplers to submit batches.
#[derive(Clone, Debug)]
pub struct Exporter {
    tx: mpsc::Sender<Batch>,
    pub stats: Arc<ExportStats>,
}

impl Exporter {
    /// Submits a batch, waiting at most `deadline` for queue space. On timeout
    /// the batch is dropped and counted: the queue is bounded and samplers
    /// must never accumulate unbounded work.
    pub async fn submit(&self, batch: Batch, deadline: std::time::Duration) -> bool {
        match tokio::time::timeout(deadline, self.tx.send(batch)).await {
            Ok(Ok(())) => true,
            _ => {
                self.stats.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

/// Where batches go. At least one output must be configured.
#[derive(Debug, Default)]
pub struct Outputs {
    /// (path or "-", max_file_bytes, max_files)
    pub file: Option<(String, u64, u32)>,
    pub spool: Option<crate::cloud::SegmentWriter>,
}

/// Starts the writer task (file/stdout only; see [`start_outputs`]).
pub async fn start(
    path: &str,
    max_bytes: u64,
    max_files: u32,
    capacity: usize,
) -> std::io::Result<(Exporter, tokio::task::JoinHandle<()>)> {
    start_outputs(Outputs { file: Some((path.to_string(), max_bytes, max_files)), spool: None }, capacity).await
}

/// Starts the writer task. It exits after all senders are dropped and the
/// queue is drained; the open spool segment is then closed (fsync) so it is
/// uploaded by the final drain or on the next start.
pub async fn start_outputs(outputs: Outputs, capacity: usize) -> std::io::Result<(Exporter, tokio::task::JoinHandle<()>)> {
    let mut sink = match &outputs.file {
        Some((path, max_bytes, max_files)) => Some(Sink::open(path, *max_bytes, *max_files).await?),
        None => None,
    };
    let mut spool = outputs.spool;
    let (tx, mut rx) = mpsc::channel::<Batch>(capacity);
    let stats = Arc::new(ExportStats::default());
    let s = Arc::clone(&stats);
    let handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let batch = tokio::select! {
                b = rx.recv() => match b { Some(b) => b, None => break },
                _ = tick.tick() => {
                    if let Some(w) = spool.as_mut() { w.tick().await; }
                    continue;
                }
            };
            match encode_line(&batch) {
                Ok(line) => {
                    if let Some(sink) = sink.as_mut() {
                        match sink.write_line(&line).await {
                            Ok(()) => {
                                s.written.fetch_add(1, Ordering::Relaxed);
                                s.bytes.fetch_add(u64::try_from(line.len()).unwrap_or(0), Ordering::Relaxed);
                            }
                            Err(e) => {
                                s.write_errors.fetch_add(1, Ordering::Relaxed);
                                tracing::error!(error.kind = %e.kind(), "failed to write batch");
                            }
                        }
                    }
                    if let Some(w) = spool.as_mut() {
                        w.append(&line).await;
                    }
                }
                Err(e) => {
                    s.encode_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(error = %e, category = batch.category().as_str(), "batch rejected by protocol validation");
                }
            }
        }
        if let Some(sink) = sink.as_mut()
            && let Err(e) = sink.flush().await
        {
            tracing::error!(error.kind = %e.kind(), "final flush failed");
        }
        if let Some(w) = spool.as_mut() {
            w.close().await;
        }
    });
    Ok((Exporter { tx, stats }, handle))
}
