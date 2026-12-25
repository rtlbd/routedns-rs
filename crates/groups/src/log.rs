//! Lines that are written in the background.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;

use rdns_core::metrics::{Counter, Metrics};
use tracing::error;

/// Lines waiting to be written. When there are more, lines are lost: a slow
/// disk or log collector must not slow down answers.
const QUEUE: usize = 65_536;

/// Where lines go to.
pub(crate) trait Output: Send {
    /// Each line ends with a line break.
    fn write(&mut self, lines: &str) -> io::Result<()>;
}

struct Stream(Box<dyn Write + Send>);

impl Output for Stream {
    fn write(&mut self, lines: &str) -> io::Result<()> {
        self.0.write_all(lines.as_bytes())?;
        self.0.flush()
    }
}

/// Writes lines in its own thread. Dropping it waits for the queued lines.
pub struct LogWriter {
    queue: Option<SyncSender<String>>,
    thread: Option<JoinHandle<()>>,
    lost: Counter,
}

impl LogWriter {
    /// Appends to a file, or writes to standard output.
    pub fn new(id: &str, file: Option<&Path>, metrics: &Metrics) -> io::Result<Self> {
        let output: Box<dyn Write + Send> = match file {
            Some(path) => Box::new(OpenOptions::new().append(true).create(true).open(path)?),
            None => Box::new(io::stdout()),
        };
        Self::with(id, Stream(output), metrics)
    }

    pub(crate) fn with(
        id: &str,
        output: impl Output + 'static,
        metrics: &Metrics,
    ) -> io::Result<Self> {
        let lost = metrics.counter(&format!("router.{id}.lost"));
        let (queue, lines) = sync_channel(QUEUE);
        let not_written = lost.clone();
        let thread = std::thread::Builder::new()
            .name("log".into())
            .spawn(move || write_lines(output, &lines, &not_written))?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
            lost,
        })
    }

    /// `line` has no line break. It is lost if too many are waiting.
    pub fn write(&self, line: String) {
        if let Some(queue) = &self.queue
            && queue.try_send(line).is_err()
        {
            self.lost.inc();
        }
    }
}

fn write_lines(mut output: impl Output, lines: &Receiver<String>, lost: &Counter) {
    let mut failing = false;
    while let Ok(line) = lines.recv() {
        // One write for everything that is waiting. It ends with a whole line,
        // so that lines of several logs on standard output don't mix.
        let mut batch = line;
        batch.push('\n');
        while batch.len() < 65_536
            && let Ok(line) = lines.try_recv()
        {
            batch += &line;
            batch.push('\n');
        }
        let result = output.write(&batch);
        if let Err(error) = &result {
            batch.lines().for_each(|_| lost.inc());
            if !failing {
                error!(%error, "can't write to a log");
            }
        }
        failing = result.is_err();
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        self.queue = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
