use std::{
    cell::RefCell,
    fmt::{Display, Write as _},
    io::{self, BufRead, IsTerminal, Read, Seek, SeekFrom, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

thread_local! {
    // Only the CLI enables reporting. Worker threads use the counter for their stage.
    static CURRENT: RefCell<Option<Arc<Report>>> = const { RefCell::new(None) };
}

struct Report {
    stage: Mutex<Stage>,
    started: Instant,
}

struct Stage {
    description: String,
    counter: Counter,
}

#[derive(Clone, Copy)]
pub enum Unit {
    Bytes,
    Items(&'static str),
}

#[derive(Default)]
/// A stage counter that can also be advanced from worker threads.
pub struct Counter(Option<Arc<Count>>);

struct Count {
    completed: AtomicU64,
    total: AtomicU64,
    unit: Unit,
}

const UNKNOWN: u64 = u64::MAX;

/// Run a CLI command with progress on stderr.
pub fn run<T, E>(command: &str, operation: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let report = Arc::new(Report {
        started: Instant::now(),
        stage: Mutex::new(Stage {
            description: command.to_owned(),
            counter: Counter::default(),
        }),
    });
    let _restore = Restore(CURRENT.replace(Some(report.clone())));
    thread::scope(|scope| {
        let (stop, stopped) = mpsc::channel::<()>();
        let interval = if io::stderr().is_terminal() { 1 } else { 5 };
        let report = &*report;
        let reporter = thread::Builder::new().spawn_scoped(scope, move || {
            while stopped.recv_timeout(Duration::from_secs(interval))
                == Err(RecvTimeoutError::Timeout)
            {
                let (description, progress) = {
                    let stage = report.stage.lock().unwrap();
                    (stage.description.clone(), stage.counter.display())
                };
                let time = elapsed(report.started.elapsed());
                line(format_args!("[{time}] {description}{progress}"));
            }
        });

        let result = operation();
        drop(stop);
        if let Ok(reporter) = reporter {
            let _ = reporter.join();
        }
        let outcome = if result.is_ok() { "finished" } else { "failed" };
        let time = elapsed(report.started.elapsed());
        line(format_args!("[{time}] {command} {outcome}"));
        result
    })
}

struct Restore(Option<Arc<Report>>);

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.replace(self.0.take());
    }
}

/// Report a stage whose total work is unavailable.
pub fn stage(description: impl Display) {
    update(description, None);
}

/// Start a counted stage. Outside a reporting scope, its counter is disabled.
pub fn count(description: impl Display, unit: Unit, total: Option<u64>) -> Counter {
    update(description, Some((unit, total)))
}

fn update(description: impl Display, count: Option<(Unit, Option<u64>)>) -> Counter {
    CURRENT.with_borrow(|report| {
        let Some(report) = report else {
            return Counter::default();
        };
        let counter = count.map(|(unit, total)| {
            Arc::new(Count {
                completed: AtomicU64::new(0),
                total: AtomicU64::new(total.unwrap_or(UNKNOWN)),
                unit,
            })
        });
        *report.stage.lock().unwrap() = Stage {
            description: description.to_string(),
            counter: Counter(counter.clone()),
        };
        Counter(counter)
    })
}

impl Counter {
    pub fn advance(&self, amount: u64) {
        if let Some(count) = &self.0 {
            count.completed.fetch_add(amount, Relaxed);
        }
    }

    pub fn set_total(&self, total: Option<u64>) {
        if let Some(count) = &self.0 {
            count.total.store(total.unwrap_or(UNKNOWN), Relaxed);
        }
    }

    /// Count bytes read from or written to a stream.
    pub fn track<T>(&self, inner: T) -> Meter<'_, T> {
        Meter {
            inner,
            counter: self,
        }
    }

    /// Count bytes copied while retaining access to the platform's file-copy fast path.
    pub fn copy(
        &self,
        input: &mut impl Read,
        output: &mut (impl Write + ?Sized),
        limit: u64,
    ) -> io::Result<u64> {
        if self.0.is_none() {
            return io::copy(&mut input.take(limit), output);
        }

        // Keep File-to-File copies eligible for the operating system's fast path.
        let mut total = 0;
        while total < limit {
            let chunk = (limit - total).min(16 * 1024 * 1024);
            let size = io::copy(&mut input.take(chunk), output)?;
            self.advance(size);
            total += size;
            if size < chunk {
                break;
            }
        }
        Ok(total)
    }

    fn display(&self) -> String {
        let mut display = String::new();
        if let Some(count) = &self.0 {
            let completed = count.completed.load(Relaxed);
            let total = count.total.load(Relaxed);
            let value = |number| match count.unit {
                Unit::Bytes => bytes(number),
                Unit::Items(_) => number.to_string(),
            };
            let _ = write!(display, "  {}", value(completed));
            if total != UNKNOWN {
                let percent = if total == 0 {
                    100
                } else {
                    (100 * u128::from(completed.min(total)) / u128::from(total)) as u32
                };
                let _ = write!(display, " / {} ({percent}%)", value(total));
            }
            if let Unit::Items(unit) = count.unit {
                let _ = write!(display, " {unit}");
            }
        }
        display
    }
}

pub struct Meter<'a, T> {
    inner: T,
    counter: &'a Counter,
}

impl<T: Read> Read for Meter<'_, T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.inner.read(buffer)?;
        self.counter.advance(size as u64);
        Ok(size)
    }
}

impl<T: BufRead> BufRead for Meter<'_, T> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.inner.consume(amount);
        self.counter.advance(amount as u64);
    }
}

impl<T: Write> Write for Meter<'_, T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let size = self.inner.write(buffer)?;
        self.counter.advance(size as u64);
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<T: Seek> Seek for Meter<'_, T> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

fn line(arguments: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{arguments}");
}

fn elapsed(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    } else {
        format!("{:.2}s", duration.as_secs_f64())
    }
}

fn bytes(size: u64) -> String {
    if size < 1024 {
        return format!("{size} B");
    }
    let mut size = size as f64;
    for unit in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        size /= 1024.0;
        if size < 1024.0 || unit == "EiB" {
            return format!("{size:.1} {unit}");
        }
    }
    unreachable!()
}
