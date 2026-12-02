use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::{self, Display, Write as _},
    io::{self, BufRead, IsTerminal, Read, Seek, SeekFrom, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

mod terminal;

thread_local! {
    static CURRENT: RefCell<Context> = const { RefCell::new(Context {
        reporter: Reporter { report: None, prefix: None },
        current: RunningStep(None),
    }) };
}

struct Context {
    reporter: Reporter,
    current: RunningStep,
}

#[derive(Clone)]
pub struct Reporter {
    report: Option<Arc<Report>>,
    prefix: Option<Arc<str>>,
}

struct Report {
    state: Mutex<State>,
    next_id: AtomicU64,
    events: mpsc::Sender<Event>,
    interactive: bool,
}

#[derive(Default)]
struct State {
    active: BTreeMap<u64, Arc<Step>>,
    started: u64,
    finished: u64,
}

struct Step {
    id: u64,
    started: Instant,
    description: String,
    label_start: usize,
    counter: Counter,
    kind: StepKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StepKind {
    Stage,
    QueuedStage,
    Summary,
    File,
}

impl StepKind {
    fn is_counted(self) -> bool {
        matches!(self, Self::Stage | Self::QueuedStage)
    }
}

enum Event {
    Finished(Arc<Step>, Duration, &'static str),
    Message(String),
    Stop,
}

pub struct RunningStep(Option<(Arc<Report>, Arc<Step>)>);

#[derive(Clone, Copy)]
pub enum Unit {
    Bytes,
    Items(&'static str),
}

#[derive(Clone, Default)]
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
    run_with_terminal(command, terminal::Terminal::open(), operation)
}

/// Use line-based reporting when the command also streams human-readable stdout.
pub fn run_plain<T, E>(command: &str, operation: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    run_with_terminal(command, None, operation)
}

fn run_with_terminal<T, E>(
    command: &str,
    terminal: Option<terminal::Terminal>,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let started = Instant::now();
    let (events, receiver) = mpsc::channel();
    let report = Arc::new(Report {
        state: Mutex::new(State::default()),
        next_id: AtomicU64::new(0),
        events,
        interactive: terminal.is_some(),
    });
    thread::scope(|scope| {
        let worker = thread::Builder::new().spawn_scoped(scope, || {
            report.display(receiver, command, started, terminal)
        });

        let stop = Stop(&report.events);
        let result = with_context(
            Reporter {
                report: Some(report.clone()),
                prefix: None,
            },
            operation,
        );
        let duration = started.elapsed();
        drop(stop);
        if let Ok(worker) = worker {
            let _ = worker.join();
        }
        let outcome = outcome(result.is_ok());
        let time = elapsed(duration);
        if report.interactive {
            let state = report.state.lock().unwrap();
            line(format_args!(
                "[{time}] {command} {outcome}  [{}/{} steps]",
                state.finished, state.started
            ));
        } else {
            line(format_args!("[{time}] {command} {outcome}"));
        }
        result
    })
}

struct Stop<'a>(&'a mpsc::Sender<Event>);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = self.0.send(Event::Stop);
    }
}

impl Report {
    fn display(
        &self,
        events: mpsc::Receiver<Event>,
        command: &str,
        started: Instant,
        mut terminal: Option<terminal::Terminal>,
    ) {
        let interval = if terminal.is_some() {
            Duration::from_millis(150)
        } else {
            Duration::from_secs(if io::stderr().is_terminal() { 1 } else { 5 })
        };
        let mut next = Instant::now() + interval;
        let mut log = String::new();
        loop {
            match events.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(Event::Finished(step, duration, outcome)) => {
                    let _ = writeln!(log, "{}", step.line(duration, outcome));
                }
                Ok(Event::Message(message)) => {
                    let _ = writeln!(log, "{message}");
                }
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if terminal.is_none() && !log.is_empty() {
                output(&log);
                log.clear();
            }
            if Instant::now() >= next {
                let (done, discovered, active) = {
                    let state = self.state.lock().unwrap();
                    (
                        state.finished,
                        state.started,
                        state
                            .active
                            .values()
                            .filter(|step| !self.interactive || step.is_running())
                            .cloned()
                            .collect::<Vec<_>>(),
                    )
                };
                if let Some(terminal) = &mut terminal {
                    let totals = format!(
                        "[{done}/{discovered} steps] [{}]",
                        elapsed(started.elapsed())
                    );
                    terminal.render(&log, &totals, command, &active);
                    log.clear();
                } else if active.is_empty() {
                    let time = elapsed(started.elapsed());
                    line(format_args!("[{time}] {command}"));
                } else {
                    for step in active {
                        line(step.line(step.started.elapsed(), ""));
                    }
                }
                next = Instant::now() + interval;
            }
        }
        if let Some(terminal) = &mut terminal {
            terminal.finish(&log);
        } else {
            output(&log);
        }
    }
}

impl Step {
    fn is_running(&self) -> bool {
        self.kind != StepKind::QueuedStage || self.counter.completed() != 0
    }

    fn line<'a>(&'a self, duration: Duration, outcome: &'a str) -> impl Display + 'a {
        let time = elapsed(duration);
        let progress = self.counter.display();
        let description = &self.description;
        let separator = if outcome.is_empty() { "" } else { " " };
        std::fmt::from_fn(move |f| {
            write!(f, "[{time}] {description}{separator}{outcome}{progress}")
        })
    }

    fn status(&self) -> (String, &str, String) {
        let time = elapsed(self.started.elapsed());
        (
            format!("  [{time}] "),
            &self.description,
            self.counter.display(),
        )
    }

    fn label(&self) -> &str {
        &self.description[self.label_start..]
    }
}

struct Restore(Option<Context>);

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(previous) = self.0.take() {
            CURRENT.replace(previous);
        }
    }
}

fn with_context<T, E>(
    reporter: Reporter,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let _restore = Restore(Some(CURRENT.replace(Context {
        reporter,
        current: RunningStep(None),
    })));
    let result = operation();
    finish_current(outcome(result.is_ok()));
    result
}

fn outcome(ok: bool) -> &'static str {
    if ok { "finished" } else { "failed" }
}

fn finish_current(outcome: &'static str) {
    CURRENT.with_borrow_mut(|context| context.current.close(outcome));
}

/// Time an operation containing its own progress steps.
pub fn scope<T, E>(
    description: impl Display,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let mut reporter = reporter();
    if !reporter.enabled() {
        return operation();
    }
    finish_current("finished");
    let description = description.to_string();
    let step = reporter.summary(&description);
    reporter.prefix = Some(Arc::from(description));
    let result = with_context(reporter, operation);
    step.finish(result.is_ok());
    result
}

/// Capture the current reporter for independent steps on worker threads.
pub fn reporter() -> Reporter {
    CURRENT.with_borrow(|context| context.reporter.clone())
}

/// Print a diagnostic without displacing the interactive progress display.
pub fn message(message: fmt::Arguments<'_>) {
    if let Some(report) = reporter().report {
        if let Err(error) = report.events.send(Event::Message(message.to_string()))
            && let Event::Message(message) = error.0
        {
            line(format_args!("{message}"));
        }
    } else {
        line(message);
    }
}

impl Reporter {
    pub fn enabled(&self) -> bool {
        self.report.is_some()
    }

    pub fn count(&self, description: impl Display, unit: Unit, total: Option<u64>) -> RunningStep {
        self.start(description, Some((unit, total)), StepKind::Stage)
    }

    pub fn queued(&self, description: impl Display, total: u64) -> RunningStep {
        self.start(
            description,
            Some((Unit::Bytes, Some(total))),
            StepKind::QueuedStage,
        )
    }

    pub fn summary(&self, description: impl Display) -> RunningStep {
        self.start(description, None, StepKind::Summary)
    }

    pub fn interactive(&self) -> bool {
        self.report
            .as_ref()
            .is_some_and(|report| report.interactive)
    }

    pub fn file(&self, description: impl Display, size: Option<u64>) -> RunningStep {
        if !self.interactive() {
            return RunningStep(None);
        }
        self.start(description, Some((Unit::Bytes, size)), StepKind::File)
    }

    fn start(
        &self,
        description: impl Display,
        count: Option<(Unit, Option<u64>)>,
        kind: StepKind,
    ) -> RunningStep {
        let Some(report) = &self.report else {
            return RunningStep(None);
        };
        let counter = Counter(count.map(|(unit, total)| {
            Arc::new(Count {
                completed: AtomicU64::new(0),
                total: AtomicU64::new(total.unwrap_or(UNKNOWN)),
                unit,
            })
        }));
        let (description, label_start) = match &self.prefix {
            Some(prefix) if kind != StepKind::File => (
                format!("{prefix} / {description}"),
                prefix.len() + " / ".len(),
            ),
            _ => (description.to_string(), 0),
        };
        let step = Arc::new(Step {
            id: report.next_id.fetch_add(1, Relaxed),
            started: Instant::now(),
            description,
            label_start,
            counter,
            kind,
        });
        if kind != StepKind::Summary {
            let mut state = report.state.lock().unwrap();
            if kind.is_counted() {
                state.started += 1;
            }
            state.active.insert(step.id, step.clone());
        }
        RunningStep(Some((report.clone(), step)))
    }
}

impl RunningStep {
    pub fn counter(&self) -> Counter {
        self.0
            .as_ref()
            .map_or_else(Counter::default, |(_, step)| step.counter.clone())
    }

    pub fn finish(mut self, ok: bool) {
        self.close(outcome(ok));
    }

    fn close(&mut self, outcome: &'static str) {
        if let Some((report, step)) = self.0.take() {
            let duration = step.started.elapsed();
            {
                let mut state = report.state.lock().unwrap();
                state.active.remove(&step.id);
                if step.kind.is_counted() && outcome == "finished" {
                    state.finished += 1;
                }
            }
            if step.kind != StepKind::File {
                let _ = report.events.send(Event::Finished(step, duration, outcome));
            }
        }
    }
}

impl Drop for RunningStep {
    fn drop(&mut self) {
        self.close("interrupted");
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
    CURRENT.with_borrow_mut(|context| {
        context.current.close("finished");
        context.current = context.reporter.start(description, count, StepKind::Stage);
        context.current.counter()
    })
}

impl Counter {
    fn completed(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |count| count.completed.load(Relaxed))
    }

    pub fn advance(&self, amount: u64) {
        self.advance_and_get(amount);
    }

    pub(crate) fn advance_and_get(&self, amount: u64) -> u64 {
        self.0.as_ref().map_or(0, |count| {
            count
                .completed
                .fetch_add(amount, Relaxed)
                .wrapping_add(amount)
        })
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
            if total == UNKNOWN && completed == 0 {
                return display;
            }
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

fn line(arguments: impl Display) {
    let _ = writeln!(io::stderr().lock(), "{arguments}");
}

fn output(text: &str) {
    if !text.is_empty() {
        let _ = io::stderr().lock().write_all(text.as_bytes());
    }
}

fn elapsed(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds == 0 {
        format!("{:.2}ms", duration.as_secs_f64() * 1000.0)
    } else if seconds >= 60 {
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
