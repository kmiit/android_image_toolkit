use std::{
    fmt::Write as _,
    io::{self, IsTerminal, Write},
    sync::Arc,
};

use super::{Step, StepKind};

pub(super) struct Terminal {
    drawn: usize,
    #[cfg(windows)]
    original_mode: u32,
}

impl Terminal {
    pub(super) fn open() -> Option<Self> {
        if !io::stderr().is_terminal()
            || std::env::var_os("TERM").is_some_and(|term| term == "dumb")
        {
            return None;
        }
        dimensions()?;
        Some(Self {
            drawn: 0,
            #[cfg(windows)]
            original_mode: enable_vt()?,
        })
    }

    pub(super) fn render(&mut self, log: &str, totals: &str, command: &str, active: &[Arc<Step>]) {
        let (columns, rows) = dimensions().unwrap_or((80, 24));
        let width = columns.saturating_sub(1);
        let mut frame = self.clear();
        frame.push_str(log);
        if width < 2 {
            flush(&frame);
            return;
        }
        self.drawn = append_status(&mut frame, totals, command, active, width, rows);
        flush(&frame);
    }

    pub(super) fn finish(&mut self, log: &str) {
        let mut frame = self.clear();
        frame.push_str(log);
        flush(&frame);
    }

    fn clear(&mut self) -> String {
        match std::mem::take(&mut self.drawn) {
            0 => String::new(),
            1 => "\r\x1b[J".to_owned(),
            rows => format!("\r\x1b[{}A\x1b[J", rows - 1),
        }
    }
}

fn append_status(
    frame: &mut String,
    totals: &str,
    command: &str,
    active: &[Arc<Step>],
    width: usize,
    rows: usize,
) -> usize {
    let capacity = rows.saturating_sub(1);
    let show_overflow = active.len() > capacity && capacity > 1;
    let visible = active.len().min(capacity - usize::from(show_overflow));
    for step in active.iter().take(visible) {
        let (time, description, progress) = step.status();
        let available = width.saturating_sub(cells(&time) + cells(&progress));
        let label = abbreviate(description, available);
        let _ = write!(
            frame,
            "{}\n\r",
            fit(&format!("{time}{label}{progress}"), width)
        );
    }
    if show_overflow {
        let hidden = active.len() - visible;
        let _ = write!(
            frame,
            "{}\n\r",
            fit(&format!("  ... {hidden} more active"), width)
        );
    }

    let current = active
        .iter()
        .rfind(|step| step.kind == StepKind::File)
        .or_else(|| active.last())
        .map_or(command, |step| step.label());
    let available = width.saturating_sub(cells(totals) + 1);
    let label = abbreviate(current, available);
    frame.push_str(&fit(&format!("{totals} {label}"), width));
    1 + visible + usize::from(show_overflow)
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.finish("");
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::SetConsoleMode;

            // SAFETY: the console handle is borrowed from the process.
            unsafe { SetConsoleMode(stderr_handle(), self.original_mode) };
        }
    }
}

fn flush(frame: &str) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(frame.as_bytes());
    let _ = stderr.flush();
}

fn cell_width(character: char) -> usize {
    // Count non-ASCII characters conservatively to keep rows within the terminal width.
    if character.is_ascii() || character.is_control() {
        1
    } else {
        2
    }
}

fn cells(text: &str) -> usize {
    text.chars().map(cell_width).sum()
}

fn visible(character: char) -> char {
    if character.is_control() {
        '?'
    } else {
        character
    }
}

fn fit(text: &str, mut width: usize) -> String {
    text.chars()
        .map(visible)
        .map_while(|character| {
            width = width.checked_sub(cell_width(character))?;
            Some(character)
        })
        .collect()
}

fn abbreviate(text: &str, width: usize) -> String {
    if width < 5 || cells(text) <= width {
        return fit(text, width);
    }
    let budget = width - 3;
    let mut tail_width = budget - budget / 3;
    let tail: Vec<_> = text
        .chars()
        .rev()
        .map(visible)
        .map_while(|character| {
            tail_width = tail_width.checked_sub(cell_width(character))?;
            Some(character)
        })
        .collect();
    let mut label = fit(text, budget / 3 + tail_width);
    label.push_str("...");
    label.extend(tail.into_iter().rev());
    label
}

#[cfg(unix)]
fn dimensions() -> Option<(usize, usize)> {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: TIOCGWINSZ writes a winsize to the supplied pointer on success.
    if unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } != 0 {
        return None;
    }
    let size = unsafe { size.assume_init() };
    let columns = if size.ws_col == 0 { 80 } else { size.ws_col };
    let rows = if size.ws_row == 0 { 24 } else { size.ws_row };
    Some((usize::from(columns), usize::from(rows)))
}

#[cfg(windows)]
fn stderr_handle() -> windows_sys::Win32::Foundation::HANDLE {
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};

    // SAFETY: this retrieves a borrowed process handle.
    unsafe { GetStdHandle(STD_ERROR_HANDLE) }
}

#[cfg(windows)]
fn dimensions() -> Option<(usize, usize)> {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo,
    };

    let mut info = std::mem::MaybeUninit::<CONSOLE_SCREEN_BUFFER_INFO>::uninit();
    // SAFETY: the console API initializes the buffer on success.
    if unsafe { GetConsoleScreenBufferInfo(stderr_handle(), info.as_mut_ptr()) } == 0 {
        return None;
    }
    let window = unsafe { info.assume_init() }.srWindow;
    let columns = i32::from(window.Right) - i32::from(window.Left) + 1;
    let rows = i32::from(window.Bottom) - i32::from(window.Top) + 1;
    Some((usize::try_from(columns).ok()?, usize::try_from(rows).ok()?))
}

#[cfg(windows)]
fn enable_vt() -> Option<u32> {
    use windows_sys::Win32::System::Console::{
        ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, SetConsoleMode,
    };

    let handle = stderr_handle();
    let mut mode = 0;
    // SAFETY: the handle is borrowed and GetConsoleMode writes a u32 through the pointer.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return None;
    }
    let vt = mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    // SAFETY: the handle and original mode came from the process console.
    (unsafe { SetConsoleMode(handle, vt) } != 0).then_some(mode)
}

#[cfg(not(any(unix, windows)))]
fn dimensions() -> Option<(usize, usize)> {
    None
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{abbreviate, append_status, cells, fit};
    use crate::progress::{Counter, Step, StepKind};
    use std::sync::Arc;

    #[test]
    fn active_labels_fit_and_keep_the_filename_suffix() {
        let label = abbreviate("Extracting /很长/的/目录树/文件名.img", 20);
        assert!(cells(&label) <= 20);
        assert!(label.ends_with("文件名.img"), "{label:?}");
        assert_eq!(fit("part\n\x1b[2J", 7), "part??[");
    }

    #[test]
    fn totals_and_current_file_stay_on_the_last_line() {
        let step = |id, description: &str, kind| {
            Arc::new(Step {
                id,
                started: Instant::now(),
                description: description.to_owned(),
                label_start: 0,
                counter: Counter::default(),
                kind,
            })
        };
        let active = [
            step(0, "Extracting system.img", StepKind::File),
            step(1, "Preparing metadata", StepKind::Stage),
        ];
        let mut frame = String::from("Previous stage finished\n");
        let totals = "[2/4 steps] [1.50s]";
        assert_eq!(
            append_status(&mut frame, totals, "dump", &active, 80, 24),
            3
        );
        assert!(frame.ends_with("[2/4 steps] [1.50s] Extracting system.img"));
        assert!(
            frame
                .lines()
                .any(|line| line.ends_with("Preparing metadata"))
        );

        frame.clear();
        assert_eq!(append_status(&mut frame, totals, "dump", &active, 80, 1), 1);
        assert_eq!(frame, "[2/4 steps] [1.50s] Extracting system.img");
    }
}
