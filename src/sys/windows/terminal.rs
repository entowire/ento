//! Asking for a secret on the terminal.

use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::sync::Mutex;

use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
    SetConsoleCtrlHandler, SetConsoleMode,
};

/// The console and the mode it goes back to, while it does not show input.
static HIDDEN: Mutex<Option<(usize, u32)>> = Mutex::new(None);

fn show_input_again() {
    if let Some((console, mode)) = HIDDEN.lock().unwrap_or_else(|e| e.into_inner()).take() {
        unsafe { SetConsoleMode(console as _, mode) };
    }
}

/// The mode of the console stays when the program ends, so Ctrl-C must set it too.
unsafe extern "system" fn on_console_event(_: u32) -> i32 {
    show_input_again();
    0 // the next handler ends the program
}

/// Asks on the terminal and reads a line without showing it. Ctrl-C makes the terminal show input again.
pub fn read_hidden_line(prompt: &str) -> io::Result<String> {
    let mut out = OpenOptions::new().read(true).write(true).open("CONOUT$")?;
    let input = OpenOptions::new().read(true).write(true).open("CONIN$")?;
    let console = input.as_raw_handle();
    let mut mode = 0;
    if unsafe { GetConsoleMode(console, &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    out.write_all(prompt.as_bytes())?;
    *HIDDEN.lock().unwrap_or_else(|e| e.into_inner()) = Some((console as usize, mode));
    unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) };
    let hidden = (mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    let changed = unsafe { SetConsoleMode(console, hidden) } != 0;
    let mut line = String::new();
    let read = if changed {
        BufReader::new(&input).read_line(&mut line)
    } else {
        Err(io::Error::last_os_error())
    };
    show_input_again();
    unsafe { SetConsoleCtrlHandler(Some(on_console_event), 0) };
    let _ = out.write_all(b"\r\n");
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}
