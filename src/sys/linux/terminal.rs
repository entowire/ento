//! Asking for a secret on the terminal.

use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};

// Signal-safe TTY echo restoration on Ctrl-C (SIGINT) / SIGTERM during passphrase entry.
static TTY_ECHO_FD: AtomicI32 = AtomicI32::new(-1);
static mut TTY_ORIG_TERMIOS: libc::termios = unsafe { std::mem::zeroed() };

extern "C" fn restore_tty_on_signal(sig: libc::c_int) {
    let fd = TTY_ECHO_FD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        unsafe {
            let orig_ptr = std::ptr::addr_of!(TTY_ORIG_TERMIOS);
            libc::tcsetattr(fd, libc::TCSANOW, orig_ptr);
            let nl = b"\n";
            let _ = libc::write(fd, nl.as_ptr().cast(), 1);
        }
    }
    // Restore default handler and re-raise so the process terminates with the right signal status.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

struct TtyEchoGuard {
    fd: i32,
    orig: libc::termios,
    old_sigint: Option<libc::sigaction>,
    old_sigterm: Option<libc::sigaction>,
}

impl Drop for TtyEchoGuard {
    fn drop(&mut self) {
        TTY_ECHO_FD.store(-1, Ordering::SeqCst);
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            if let Some(old) = self.old_sigint {
                libc::sigaction(libc::SIGINT, &old, std::ptr::null_mut());
            }
            if let Some(old) = self.old_sigterm {
                libc::sigaction(libc::SIGTERM, &old, std::ptr::null_mut());
            }
        }
    }
}

/// Asks on the terminal and reads a line without showing it. Ctrl-C makes the terminal show input again.
pub fn read_hidden_line(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    let _guard = if unsafe { libc::tcgetattr(fd, &mut orig) } == 0 {
        unsafe {
            TTY_ORIG_TERMIOS = orig;
        }
        TTY_ECHO_FD.store(fd, Ordering::SeqCst);

        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = restore_tty_on_signal as *const () as usize;
        sa.sa_flags = 0; // no SA_RESTART so read() returns EINTR immediately
        let mut old_int: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut old_term: libc::sigaction = unsafe { std::mem::zeroed() };
        let got_int = unsafe { libc::sigaction(libc::SIGINT, &sa, &mut old_int) } == 0;
        let got_term = unsafe { libc::sigaction(libc::SIGTERM, &sa, &mut old_term) } == 0;

        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };

        Some(TtyEchoGuard {
            fd,
            orig,
            old_sigint: got_int.then_some(old_int),
            old_sigterm: got_term.then_some(old_term),
        })
    } else {
        None
    };

    let mut line = String::new();
    let mut reader = BufReader::new(&tty);
    let read_res = reader.read_line(&mut line);

    drop(_guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();

    read_res?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}
