use core::sync::atomic::{AtomicBool, Ordering};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::RawFd;

use crate::error::Result;

static WINCH_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigwinch(_sig: libc::c_int) {
    WINCH_RECEIVED.store(true, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Esc,
    Backspace,
    Tab,
    CtrlC,
    Char(char),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for TermSize {
    fn default() -> Self {
        Self { cols: 120, rows: 36 }
    }
}

pub struct RawTerminal {
    fd: RawFd,
    orig: libc::termios,
    active: bool,
}

impl RawTerminal {
    pub fn enter() -> Result<Self> {
        let fd = libc::STDIN_FILENO;
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "dinopkg-admin requires an interactive TTY (or pass --smoke-render)",
            )
            .into());
        }

        let mut orig = MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let orig = unsafe { orig.assume_init() };
        let mut raw = orig;

        // Disable canonical mode, echo, signals (prevents shell/job-control escape), and flow control.
        raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
        raw.c_oflag &= !(libc::OPOST);
        raw.c_cflag |= libc::CS8;
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 1; // 100ms timeout

        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error().into());
        }

        install_sigwinch();

        let mut term = Self {
            fd,
            orig,
            active: true,
        };
        term.write_raw("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
        Ok(term)
    }

    pub fn size(&self) -> TermSize {
        query_winsize(self.fd).unwrap_or_default()
    }

    pub fn take_resize_flag(&self) -> bool {
        WINCH_RECEIVED.swap(false, Ordering::Relaxed)
    }

    pub fn write_raw(&mut self, data: &str) -> Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(data.as_bytes())?;
        stdout.flush()?;
        Ok(())
    }

    pub fn read_key(&mut self, pending: &mut Vec<u8>) -> Result<Option<KeyEvent>> {
        if pending.is_empty() {
            let mut buf = [0u8; 64];
            let n = match io::stdin().read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                return Ok(None);
            }
            pending.extend_from_slice(&buf[..n]);
        }

        if let Some((ev, consumed)) = parse_key_sequence(pending) {
            pending.drain(..consumed);
            return Ok(Some(ev));
        }

        // Incomplete escape sequence: do one quick read to see if CSI tail arrived.
        let mut tail = [0u8; 16];
        if let Ok(n) = io::stdin().read(&mut tail)
            && n > 0
        {
            pending.extend_from_slice(&tail[..n]);
        }
        if let Some((ev, consumed)) = parse_key_sequence(pending) {
            pending.drain(..consumed);
            return Ok(Some(ev));
        }

        // Lone ESC byte.
        if pending.first() == Some(&0x1b) {
            pending.drain(..1);
            return Ok(Some(KeyEvent::Esc));
        }
        pending.clear();
        Ok(None)
    }

    pub fn leave(&mut self) {
        if self.active {
            let _ = self.write_raw("\x1b[0m\x1b[?25h\x1b[?1049l");
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.orig);
            }
            self.active = false;
        }
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        self.leave();
    }
}

fn install_sigwinch() {
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = handle_sigwinch as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGWINCH, &sa, core::ptr::null_mut());
    }
}

fn query_winsize(fd: RawFd) -> Option<TermSize> {
    let mut ws = MaybeUninit::<libc::winsize>::zeroed();
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, ws.as_mut_ptr()) };
    if rc == 0 {
        let ws = unsafe { ws.assume_init() };
        if ws.ws_col > 0 && ws.ws_row > 0 {
            return Some(TermSize {
                cols: ws.ws_col.max(60),
                rows: ws.ws_row.max(20),
            });
        }
    }
    None
}

/// Parses one [`KeyEvent`] from `buf`, returning `(event, bytes_consumed)`.
pub fn parse_key_sequence(buf: &[u8]) -> Option<(KeyEvent, usize)> {
    let &b0 = buf.first()?;
    match b0 {
        0x03 => Some((KeyEvent::CtrlC, 1)),
        0x0d | 0x0a => Some((KeyEvent::Enter, 1)),
        0x09 => Some((KeyEvent::Tab, 1)),
        0x7f | 0x08 => Some((KeyEvent::Backspace, 1)),
        0x1b => {
            if buf.len() == 1 {
                return None;
            }
            if buf[1] == b'[' {
                if buf.len() < 3 {
                    return None;
                }
                match buf[2] {
                    b'A' => Some((KeyEvent::Up, 3)),
                    b'B' => Some((KeyEvent::Down, 3)),
                    b'C' => Some((KeyEvent::Right, 3)),
                    b'D' => Some((KeyEvent::Left, 3)),
                    b'H' => Some((KeyEvent::Home, 3)),
                    b'F' => Some((KeyEvent::End, 3)),
                    b'5' if buf.get(3) == Some(&b'~') => Some((KeyEvent::PageUp, 4)),
                    b'6' if buf.get(3) == Some(&b'~') => Some((KeyEvent::PageDown, 4)),
                    b'1' if buf.get(3) == Some(&b'~') => Some((KeyEvent::Home, 4)),
                    b'4' if buf.get(3) == Some(&b'~') => Some((KeyEvent::End, 4)),
                    _ => {
                        // Consume unknown CSI sequence through final byte 0x40..=0x7e
                        for (idx, &b) in buf.iter().enumerate().skip(2) {
                            if (0x40..=0x7e).contains(&b) {
                                return Some((KeyEvent::Esc, idx + 1));
                            }
                        }
                        None
                    }
                }
            } else if buf[1] == b'O' {
                if buf.len() < 3 {
                    return None;
                }
                match buf[2] {
                    b'A' => Some((KeyEvent::Up, 3)),
                    b'B' => Some((KeyEvent::Down, 3)),
                    b'C' => Some((KeyEvent::Right, 3)),
                    b'D' => Some((KeyEvent::Left, 3)),
                    b'H' => Some((KeyEvent::Home, 3)),
                    b'F' => Some((KeyEvent::End, 3)),
                    _ => Some((KeyEvent::Esc, 3)),
                }
            } else {
                Some((KeyEvent::Esc, 1))
            }
        }
        b if b < 0x80 => {
            let ch = b as char;
            if !ch.is_control() {
                Some((KeyEvent::Char(ch), 1))
            } else {
                Some((KeyEvent::Esc, 1))
            }
        }
        _ => {
            let s = core::str::from_utf8(buf).ok().or_else(|| {
                // Decode first valid UTF-8 char up to 4 bytes
                for len in 2..=4.min(buf.len()) {
                    if let Ok(sub) = core::str::from_utf8(&buf[..len]) {
                        return Some(sub);
                    }
                }
                None
            })?;
            let ch = s.chars().next()?;
            Some((KeyEvent::Char(ch), ch.len_utf8()))
        }
    }
}
