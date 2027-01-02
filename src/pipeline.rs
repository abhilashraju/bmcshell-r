//! Shell-style `|`, `>` and `>>` at the prompt: `<command> | grep -c x`, `<command> > out.txt`.
//!
//! The command runs inside bmcshell with its standard output captured; the rest of the line runs
//! locally through `sh -c` with that output as its input. Operators inside quotes are ignored.

use std::fs;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncWriteExt;

use crate::error::{BmcError, Result};

/// Splits `line` at its first unquoted `|`, `>` or `>>` into the bmcshell command and the local
/// shell command that receives its output. `cmd > file` becomes `cat > file`.
pub fn split(line: &str) -> Option<(&str, String)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (c, quote) {
            ('\\', None | Some('"')) => escaped = true,
            ('\'' | '"', None) => quote = Some(c),
            (q, Some(open)) if q == open => quote = None,
            ('|', None) => return Some((line[..i].trim_end(), line[i + 1..].trim().to_string())),
            ('>', None) => {
                let tail = format!("cat {}", line[i..].trim());
                return Some((line[..i].trim_end(), tail));
            }
            _ => {}
        }
    }
    None
}

/// Runs `fut` with the process's standard output captured and returns it with the output.
pub async fn capture<F: Future>(fut: F) -> Result<(F::Output, Vec<u8>)> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "bmcshell_capture_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    fs::remove_file(&path)?;

    std::io::stdout().flush()?;
    // SAFETY: plain fd duplication; fd 1 is restored below before anything else can fail.
    let saved = unsafe { libc::dup(1) };
    if saved < 0 || unsafe { libc::dup2(file.as_raw_fd(), 1) } < 0 {
        return Err(BmcError::Io(std::io::Error::last_os_error()));
    }
    let out = fut.await;
    let _ = std::io::stdout().flush();
    unsafe {
        libc::dup2(saved, 1);
        libc::close(saved);
    }

    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut bytes)?;
    Ok((out, strip_ansi(&bytes)))
}

/// Runs `tail` with `sh -c`, feeding it `input`; its output goes to the terminal.
pub async fn run_tail(tail: &str, input: &[u8]) -> Result<()> {
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(tail)
        .stdin(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // The command may stop reading early (`head`); that is not an error.
        let _ = stdin.write_all(input).await;
    }
    child.wait().await?;
    Ok(())
}

/// Removes colour and cursor escape sequences, so the local command sees plain text.
fn strip_ansi(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_at_the_first_unquoted_operator() {
        assert_eq!(split("journal | grep -c x"), Some(("journal", "grep -c x".to_string())));
        assert_eq!(split("status > out.txt"), Some(("status", "cat > out.txt".to_string())));
        assert_eq!(split("status >> out.txt"), Some(("status", "cat >> out.txt".to_string())));
        assert_eq!(
            split("status | grep a > out.txt"),
            Some(("status", "grep a > out.txt".to_string()))
        );
    }

    #[test]
    fn ignores_quoted_and_escaped_operators() {
        assert_eq!(split("run 'a | b' \"c > d\""), None);
        assert_eq!(split(r"run a\|b"), None);
        assert_eq!(split("run plain"), None);
    }

    #[test]
    fn strips_colour_codes() {
        assert_eq!(strip_ansi(b"\x1b[32mok\x1b[0m done"), b"ok done");
    }

    #[tokio::test]
    async fn captures_stdout_of_the_future() {
        // Written to fd 1 directly: the test harness swallows `println!` before it gets there.
        let (value, bytes) = capture(async {
            std::io::stdout().write_all(b"hello \x1b[31mred\x1b[0m\n").unwrap();
            7
        })
        .await
        .unwrap();
        assert_eq!(value, 7);
        // Other tests report their results on fd 1 meanwhile, so only look for our own line.
        assert!(String::from_utf8_lossy(&bytes).contains("hello red\n"));
    }
}
