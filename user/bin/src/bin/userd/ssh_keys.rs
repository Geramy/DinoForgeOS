use core::fmt::Write;
use runtime_syslib::{File, fs};

use crate::util::SmallBuf;

pub fn ensure_user_ssh_dirs(user: &str) {
    let mut p = SmallBuf::<96>::new();
    let _ = fs::mkdir("users");
    p.len = 0;
    let _ = write!(p, "users/{}", user);
    let _ = fs::mkdir(p.as_str());
    p.len = 0;
    let _ = write!(p, "users/{}/.ssh", user);
    let _ = fs::mkdir(p.as_str());
    p.len = 0;
    let _ = write!(p, "users/{}/vault", user);
    let _ = fs::mkdir(p.as_str());
    p.len = 0;
    let _ = write!(p, "users/{}/vault/.ssh", user);
    let _ = fs::mkdir(p.as_str());
}

pub fn is_valid_ssh_pubkey(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty()
        && !t.contains('\n')
        && !t.contains('\r')
        && (t.starts_with("ssh-ed25519 ")
            || t.starts_with("ssh-rsa ")
            || t.starts_with("ecdsa-sha2-")
            || t.starts_with("sk-ssh-"))
}

pub fn add_authorized_key_to_path(path: &str, pubkey: &str) -> Result<usize, isize> {
    let mut existing = [0u8; 2048];
    let mut elen = 0usize;
    if let Ok(f) = File::open(path)
        && let Ok(n) = f.read(&mut existing, 0)
    {
        elen = n;
    }
    let text = core::str::from_utf8(&existing[..elen]).unwrap_or("");
    let mut count = 0usize;
    let mut dup = false;
    for l in text.lines() {
        let lt = l.trim();
        if !lt.is_empty() && !lt.starts_with('#') {
            count += 1;
            if lt == pubkey {
                dup = true;
            }
        }
    }
    if dup {
        return Ok(count);
    }
    let mut out = [0u8; 2048];
    let mut pos = 0usize;
    for l in text.lines() {
        let lt = l.trim();
        if lt.is_empty() {
            continue;
        }
        if pos + lt.len() + 1 > out.len() {
            return Err(-28);
        }
        out[pos..pos + lt.len()].copy_from_slice(lt.as_bytes());
        pos += lt.len();
        out[pos] = b'\n';
        pos += 1;
    }
    if pos + pubkey.len() + 1 > out.len() {
        return Err(-28);
    }
    out[pos..pos + pubkey.len()].copy_from_slice(pubkey.as_bytes());
    pos += pubkey.len();
    out[pos] = b'\n';
    pos += 1;
    File::create(path)?.write(&out[..pos])?;
    Ok(count + 1)
}
