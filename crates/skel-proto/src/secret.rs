//! Secrets travel as sealed memfds, never in JSON (SPEC-003 section 1, V9).
//!
//! The sender writes the value into a memfd, seals it against writes,
//! growing, shrinking and further seal changes, and passes the fd. The
//! reader checks the seals, reads it from offset 0 and closes it. Plaintext
//! never lands in a JSON buffer, a log line or a debug print.

use std::io;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, fstat, memfd_create};
use zeroize::Zeroizing;

/// Biggest secret passed by fd (1 MiB; `file.*` streams are separate).
pub const MAX_SECRET: usize = 1024 * 1024;

const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

/// Writes `data` into a new sealed memfd.
pub fn to_fd(data: &[u8]) -> io::Result<OwnedFd> {
    if data.len() > MAX_SECRET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret too large",
        ));
    }
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    // MFD_NOEXEC_SEAL needs Linux 6.3; older kernels refuse the flag.
    let fd = match memfd_create("skeletal", base | MemfdFlags::NOEXEC_SEAL) {
        Err(rustix::io::Errno::INVAL) => memfd_create("skeletal", base)?,
        r => r?,
    };
    let mut done = 0;
    while done < data.len() {
        done += rustix::io::write(&fd, &data[done..])?;
    }
    fcntl_add_seals(&fd, SEALS)?;
    Ok(fd)
}

/// Reads a sealed memfd. Refuses fds that aren't fully sealed, so the
/// sender can't change the value after we've checked it.
pub fn from_fd(fd: impl AsFd) -> io::Result<Zeroizing<Vec<u8>>> {
    let fd = fd.as_fd();
    let seals = fcntl_get_seals(fd)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not a sealed memfd"))?;
    if !seals.contains(SEALS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "memfd isn't sealed",
        ));
    }
    let size = usize::try_from(fstat(fd)?.st_size)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if size > MAX_SECRET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secret too large",
        ));
    }
    let mut out = Zeroizing::new(vec![0u8; size]);
    let mut done = 0;
    while done < size {
        let n = rustix::io::pread(fd, &mut out[done..], done as u64)?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        done += n;
    }
    Ok(out)
}

/// Encodes `name=value` pairs as `name=value\0…` (env.resolve, run.prepare,
/// item.put). Names may not contain `=` or NUL; values may not contain NUL.
pub fn encode_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    for (k, v) in pairs {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains(&0) {
            return None;
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v);
        out.push(0);
    }
    Some(out)
}

pub fn decode_pairs(b: &[u8]) -> Option<Vec<(String, Zeroizing<Vec<u8>>)>> {
    if b.is_empty() {
        return Some(Vec::new());
    }
    let body = b.strip_suffix(&[0])?;
    body.split(|c| *c == 0)
        .map(|kv| {
            let eq = kv.iter().position(|c| *c == b'=')?;
            let k = std::str::from_utf8(&kv[..eq])
                .ok()
                .filter(|k| !k.is_empty())?;
            Some((k.to_owned(), Zeroizing::new(kv[eq + 1..].to_vec())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_round_trip() {
        let fd = to_fd(b"hunter2").unwrap();
        assert_eq!(&from_fd(&fd).unwrap()[..], b"hunter2");
        // Sealed: can't write more.
        assert!(rustix::io::write(&fd, b"x").is_err());
        assert_eq!(&from_fd(&fd).unwrap()[..], b"hunter2");
        // An unsealed memfd is refused.
        let open = memfd_create("x", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).unwrap();
        assert!(from_fd(&open).is_err());
        // So is a pipe.
        let (r, _w) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(from_fd(&r).is_err());
        assert!(to_fd(&vec![0; MAX_SECRET + 1]).is_err());
    }

    #[test]
    fn pairs() {
        let e = encode_pairs([("A", &b"1=2"[..]), ("B", b"")]).unwrap();
        assert_eq!(&e[..], b"A=1=2\0B=\0");
        let d = decode_pairs(&e).unwrap();
        assert_eq!(d[0].0, "A");
        assert_eq!(&d[0].1[..], b"1=2");
        assert_eq!(&d[1].1[..], b"");
        assert!(encode_pairs([("A=", &b""[..])]).is_none());
        assert!(encode_pairs([("A", &b"\0"[..])]).is_none());
        assert!(decode_pairs(b"A=1").is_none());
        assert!(decode_pairs(b"=1\0").is_none());
        assert!(decode_pairs(b"").unwrap().is_empty());
    }
}
