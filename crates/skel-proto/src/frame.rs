//! LSP-style framing over a Unix stream socket, with file descriptors
//! passed alongside (SPEC-003 section 1).
//!
//! A message is `Content-Length: N\r\n\r\n` followed by N bytes of JSON.
//! No other header is accepted. A message's fds go out in the same
//! `sendmsg` as its first byte, so they always arrive with or before it;
//! the JSON says how many it carries (`fds`) and the reader takes that many
//! from the queue.

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::{MAX_FDS, MAX_MESSAGE};

const PREFIX: &[u8] = b"Content-Length: ";
const MAX_HEADER: usize = 40;

#[derive(Debug)]
pub struct Conn {
    stream: UnixStream,
    buf: Vec<u8>,
    fds: VecDeque<OwnedFd>,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

impl Conn {
    pub fn new(stream: UnixStream) -> Conn {
        Conn {
            stream,
            buf: Vec::new(),
            fds: VecDeque::new(),
        }
    }

    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// Sends one message and its fds.
    pub fn send(&mut self, body: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        if body.len() > MAX_MESSAGE || fds.len() > MAX_FDS {
            return Err(bad("message too large"));
        }
        let mut frame = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        frame.extend_from_slice(body);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(bad("too many fds"));
        }
        let sent = sendmsg(
            &self.stream,
            &[IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        (&self.stream).write_all(&frame[sent..])
    }

    /// Returns the next message body, or `None` when the peer closed.
    pub fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(body) = self.take_frame()? {
                return Ok(Some(body));
            }
            if !self.fill()? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(bad("connection closed mid-message"))
                };
            }
        }
    }

    /// Takes the next `n` fds that arrived. Fails if fewer came.
    pub fn take_fds(&mut self, n: usize) -> io::Result<Vec<OwnedFd>> {
        if n > self.fds.len() {
            return Err(bad("message said it carried fds that didn't arrive"));
        }
        Ok(self.fds.drain(..n).collect())
    }

    /// Drops fds nobody claimed, so a peer can't pile them up.
    pub fn clear_fds(&mut self) {
        self.fds.clear();
    }

    fn take_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            if self.buf.len() > MAX_HEADER
                || !PREFIX.starts_with(&self.buf[..self.buf.len().min(PREFIX.len())])
            {
                return Err(bad("bad message header"));
            }
            return Ok(None);
        };
        let header = &self.buf[..end];
        let digits = header
            .strip_prefix(PREFIX)
            .ok_or_else(|| bad("bad message header"))?;
        if digits.is_empty()
            || digits.len() > 8
            || !digits.iter().all(u8::is_ascii_digit)
            || (digits[0] == b'0' && digits.len() > 1)
        {
            return Err(bad("bad message length"));
        }
        let len: usize = std::str::from_utf8(digits)
            .map_err(|_| bad("bad message length"))?
            .parse()
            .map_err(|_| bad("bad message length"))?;
        if len > MAX_MESSAGE {
            return Err(bad("message too large"));
        }
        let start = end + 4;
        if self.buf.len() < start + len {
            return Ok(None);
        }
        let body = self.buf[start..start + len].to_vec();
        self.buf.drain(..start + len);
        Ok(Some(body))
    }

    fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 64 * 1024];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let got = loop {
            match recvmsg(
                &self.stream,
                &mut [IoSliceMut::new(&mut chunk)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Err(rustix::io::Errno::INTR) => continue,
                r => break r?,
            }
        };
        for msg in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = msg {
                self.fds.extend(fds);
            }
        }
        if self.fds.len() > MAX_FDS * 2 {
            self.fds.clear();
            return Err(bad("too many fds"));
        }
        if got.bytes == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&chunk[..got.bytes]);
        if self.buf.len() > MAX_MESSAGE + MAX_HEADER {
            return Err(bad("message too large"));
        }
        Ok(true)
    }
}

impl AsFd for Conn {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn round_trip_with_fds() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut a, mut b) = (Conn::new(a), Conn::new(b));
        let (r, mut w) = UnixStream::pair().unwrap();
        a.send(b"{\"x\":1}", &[r.as_fd()]).unwrap();
        a.send(b"{}", &[]).unwrap();
        assert_eq!(b.recv().unwrap().unwrap(), b"{\"x\":1}");
        let fd = b.take_fds(1).unwrap().pop().unwrap();
        w.write_all(b"hi").unwrap();
        drop(w);
        let mut s = String::new();
        std::fs::File::from(fd).read_to_string(&mut s).unwrap();
        assert_eq!(s, "hi");
        assert_eq!(b.recv().unwrap().unwrap(), b"{}");
        assert!(b.take_fds(1).is_err());
        drop(a);
        assert_eq!(b.recv().unwrap(), None);
    }

    #[test]
    fn strict_headers() {
        for bad in [
            &b"Content-Type: x\r\n\r\n"[..],
            b"Content-Length: 01\r\n\r\nx",
            b"Content-Length: -1\r\n\r\n",
            b"Content-Length: 99999999\r\n\r\n",
            b"content-length: 1\r\n\r\nx",
            b"Content-Length: 1\r\nX: y\r\n\r\nx",
        ] {
            let (mut a, b) = UnixStream::pair().unwrap();
            a.write_all(bad).unwrap();
            drop(a);
            assert!(
                Conn::new(b).recv().is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(b"Content-Length: 2\r\n\r\n{}Content-Len")
            .unwrap();
        drop(a);
        let mut c = Conn::new(b);
        assert_eq!(c.recv().unwrap().unwrap(), b"{}");
        assert!(c.recv().is_err());
    }
}
