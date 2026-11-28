//! A small blocking client: connect, say hello, make typed calls.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::error::{Code, RpcError};
use crate::frame::Conn;
use crate::methods::{Hello, HelloParams, HelloResult, Method};
use crate::rpc::{Request, Response};

#[derive(Debug)]
pub struct Client {
    conn: Conn,
    next_id: u64,
    pub hello: Option<HelloResult>,
}

fn io_err(e: io::Error) -> RpcError {
    RpcError::new(
        Code::Internal,
        format!("lost the connection to skeletald: {e}"),
    )
}

impl Client {
    pub fn connect(path: &Path) -> io::Result<Client> {
        Ok(Client::from_stream(UnixStream::connect(path)?))
    }

    pub fn from_stream(s: UnixStream) -> Client {
        Client {
            conn: Conn::new(s),
            next_id: 1,
            hello: None,
        }
    }

    /// The handshake. Must be the first call (SPEC-003 section 2).
    pub fn hello(&mut self, client: &str, version: &str) -> Result<&HelloResult, RpcError> {
        let p = HelloParams {
            client: client.to_owned(),
            version: version.to_owned(),
            api: crate::API,
            features: vec![],
        };
        let (r, _) = self.call::<Hello>(&p, &[])?;
        Ok(self.hello.insert(r))
    }

    /// Calls `M`, sending `fds`. Returns the result and any fds it carried.
    pub fn call<M: Method>(
        &mut self,
        params: &M::Params,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(M::Result, Vec<OwnedFd>), RpcError> {
        let id = self.next_id;
        self.next_id += 1;
        let req = Request::new(id, M::NAME, params, fds.len() as u8);
        let body =
            serde_json::to_vec(&req).map_err(|e| RpcError::new(Code::Internal, e.to_string()))?;
        self.conn.send(&body, fds).map_err(io_err)?;
        let body = self
            .conn
            .recv()
            .map_err(io_err)?
            .ok_or_else(|| io_err(io::ErrorKind::UnexpectedEof.into()))?;
        let resp: Response = serde_json::from_slice(&body).map_err(|e| {
            RpcError::new(
                Code::Parse,
                format!("unexpected answer from skeletald: {e}"),
            )
        })?;
        if resp.id != id {
            return Err(RpcError::new(
                Code::Parse,
                "skeletald answered a different request",
            ));
        }
        let got = self.conn.take_fds(usize::from(resp.fds)).map_err(io_err)?;
        self.conn.clear_fds();
        Ok((resp.into_result()?, got))
    }
}
