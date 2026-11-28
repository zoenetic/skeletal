//! JSON-RPC 2.0 envelopes. Strict: unknown fields are errors (T6).
//!
//! One extension: `fds` says how many file descriptors travel with the
//! message (see [`crate::frame`]). A method's params or result refer to
//! them by index, e.g. `{"password": 0}`.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::error::{Code, RpcError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Version {
    #[serde(rename = "2.0")]
    V2,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub jsonrpc: Version,
    pub id: u64,
    pub method: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fds: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub jsonrpc: Version,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fds: u8,
}

impl Request {
    pub fn new<P: Serialize>(id: u64, method: &str, params: &P, fds: u8) -> Request {
        Request {
            jsonrpc: Version::V2,
            id,
            method: method.to_owned(),
            params: serde_json::to_value(params).unwrap_or(Value::Null),
            fds,
        }
    }

    /// Parses params strictly into `P`. `null` counts as `{}`.
    pub fn params<P: DeserializeOwned>(&self) -> Result<P, RpcError> {
        let v = if self.params.is_null() {
            Value::Object(Default::default())
        } else {
            self.params.clone()
        };
        serde_json::from_value(v).map_err(|e| {
            RpcError::new(
                Code::Invalid,
                format!("bad parameters for {}: {e}", self.method),
            )
        })
    }
}

impl Response {
    pub fn ok<R: Serialize>(id: u64, result: &R, fds: u8) -> Response {
        match serde_json::to_value(result) {
            Ok(v) => Response {
                jsonrpc: Version::V2,
                id,
                result: Some(v),
                error: None,
                fds,
            },
            Err(_) => Response::err(
                id,
                RpcError::new(Code::Internal, "couldn't encode the result"),
            ),
        }
    }

    pub fn err(id: u64, e: RpcError) -> Response {
        Response {
            jsonrpc: Version::V2,
            id,
            result: None,
            error: Some(e),
            fds: 0,
        }
    }

    pub fn into_result<R: DeserializeOwned>(self) -> Result<R, RpcError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        serde_json::from_value(self.result.unwrap_or(Value::Null)).map_err(|e| {
            RpcError::new(
                Code::Invalid,
                format!("unexpected answer from skeletald: {e}"),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict() {
        let ok = r#"{"jsonrpc":"2.0","id":1,"method":"status"}"#;
        assert!(serde_json::from_str::<Request>(ok).is_ok());
        for bad in [
            r#"{"jsonrpc":"1.0","id":1,"method":"status"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"status","extra":1}"#,
            r#"{"jsonrpc":"2.0","id":"1","method":"status"}"#,
            r#"{"jsonrpc":"2.0","method":"status"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
        let r = Request::new(2, "x", &serde_json::json!({"a": 1}), 1);
        let back: Request = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }
}
