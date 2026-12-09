//! Stands in for `skel-prompt` in skel's end-to-end test (tests/service.rs),
//! which puts it next to a copy of skeletald: it answers every prompt with
//! its last choice, which is always a yes. Never built into a package.
#![allow(clippy::unwrap_used)]

use skel_proto::prompt::client;

fn main() {
    let mut conn = client::from_stdin().unwrap();
    let (show, hash) = client::read_show(&mut conn).unwrap();
    let yes = show.choices.last().unwrap().id.clone();
    client::answer(&mut conn, &show, &hash, &yes).unwrap();
}
