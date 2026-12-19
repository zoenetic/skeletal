//! End-to-end tests over a real socket pair: client, framing, fds, policy,
//! key holder and files on disk.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skel_chip::Argon2Params;
use skel_core::policy::Class;
use skel_proto::methods::*;
use skel_proto::{Client, Code, secret};

use crate::home::Home;
use crate::keyholder::{Config, Keyholder};
use crate::server::Server;

struct TempHome(PathBuf);

impl TempHome {
    fn new() -> TempHome {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "skeletald-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        TempHome(p)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn keyholder(home: &TempHome) -> Arc<Mutex<Keyholder>> {
    Arc::new(Mutex::new(Keyholder::new(Config {
        home: Home::new(&home.0),
        argon2: Argon2Params::INSECURE_TEST,
    })))
}

fn connect(kh: &Arc<Mutex<Keyholder>>, class: Class) -> Client {
    connect_with(kh, class, Default::default())
}

/// Stands in for the prompt window: answers with `answer` (None: the last
/// choice, which is a yes) and keeps every show, checked as the real
/// window would check it.
#[derive(Debug, Default)]
struct Scripted {
    answer: Option<&'static str>,
    /// What the entry prompt returns (None: cancelled).
    value: Option<&'static str>,
    shown: Mutex<Vec<skel_proto::prompt::Show>>,
    /// Runs once while the prompt is open (no lock held).
    during: Mutex<Option<During>>,
}

struct During(Box<dyn FnOnce() + Send>);

impl std::fmt::Debug for During {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("During")
    }
}

impl crate::prompt::Prompter for Scripted {
    fn ask(&self, mut show: skel_proto::prompt::Show) -> Result<String, crate::prompt::NoAnswer> {
        show.version = skel_proto::prompt::VERSION;
        show.id = "test".into();
        show.check().map_err(crate::prompt::NoAnswer::Invalid)?;
        let pick = match self.answer {
            Some(a) => a.to_owned(),
            None => show.choices.last().unwrap().id.clone(),
        };
        self.shown.lock().unwrap().push(show);
        if let Some(During(f)) = self.during.lock().unwrap().take() {
            f();
        }
        Ok(pick)
    }

    fn ask_value(
        &self,
        mut show: skel_proto::prompt::Show,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, crate::prompt::NoAnswer> {
        show.version = skel_proto::prompt::VERSION;
        show.id = "test".into();
        show.check().map_err(crate::prompt::NoAnswer::Invalid)?;
        assert_eq!(show.kind, skel_proto::prompt::Kind::Entry);
        self.shown.lock().unwrap().push(show);
        Ok(self
            .value
            .map(|v| zeroize::Zeroizing::new(v.as_bytes().to_vec())))
    }
}

/// Like [`connect`], with this prompt window.
fn connect_prompted(
    kh: &Arc<Mutex<Keyholder>>,
    class: Class,
    prompter: Arc<dyn crate::prompt::Prompter>,
) -> Client {
    connect_full(kh, class, Default::default(), prompter)
}

/// Like [`connect`], sharing the server-wide refusal budget.
fn connect_with(
    kh: &Arc<Mutex<Keyholder>>,
    class: Class,
    refusals: Arc<crate::server::Refusals>,
) -> Client {
    connect_full(kh, class, refusals, Arc::new(Scripted::default()))
}

fn connect_full(
    kh: &Arc<Mutex<Keyholder>>,
    class: Class,
    refusals: Arc<crate::server::Refusals>,
    prompter: Arc<dyn crate::prompt::Prompter>,
) -> Client {
    let (a, b) = UnixStream::pair().unwrap();
    let server = Server {
        drop_pending: Default::default(),
        audit: kh.lock().unwrap().audit_log().unwrap(),
        prompter,
        refusals,
        keyholder: kh.clone(),
        skel_exe: String::new(),
        helpers: Default::default(),
        uid: rustix::process::getuid().as_raw(),
        force_class: Some(class),
    };
    std::thread::spawn(move || server.connection(b));
    let mut c = Client::from_stream(a);
    c.hello("test", "0").unwrap();
    c
}

fn code(e: skel_proto::RpcError) -> Code {
    e.kind().unwrap()
}

fn init(c: &mut Client) -> String {
    let pw = secret::to_fd(b"correct horse").unwrap();
    let (r, fds) = c
        .call::<Init>(
            &InitParams {
                vault: "personal".into(),
                password: 0,
            },
            &[pw.as_fd()],
        )
        .unwrap();
    let words = secret::from_fd(&fds[0]).unwrap();
    assert_eq!(std::str::from_utf8(&words).unwrap().split(' ').count(), 12);
    r.vault_id
}

fn put(
    c: &mut Client,
    path: &str,
    ty: Option<&str>,
    env: Option<&str>,
    values: &[(&str, &str)],
) -> Result<u32, skel_proto::RpcError> {
    let enc = secret::encode_pairs(values.iter().map(|(k, v)| (*k, v.as_bytes()))).unwrap();
    let fd = secret::to_fd(&enc).unwrap();
    let p = ItemPutParams {
        path: path.into(),
        item_type: ty.map(Into::into),
        env: env.map(Into::into),
        values: Some(0),
        ..ItemPutParams::default()
    };
    c.call::<ItemPut>(&p, &[fd.as_fd()]).map(|(r, _)| r.version)
}

fn get(c: &mut Client, path: &str) -> Result<String, skel_proto::RpcError> {
    let (_, fds) = c.call::<ItemGet>(
        &ItemGetParams {
            path: path.into(),
            to: GetTo::Pipe,
        },
        &[],
    )?;
    Ok(String::from_utf8(secret::from_fd(&fds[0]).unwrap().to_vec()).unwrap())
}

fn unlock(c: &mut Client, pw: &[u8]) -> Result<(), skel_proto::RpcError> {
    let fd = secret::to_fd(pw).unwrap();
    c.call::<UnlockPassword>(&UnlockPasswordParams { password: 0 }, &[fd.as_fd()])
        .map(|_| ())
}

#[test]
fn whole_flow() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    assert_eq!(
        c.hello.as_ref().unwrap().caller_class,
        CallerClass::Terminal
    );

    let (s, _) = c.call::<Status>(&Empty {}, &[]).unwrap();
    assert!(!s.initialised);
    assert_eq!(
        code(
            c.call::<ItemList>(&ItemListParams::default(), &[])
                .unwrap_err()
        ),
        Code::NotInitialised
    );

    let vault_id = init(&mut c);
    assert_eq!(
        code(
            c.call::<Init>(
                &InitParams {
                    vault: "x".into(),
                    password: 0
                },
                &[secret::to_fd(b"12345678").unwrap().as_fd()]
            )
            .unwrap_err()
        ),
        Code::AlreadyInitialised
    );
    let (s, _) = c.call::<Status>(&Empty {}, &[]).unwrap();
    assert!(s.initialised && !s.locked);
    assert_eq!(s.vaults[0].id, vault_id);

    // Set, get, list.
    assert_eq!(
        put(
            &mut c,
            "personal/openai",
            Some("api-key"),
            Some("OPENAI_API_KEY"),
            &[("value", "sk-123")]
        )
        .unwrap(),
        1
    );
    assert_eq!(get(&mut c, "personal/openai").unwrap(), "sk-123");
    let (items, _) = c.call::<ItemList>(&ItemListParams::default(), &[]).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].env.as_deref(), Some("OPENAI_API_KEY"));
    assert!(items[0].fields[0].sealed && items[0].fields[0].plain.is_none());
    let text = std::fs::read_to_string(home.0.join("personal.skel.kdl")).unwrap();
    assert!(
        !text.contains("sk-123") && text.contains("(sealed)\"skeletal:v1:"),
        "{text}"
    );

    // A new value; the old one goes to history; restore brings it forward.
    assert_eq!(
        put(
            &mut c,
            "personal/openai",
            None,
            None,
            &[("value", "sk-456")]
        )
        .unwrap(),
        2
    );
    let (h, _) = c
        .call::<ItemHistory>(
            &PathParams {
                path: "personal/openai".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(
        h.iter().map(|e| (e.version, e.current)).collect::<Vec<_>>(),
        [(1, false), (2, true)]
    );
    let (r, _) = c
        .call::<ItemRestore>(
            &ItemRestoreParams {
                path: "personal/openai".into(),
                version: 1,
            },
            &[],
        )
        .unwrap();
    assert_eq!(r.version, 3);
    assert_eq!(get(&mut c, "personal/openai#value").unwrap(), "sk-123");

    // Generate and keep the recipe.
    let g = ItemGenerateParams {
        path: "personal/db".into(),
        item_type: None,
        recipe: Some(RecipeParams {
            length: Some(40),
            sets: Some("letters digits".into()),
            words: None,
            ..Default::default()
        }),
    };
    c.call::<ItemGenerate>(&g, &[]).unwrap();
    let pw = get(&mut c, "personal/db").unwrap();
    assert_eq!(pw.len(), 40);
    // Rotate: same recipe, new value.
    let g = ItemGenerateParams {
        path: "personal/db".into(),
        item_type: None,
        recipe: None,
    };
    c.call::<ItemGenerate>(&g, &[]).unwrap();
    let pw2 = get(&mut c, "personal/db").unwrap();
    assert_eq!(pw2.len(), 40);
    assert_ne!(pw, pw2);

    // Plain text for a secret field is refused.
    let p = ItemPutParams {
        path: "personal/x".into(),
        plain: [("value".to_owned(), "oops".to_owned())].into(),
        ..ItemPutParams::default()
    };
    assert_eq!(code(c.call::<ItemPut>(&p, &[]).unwrap_err()), Code::Invalid);

    // Lock, then unlock from disk: every check runs again.
    c.call::<Lock>(&Empty {}, &[]).unwrap();
    assert_eq!(
        code(get(&mut c, "personal/openai").unwrap_err()),
        Code::Locked
    );
    assert_eq!(
        code(unlock(&mut c, b"wrong password").unwrap_err()),
        Code::BadSecret
    );
    unlock(&mut c, b"correct horse").unwrap();
    assert_eq!(get(&mut c, "personal/openai").unwrap(), "sk-123");

    // Today's backup exists; purge removes history and rewrites it.
    let (days, _) = c
        .call::<BackupList>(
            &PathParams {
                path: "personal".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(days.len(), 1);
    let (pr, _) = c
        .call::<ItemPurge>(
            &PathParams {
                path: "personal/openai".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(pr.versions, 2);
    // Old snapshots are gone from the store: only the current four remain.
    let objects = skel_store::Backend::list(
        &skel_store::FolderStore::open(home.0.join("store").join(&vault_id)).unwrap(),
    )
    .unwrap();
    assert_eq!(objects.len(), 4);
    let (h, _) = c
        .call::<ItemHistory>(
            &PathParams {
                path: "personal/openai".into(),
            },
            &[],
        )
        .unwrap();
    assert!(h.iter().all(|e| e.current));
    assert_eq!(get(&mut c, "personal/openai").unwrap(), "sk-123");

    // Delete, then bring it back from an earlier day's backup.
    let dir = home.0.join("backups").join(&vault_id);
    std::fs::copy(dir.join(&days[0]), dir.join("2026-01-01")).unwrap();
    c.call::<ItemDelete>(
        &PathParams {
            path: "personal/openai".into(),
        },
        &[],
    )
    .unwrap();
    assert_eq!(
        code(get(&mut c, "personal/openai").unwrap_err()),
        Code::NotFound
    );
    c.call::<BackupRestore>(
        &BackupRestoreParams {
            vault: "personal".into(),
            day: "2026-01-01".into(),
        },
        &[],
    )
    .unwrap();
    assert_eq!(get(&mut c, "personal/openai").unwrap(), "sk-123");
}

#[test]
fn outside_edits_are_flagged() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    init(&mut c);
    put(
        &mut c,
        "personal/bank",
        Some("login"),
        None,
        &[("password", "hunter2")],
    )
    .unwrap();
    let p = ItemPutParams {
        path: "personal/bank".into(),
        plain: [("url".to_owned(), "https://bank.example".to_owned())].into(),
        ..ItemPutParams::default()
    };
    c.call::<ItemPut>(&p, &[]).unwrap();
    // Someone swaps the url for a look-alike behind Skeletal's back.
    let f = home.0.join("personal.skel.kdl");
    let text = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, text.replace("bank.example", "bank-example.evil")).unwrap();
    let (items, _) = c.call::<ItemList>(&ItemListParams::default(), &[]).unwrap();
    assert!(items[0].flagged);
    assert_eq!(
        code(get(&mut c, "personal/bank").unwrap_err()),
        Code::Tampered
    );
    // Confirming with a write re-MACs it.
    c.call::<ItemPut>(&p, &[]).unwrap();
    assert_eq!(get(&mut c, "personal/bank").unwrap(), "hunter2");
}

#[test]
fn rollback_is_refused() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    let id = init(&mut c);
    put(&mut c, "personal/a", None, None, &[("value", "1")]).unwrap();
    let state = home.0.join("state").join(&id);
    let old_log = std::fs::read(state.join("log")).unwrap();
    let old_ptr = std::fs::read(state.join("pointer")).unwrap();
    put(&mut c, "personal/a", None, None, &[("value", "2")]).unwrap();
    c.call::<Lock>(&Empty {}, &[]).unwrap();
    // Put back the older log and pointer: the high-water mark refuses it.
    std::fs::write(state.join("log"), old_log).unwrap();
    std::fs::write(state.join("pointer"), old_ptr).unwrap();
    assert_eq!(
        code(unlock(&mut c, b"correct horse").unwrap_err()),
        Code::Tampered
    );
    // Cutting the mark short doesn't switch the check off either.
    std::fs::write(state.join("hwm"), b"short").unwrap();
    assert_eq!(
        code(unlock(&mut c, b"correct horse").unwrap_err()),
        Code::Tampered
    );
}

#[test]
fn agents_and_others_get_no_values() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(&mut t, "personal/a", None, None, &[("value", "1")]).unwrap();
    for class in [Class::Agent, Class::Other] {
        let mut c = connect(&kh, class);
        assert_eq!(code(get(&mut c, "personal/a").unwrap_err()), Code::Refused);
        assert_eq!(
            code(
                c.call::<ItemList>(&ItemListParams::default(), &[])
                    .unwrap_err()
            ),
            Code::Refused
        );
        assert_eq!(
            code(put(&mut c, "personal/b", None, None, &[("value", "1")]).unwrap_err()),
            Code::Refused
        );
        let (s, _) = c.call::<Status>(&Empty {}, &[]).unwrap();
        assert!(!s.locked);
    }
}

#[test]
fn hello_comes_first_and_schema_is_strict() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let (a, b) = UnixStream::pair().unwrap();
    let server = Server {
        drop_pending: Default::default(),
        audit: kh.lock().unwrap().audit_log().unwrap(),
        prompter: Arc::new(crate::prompt::NoPrompter("no desktop in tests".into())),
        refusals: Default::default(),
        keyholder: kh.clone(),
        skel_exe: String::new(),
        helpers: Default::default(),
        uid: rustix::process::getuid().as_raw(),
        force_class: Some(Class::Terminal),
    };
    std::thread::spawn(move || server.connection(b));
    let mut c = Client::from_stream(a);
    assert_eq!(
        code(c.call::<Status>(&Empty {}, &[]).unwrap_err()),
        Code::NoHello
    );
    c.hello("test", "0").unwrap();
    // A value smuggled into JSON is an unknown field, so it's refused.
    #[derive(serde::Serialize)]
    struct Sneaky {
        path: String,
        value: String,
    }
    enum Bad {}
    impl Method for Bad {
        const NAME: &'static str = "item.put";
        type Params = Sneaky;
        type Result = WriteResult;
    }
    impl<'de> serde::Deserialize<'de> for Sneaky {
        fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            Err(serde::de::Error::custom("unused"))
        }
    }
    let e = c
        .call::<Bad>(
            &Sneaky {
                path: "personal/x".into(),
                value: "hunter2".into(),
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(e), Code::Invalid);
}

#[test]
fn run_scope_for_terminal_and_agents() {
    use skel_core::policy::Class as C;
    use zeroize::Zeroizing;
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut kh = kh.lock().unwrap();
    kh.init("personal", b"correct horse").unwrap();
    let p = ItemPutParams {
        path: "personal/openai".into(),
        env: Some("OPENAI_API_KEY".into()),
        values: Some(0),
        ..ItemPutParams::default()
    };
    kh.put(
        &p,
        vec![("value".into(), Zeroizing::new(b"sk-live-123456".to_vec()))],
    )
    .unwrap();
    kh.put(
        &ItemPutParams {
            path: "personal/other".into(),
            values: Some(0),
            ..ItemPutParams::default()
        },
        vec![("value".into(), Zeroizing::new(b"other-secret".to_vec()))],
    )
    .unwrap();

    let repo = home.0.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:oz/demo.git\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
    )
    .unwrap();
    let cwd = repo.join("src");
    let values =
        |r: &crate::keyholder::Prepared| String::from_utf8(r.1.as_ref().unwrap().to_vec()).unwrap();

    // Terminal: the want needs approving first.
    let r = kh.run_prepare(&cwd, C::Terminal, &[]).unwrap();
    assert_eq!(r.0.needs, ["OPENAI_API_KEY"]);
    assert_eq!(r.0.repo.as_deref(), Some("github.com/oz/demo"));
    let piped = |path: &str| crate::gesture::Piped {
        program: "/usr/bin/bash\0bash".into(),
        folder: cwd.display().to_string(),
        path: path.into(),
    };
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/openai"), true, None)
            .unwrap()
    );
    kh.rules_allow(&cwd, &["OPENAI_API_KEY".into()], None)
        .unwrap();
    let r = kh.run_prepare(&cwd, C::Terminal, &[]).unwrap();
    assert_eq!(values(&r), "OPENAI_API_KEY=sk-live-123456\0");
    assert!(!r.0.scrub);
    // W1: a pipe gets what `skel run` would give here with no prompt...
    assert!(
        kh.piped_ok(&cwd, &piped("personal/openai"), true, None)
            .unwrap()
    );
    assert!(
        kh.piped_ok(&cwd, &piped("personal/openai#value"), true, None)
            .unwrap()
    );
    // ...but not other home items, nor the same item outside the repo,
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, None)
            .unwrap()
    );
    assert!(
        !kh.piped_ok(&home.0, &piped("personal/openai"), true, None)
            .unwrap()
    );
    // until you say "until locked", which lasts until the lock.
    kh.remember_piped(piped("personal/other"));
    assert!(
        kh.piped_ok(&cwd, &piped("personal/other"), true, None)
            .unwrap()
    );
    // A caller whose parent we couldn't read never matches one.
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), false, None)
            .unwrap()
    );
    kh.lock();
    kh.unlock_password(b"correct horse").unwrap();
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, None)
            .unwrap()
    );
    // "Always" for a program named by its file lasts past the lock, for
    // that file only, from any folder.
    let deploy = |hash: &str| crate::peer::Program {
        path: "/srv/bin/deploy.sh".into(),
        hash: hash.repeat(32),
    };
    let (v1, v2) = (deploy("ab"), deploy("cd"));
    kh.remember_program(&v1, "personal/other").unwrap();
    kh.lock();
    kh.unlock_password(b"correct horse").unwrap();
    for (dir, path) in [(&cwd, "personal/other"), (&home.0, "personal/other#value")] {
        assert!(
            kh.piped_ok(dir, &piped(path), true, Some(&v1)).unwrap(),
            "{path}"
        );
    }
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/keep"), true, Some(&v1))
            .unwrap()
    );
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, Some(&v2))
            .unwrap()
    );
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, None)
            .unwrap()
    );
    // A changed file asks again; its OK replaces the old version's.
    kh.remember_program(&v2, "personal/other").unwrap();
    assert!(
        kh.piped_ok(&cwd, &piped("personal/other"), true, Some(&v2))
            .unwrap()
    );
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, Some(&v1))
            .unwrap()
    );
    let text = std::fs::read_to_string(kh.home().root().join("agents.skel.kdl")).unwrap();
    let skel_core::format::SkelFile::Agents(file) = skel_core::format::parse(&text).unwrap().file
    else {
        unreachable!()
    };
    let progs = file.programs;
    assert_eq!(progs.len(), 1);
    assert_eq!(progs[0].hash, v2.hash);
    // While home rules have edits waiting, nothing new is kept.
    let rules = kh.home().root().join("agents.skel.kdl");
    let before = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(&rules, format!("{before}\n// edited\n")).unwrap();
    let e = kh.remember_program(&v1, "personal/keep").unwrap_err();
    assert_eq!(e.kind(), Some(Code::Conflict));
    std::fs::write(&rules, &before).unwrap();
    // A sensitive vault always asks, even for a program you OK'd.
    kh.set_sensitive("personal", true).unwrap();
    assert!(
        !kh.piped_ok(&cwd, &piped("personal/other"), true, Some(&v2))
            .unwrap()
    );
    kh.set_sensitive("personal", false).unwrap();
    // Terminal may add -e refs.
    let r = kh
        .run_prepare(&cwd, C::Terminal, &[("X".into(), "personal/other".into())])
        .unwrap();
    assert!(values(&r).contains("X=other-secret"));

    // Agents: default mode is ask. Unasked, refused; asked, served.
    use crate::gesture::{AskState, command_hash};
    let test: Vec<String> = vec!["npm".into(), "test".into()];
    let deploy: Vec<String> = vec!["npm".into(), "run".into(), "deploy".into()];
    let names = vec!["OPENAI_API_KEY".to_owned()];
    let shown = command_hash(&test, &names);
    assert_eq!(
        kh.run_prepare_asked(&cwd, C::Agent, &[], &test, None, None, false)
            .unwrap_err()
            .kind(),
        Some(Code::Refused)
    );
    assert_eq!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::Needed(crate::gesture::Asks {
            names: names.clone(),
            command: true,
            mcp: false,
            sensitive: vec![],
        })
    );
    let r = kh
        .run_prepare_asked(&cwd, C::Agent, &[], &test, Some(shown), None, false)
        .unwrap();
    assert_eq!(values(&r), "OPENAI_API_KEY=sk-live-123456\0");
    assert!(r.0.scrub);
    // An OK for another command doesn't count.
    assert!(
        kh.run_prepare_asked(&cwd, C::Agent, &[], &deploy, Some(shown), None, false)
            .is_err()
    );
    // "For 1 hour" covers that command in that folder only, until lock.
    kh.remember_hour(&cwd, shown);
    assert_eq!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::Approved
    );
    kh.run_prepare_asked(&cwd, C::Agent, &[], &test, None, None, false)
        .unwrap();
    assert!(matches!(
        kh.ask_state(&cwd, &[], &deploy, None, false).unwrap(),
        AskState::Needed(_)
    ));
    assert!(matches!(
        kh.ask_state(&repo, &[], &test, None, false).unwrap(),
        AskState::Needed(_)
    ));
    // Only the real skel gets values in Ask mode, approved or not.
    {
        let k = std::sync::Mutex::new(std::mem::replace(
            &mut *kh,
            Keyholder::new(Config {
                home: Home::new(&home.0),
                argon2: Argon2Params::INSECURE_TEST,
            }),
        ));
        let (a, _b) = UnixStream::pair().unwrap();
        let me = crate::peer::inspect(&a, "", &Default::default()).unwrap();
        let params = |argv: &[String]| RunPrepareParams {
            argv: argv.to_vec(),
            refs: vec![],
        };
        for argv in [&test, &deploy] {
            let e =
                crate::gesture::run_need(&k, &me, &cwd, params(argv), "/usr/bin/skel").unwrap_err();
            assert_eq!(e.kind(), Some(Code::Refused), "{argv:?}");
        }
        assert_eq!(
            crate::gesture::run_need(&k, &me, &cwd, params(&test), &me.exe).unwrap(),
            crate::gesture::Need::Nothing,
            "approved within the hour"
        );
        // Deny, or closing the window: refused, and no hour is kept.
        let deny = Scripted {
            answer: Some("deny"),
            ..Default::default()
        };
        let gone = crate::prompt::NoPrompter("no desktop".into());
        for p in [&deny as &dyn crate::prompt::Prompter, &gone] {
            let crate::gesture::Need::Ask { show, .. } =
                crate::gesture::run_need(&k, &me, &cwd, params(&deploy), &me.exe).unwrap()
            else {
                panic!("asks");
            };
            let e = crate::gesture::ask(p, *show).unwrap_err();
            assert_eq!(e.kind(), Some(Code::Refused));
            assert!(matches!(
                k.lock()
                    .unwrap()
                    .ask_state(&cwd, &[], &deploy, None, false)
                    .unwrap(),
                AskState::Needed(_)
            ));
        }
        assert_eq!(deny.shown.lock().unwrap().len(), 1);
        *kh = k.into_inner().unwrap();
    }
    // A repo that changes its wants asks again.
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\nwant \"OTHER\"\n",
    )
    .unwrap();
    assert_ne!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::Approved
    );
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
    )
    .unwrap();
    assert_eq!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::Approved
    );
    kh.lock();
    kh.unlock_password(b"correct horse").unwrap();
    assert!(matches!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::Needed(_)
    ));
    // Nothing to ask about when it would be refused anyway.
    assert_eq!(
        kh.ask_state(
            &cwd,
            &[("X".into(), "personal/other".into())],
            &test,
            None,
            false
        )
        .unwrap(),
        AskState::NotAsked
    );
    // Off: refused, asked or not.
    kh.set_mode(None, "off").unwrap();
    kh.rules_mode(&cwd, "off").unwrap();
    assert_eq!(
        kh.ask_state(&cwd, &[], &test, None, false).unwrap(),
        AskState::NotAsked
    );
    assert_eq!(
        kh.run_prepare_asked(&cwd, C::Agent, &[], &test, Some(shown), None, false)
            .unwrap_err()
            .kind(),
        Some(Code::Refused)
    );
    kh.rules_mode(&cwd, "auto").unwrap();
    let r = kh.run_prepare(&cwd, C::Agent, &[]).unwrap();
    assert_eq!(values(&r), "OPENAI_API_KEY=sk-live-123456\0");
    assert!(r.0.scrub);
    // No extras, no runs outside a repo.
    assert_eq!(
        kh.run_prepare(&cwd, C::Agent, &[("X".into(), "personal/other".into())])
            .unwrap_err()
            .kind(),
        Some(Code::Refused)
    );
    assert_eq!(
        kh.run_prepare(&home.0, C::Agent, &[]).unwrap_err().kind(),
        Some(Code::Refused)
    );
    // E2: an agent editing home rules changes nothing. Turned off, it
    // stays off; the grants in force stay as they were.
    kh.rules_mode(&cwd, "off").unwrap();
    let rules = home.0.join("agents.skel.kdl");
    let text = std::fs::read_to_string(&rules).unwrap();
    assert!(text.contains("off"));
    std::fs::write(
        &rules,
        text.replace("off", "auto").replace(
            "allow-home",
            "allow-home \"GH_TOKEN\" vault=\"vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa\"\n    allow-home",
        ),
    )
    .unwrap();
    let e = kh.run_prepare(&cwd, C::Agent, &[]).unwrap_err();
    assert_eq!(e.kind(), Some(Code::Refused));
    assert!(format!("{e:?}").contains("skel agents accept"));
    // Nothing saves over the edit until it's accepted or discarded.
    assert_eq!(
        kh.rules_mode(&cwd, "auto").unwrap_err().kind(),
        Some(Code::Conflict)
    );
    let (now, edited) = kh.rules_pending().unwrap().unwrap();
    let changes = crate::gesture::rules_changes(&now, &edited, &kh.vault_names().unwrap());
    assert!(
        changes.iter().any(|c| c.ends_with("Off to Auto")),
        "{changes:?}"
    );
    assert!(
        changes
            .iter()
            .any(|c| c.ends_with("+ GH_TOKEN from a vault that's gone")),
        "{changes:?}"
    );
    kh.rules_discard().unwrap();
    assert_eq!(kh.rules_pending().unwrap(), None);
    // Accepting puts exactly what was shown in force.
    kh.rules_mode(&cwd, "off").unwrap();
    std::fs::write(
        &rules,
        std::fs::read_to_string(&rules)
            .unwrap()
            .replace("off", "auto"),
    )
    .unwrap();
    let (_, edited) = kh.rules_pending().unwrap().unwrap();
    kh.rules_accept(&edited).unwrap();
    let r = kh.run_prepare(&cwd, C::Agent, &[]).unwrap();
    assert_eq!(values(&r), "OPENAI_API_KEY=sk-live-123456\0");
}

#[test]
fn approvals_are_tied_to_the_folder() {
    use skel_core::policy::Class as C;
    use zeroize::Zeroizing;
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut kh = kh.lock().unwrap();
    kh.init("personal", b"correct horse").unwrap();
    let p = ItemPutParams {
        path: "personal/openai".into(),
        env: Some("OPENAI_API_KEY".into()),
        values: Some(0),
        ..ItemPutParams::default()
    };
    kh.put(
        &p,
        vec![("value".into(), Zeroizing::new(b"sk-live-123456".to_vec()))],
    )
    .unwrap();
    let clone = |name: &str, remote: &str| {
        let repo = home.0.join(name);
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(
            repo.join(".git/config"),
            format!("[remote \"origin\"]\n\turl = {remote}\n"),
        )
        .unwrap();
        std::fs::write(
            repo.join("skeletal.kdl"),
            "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
        )
        .unwrap();
        repo
    };
    let a = clone("a", "git@github.com:oz/demo.git");
    kh.rules_allow(&a, &["OPENAI_API_KEY".into()], None)
        .unwrap();
    kh.rules_mode(&a, "auto").unwrap();
    assert!(kh.run_prepare(&a, C::Agent, &[]).unwrap().1.is_some());
    // An agent in another repo points its origin at the approved remote.
    let b = clone("b", "git@github.com:oz/demo.git");
    assert_eq!(
        kh.run_prepare(&b, C::Agent, &[]).unwrap_err().kind(),
        Some(Code::Refused)
    );
    // From the terminal, the second clone asks again.
    assert_eq!(
        kh.run_prepare(&b, C::Terminal, &[]).unwrap().0.needs,
        ["OPENAI_API_KEY"]
    );
    // The rule names the folder it was approved for.
    let text = std::fs::read_to_string(home.0.join("agents.skel.kdl")).unwrap();
    assert!(
        text.contains(&format!("path=\"{}\"", a.display())),
        "{text}"
    );
}

#[test]
fn a_write_cut_short_after_the_log_finishes_on_the_next_start() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    let id = init(&mut c);
    put(&mut c, "personal/a", None, None, &[("value", "1")]).unwrap();
    let state = home.0.join("state").join(&id);
    let file = home.0.join("personal.skel.kdl");
    let saved = |n: &str| std::fs::read(state.join(n)).unwrap();
    let (old_ptr, old_hwm, old_hist) = (saved("pointer"), saved("hwm"), saved("history"));
    let old_file = std::fs::read(&file).unwrap();
    put(&mut c, "personal/a", None, None, &[("value", "2")]).unwrap();
    let new_ptr = saved("pointer");
    assert!(!state.join("pending").exists());
    c.call::<Lock>(&Empty {}, &[]).unwrap();
    // As if the process died right after writing the log: `pending` is
    // there and nothing after the log is.
    std::fs::write(state.join("pending"), &new_ptr).unwrap();
    std::fs::write(state.join("pointer"), &old_ptr).unwrap();
    std::fs::write(state.join("hwm"), &old_hwm).unwrap();
    std::fs::write(state.join("history"), &old_hist).unwrap();
    std::fs::write(&file, &old_file).unwrap();
    unlock(&mut c, b"correct horse").unwrap();
    // Finished: the value is there, nothing looks edited outside
    // Skeletal, and the files match the log again.
    assert_eq!(get(&mut c, "personal/a").unwrap(), "2");
    let (items, _) = c.call::<ItemList>(&ItemListParams::default(), &[]).unwrap();
    assert!(items.iter().all(|i| !i.flagged), "{items:?}");
    assert_eq!(saved("pointer"), new_ptr);
    assert!(!state.join("pending").exists());
    assert_ne!(std::fs::read(&file).unwrap(), old_file);

    // A pending pointer whose log never landed is dropped.
    c.call::<Lock>(&Empty {}, &[]).unwrap();
    std::fs::write(state.join("pending"), &old_ptr).unwrap();
    unlock(&mut c, b"correct horse").unwrap();
    assert!(!state.join("pending").exists());
    assert_eq!(get(&mut c, "personal/a").unwrap(), "2");
    put(&mut c, "personal/a", None, None, &[("value", "3")]).unwrap();
    c.call::<Lock>(&Empty {}, &[]).unwrap();
    unlock(&mut c, b"correct horse").unwrap();
    assert_eq!(get(&mut c, "personal/a").unwrap(), "3");
}

#[test]
fn restore_keeps_tags_recipes_and_typed_values() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    let id = init(&mut c);
    let g = ItemGenerateParams {
        path: "personal/db".into(),
        item_type: Some("login".into()),
        recipe: Some(RecipeParams {
            length: Some(30),
            sets: Some("letters".into()),
            words: None,
            ..Default::default()
        }),
    };
    c.call::<ItemGenerate>(&g, &[]).unwrap();
    put(&mut c, "personal/other", None, None, &[("value", "x")]).unwrap();
    // Add a tag, an integer and a ref by hand, then confirm with a write.
    let f = home.0.join("personal.skel.kdl");
    let text = std::fs::read_to_string(&f).unwrap();
    let text = text.replacen(
        "login \"db\" {",
        "login \"db\" tags=\"prod eu\" {\n    port 5432\n    account (ref)\"personal/other\"",
        1,
    );
    assert!(text.contains("port 5432"), "{text}");
    std::fs::write(&f, &text).unwrap();
    let confirm = ItemPutParams {
        path: "personal/db".into(),
        plain: [("username".to_owned(), "admin".to_owned())].into(),
        ..ItemPutParams::default()
    };
    c.call::<ItemPut>(&confirm, &[]).unwrap();
    let item = |home: &TempHome| {
        let t = std::fs::read_to_string(home.0.join("personal.skel.kdl")).unwrap();
        let p = skel_core::format::parse(&t).unwrap();
        let mut it = crate::vault::vault_file(&p)
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == "db")
            .unwrap()
            .clone();
        // Sealed values are re-sealed by a restore; compare the rest.
        for f in &mut it.fields {
            f.values
                .retain(|v| !matches!(v, skel_core::format::Value::Sealed(_)));
        }
        it
    };
    let before = item(&home);
    assert_eq!(before.tags, ["prod", "eu"]);
    assert!(before.fields.iter().any(|f| f.generate.is_some()));
    let pw = get(&mut c, "personal/db").unwrap();

    let (days, _) = c
        .call::<BackupList>(
            &PathParams {
                path: "personal".into(),
            },
            &[],
        )
        .unwrap();
    let dir = home.0.join("backups").join(&id);
    std::fs::copy(dir.join(&days[0]), dir.join("2026-01-01")).unwrap();
    c.call::<ItemDelete>(
        &PathParams {
            path: "personal/db".into(),
        },
        &[],
    )
    .unwrap();
    c.call::<BackupRestore>(
        &BackupRestoreParams {
            vault: "personal".into(),
            day: "2026-01-01".into(),
        },
        &[],
    )
    .unwrap();
    assert_eq!(item(&home), before);
    assert_eq!(get(&mut c, "personal/db").unwrap(), pw);

    // Purge rewrites backups with the whole current item, too.
    c.call::<ItemPurge>(
        &PathParams {
            path: "personal/db".into(),
        },
        &[],
    )
    .unwrap();
    assert_eq!(item(&home), before);
}

#[test]
fn garbage_collection_keeps_live_candidates() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    let id = init(&mut c);
    put(&mut c, "personal/a", None, None, &[("value", "1")]).unwrap();
    let store_dir = home.0.join("store").join(&id);
    let store = skel_store::FolderStore::open(&store_dir).unwrap();
    // Another device's newer, unmerged state: its candidate names
    // today's objects.
    let cands = skel_store::Backend::candidates(&store).unwrap();
    let mine = cands.last().unwrap().clone();
    let theirs = skel_core::vault::SignedPointer::parse(&mine.bytes).unwrap();
    put(&mut c, "personal/a", None, None, &[("value", "2")]).unwrap();
    skel_store::Backend::put_candidate(
        &store,
        &skel_store::Candidate {
            device: "dev_bbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            seq: 1_000_000,
            bytes: mine.bytes,
        },
    )
    .unwrap();
    let purge = |c: &mut Client| {
        c.call::<ItemPurge>(
            &PathParams {
                path: "personal/a".into(),
            },
            &[],
        )
        .unwrap()
        .0
    };
    let r = purge(&mut c);
    let after: Vec<_> = skel_store::Backend::list(&store).unwrap();
    // Their manifest and the three objects it names survive, next to ours,
    // and the purge says it isn't finished.
    assert!(after.contains(&theirs.pointer.manifest));
    assert_eq!(after.len(), 8, "{after:?}");
    assert_eq!(r.store_left, 4);
    assert_eq!(r.store_error, None);

    // A damaged candidate stops the clean-up; the purge still lands and
    // says so instead of failing.
    skel_store::Backend::put_candidate(
        &store,
        &skel_store::Candidate {
            device: "dev_cccccccccccccccccccccccccc".into(),
            seq: 2_000_000,
            bytes: b"junk".to_vec(),
        },
    )
    .unwrap();
    let r = purge(&mut c);
    assert!(r.store_error.is_some());
}

#[test]
fn who_may_call_what() {
    use crate::server::allowed;
    // Every method skel-proto defines, read from its source, so a new
    // method can't slip past this table.
    let src = include_str!("../../skel-proto/src/methods.rs");
    let all: Vec<&str> = src
        .split("method!(")
        .skip(1)
        .filter_map(|m| m.split('"').nth(1))
        .collect();
    for m in [
        "rules.allow",
        "rules.mode",
        "env.use",
        "item.purge",
        "run.prepare",
        "env.resolve",
        "hook.allow",
        "hook.deny",
    ] {
        assert!(all.contains(&m), "{m} missing from {all:?}");
    }
    for m in all {
        assert!(allowed(Class::Terminal, false, m), "terminal {m}");
        let agent = matches!(m, "hello" | "status" | "run.prepare");
        assert_eq!(allowed(Class::Agent, false, m), agent, "agent {m}");
        let other = matches!(m, "hello" | "status");
        assert_eq!(allowed(Class::Other, false, m), other, "other {m}");
        let lsp = matches!(
            m,
            "hello"
                | "status"
                | "doc.meta"
                | "doc.seal"
                | "doc.saved"
                | "doc.accept"
                | "doc.rename"
        );
        assert_eq!(allowed(Class::Lsp, false, m), lsp, "lsp {m}");
        let popup = matches!(
            m,
            "hello" | "status" | "vault.list" | "item.list" | "item.get" | "item.put"
        );
        assert_eq!(allowed(Class::Popup, false, m), popup, "popup {m}");
        // V7: root only ever unlocks, whatever it looks like.
        let root = matches!(m, "hello" | "unlock.password");
        for class in [
            Class::Terminal,
            Class::Agent,
            Class::Lsp,
            Class::Popup,
            Class::Other,
        ] {
            assert_eq!(allowed(class, true, m), root, "root {class:?} {m}");
        }
    }
}

/// logind asks for the keys while a request holds them: the drop is
/// marked, and the server carries it out before the next request runs.
#[test]
fn a_drop_during_a_request_happens_before_the_next_one() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (a, b) = UnixStream::pair().unwrap();
    let server = Server {
        drop_pending: pending.clone(),
        audit: kh.lock().unwrap().audit_log().unwrap(),
        prompter: Arc::new(crate::prompt::NoPrompter("no desktop in tests".into())),
        refusals: Default::default(),
        keyholder: kh.clone(),
        skel_exe: String::new(),
        helpers: Default::default(),
        uid: rustix::process::getuid().as_raw(),
        force_class: Some(Class::Terminal),
    };
    std::thread::spawn(move || server.connection(b));
    let mut c = Client::from_stream(a);
    c.hello("test", "0").unwrap();
    init(&mut c);
    let (s, _) = c.call::<Status>(&Empty {}, &[]).unwrap();
    assert!(!s.locked);

    // A request is running (it holds the keyholder) when the drop comes.
    let busy = kh.lock().unwrap();
    assert_eq!(
        crate::session::drop_keys(&kh, &pending, std::time::Duration::from_millis(50)),
        None
    );
    assert!(pending.load(Ordering::SeqCst));
    // The next request queues behind it.
    let next = std::thread::spawn(move || c.call::<Status>(&Empty {}, &[]).unwrap().0);
    std::thread::sleep(std::time::Duration::from_millis(100));
    drop(busy);
    let s = next.join().unwrap();
    assert!(s.locked, "keys must be gone before the next request runs");
    assert!(!pending.load(Ordering::SeqCst));
    assert!(!kh.lock().unwrap().is_unlocked());
}

/// Every call is logged with who, what and whether it was allowed, and
/// no value ever reaches the log file (KH-8, X-5).
#[test]
fn calls_are_audited_without_values() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    init(&mut c);
    put(
        &mut c,
        "personal/stripe",
        None,
        None,
        &[("value", "sk_live_SECRET42")],
    )
    .unwrap();
    assert_eq!(get(&mut c, "personal/stripe").unwrap(), "sk_live_SECRET42");
    assert_eq!(
        code(get(&mut c, "personal/nothing").unwrap_err()),
        Code::NotFound
    );

    // Agents can't read the log, and trying is logged too.
    let mut agent = connect(&kh, Class::Agent);
    assert_eq!(
        code(
            agent
                .call::<AuditList>(&AuditListParams::default(), &[])
                .unwrap_err()
        ),
        Code::Refused
    );

    let (r, _) = c
        .call::<AuditList>(&AuditListParams::default(), &[])
        .unwrap();
    assert_eq!(r.broken_at, None);
    let seen: Vec<(String, String, Option<String>, String)> = r
        .entries
        .iter()
        .map(|e| {
            (
                e.class.clone(),
                e.method.clone(),
                e.target.clone(),
                e.outcome.clone(),
            )
        })
        .collect();
    let has = |class: &str, method: &str, target: Option<&str>, outcome: &str| {
        seen.iter()
            .any(|(c, m, t, o)| c == class && m == method && t.as_deref() == target && o == outcome)
    };
    assert!(has("terminal", "init", Some("personal"), "ok"), "{seen:?}");
    assert!(has("terminal", "item.put", Some("personal/stripe"), "ok"));
    assert!(has("terminal", "item.get", Some("personal/stripe"), "ok"));
    assert!(has(
        "terminal",
        "item.get",
        Some("personal/nothing"),
        "SKEL-E330"
    ));
    assert!(has("agent", "audit.list", None, "SKEL-E320"));
    // Routine successful calls stay out of it.
    assert!(
        !seen
            .iter()
            .any(|(_, m, _, _)| m == "hello" || m == "status")
    );
    // Seqs are in order with no gaps.
    let seqs: Vec<u64> = r.entries.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");

    // Filters: by target prefix and by count.
    let p = AuditListParams {
        target: Some("personal/stripe".into()),
        limit: Some(1),
        ..AuditListParams::default()
    };
    let (r, _) = c.call::<AuditList>(&p, &[]).unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].method, "item.get");

    let log = std::fs::read_to_string(home.0.join("state").join("audit.log")).unwrap();
    assert!(!log.contains("SECRET42"));
    assert!(!log.contains("correct horse"));
}

/// When the log can't be written, no value goes out and no change is made.
#[test]
fn an_unwritable_log_fails_closed() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut c = connect(&kh, Class::Terminal);
    init(&mut c);
    put(&mut c, "personal/stripe", None, None, &[("value", "v1")]).unwrap();
    let log = kh.lock().unwrap().audit_log().unwrap();
    log.fail_writes.store(true, Ordering::SeqCst);
    let e = c
        .call::<ItemGet>(
            &ItemGetParams {
                path: "personal/stripe".into(),
                to: GetTo::Pipe,
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(e), Code::Internal);
    assert_eq!(
        code(put(&mut c, "personal/new", None, None, &[("value", "v")]).unwrap_err()),
        Code::Internal
    );
    log.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(
        code(get(&mut c, "personal/new").unwrap_err()),
        Code::NotFound
    );
    assert_eq!(get(&mut c, "personal/stripe").unwrap(), "v1");
}

/// A loop of refused calls is summed up instead of filling the log.
#[test]
fn a_flood_of_refusals_is_summed_up() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    let budget = Arc::<crate::server::Refusals>::default();
    let mut agent = connect_with(&kh, Class::Agent, budget.clone());
    for _ in 0..200 {
        let _ = agent.call::<ItemGet>(
            &ItemGetParams {
                path: "personal/x".into(),
                to: GetTo::Pipe,
            },
            &[],
        );
    }
    let (r, _) = t
        .call::<AuditList>(&AuditListParams::default(), &[])
        .unwrap();
    let refused = r
        .entries
        .iter()
        .filter(|e| e.class == "agent" && e.method == "item.get")
        .count();
    assert!(refused <= 30, "{refused}");
    // New processes don't get a new budget.
    let mut again = connect_with(&kh, Class::Agent, budget);
    for _ in 0..10 {
        let _ = again.call::<ItemGet>(
            &ItemGetParams {
                path: "personal/x".into(),
                to: GetTo::Pipe,
            },
            &[],
        );
    }
    let (r, _) = t
        .call::<AuditList>(&AuditListParams::default(), &[])
        .unwrap();
    let refused = r
        .entries
        .iter()
        .filter(|e| e.class == "agent" && e.method == "item.get")
        .count();
    assert!(refused <= 30, "{refused}");
}

/// A terminal's failures are never held back: wrong passphrases stay
/// visible however many there are.
#[test]
fn a_terminals_failures_are_all_logged() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    for _ in 0..40 {
        assert!(get(&mut t, "personal/missing").is_err());
    }
    let (r, _) = t
        .call::<AuditList>(
            &AuditListParams {
                limit: Some(1000),
                ..Default::default()
            },
            &[],
        )
        .unwrap();
    let failed = r
        .entries
        .iter()
        .filter(|e| e.class == "terminal" && e.method == "item.get" && e.outcome != "ok")
        .count();
    assert_eq!(failed, 40);
}

/// The language server gets names, ages and version counts for a vault
/// file, and nothing that holds or measures a value (V3, E6).
#[test]
fn the_language_server_gets_metadata_only() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "one")],
    )
    .unwrap();
    put(
        &mut t,
        "personal/github",
        None,
        None,
        &[("password", "CANARY-two")],
    )
    .unwrap();
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let id = vaults[0].id.clone();

    let mut lsp = connect(&kh, Class::Lsp);
    let (m, _) = lsp
        .call::<DocMetaGet>(&DocMetaParams { vault: id.clone() }, &[])
        .unwrap();
    assert!(m.known);
    assert_eq!(m.name.as_deref(), Some("personal"));
    assert_eq!(m.fields.len(), 1);
    let f = &m.fields[0];
    assert_eq!((f.item.as_str(), f.field.as_str()), ("github", "password"));
    assert_eq!(f.versions, 2);
    assert!(f.time > 0 && !f.device.is_empty());
    assert_eq!(m.refs.len(), 1);
    assert_eq!(m.refs[0].fields, ["password"]);
    let json = serde_json::to_string(&m).unwrap();
    assert!(
        !json.contains("CANARY") && !json.contains("one\""),
        "{json}"
    );

    // A vault that isn't yours: nothing but the names.
    let (m, _) = lsp
        .call::<DocMetaGet>(
            &DocMetaParams {
                vault: "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            },
            &[],
        )
        .unwrap();
    assert!(!m.known && m.fields.is_empty() && m.name.is_none());
    // Not even the names of your vaults' items (a fresh clone, E7).
    assert!(m.refs.is_empty() && m.flagged.is_empty());
    // A sensitive vault's names go only to its own files.
    kh.lock().unwrap().set_sensitive("personal", true).unwrap();
    let (m, _) = lsp
        .call::<DocMetaGet>(&DocMetaParams { vault: id.clone() }, &[])
        .unwrap();
    assert!(m.sensitive && m.refs.len() == 1);

    // Never values.
    let refused = lsp
        .call::<ItemGet>(
            &ItemGetParams {
                path: "personal/github".into(),
                to: GetTo::Pipe,
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(refused), Code::Refused);
    // Locked: the server says so, and the pills will too.
    t.call::<Lock>(&Empty {}, &[]).unwrap();
    let locked = lsp
        .call::<DocMetaGet>(
            &DocMetaParams {
                vault: "vlt_aaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(locked), Code::Locked);
}

/// "Set value…" in the editor: skeletald asks for the value in its own
/// entry prompt and hands back only sealed text. Saving the file records
/// it; anything the session didn't seal waits for "Accept" (E1).
#[test]
fn editor_seals_are_recorded_on_save() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "one")],
    )
    .unwrap();
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let vault = vaults[0].id.clone();
    let file = home.0.join("personal.skel.kdl");
    let original = std::fs::read_to_string(&file).unwrap();
    let old_sealed = original
        .split("(sealed)\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap()
        .to_owned();

    let prompt = Arc::new(Scripted {
        value: Some("CANARY-two"),
        ..Default::default()
    });
    let mut lsp = connect_prompted(&kh, Class::Lsp, prompt.clone());
    let seal = |how| DocSealParams {
        vault: vault.clone(),
        item: "github".into(),
        item_type: "login".into(),
        field: "password".into(),
        how,
        recipe: None,
    };
    let (r, _) = lsp.call::<DocSeal>(&seal(SealHow::Set), &[]).unwrap();
    let r = r.sealed.unwrap();
    assert!(r.starts_with("skeletal:v1:") && !r.contains("CANARY"));
    {
        let shown = prompt.shown.lock().unwrap();
        assert_eq!(shown[0].title, "New value for personal/github#password");
    }
    // Not recorded until saved.
    assert_eq!(get(&mut t, "personal/github#password").unwrap(), "one");

    let saved = |text: &str| {
        std::fs::write(&file, text).unwrap();
    };
    let doc_saved = |lsp: &mut Client| {
        lsp.call::<DocSaved>(
            &DocSavedParams {
                vault: vault.clone(),
            },
            &[],
        )
        .unwrap()
        .0
    };
    saved(&original.replace(&old_sealed, &r));
    let res = doc_saved(&mut lsp);
    assert_eq!(res.recorded, ["github"]);
    assert!(res.waiting.is_empty());
    assert_eq!(
        get(&mut t, "personal/github#password").unwrap(),
        "CANARY-two"
    );
    let (h, _) = t
        .call::<ItemHistory>(
            &PathParams {
                path: "personal/github#password".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(h.len(), 2);
    let current = std::fs::read_to_string(&file).unwrap();

    // Putting the old value back (a rollback) waits for Accept.
    saved(&current.replace(&r, &old_sealed));
    let res = doc_saved(&mut lsp);
    assert_eq!(res.waiting, ["github"]);
    assert!(get(&mut t, "personal/github#password").is_err(), "flagged");

    // A plain field is recorded without asking; a url waits.
    saved(&current.replace(
        "login \"github\" {",
        "login \"github\" {\n    username \"oz\"",
    ));
    let res = doc_saved(&mut lsp);
    assert_eq!(res.recorded, ["github"]);
    let current = std::fs::read_to_string(&file).unwrap();
    saved(&current.replace("username \"oz\"", "username \"oz\"\n    url \"https://x\""));
    assert_eq!(doc_saved(&mut lsp).waiting, ["github"]);
    saved(&current);
    assert!(doc_saved(&mut lsp).waiting.is_empty());

    // Generate on a field with a value asks to replace it first (E3); a
    // cancelled replace seals nothing, and says so (not a refusal).
    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let mut lsp2 = connect_prompted(&kh, Class::Lsp, no.clone());
    let (g, _) = lsp2.call::<DocSeal>(&seal(SealHow::Generate), &[]).unwrap();
    assert_eq!(g.sealed, None);
    assert_eq!(
        no.shown.lock().unwrap()[0].title,
        "Replace the value of personal/github#password?"
    );
    // On an empty field it's silent.
    let mut p = seal(SealHow::Generate);
    p.field = "totp".into();
    let (g, _) = lsp2.call::<DocSeal>(&p, &[]).unwrap();
    assert!(g.sealed.unwrap().starts_with("skeletal:v1:"));
    assert_eq!(no.shown.lock().unwrap().len(), 1);
    // A cancelled entry seals nothing.
    let cancel = Arc::new(Scripted::default());
    let mut lsp3 = connect_prompted(&kh, Class::Lsp, cancel);
    let (c, _) = lsp3.call::<DocSeal>(&seal(SealHow::Set), &[]).unwrap();
    assert_eq!(c.sealed, None);
}

/// Every way a save can change a secret without this session's own seal
/// waits for "Accept" (E1): none of them is recorded silently.
#[test]
fn editor_saves_that_need_accept() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "one")],
    )
    .unwrap();
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let vault = vaults[0].id.clone();
    let file = home.0.join("personal.skel.kdl");
    let current = std::fs::read_to_string(&file).unwrap();
    let old = current
        .split("(sealed)\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap()
        .to_owned();
    let prompt = Arc::new(Scripted {
        value: Some("two"),
        ..Default::default()
    });
    let mut lsp = connect_prompted(&kh, Class::Lsp, prompt);
    let seal = |lsp: &mut Client, item: &str, field: &str, how| {
        lsp.call::<DocSeal>(
            &DocSealParams {
                vault: vault.clone(),
                item: item.into(),
                item_type: "login".into(),
                field: field.into(),
                how,
                recipe: None,
            },
            &[],
        )
        .unwrap()
        .0
        .sealed
        .unwrap()
    };
    let save = |lsp: &mut Client, text: &str| {
        std::fs::write(&file, text).unwrap();
        lsp.call::<DocSaved>(
            &DocSavedParams {
                vault: vault.clone(),
            },
            &[],
        )
        .unwrap()
        .0
    };
    let waits = |lsp: &mut Client, text: &str, why: &str| {
        let r = save(lsp, text);
        assert_eq!(r.waiting, ["github"], "{why}");
        assert!(r.recorded.is_empty(), "{why}");
        // Putting the file back clears it.
        assert!(save(lsp, &current).waiting.is_empty(), "{why}: back");
    };
    let a = seal(&mut lsp, "github", "password", SealHow::Set);
    let b = seal(&mut lsp, "github", "password", SealHow::Set);
    let sealed_line = format!("password (sealed)\"{old}\"");

    waits(
        &mut lsp,
        &current.replace(&sealed_line, "password \"two\""),
        "plain over sealed",
    );
    waits(
        &mut lsp,
        &current.replace(&sealed_line, "username \"oz\""),
        "secret removed",
    );
    waits(
        &mut lsp,
        &current.replace("login \"github\"", "note \"github\""),
        "type change",
    );
    waits(
        &mut lsp,
        &current.replace(
            &sealed_line,
            &format!("{sealed_line}\n    username (ref)\"personal/github#password\""),
        ),
        "a ref",
    );
    waits(
        &mut lsp,
        &current.replace(
            &sealed_line,
            &format!("{sealed_line}\n    pin (sealed)\"{a}\""),
        ),
        "a seal made for another field",
    );
    waits(
        &mut lsp,
        &current.replace(&sealed_line, &format!("password (sealed)\"{a}\" \"two\"")),
        "a seal plus another value",
    );
    // A seal made for another item.
    let r = save(
        &mut lsp,
        &format!("{current}\nlogin \"gitlab\" {{\n    password (sealed)\"{a}\"\n}}\n"),
    );
    assert_eq!(r.waiting, ["gitlab"]);
    assert!(save(&mut lsp, &current).waiting.is_empty());

    // Recording b makes a stale: same version, so it can't come back.
    let r = save(&mut lsp, &current.replace(&old, &b));
    assert_eq!(r.recorded, ["github"]);
    let current_b = std::fs::read_to_string(&file).unwrap();
    let r = save(&mut lsp, &current_b.replace(&b, &a));
    assert_eq!(r.waiting, ["github"], "stale seal");
    save(&mut lsp, &current_b);

    // Past the limit the oldest seal is forgotten, and then waits too.
    let first = seal(&mut lsp, "github", "totp", SealHow::Generate);
    let mut last = String::new();
    for _ in 0..crate::keyholder::MAX_EDITOR_SEALS {
        last = seal(&mut lsp, "github", "totp", SealHow::Generate);
    }
    let with = |s: &str| {
        current_b.replace(
            "login \"github\" {",
            &format!("login \"github\" {{\n    totp (sealed)\"{s}\""),
        )
    };
    assert_eq!(save(&mut lsp, &with(&first)).waiting, ["github"], "evicted");
    save(&mut lsp, &current_b);
    assert_eq!(save(&mut lsp, &with(&last)).recorded, ["github"]);

    // A field that got a value while the prompt was open isn't replaced
    // without the confirm (E3).
    let p = DocSealParams {
        vault: vault.clone(),
        item: "github".into(),
        item_type: "login".into(),
        field: "password".into(),
        how: SealHow::Generate,
        recipe: None,
    };
    let e = kh.lock().unwrap().doc_seal(&p, b"x", false).unwrap_err();
    assert_eq!(code(e), Code::Conflict);

    // Recipe limits.
    for r in [
        RecipeParams {
            words: Some(4),
            separator: Some("x".repeat(17)),
            ..Default::default()
        },
        RecipeParams {
            exclude: Some("x".repeat(257)),
            ..Default::default()
        },
    ] {
        let e = lsp
            .call::<DocSeal>(
                &DocSealParams {
                    vault: vault.clone(),
                    item: "github".into(),
                    item_type: "login".into(),
                    field: "pin".into(),
                    how: SealHow::Generate,
                    recipe: Some(r),
                },
                &[],
            )
            .unwrap_err();
        assert_eq!(code(e), Code::Invalid);
    }
}

/// The panel applet sees state and today's agent runs, can lock, and
/// nothing else.
#[test]
fn the_applet_sees_state_and_can_lock() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    let log = kh.lock().unwrap().audit_log().unwrap();
    let now = crate::keyholder::now();
    let run = |exe: &str, folder: &str, time: i64| skel_core::audit::Entry {
        time,
        class: "agent".into(),
        exe: exe.into(),
        method: "run.prepare".into(),
        target: Some(folder.into()),
        outcome: "ok".into(),
        ..Default::default()
    };
    log.record(run("/usr/bin/claude", "/home/oz/rnd/scrape", now - 60))
        .unwrap();
    log.record(run("/usr/bin/claude", "/home/oz/rnd/scrape", now - 30))
        .unwrap();
    log.record(run("/usr/bin/codex", "/home/oz/blog", now - 120))
        .unwrap();
    // Older than a day: not shown.
    log.record(run("/usr/bin/claude", "/home/oz/old", now - 2 * 86_400))
        .unwrap();

    let mut applet = connect(&kh, Class::Helper);
    let (s, _) = applet.call::<AppletStateGet>(&Empty {}, &[]).unwrap();
    assert!(s.initialised && !s.locked && !s.log_broken);
    assert_eq!(s.runs_today, 3);
    assert_eq!(s.agents.len(), 2);
    assert_eq!(
        (s.agents[0].agent.as_str(), s.agents[0].runs),
        ("claude", 2),
        "most recent first"
    );
    assert_eq!(s.agents[1].folder, "/home/oz/blog");
    // Never values, never the log itself.
    for refused in [
        applet
            .call::<ItemGet>(
                &ItemGetParams {
                    path: "personal/x".into(),
                    to: GetTo::Pipe,
                },
                &[],
            )
            .unwrap_err(),
        applet
            .call::<AuditList>(&AuditListParams::default(), &[])
            .unwrap_err(),
    ] {
        assert_eq!(code(refused), Code::Refused);
    }
    applet.call::<Lock>(&Empty {}, &[]).unwrap();
    let (s, _) = applet.call::<AppletStateGet>(&Empty {}, &[]).unwrap();
    assert!(s.locked);
    // Agents can't read it.
    let mut agent = connect(&kh, Class::Agent);
    assert_eq!(
        code(agent.call::<AppletStateGet>(&Empty {}, &[]).unwrap_err()),
        Code::Refused
    );
    // An edited log shows as damaged.
    let file = home.0.join("state").join("audit.log");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("/home/oz/blog", "/home/oz/blag", 1)).unwrap();
    let (s, _) = applet.call::<AppletStateGet>(&Empty {}, &[]).unwrap();
    assert!(s.log_broken);
}

/// V1: values on screen or clipboard, deletes, purges, backup restores and
/// agent rules all wait for a yes in skeletald's own window. No window,
/// or any other answer, is a refusal; `--yes` can't skip it.
#[test]
fn gestures_come_from_our_own_window() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let yes = Arc::new(Scripted::default());
    let mut c = connect_prompted(&kh, Class::Terminal, yes.clone());
    init(&mut c);
    put(
        &mut c,
        "personal/stripe",
        None,
        None,
        &[("value", "sk_live_SECRET42")],
    )
    .unwrap();
    let to = |to| ItemGetParams {
        path: "personal/stripe".into(),
        to,
    };
    for t in [GetTo::Screen, GetTo::Clipboard, GetTo::Pipe] {
        c.call::<ItemGet>(&to(t), &[]).unwrap();
    }
    c.call::<ItemDelete>(
        &PathParams {
            path: "personal/stripe".into(),
        },
        &[],
    )
    .unwrap();
    c.call::<ItemPurge>(
        &PathParams {
            path: "personal/stripe".into(),
        },
        &[],
    )
    .unwrap();
    let shown = yes.shown.lock().unwrap().clone();
    let titles: Vec<&str> = shown.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(
        titles,
        [
            "Show this value on screen?",
            "Copy this value?",
            "test wants a value",
            "Delete this item?",
            "Purge every old version?",
        ]
        .map(|t| t.replace("test", shown[2].title.trim_end_matches(" wants a value")))
    );
    for s in &shown {
        assert_eq!(s.names, ["personal/stripe"]);
        assert!(!s.choices[0].danger, "the safe choice first");
        // Never a value.
        assert!(!serde_json::to_string(s).unwrap().contains("SECRET42"));
    }
    assert!(shown[3].choices[1].danger && shown[4].choices[1].danger);

    // Saying no, closing it, or no window at all: refused, nothing done.
    put(&mut c, "personal/keep", None, None, &[("value", "v")]).unwrap();
    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let none = Arc::new(crate::prompt::NoPrompter("no desktop".into()));
    for p in [no as Arc<dyn crate::prompt::Prompter>, none] {
        let mut c = connect_prompted(&kh, Class::Terminal, p);
        for e in [
            c.call::<ItemDelete>(
                &PathParams {
                    path: "personal/keep".into(),
                },
                &[],
            )
            .unwrap_err(),
            c.call::<ItemGet>(
                &ItemGetParams {
                    path: "personal/keep".into(),
                    to: GetTo::Screen,
                },
                &[],
            )
            .unwrap_err(),
        ] {
            assert_eq!(code(e), Code::Refused);
        }
    }

    // A piped get answered "until locked" isn't asked again; a lock ends
    // it. Which is offered depends on the program running these tests:
    // one named by its file (see `peer::program`) gets "Always", which
    // outlives the lock; any other gets "Until locked".
    let until = Arc::new(Scripted::default());
    let mut p = connect_prompted(&kh, Class::Terminal, until.clone());
    assert_eq!(get(&mut p, "personal/keep").unwrap(), "v", "not deleted");
    get(&mut p, "personal/keep").unwrap();
    assert_eq!(until.shown.lock().unwrap().len(), 1);
    let offered = until.shown.lock().unwrap()[0]
        .choices
        .last()
        .unwrap()
        .id
        .clone();
    assert!(["lock", "always"].contains(&offered.as_str()), "{offered}");
    p.call::<Lock>(&Empty {}, &[]).unwrap();
    unlock(&mut p, b"correct horse").unwrap();
    get(&mut p, "personal/keep").unwrap();
    let asked = if offered == "always" { 1 } else { 2 };
    assert_eq!(until.shown.lock().unwrap().len(), asked);

    // Locked: no prompt, just "locked".
    p.call::<Lock>(&Empty {}, &[]).unwrap();
    assert_eq!(
        code(get(&mut p, "personal/keep").unwrap_err()),
        Code::Locked
    );
    assert_eq!(until.shown.lock().unwrap().len(), asked);

    // Agents are refused before any window opens.
    unlock(&mut p, b"correct horse").unwrap();
    let watch = Arc::new(Scripted::default());
    let mut agent = connect_prompted(&kh, Class::Agent, watch.clone());
    let e = agent
        .call::<ItemDelete>(
            &PathParams {
                path: "personal/keep".into(),
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(e), Code::Refused);
    assert!(watch.shown.lock().unwrap().is_empty());
}

/// E2 over the socket: a cancelled accept changes nothing, a yes puts in
/// force what was shown, discard puts the file back, and a change too
/// long to show in full is refused rather than cut.
#[test]
fn edited_rules_wait_for_your_ok() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    kh.lock().unwrap().set_mode(None, "off").unwrap();
    let rules = home.0.join("agents.skel.kdl");
    let text = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(&rules, text.replace("off", "auto")).unwrap();
    let pending = || kh.lock().unwrap().rules_pending().unwrap();

    // Other rule changes are refused before any window opens.
    let watch = Arc::new(Scripted::default());
    let mut c = connect_prompted(&kh, Class::Terminal, watch.clone());
    for e in [
        c.call::<RulesMode>(
            &RulesModeParams {
                mode: "ask".into(),
                default: true,
            },
            &[],
        )
        .unwrap_err(),
        c.call::<VaultSensitive>(
            &VaultSensitiveParams {
                vault: "personal".into(),
                on: true,
            },
            &[],
        )
        .unwrap_err(),
    ] {
        assert_eq!(code(e), Code::Conflict);
    }
    assert!(watch.shown.lock().unwrap().is_empty());

    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let mut c = connect_prompted(&kh, Class::Terminal, no.clone());
    let e = c.call::<RulesAccept>(&Empty {}, &[]).unwrap_err();
    assert_eq!(code(e), Code::Refused);
    assert_eq!(no.shown.lock().unwrap()[0].names, ["Default: Off to Auto"]);
    assert!(pending().is_some(), "still waiting");

    let yes = Arc::new(Scripted::default());
    let mut c = connect_prompted(&kh, Class::Terminal, yes);
    c.call::<RulesAccept>(&Empty {}, &[]).unwrap();
    assert!(pending().is_none());
    assert_eq!(
        code(c.call::<RulesAccept>(&Empty {}, &[]).unwrap_err()),
        Code::NotFound
    );

    // Discard: back to Auto, edits kept aside.
    let text = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(&rules, text.replace("auto", "off")).unwrap();
    c.call::<RulesDiscard>(&Empty {}, &[]).unwrap();
    assert_eq!(std::fs::read_to_string(&rules).unwrap(), text);
    assert!(pending().is_none());

    // A rule whose line can't be shown whole is refused, not cut.
    let mut file = rules_file(&kh);
    file.repos.push(skel_core::format::RepoRule {
        remote: format!("github.com/oz/{}", "x".repeat(120)),
        path: Some("/srv/x".into()),
        mode: Some(skel_core::format::Mode::Auto),
        ..Default::default()
    });
    std::fs::write(&rules, skel_core::format::agents_text(&file)).unwrap();
    assert!(pending().is_some());
    let watch = Arc::new(Scripted::default());
    let mut c = connect_prompted(&kh, Class::Terminal, watch.clone());
    let e = c.call::<RulesAccept>(&Empty {}, &[]).unwrap_err();
    assert_eq!(code(e), Code::Invalid);
    assert!(watch.shown.lock().unwrap().is_empty());

    // Agents can do neither.
    let mut a = connect(&kh, Class::Agent);
    for e in [
        a.call::<RulesAccept>(&Empty {}, &[]).unwrap_err(),
        a.call::<RulesDiscard>(&Empty {}, &[]).unwrap_err(),
    ] {
        assert_eq!(code(e), Code::Refused);
    }
}

/// agents.skel.kdl as it is now, parsed.
fn rules_file(kh: &Arc<Mutex<Keyholder>>) -> skel_core::format::AgentsFile {
    let path = kh.lock().unwrap().home().root().join("agents.skel.kdl");
    let text = std::fs::read_to_string(path).unwrap();
    match skel_core::format::parse(&text).unwrap().file {
        skel_core::format::SkelFile::Agents(a) => a,
        _ => unreachable!(),
    }
}

/// R2: a sensitive vault asks once per agent session, whatever the mode;
/// an MCP server command asks once, and again when it changes; a piped
/// get from a sensitive vault always asks.
#[test]
fn sensitive_vaults_and_mcp_servers_ask_once() {
    use crate::gesture::{AskState, Piped};
    use skel_core::policy::Class as C;
    use zeroize::Zeroizing;
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut kh = kh.lock().unwrap();
    kh.init("personal", b"correct horse").unwrap();
    kh.put(
        &ItemPutParams {
            path: "personal/openai".into(),
            env: Some("OPENAI_API_KEY".into()),
            values: Some(0),
            ..ItemPutParams::default()
        },
        vec![("value".into(), Zeroizing::new(b"sk-live-123456".to_vec()))],
    )
    .unwrap();
    let repo = home.0.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:oz/demo.git\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
    )
    .unwrap();
    kh.rules_allow(&repo, &["OPENAI_API_KEY".into()], None)
        .unwrap();
    kh.rules_mode(&repo, "auto").unwrap();
    let argv: Vec<String> = vec!["npm".into(), "test".into()];
    let claude = Some((10, 1));
    let state = |kh: &mut Keyholder, s, mcp, argv: &[String]| {
        kh.ask_state(&repo, &[], argv, s, mcp).unwrap()
    };
    let run = |kh: &mut Keyholder, s, mcp, argv: &[String]| {
        kh.run_prepare_asked(&repo, C::Agent, &[], argv, None, s, mcp)
    };

    // Auto, nothing sensitive: nothing to ask.
    assert_eq!(state(&mut kh, claude, false, &argv), AskState::NotAsked);
    run(&mut kh, claude, false, &argv).unwrap();

    // Sensitive: asks once per agent session, and says which vault.
    kh.set_sensitive("personal", true).unwrap();
    assert!(kh.vaults().unwrap()[0].sensitive);
    let AskState::Needed(a) = state(&mut kh, claude, false, &argv) else {
        panic!("asks");
    };
    assert!(!a.command && !a.mcp);
    assert_eq!(a.sensitive[0].1, "personal");
    assert_eq!(
        code(run(&mut kh, claude, false, &argv).unwrap_err()),
        Code::Refused
    );
    let id = a.sensitive[0].0.clone();
    kh.remember_sensitive((10, 1), std::slice::from_ref(&id));
    assert_eq!(state(&mut kh, claude, false, &argv), AskState::Approved);
    run(&mut kh, claude, false, &argv).unwrap();
    // Any command, same session; another session asks again.
    run(&mut kh, claude, false, &["make".into()]).unwrap();
    assert_eq!(
        code(run(&mut kh, Some((11, 1)), false, &argv).unwrap_err()),
        Code::Refused
    );
    assert_eq!(
        code(run(&mut kh, None, false, &argv).unwrap_err()),
        Code::Refused
    );
    // Gone with the lock.
    kh.lock();
    kh.unlock_password(b"correct horse").unwrap();
    assert!(matches!(
        state(&mut kh, claude, false, &argv),
        AskState::Needed(_)
    ));
    kh.remember_sensitive((10, 1), std::slice::from_ref(&id));

    // A piped get from a sensitive vault always asks, even for a want
    // this repo may have, even "until locked".
    let piped = Piped {
        program: "/usr/bin/bash\0bash".into(),
        folder: repo.display().to_string(),
        path: "personal/openai".into(),
    };
    assert!(!kh.piped_ok(&repo, &piped, true, None).unwrap());
    kh.remember_piped(piped.clone());
    assert!(!kh.piped_ok(&repo, &piped, true, None).unwrap());

    // MCP servers: a new command asks once, and is kept in home rules.
    let server: Vec<String> = vec!["npx".into(), "-y".into(), "@x/server".into()];
    let AskState::Needed(a) = state(&mut kh, claude, true, &server) else {
        panic!("asks");
    };
    assert!(a.mcp && !a.command && a.sensitive.is_empty());
    assert_eq!(
        code(run(&mut kh, claude, true, &server).unwrap_err()),
        Code::Refused
    );
    kh.remember_mcp(&repo, &server, &a.names).unwrap();
    assert_eq!(state(&mut kh, claude, true, &server), AskState::Approved);
    run(&mut kh, claude, true, &server).unwrap();
    let text = std::fs::read_to_string(home.0.join("agents.skel.kdl")).unwrap();
    assert!(
        text.contains("mcp \"npx\" \"-y\" \"@x/server\" wants=\"OPENAI_API_KEY\""),
        "{text}"
    );
    // More wants ask again, even for an OK'd command; the same ones don't.
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\nwant \"GH_TOKEN\"\n",
    )
    .unwrap();
    assert!(matches!(
        state(&mut kh, claude, true, &server),
        AskState::NotAsked | AskState::Needed(_)
    ));
    assert_eq!(
        code(run(&mut kh, claude, true, &server).unwrap_err()),
        Code::Refused
    );
    std::fs::write(
        repo.join("skeletal.kdl"),
        "skeletal format=1\n\nwant \"OPENAI_API_KEY\"\n",
    )
    .unwrap();
    run(&mut kh, claude, true, &server).unwrap();
    // Kept across a lock, unlike the session OK.
    kh.lock();
    kh.unlock_password(b"correct horse").unwrap();
    let AskState::Needed(a) = state(&mut kh, claude, true, &server) else {
        panic!("still asks for the sensitive vault");
    };
    assert!(!a.mcp && !a.sensitive.is_empty());
    kh.set_sensitive("personal", false).unwrap();
    assert_eq!(state(&mut kh, claude, true, &server), AskState::Approved);
    // A changed command asks again.
    let changed: Vec<String> = vec!["npx".into(), "-y".into(), "@x/server@2".into()];
    assert!(matches!(state(&mut kh, claude, true, &changed), AskState::Needed(a) if a.mcp));
    // In Ask mode, an OK'd MCP server doesn't ask per launch.
    kh.rules_mode(&repo, "ask").unwrap();
    assert_eq!(state(&mut kh, claude, true, &server), AskState::Approved);
    run(&mut kh, claude, true, &server).unwrap();
    // A new server using a sensitive vault: one prompt for both, titled
    // for the server and naming the vault. Saying no keeps nothing.
    kh.rules_mode(&repo, "auto").unwrap();
    kh.set_sensitive("personal", true).unwrap();
    let fresh = Some((12, 1));
    let AskState::Needed(a) = state(&mut kh, fresh, true, &changed) else {
        panic!("asks");
    };
    assert!(a.mcp && !a.command && a.sensitive.len() == 1);
    let (s1, _s2) = UnixStream::pair().unwrap();
    let mut me = crate::peer::inspect(&s1, "", &Default::default()).unwrap();
    me.agent = Some("claude".into());
    let show = crate::gesture::run_show(&me, &repo, &changed, &a);
    assert!(show.title.contains("MCP server"), "{}", show.title);
    assert!(
        show.detail
            .as_deref()
            .unwrap()
            .contains("personal, a sensitive vault")
    );
    let deny = Scripted {
        answer: Some("deny"),
        ..Default::default()
    };
    let e = crate::gesture::ask(&deny, show).unwrap_err();
    assert_eq!(e.kind(), Some(Code::Refused));
    assert_eq!(state(&mut kh, fresh, true, &changed), AskState::Needed(a));
    assert_eq!(
        code(run(&mut kh, fresh, true, &changed).unwrap_err()),
        Code::Refused
    );
    // Off still refuses it.
    kh.rules_mode(&repo, "off").unwrap();
    assert_eq!(state(&mut kh, claude, true, &server), AskState::NotAsked);
    assert_eq!(
        code(run(&mut kh, claude, true, &server).unwrap_err()),
        Code::Refused
    );
}

/// `skel want`: every repo's asks with where each is approved from;
/// approve from elsewhere (with the prompt), revoke even for a repo that's
/// gone. `skel agents`: runs, refusals and value names per agent and
/// folder, with the mode there now. Agents can't call any of it.
#[test]
fn want_and_agents_lists() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/openai",
        None,
        Some("OPENAI_API_KEY"),
        &[("value", "sk-live-123456")],
    )
    .unwrap();
    let clone = |name: &str, wants: &str| {
        let repo = home.0.join(name);
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(
            repo.join(".git/config"),
            format!("[remote \"origin\"]\n\turl = git@github.com:oz/{name}.git\n"),
        )
        .unwrap();
        std::fs::write(
            repo.join("skeletal.kdl"),
            format!("skeletal format=1\n\nwant {wants}\n"),
        )
        .unwrap();
        repo
    };
    let a = clone("a", "\"OPENAI_API_KEY\" \"STRIPE_KEY\"");
    let b = clone("b", "\"OPENAI_API_KEY\"");
    kh.lock()
        .unwrap()
        .rules_allow(&b, &["OPENAI_API_KEY".into()], None)
        .unwrap();

    // Approve for `a` from outside it: the prompt names a's folder.
    let shown = Arc::new(Scripted::default());
    let mut p = connect_prompted(&kh, Class::Terminal, shown.clone());
    p.call::<RulesAllow>(
        &RulesAllowParams {
            names: vec!["OPENAI_API_KEY".into()],
            vault: None,
            folder: Some(a.display().to_string()),
        },
        &[],
    )
    .unwrap();
    let detail = shown.shown.lock().unwrap()[0].detail.clone().unwrap();
    assert!(detail.ends_with("/a"), "{detail}");
    // A relative folder is refused.
    let e = p
        .call::<RulesAllow>(
            &RulesAllowParams {
                names: vec!["OPENAI_API_KEY".into()],
                vault: None,
                folder: Some("a".into()),
            },
            &[],
        )
        .unwrap_err();
    assert_eq!(code(e), Code::Invalid);
    let allow_at = |c: &mut Client, folder: String| {
        c.call::<RulesAllow>(
            &RulesAllowParams {
                names: vec!["STRIPE_KEY".into()],
                vault: None,
                folder: Some(folder),
            },
            &[],
        )
    };
    // `..` is refused, however it resolves.
    let dotted = format!("{}/sub/..", a.display());
    assert_eq!(code(allow_at(&mut p, dotted).unwrap_err()), Code::Invalid);
    // A subfolder approves for the repo above it, and the prompt says
    // which: the root, not the folder typed. (No STRIPE_KEY item, so it
    // stops at NotFound after resolving.)
    std::fs::create_dir_all(a.join("sub")).unwrap();
    let before = shown.shown.lock().unwrap().len();
    let e = allow_at(&mut p, a.join("sub").display().to_string()).unwrap_err();
    assert_eq!(code(e), Code::NotFound, "no item exports STRIPE_KEY");
    assert_eq!(shown.shown.lock().unwrap().len(), before, "nothing shown");
    put(
        &mut t,
        "personal/stripe",
        None,
        Some("STRIPE_KEY"),
        &[("value", "sk_test_1")],
    )
    .unwrap();
    allow_at(&mut p, a.join("sub").display().to_string()).unwrap();
    let d = shown
        .shown
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .detail
        .clone()
        .unwrap();
    assert!(d.ends_with("/a"), "{d}");

    let (ws, _) = t.call::<WantList>(&Empty {}, &[]).unwrap();
    let row = |repo: &str, name: &str| {
        ws.iter()
            .find(|w| w.repo.ends_with(repo) && w.name == name)
            .cloned()
            .unwrap_or_else(|| panic!("{repo} {name} in {ws:?}"))
    };
    assert_eq!(
        row("oz/a", "OPENAI_API_KEY").vault.as_deref(),
        Some("personal")
    );
    assert_eq!(row("oz/a", "STRIPE_KEY").vault.as_deref(), Some("personal"));
    assert_eq!(row("oz/b", "OPENAI_API_KEY").wanted, Some(true));
    assert_eq!(row("oz/a", "OPENAI_API_KEY").folder.as_deref(), a.to_str());

    // b stops asking, then disappears: its approval still lists, and
    // can still be revoked.
    std::fs::write(b.join("skeletal.kdl"), "skeletal format=1\n").unwrap();
    let (ws, _) = t.call::<WantList>(&Empty {}, &[]).unwrap();
    let w = ws.iter().find(|w| w.repo.ends_with("oz/b")).unwrap();
    assert_eq!(w.wanted, Some(false));
    std::fs::remove_dir_all(&b).unwrap();
    let (ws, _) = t.call::<WantList>(&Empty {}, &[]).unwrap();
    let w = ws
        .iter()
        .find(|w| w.repo.ends_with("oz/b"))
        .unwrap()
        .clone();
    assert_eq!((w.wanted, w.vault.as_deref()), (None, Some("personal")));
    let revoke = |c: &mut Client, w: &WantInfo, name: &str| {
        c.call::<WantRevoke>(
            &WantRevokeParams {
                repo: w.repo.clone(),
                folder: w.folder.clone(),
                names: vec![name.into()],
            },
            &[],
        )
    };
    // Not while agents.skel.kdl has edits you haven't accepted.
    let rules_path = home.0.join("agents.skel.kdl");
    let kept = std::fs::read_to_string(&rules_path).unwrap();
    std::fs::write(&rules_path, format!("{kept}\n// edited\n")).unwrap();
    assert_eq!(
        code(revoke(&mut t, &w, "OPENAI_API_KEY").unwrap_err()),
        Code::Conflict
    );
    std::fs::write(&rules_path, &kept).unwrap();
    revoke(&mut t, &w, "OPENAI_API_KEY").unwrap();
    let (ws, _) = t.call::<WantList>(&Empty {}, &[]).unwrap();
    assert!(!ws.iter().any(|x| x.repo.ends_with("oz/b")), "{ws:?}");
    // Revoking one name leaves the repo's others.
    let wa = row("oz/a", "STRIPE_KEY");
    revoke(&mut t, &wa, "STRIPE_KEY").unwrap();
    let (ws, _) = t.call::<WantList>(&Empty {}, &[]).unwrap();
    let left: Vec<_> = ws
        .iter()
        .filter(|x| x.repo.ends_with("oz/a"))
        .map(|x| (x.name.as_str(), x.vault.as_deref()))
        .collect();
    assert_eq!(
        left,
        [("OPENAI_API_KEY", Some("personal")), ("STRIPE_KEY", None)]
    );
    // Revoking what isn't approved says so.
    assert_eq!(
        code(revoke(&mut t, &w, "OPENAI_API_KEY").unwrap_err()),
        Code::NotFound
    );

    // Agent runs, from the audit log, with the mode in force now.
    let log = kh.lock().unwrap().audit_log().unwrap();
    let now = crate::keyholder::now();
    let a_dir = a.display().to_string();
    let run = |outcome: &str, names: &[&str], time: i64| skel_core::audit::Entry {
        time,
        class: "agent".into(),
        exe: "/usr/bin/claude".into(),
        method: "run.prepare".into(),
        target: Some(a_dir.clone()),
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        outcome: outcome.into(),
        ..Default::default()
    };
    log.record(run("ok", &["OPENAI_API_KEY"], now - 60))
        .unwrap();
    log.record(run("ok", &["OPENAI_API_KEY"], now - 30))
        .unwrap();
    log.record(run("SKEL-E320", &[], now - 10)).unwrap();
    // A locked service isn't a refusal.
    log.record(run("SKEL-E310", &[], now - 5)).unwrap();
    log.record(run("ok", &["OLD"], now - 3 * 86_400)).unwrap();
    // No folder in the entry: no repo or mode is guessed for it.
    let mut nowhere = run("ok", &[], now - 20);
    nowhere.exe = "/usr/bin/codex".into();
    nowhere.target = None;
    log.record(nowhere).unwrap();
    let (rows, _) = t
        .call::<AgentsList>(&AgentsListParams::default(), &[])
        .unwrap();
    assert_eq!(rows.len(), 2);
    let codex = rows.iter().find(|r| r.agent == "codex").unwrap();
    assert_eq!((codex.repo.as_ref(), codex.mode.as_ref()), (None, None));
    let r = rows.iter().find(|r| r.agent == "claude").unwrap();
    assert_eq!((r.agent.as_str(), r.runs, r.refused), ("claude", 2, 1));
    assert_eq!(r.values, ["OPENAI_API_KEY"]);
    assert_eq!(r.mode.as_deref(), Some("ask"));
    assert!(r.repo.as_deref().unwrap().ends_with("oz/a"));
    // Further back, the old run counts too.
    let (rows, _) = t
        .call::<AgentsList>(
            &AgentsListParams {
                since: Some(now - 7 * 86_400),
            },
            &[],
        )
        .unwrap();
    let r = rows.iter().find(|r| r.agent == "claude").unwrap();
    assert_eq!(r.values, ["OLD", "OPENAI_API_KEY"]);

    // None of it for agents.
    let mut agent = connect(&kh, Class::Agent);
    assert_eq!(
        code(agent.call::<WantList>(&Empty {}, &[]).unwrap_err()),
        Code::Refused
    );
    assert_eq!(
        code(revoke(&mut agent, &w, "OPENAI_API_KEY").unwrap_err()),
        Code::Refused
    );
    assert_eq!(
        code(
            agent
                .call::<AgentsList>(&AgentsListParams::default(), &[])
                .unwrap_err()
        ),
        Code::Refused
    );
}

/// The search popup won't copy an item whose seal is broken, or save
/// over it.
#[test]
fn the_popup_leaves_flagged_items_alone() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/bank",
        Some("login"),
        None,
        &[("password", "hunter2")],
    )
    .unwrap();
    let url = ItemPutParams {
        path: "personal/bank".into(),
        plain: [("url".to_owned(), "https://bank.example".to_owned())].into(),
        ..ItemPutParams::default()
    };
    t.call::<ItemPut>(&url, &[]).unwrap();
    let f = home.0.join("personal.skel.kdl");
    let text = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, text.replace("bank.example", "bank-example.evil")).unwrap();

    let seen = Arc::new(Scripted::default());
    let mut p = connect_prompted(&kh, Class::Popup, seen.clone());
    let get = ItemGetParams {
        path: "personal/bank#password".into(),
        to: GetTo::Clipboard,
    };
    assert_eq!(
        code(p.call::<ItemGet>(&get, &[]).unwrap_err()),
        Code::Tampered
    );
    // Confirming is the editor's job, not the popup's.
    assert_eq!(
        code(p.call::<ItemPut>(&url, &[]).unwrap_err()),
        Code::Refused
    );
    assert!(seen.shown.lock().unwrap().is_empty());
}

/// The search popup (M3): copies with no extra prompt (Oz, Q1), asks for
/// Show and for sensitive vaults, and edits only fields an item has (D38).
#[test]
fn the_popup_copies_and_edits_fields() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "hunter2")],
    )
    .unwrap();
    let user = ItemPutParams {
        path: "personal/github".into(),
        plain: [("username".to_owned(), "oz".to_owned())].into(),
        ..ItemPutParams::default()
    };
    t.call::<ItemPut>(&user, &[]).unwrap();

    let seen = Arc::new(Scripted::default());
    let mut p = connect_prompted(&kh, Class::Popup, seen.clone());
    assert_eq!(p.hello.as_ref().unwrap().caller_class, CallerClass::Popup);
    let (items, _) = p.call::<ItemList>(&ItemListParams::default(), &[]).unwrap();
    assert_eq!(items.len(), 1);
    p.call::<VaultList>(&Empty {}, &[]).unwrap();
    let get = |p: &mut Client, to| {
        p.call::<ItemGet>(
            &ItemGetParams {
                path: "personal/github".into(),
                to,
            },
            &[],
        )
        .map(|(_, fds)| String::from_utf8(secret::from_fd(&fds[0]).unwrap().to_vec()).unwrap())
    };
    let titles = |s: &Scripted| -> Vec<String> {
        s.shown
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.title.clone())
            .collect()
    };

    // Enter copies: no prompt.
    assert_eq!(get(&mut p, GetTo::Clipboard).unwrap(), "hunter2");
    assert!(titles(&seen).is_empty());
    // Show asks; a pipe isn't the popup's to take.
    assert_eq!(get(&mut p, GetTo::Screen).unwrap(), "hunter2");
    assert_eq!(titles(&seen), ["Show this value?"]);
    assert_eq!(code(get(&mut p, GetTo::Pipe).unwrap_err()), Code::Refused);

    // Saves existing fields, sealed as sealed and plain as plain.
    let save = |p: &mut Client, params: ItemPutParams, values: &[(&str, &str)]| {
        let enc = secret::encode_pairs(values.iter().map(|(k, v)| (*k, v.as_bytes()))).unwrap();
        let fd = secret::to_fd(&enc).unwrap();
        let params = ItemPutParams {
            values: (!values.is_empty()).then_some(0),
            ..params
        };
        let fds = if values.is_empty() {
            vec![]
        } else {
            vec![fd.as_fd()]
        };
        p.call::<ItemPut>(&params, &fds).map(|_| ())
    };
    let item = || ItemPutParams {
        path: "personal/github".into(),
        ..ItemPutParams::default()
    };
    save(&mut p, item(), &[("password", "correct horse")]).unwrap();
    assert_eq!(get(&mut p, GetTo::Clipboard).unwrap(), "correct horse");
    let plain = |k: &str, v: &str| ItemPutParams {
        plain: [(k.to_owned(), v.to_owned())].into(),
        ..item()
    };
    save(&mut p, plain("username", "oz2"), &[]).unwrap();

    // Nothing structural.
    let refused = |r: Result<(), skel_proto::RpcError>| code(r.unwrap_err());
    // A sealed field written plain, or a plain one sealed.
    assert_eq!(
        refused(save(&mut p, plain("password", "x"), &[])),
        Code::Refused
    );
    assert_eq!(
        refused(save(&mut p, item(), &[("username", "x")])),
        Code::Refused
    );
    // New fields, new items, type or env changes.
    assert_eq!(
        refused(save(&mut p, plain("note", "x"), &[])),
        Code::Refused
    );
    assert_eq!(
        refused(save(&mut p, item(), &[("pin", "1")])),
        Code::Refused
    );
    let new = ItemPutParams {
        path: "personal/new".into(),
        ..ItemPutParams::default()
    };
    assert_eq!(
        refused(save(&mut p, new, &[("value", "x")])),
        Code::NotFound
    );
    let created = ItemPutParams {
        create: true,
        ..item()
    };
    assert_eq!(
        refused(save(&mut p, created, &[("password", "x")])),
        Code::Refused
    );
    let env = ItemPutParams {
        env: Some("GITHUB".into()),
        ..plain("username", "oz")
    };
    assert_eq!(refused(save(&mut p, env, &[])), Code::Refused);
    // Deleting isn't the popup's either.
    let del = PathParams {
        path: "personal/github".into(),
    };
    assert_eq!(
        code(p.call::<ItemDelete>(&del, &[]).unwrap_err()),
        Code::Refused
    );
    assert_eq!(titles(&seen), ["Show this value?"]);

    // A sensitive vault asks for a copy and a save.
    t.call::<VaultSensitive>(
        &VaultSensitiveParams {
            vault: "personal".into(),
            on: true,
        },
        &[],
    )
    .unwrap();
    assert_eq!(get(&mut p, GetTo::Clipboard).unwrap(), "correct horse");
    save(&mut p, item(), &[("password", "again")]).unwrap();
    assert_eq!(
        titles(&seen),
        ["Show this value?", "Copy this value?", "Save this change?"]
    );
    // A change the popup may not make is refused before anyone is asked.
    assert_eq!(
        refused(save(&mut p, plain("note", "x"), &[])),
        Code::Refused
    );
    assert_eq!(titles(&seen).len(), 3);
    // Saying no to either: nothing happens.
    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let mut p = connect_prompted(&kh, Class::Popup, no);
    assert_eq!(
        code(get(&mut p, GetTo::Clipboard).unwrap_err()),
        Code::Refused
    );
    assert_eq!(
        refused(save(&mut p, item(), &[("password", "nope")])),
        Code::Refused
    );
    assert_eq!(
        get(&mut connect(&kh, Class::Terminal), GetTo::Pipe).unwrap(),
        "again"
    );

    // Edited outside Skeletal: no edits from the popup.
    let f = home.0.join("personal.skel.kdl");
    let text = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, text.replace("oz2", "evil")).unwrap();
    let mut p = connect(&kh, Class::Popup);
    assert_eq!(
        refused(save(&mut p, plain("username", "oz"), &[])),
        Code::Refused
    );
}

/// "Accept these changes" in the editor: Skeletal's own prompt lists what
/// changed, by name; yes trusts the item, sealing changed values again at
/// a new version; a value sealed for another field is refused (E1).
#[test]
fn editor_accepts_changes_with_a_gesture() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "first-9Xq")],
    )
    .unwrap();
    let file = home.0.join("personal.skel.kdl");
    let sealed_of = |text: &str, item: &str| {
        text.split(&format!("login \"{item}\""))
            .nth(1)
            .and_then(|r| r.split("(sealed)\"").nth(1))
            .and_then(|r| r.split('"').next())
            .unwrap()
            .to_owned()
    };
    let v1 = sealed_of(&std::fs::read_to_string(&file).unwrap(), "github");
    put(
        &mut t,
        "personal/github",
        None,
        None,
        &[("password", "two")],
    )
    .unwrap();
    put(
        &mut t,
        "personal/gitlab",
        Some("login"),
        None,
        &[("password", "other")],
    )
    .unwrap();
    let current = std::fs::read_to_string(&file).unwrap();
    let v2 = sealed_of(&current, "github");
    let gitlab = sealed_of(&current, "gitlab");
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let p = DocAcceptParams {
        vault: vaults[0].id.clone(),
        item: "github".into(),
    };

    // Nothing to accept: yes, without a prompt.
    let quiet = Arc::new(Scripted::default());
    let mut lsp = connect_prompted(&kh, Class::Lsp, quiet.clone());
    assert!(lsp.call::<DocAccept>(&p, &[]).unwrap().0.accepted);
    assert!(quiet.shown.lock().unwrap().is_empty());

    // A rollback to the first value, plus a plain field, made by hand.
    std::fs::write(
        &file,
        current.replace(&v2, &v1).replace(
            "login \"github\" {",
            "login \"github\" {\n    username \"oz\"",
        ),
    )
    .unwrap();
    assert!(get(&mut t, "personal/github#password").is_err(), "flagged");
    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let mut lsp_no = connect_prompted(&kh, Class::Lsp, no.clone());
    assert!(!lsp_no.call::<DocAccept>(&p, &[]).unwrap().0.accepted);
    {
        let shown = no.shown.lock().unwrap();
        assert_eq!(shown[0].title, "Accept these changes to personal/github?");
        assert_eq!(
            shown[0].names,
            ["github#username: added", "github#password: sealed value"]
        );
        assert!(!format!("{:?}", shown[0]).contains("first-9Xq"));
    }
    assert!(
        get(&mut t, "personal/github#password").is_err(),
        "still flagged"
    );

    // The file changed after the prompt showed: refused.
    let e = kh.lock().unwrap().doc_accept(&p, &[0; 32]).unwrap_err();
    assert_eq!(code(e), Code::Conflict);

    assert!(lsp.call::<DocAccept>(&p, &[]).unwrap().0.accepted);
    assert_eq!(
        get(&mut t, "personal/github#password").unwrap(),
        "first-9Xq"
    );
    let now = std::fs::read_to_string(&file).unwrap();
    let v3 = sealed_of(&now, "github");
    assert!(v3 != v1 && v3 != v2, "sealed again at a new version");
    assert!(now.contains("username \"oz\""));
    let (h, _) = t
        .call::<ItemHistory>(
            &PathParams {
                path: "personal/github#password".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(h.len(), 3);

    // A value sealed for another item never opens here.
    std::fs::write(&file, now.replace(&v3, &gitlab)).unwrap();
    let e = lsp.call::<DocAccept>(&p, &[]).unwrap_err();
    assert!(e.message.contains("set it again"), "{}", e.message);
    assert_eq!(code(e), Code::Invalid);
    // Agents can't.
    let mut agent = connect(&kh, Class::Agent);
    assert_eq!(
        code(agent.call::<DocAccept>(&p, &[]).unwrap_err()),
        Code::Refused
    );
}

/// "Accept these changes" refuses, writing nothing and asking nothing,
/// when it can't show or check every change; a recipe-only change is
/// named as one, and the value isn't sealed again.
#[test]
fn editor_accept_refusals_and_recipes() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "pw-7Zr"), ("token", "tok-7Zr")],
    )
    .unwrap();
    put(
        &mut t,
        "personal/gitlab",
        Some("login"),
        None,
        &[("password", "x")],
    )
    .unwrap();
    let file = home.0.join("personal.skel.kdl");
    let base = std::fs::read_to_string(&file).unwrap();
    let sealed_of = |item: &str, field: &str| {
        base.split(&format!("login \"{item}\""))
            .nth(1)
            .and_then(|r| r.split(&format!("{field} (sealed)\"")).nth(1))
            .and_then(|r| r.split('"').next())
            .unwrap()
            .to_owned()
    };
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let p = DocAcceptParams {
        vault: vaults[0].id.clone(),
        item: "github".into(),
    };
    let asked = Arc::new(Scripted::default());
    let mut lsp = connect_prompted(&kh, Class::Lsp, asked.clone());
    let github = "login \"github\" {";
    let long = "a".repeat(100);
    let refused = [
        // The second sealed value is gitlab's: the whole accept fails.
        (
            base.replace(
                &sealed_of("github", "token"),
                &sealed_of("gitlab", "password"),
            ),
            "set it again",
        ),
        // More change lines than the prompt shows.
        (
            base.replace(
                github,
                &format!(
                    "{github}\n{}",
                    (0..=skel_proto::prompt::MAX_NAMES)
                        .map(|i| format!("    f{i} \"x\"\n"))
                        .collect::<String>()
                ),
            ),
            "too many changes",
        ),
        // A change line longer than the prompt shows.
        (
            base.replace(
                github,
                &format!("{github}\n    link (ref)\"personal/{long}#password\""),
            ),
            "too many changes",
        ),
        // A newer Skeletal's file.
        (base.replace("format=1", "format=2"), "newer Skeletal"),
    ];
    for (text, why) in refused {
        std::fs::write(&file, &text).unwrap();
        let e = lsp.call::<DocAccept>(&p, &[]).unwrap_err();
        assert!(e.message.contains(why), "{why}: {}", e.message);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    }
    assert!(asked.shown.lock().unwrap().is_empty(), "never asked");
    std::fs::write(&file, &base).unwrap();

    // Not one of your vaults.
    let other = DocAcceptParams {
        vault: "vlt_2a2a2a2a2a2a2a2a2a2a2a2a2a".into(),
        item: "github".into(),
    };
    assert!(lsp.call::<DocAccept>(&other, &[]).is_err());

    // A recipe added by hand: named as a recipe change, value kept as is.
    let pw = sealed_of("github", "password");
    let recipe = base.replace(
        &format!("password (sealed)\"{pw}\""),
        &format!("password (sealed)\"{pw}\" {{\n        generate length=40\n    }}"),
    );
    assert_ne!(recipe, base);
    std::fs::write(&file, &recipe).unwrap();
    assert!(get(&mut t, "personal/github#password").is_err(), "flagged");
    assert!(lsp.call::<DocAccept>(&p, &[]).unwrap().0.accepted);
    assert_eq!(
        asked.shown.lock().unwrap()[0].names,
        ["github#password: recipe changed"]
    );
    let now = std::fs::read_to_string(&file).unwrap();
    assert!(now.contains(&pw), "not sealed again");
    assert!(now.contains("generate length=40"));
    assert_eq!(get(&mut t, "personal/github#password").unwrap(), "pw-7Zr");

    // Locked: refused.
    t.call::<Lock>(&Empty {}, &[]).unwrap();
    let e = lsp.call::<DocAccept>(&p, &[]).unwrap_err();
    assert_eq!(code(e), Code::Locked);
}

/// Rename (E4): values are sealed again under the new name, refs follow,
/// and anything that can't be updated safely refuses the whole rename.
#[test]
fn renames_reseal_and_move_refs() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "pw-4Kd"), ("token", "tk-4Kd")],
    )
    .unwrap();
    put(
        &mut t,
        "personal/gitlab",
        Some("login"),
        None,
        &[("password", "gl-4Kd")],
    )
    .unwrap();
    let file = home.0.join("personal.skel.kdl");
    let (vaults, _) = t.call::<VaultList>(&Empty {}, &[]).unwrap();
    let vid = vaults[0].id.clone();
    let asked = Arc::new(Scripted::default());
    let mut lsp = connect_prompted(&kh, Class::Lsp, asked.clone());
    // Refs to github, written by hand and accepted.
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        format!(
            "{text}\nnote \"links\" {{\n    a (ref)\"personal/github#password\"\n    b (ref)\"personal/github\"\n}}\n"
        ),
    )
    .unwrap();
    let accept = |lsp: &mut Client, item: &str| {
        let p = DocAcceptParams {
            vault: vid.clone(),
            item: item.into(),
        };
        assert!(lsp.call::<DocAccept>(&p, &[]).unwrap().0.accepted);
    };
    accept(&mut lsp, "links");
    let before = std::fs::read_to_string(&file).unwrap();
    let rename = |lsp: &mut Client, item: &str, to: &str| {
        lsp.call::<DocRename>(
            &DocRenameParams {
                vault: vid.clone(),
                item: item.into(),
                to: to.into(),
            },
            &[],
        )
    };

    // Refused, changing nothing: a name taken, no such item, a bad name.
    assert_eq!(
        code(rename(&mut lsp, "github", "gitlab").unwrap_err()),
        Code::Exists
    );
    assert_eq!(
        code(rename(&mut lsp, "nope", "x").unwrap_err()),
        Code::NotFound
    );
    assert_eq!(
        code(rename(&mut lsp, "github", "a/b").unwrap_err()),
        Code::Invalid
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // No in Skeletal's prompt: nothing changes.
    let no = Arc::new(Scripted {
        answer: Some("cancel"),
        ..Default::default()
    });
    let mut lsp_no = connect_prompted(&kh, Class::Lsp, no.clone());
    assert!(
        rename(&mut lsp_no, "github", "gh")
            .unwrap()
            .0
            .vaults
            .is_empty()
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    {
        let shown = no.shown.lock().unwrap();
        assert_eq!(shown[0].title, "Rename personal/github to personal/gh?");
        assert_eq!(shown[0].names, ["personal/links"]);
    }

    let (r, _) = rename(&mut lsp, "github", "gh").unwrap();
    assert_eq!(r.vaults, std::slice::from_ref(&vid));
    let now = std::fs::read_to_string(&file).unwrap();
    assert!(now.contains("login \"gh\" {"), "{now}");
    assert!(!now.contains("\"github"), "{now}");
    assert!(now.contains("a (ref)\"personal/gh#password\""), "{now}");
    assert!(now.contains("b (ref)\"personal/gh\""), "{now}");
    assert_eq!(get(&mut t, "personal/gh#password").unwrap(), "pw-4Kd");
    assert_eq!(get(&mut t, "personal/gh#token").unwrap(), "tk-4Kd");
    assert_eq!(get(&mut t, "personal/gitlab#password").unwrap(), "gl-4Kd");
    assert!(get(&mut t, "personal/github#password").is_err());
    // The old name's values are kept in history, as on delete.
    let (h, _) = t
        .call::<ItemHistory>(
            &PathParams {
                path: "personal/github#password".into(),
            },
            &[],
        )
        .unwrap();
    assert!(!h.is_empty());
    // Every item is trusted as written: nothing waits.
    let (saved, _) = lsp
        .call::<DocSaved>(&DocSavedParams { vault: vid.clone() }, &[])
        .unwrap();
    assert!(saved.waiting.is_empty(), "{:?}", saved.waiting);

    // An item holding a ref was changed by hand: rename refuses.
    let edited = now.replace("note \"links\" {", "note \"links\" {\n    c \"x\"");
    std::fs::write(&file, &edited).unwrap();
    let e = rename(&mut lsp, "gh", "hub").unwrap_err();
    assert!(e.message.contains("links"), "{}", e.message);
    assert_eq!(code(e), Code::Conflict);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), edited);
    accept(&mut lsp, "links");

    // From the terminal, by path.
    let (r, _) = t
        .call::<ItemMove>(
            &ItemMoveParams {
                path: "personal/gitlab".into(),
                to: "gl".into(),
            },
            &[],
        )
        .unwrap();
    assert_eq!(r.vaults, std::slice::from_ref(&vid));
    assert_eq!(get(&mut t, "personal/gl#password").unwrap(), "gl-4Kd");
    // Agents can't.
    let mut agent = connect(&kh, Class::Agent);
    let p = ItemMoveParams {
        path: "personal/gl".into(),
        to: "x".into(),
    };
    assert_eq!(
        code(agent.call::<ItemMove>(&p, &[]).unwrap_err()),
        Code::Refused
    );
}

#[test]
fn renames_reach_other_vaults_and_recheck_refs() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    let vid = init(&mut t);
    put(
        &mut t,
        "personal/github",
        Some("login"),
        None,
        &[("password", "pw-7Qe")],
    )
    .unwrap();
    let wid = kh
        .lock()
        .unwrap()
        .add_vault_for_test("work", b"correct horse");
    let work = home.0.join("work.skel.kdl");
    // A ref from the work vault, written by hand and accepted.
    let (w, wv) = (work.clone(), wid.clone());
    let add_ref = move |kh: &Arc<Mutex<Keyholder>>, item: &str, to: &str| {
        let (work, wid) = (w.as_path(), &wv);
        let text = std::fs::read_to_string(work).unwrap();
        std::fs::write(
            work,
            format!("{text}\nnote \"{item}\" {{\n    a (ref)\"personal/{to}#password\"\n}}\n"),
        )
        .unwrap();
        let p = DocAcceptParams {
            vault: wid.clone(),
            item: item.into(),
        };
        let mut k = kh.lock().unwrap();
        let (_, _, shown) = k.doc_accept_check(&p).unwrap();
        k.doc_accept(&p, &shown).unwrap();
    };
    add_ref(&kh, "deploy", "github");

    let yes = Arc::new(Scripted::default());
    let mut lsp = connect_prompted(&kh, Class::Lsp, yes.clone());
    let rename = |lsp: &mut Client, item: &str, to: &str| {
        lsp.call::<DocRename>(
            &DocRenameParams {
                vault: vid.clone(),
                item: item.into(),
                to: to.into(),
            },
            &[],
        )
    };
    let (r, _) = rename(&mut lsp, "github", "gh").unwrap();
    assert_eq!(r.vaults, [vid.clone(), wid.clone()]);
    assert_eq!(yes.shown.lock().unwrap()[0].names, ["work/deploy"]);
    let now = std::fs::read_to_string(&work).unwrap();
    assert!(now.contains("a (ref)\"personal/gh#password\""), "{now}");
    assert_eq!(get(&mut t, "personal/gh#password").unwrap(), "pw-7Qe");
    let (saved, _) = lsp
        .call::<DocSaved>(&DocSavedParams { vault: wid.clone() }, &[])
        .unwrap();
    assert!(saved.waiting.is_empty(), "{:?}", saved.waiting);

    // A new ref arrives while the prompt is open: not what was shown, so
    // nothing is renamed.
    let racing = Arc::new(Scripted::default());
    let k2 = kh.clone();
    let add = add_ref.clone();
    *racing.during.lock().unwrap() = Some(During(Box::new(move || add(&k2, "deploy2", "gh"))));
    let mut lsp2 = connect_prompted(&kh, Class::Lsp, racing.clone());
    let e = rename(&mut lsp2, "gh", "hub").unwrap_err();
    assert!(
        e.message.contains("changed while you were asked"),
        "{}",
        e.message
    );
    assert_eq!(code(e), Code::Conflict);
    assert_eq!(racing.shown.lock().unwrap()[0].names, ["work/deploy"]);
    assert_eq!(get(&mut t, "personal/gh#password").unwrap(), "pw-7Qe");
    let now = std::fs::read_to_string(&work).unwrap();
    assert!(!now.contains("hub"), "{now}");

    // Asked again, both refs are shown and follow.
    let (r, _) = rename(&mut lsp, "gh", "hub").unwrap();
    assert_eq!(r.vaults, [vid.clone(), wid.clone()]);
    assert_eq!(
        yes.shown.lock().unwrap()[1].names,
        ["work/deploy", "work/deploy2"]
    );
    let now = std::fs::read_to_string(&work).unwrap();
    assert_eq!(
        now.matches("(ref)\"personal/hub#password\"").count(),
        2,
        "{now}"
    );

    // The work vault can't be written (its store is a file now): the item
    // stays renamed, the error says which vault changed, and the work
    // file still names the old item.
    let store = home.0.join("store").join(&wid);
    let aside = home.0.join("store-aside");
    std::fs::rename(&store, &aside).unwrap();
    std::fs::write(&store, b"not a folder").unwrap();
    let e = rename(&mut lsp, "hub", "hub2").unwrap_err();
    assert_eq!(code(e.clone()), Code::Internal);
    assert!(
        e.message.contains("refs in work still name `hub`")
            && e.message.ends_with("(changed: personal)"),
        "{}",
        e.message
    );
    assert_eq!(get(&mut t, "personal/hub2#password").unwrap(), "pw-7Qe");
    let now = std::fs::read_to_string(&work).unwrap();
    assert_eq!(
        now.matches("(ref)\"personal/hub#password\"").count(),
        2,
        "{now}"
    );
    std::fs::remove_file(&store).unwrap();
    std::fs::rename(&aside, &store).unwrap();
}

/// The shell hook (CLI-4): only values you allowed for the shell, from
/// the vault you allowed them from; new ones wait (C1, N4); sensitive
/// vaults never load (V4); locking unloads; unchanged answers carry no
/// values.
#[test]
fn the_shell_hook_loads_only_what_you_allowed() {
    use skel_core::format::HomeGrant;
    use zeroize::Zeroizing;
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut kh = kh.lock().unwrap();
    kh.init("personal", b"correct horse").unwrap();
    let set = |kh: &mut Keyholder, item: &str, env: &str, v: &str| {
        kh.put(
            &ItemPutParams {
                path: format!("personal/{item}"),
                env: Some(env.into()),
                values: Some(0),
                ..ItemPutParams::default()
            },
            vec![("value".into(), Zeroizing::new(v.as_bytes().to_vec()))],
        )
        .unwrap();
    };
    set(&mut kh, "openai", "OPENAI_API_KEY", "sk-live-123456");
    set(&mut kh, "stripe", "STRIPE_KEY", "rk_live_abc'\"$(x)`y`\nz");
    let repo = home.0.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:oz/demo.git\n",
    )
    .unwrap();
    let wants = |w: &str| {
        std::fs::write(
            repo.join("skeletal.kdl"),
            format!("skeletal format=1\n\nwant {w}\n"),
        )
        .unwrap();
    };
    wants("\"OPENAI_API_KEY\" \"STRIPE_KEY\"");
    let names = |v: &Option<Zeroizing<Vec<u8>>>| -> Vec<(String, String)> {
        secret::decode_pairs(v.as_ref().unwrap())
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, String::from_utf8(v.to_vec()).unwrap()))
            .collect()
    };

    // Outside any repo: nothing, and nothing to remember.
    let (r, v) = kh.env_resolve(&home.0, "").unwrap();
    assert_eq!((r.repo, r.digest.as_str(), v.is_none()), (None, "", true));

    // Wants not approved yet: nothing to load or allow.
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(v.is_none() && r.waiting.is_empty() && r.digest.is_empty());
    assert_eq!(code(kh.hook_allow_plan(&repo).unwrap_err()), Code::NotFound);

    // Approved for `skel run`, but not for the shell: they wait.
    kh.rules_allow(&repo, &["OPENAI_API_KEY".into(), "STRIPE_KEY".into()], None)
        .unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(v.is_none() && r.values.is_none());
    assert_eq!(r.waiting, ["OPENAI_API_KEY", "STRIPE_KEY"]);
    let waiting_digest = r.digest.clone();
    assert!(!waiting_digest.is_empty());
    // The same answer twice is "unchanged".
    assert_eq!(
        kh.env_resolve(&repo, &waiting_digest).unwrap().0.digest,
        waiting_digest
    );

    // `skel allow` shows where each comes from, then loads them.
    let plan = kh.hook_allow_plan(&repo).unwrap();
    let shown: Vec<String> = plan.iter().map(|(g, f)| format!("{} {f}", g.env)).collect();
    assert_eq!(
        shown,
        [
            "OPENAI_API_KEY personal/openai",
            "STRIPE_KEY personal/stripe"
        ]
    );
    kh.hook_allow_apply(&repo, plan.into_iter().map(|(g, _)| g).collect())
        .unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert_eq!(r.values, Some(0));
    assert!(r.waiting.is_empty());
    assert_eq!(
        names(&v),
        [
            ("OPENAI_API_KEY".to_owned(), "sk-live-123456".to_owned()),
            (
                "STRIPE_KEY".to_owned(),
                "rk_live_abc'\"$(x)`y`\nz".to_owned()
            )
        ]
    );
    let d1 = r.digest;
    assert_ne!(d1, waiting_digest);
    // Unchanged: no values sent. From a subfolder too.
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let (r, v) = kh.env_resolve(&repo.join("src"), &d1).unwrap();
    assert!(v.is_none() && r.values.is_none());
    assert_eq!(r.digest, d1);
    // The digest is hex of a keyed hash: no value in it.
    assert_eq!(d1.len(), 64);
    assert!(!d1.contains("sk-live"));

    // A new value changes the answer.
    set(&mut kh, "openai", "OPENAI_API_KEY", "sk-live-654321");
    let (r, v) = kh.env_resolve(&repo, &d1).unwrap();
    assert_ne!(r.digest, d1);
    assert_eq!(names(&v)[0].1, "sk-live-654321");
    let d2 = r.digest;

    // A new want, approved for `skel run`: it waits, the rest still load.
    set(&mut kh, "gh", "GITHUB_TOKEN", "ghp_1234567890");
    wants("\"OPENAI_API_KEY\" \"STRIPE_KEY\" \"GITHUB_TOKEN\"");
    kh.rules_allow(&repo, &["GITHUB_TOKEN".into()], None)
        .unwrap();
    let (r, v) = kh.env_resolve(&repo, &d2).unwrap();
    assert_eq!(r.waiting, ["GITHUB_TOKEN"]);
    assert_eq!(names(&v).len(), 2);

    // N4: allowed from one vault, now coming from another: it waits.
    let other = "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c".to_owned();
    let personal = kh.vaults().unwrap()[0].id.clone();
    kh.hook_allow_apply(
        &repo,
        vec![
            HomeGrant {
                env: "OPENAI_API_KEY".into(),
                vault_id: other,
            },
            HomeGrant {
                env: "STRIPE_KEY".into(),
                vault_id: personal,
            },
        ],
    )
    .unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert_eq!(r.waiting, ["OPENAI_API_KEY", "GITHUB_TOKEN"]);
    assert_eq!(names(&v)[0].0, "STRIPE_KEY");
    assert_eq!(names(&v).len(), 1);

    // A want the repo dropped stops loading, whatever was allowed.
    wants("\"OPENAI_API_KEY\"");
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(v.is_none());
    assert_eq!(r.waiting, ["OPENAI_API_KEY"]);
    wants("\"OPENAI_API_KEY\" \"STRIPE_KEY\" \"GITHUB_TOKEN\"");

    // Sensitive vaults never load, and can't be allowed.
    let plan = kh.hook_allow_plan(&repo).unwrap();
    kh.hook_allow_apply(&repo, plan.into_iter().map(|(g, _)| g).collect())
        .unwrap();
    kh.set_sensitive("personal", true).unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(v.is_none() && r.waiting.is_empty());
    assert_eq!(
        r.sensitive,
        ["OPENAI_API_KEY", "STRIPE_KEY", "GITHUB_TOKEN"]
    );
    assert_eq!(code(kh.hook_allow_plan(&repo).unwrap_err()), Code::Refused);
    kh.set_sensitive("personal", false).unwrap();
    assert_eq!(names(&kh.env_resolve(&repo, "").unwrap().1).len(), 3);

    // One value that can't be read leaves the rest loading. A NUL byte
    // can be stored, but not put in a variable.
    set(&mut kh, "stripe", "STRIPE_KEY", "a\0b");
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert_eq!(r.unreadable, ["STRIPE_KEY"]);
    assert_eq!(names(&v).len(), 2);
    kh.delete("personal/stripe").unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert_eq!(r.unreadable, ["STRIPE_KEY"]);
    let loaded: Vec<String> = names(&v).into_iter().map(|(n, _)| n).collect();
    assert_eq!(loaded, ["OPENAI_API_KEY", "GITHUB_TOKEN"]);

    // Locked: nothing loads; the answer says so.
    kh.lock();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(r.locked && v.is_none());
    assert!(r.digest.starts_with("locked:"));
    unlock_kh(&mut kh);

    // `skel deny` works even with rule edits waiting, and leaves them
    // waiting.
    let file = home.0.join("agents.skel.kdl");
    // The file is never written, so the edits survive whatever happens:
    // here even bytes that aren't text.
    let mut edited = std::fs::read(&file).unwrap();
    edited.extend_from_slice(b"// an edit \xff\n");
    std::fs::write(&file, &edited).unwrap();
    kh.hook_deny(&repo).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), edited);
    let (r, _) = kh.env_resolve(&repo, "").unwrap();
    assert_eq!(r.waiting.len(), 3, "deny is in force");
    kh.rules_discard().unwrap();
    let (r, v) = kh.env_resolve(&repo, "").unwrap();
    assert!(v.is_none());
    assert_eq!(r.waiting.len(), 3);
    assert_eq!(code(kh.hook_deny(&repo).unwrap_err()), Code::NotFound);
    // The rule says what it allows, readably.
    let text = std::fs::read_to_string(home.0.join("agents.skel.kdl")).unwrap();
    assert!(!text.contains("shell"), "{text}");
}

fn unlock_kh(kh: &mut Keyholder) {
    kh.unlock_password(b"correct horse").unwrap();
}

/// Agents never get the hook's answer; a prompt where nothing changed
/// leaves no log line.
#[test]
fn the_shell_hook_is_for_terminals_and_quiet() {
    let home = TempHome::new();
    let kh = keyholder(&home);
    let mut t = connect(&kh, Class::Terminal);
    init(&mut t);
    let before = kh
        .lock()
        .unwrap()
        .audit_log()
        .unwrap()
        .read()
        .unwrap()
        .entries
        .len();
    // This test's own folder has no skeletal.kdl: nothing to load.
    let (r, fds) = t
        .call::<EnvResolve>(
            &EnvResolveParams {
                have: String::new(),
            },
            &[],
        )
        .unwrap();
    assert!(r.repo.is_none() && r.digest.is_empty() && fds.is_empty());
    let after = kh
        .lock()
        .unwrap()
        .audit_log()
        .unwrap()
        .read()
        .unwrap()
        .entries
        .len();
    assert_eq!(before, after);
    let mut a = connect(&kh, Class::Agent);
    let e = a
        .call::<EnvResolve>(&EnvResolveParams::default(), &[])
        .unwrap_err();
    assert_eq!(code(e), Code::Refused);
    let e = a.call::<HookAllow>(&Empty {}, &[]).unwrap_err();
    assert_eq!(code(e), Code::Refused);
}
