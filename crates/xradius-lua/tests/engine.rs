#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Lua policies end to end over UDP.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use xradius_core::testing::TestClient;
use xradius_core::{ClientTable, Config, PolicyFactory, ServerHandle};
use xradius_lua::LuaPolicyFactory;
use xradius_proto::{Avp, Code, Dictionary, Value};

fn config(policy: &str, workers: usize, extra: &str) -> Config {
    let mut cfg = Config::parse(&format!(
        r#"
[server]
workers = {workers}
deadline_ms = 300

[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "{policy}"

[[listener]]
name = "acct"
bind = "127.0.0.1:0"
type = "acct"
policy = "{policy}"

[[client]]
name = "lab"
networks = ["127.0.0.1/32"]
secret = "testing123-long-secret"

[lua]
path = ["."]
memory_limit_mb = 32
{extra}

[policy.{policy}]
preset = "lua"
script = "{policy}.lua"
"#
    ))
    .unwrap();
    cfg.base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/lua");
    cfg
}

async fn start(cfg: &Config) -> (ServerHandle, Arc<Dictionary>) {
    let dict = Arc::new(Dictionary::embedded().unwrap());
    let clients = Arc::new(ClientTable::from_config(&cfg.clients).unwrap());
    let factory = LuaPolicyFactory::from_config(cfg).unwrap();
    let h = xradius_core::start(cfg, dict.clone(), clients, Arc::new(factory))
        .await
        .unwrap();
    (h, dict)
}

async fn ask(
    c: &TestClient,
    h: &ServerHandle,
    id: u8,
    attrs: &[(&str, &str)],
) -> Option<(Code, Vec<Avp>)> {
    let code = if attrs.iter().any(|(n, _)| *n == "Acct-Status-Type") {
        Code::ACCOUNTING_REQUEST
    } else {
        Code::ACCESS_REQUEST
    };
    let listener = if code == Code::ACCESS_REQUEST {
        "auth"
    } else {
        "acct"
    };
    let (wire, auth) = c.build(code, id, attrs, true);
    let reply = c.exchange(h.addr(listener).unwrap(), &wire).await?;
    let (p, avps) = c.check_reply(&reply, &auth);
    Some((p.code, avps))
}

fn attr<'a>(dict: &Dictionary, avps: &'a [Avp], name: &str) -> Option<&'a Avp> {
    let id = dict.attr(name).unwrap().id;
    avps.iter().find(|a| a.id == id)
}

fn text(dict: &Dictionary, avps: &[Avp], name: &str) -> Option<String> {
    attr(dict, avps, name).map(|a| String::from_utf8_lossy(a.value.as_bytes().unwrap()).into())
}

#[tokio::test(flavor = "multi_thread")]
async fn mab_accept_with_vlan() {
    let (h, dict) = start(&config("users", 2, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let (code, avps) = ask(
        &c,
        &h,
        1,
        &[
            ("User-Name", "aabbccddeeff"),
            ("User-Password", "aabbccddeeff"),
            ("Calling-Station-Id", "AA-BB-CC-DD-EE-FF"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(code, Code::ACCESS_ACCEPT);
    let vlan = attr(&dict, &avps, "Tunnel-Private-Group-Id").unwrap();
    assert_eq!(vlan.value, Value::Bytes(b"120".to_vec()));
    assert_eq!(vlan.tag, Some(1));
    assert_eq!(attr(&dict, &avps, "Tunnel-Type").unwrap().tag, Some(1));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pap_and_chap_checked_unknown_rejected() {
    let (h, dict) = start(&config("users", 2, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let ok = ask(
        &c,
        &h,
        1,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
    )
    .await;
    assert_eq!(ok.unwrap().0, Code::ACCESS_ACCEPT);
    let bad = ask(
        &c,
        &h,
        2,
        &[("User-Name", "alice"), ("User-Password", "nope")],
    )
    .await;
    assert_eq!(bad.unwrap().0, Code::ACCESS_REJECT);
    let unknown = ask(&c, &h, 3, &[("User-Name", "bob"), ("User-Password", "x")]).await;
    assert_eq!(unknown.unwrap().0, Code::ACCESS_REJECT);

    // CHAP: id 7, challenge = request authenticator.
    let (wire, auth) = {
        let challenge = [9u8; 16];
        let mut input = vec![7u8];
        input.extend_from_slice(b"wonderland");
        input.extend_from_slice(&challenge);
        let digest = xradius_proto::crypto::md5(&[&input]);
        let mut chap = vec![7u8];
        chap.extend_from_slice(&digest);
        let hex: String = chap.iter().map(|b| format!("{b:02x}")).collect();
        let ch: String = challenge.iter().map(|b| format!("{b:02x}")).collect();
        c.build(
            Code::ACCESS_REQUEST,
            4,
            &[
                ("User-Name", "alice"),
                ("CHAP-Password", &format!("0x{hex}")),
                ("CHAP-Challenge", &format!("0x{ch}")),
            ],
            true,
        )
    };
    let reply = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
    assert_eq!(c.check_reply(&reply, &auth).0.code, Code::ACCESS_ACCEPT);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn notfound_hook_runs_after_the_reject() {
    let (h, dict) = start(&config("users", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let unknown = [
        ("User-Name", "001122334455"),
        ("Calling-Station-Id", "00-11-22-33-44-55"),
    ];
    let t0 = Instant::now();
    let (code, _) = ask(&c, &h, 1, &unknown).await.unwrap();
    assert_eq!(code, Code::ACCESS_REJECT);
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "reject waited for the hook"
    );

    let probe = [
        ("User-Name", "probe"),
        ("Calling-Station-Id", "00:11:22:33:44:55"),
    ];
    let (_, avps) = ask(&c, &h, 2, &probe).await.unwrap();
    assert_eq!(text(&dict, &avps, "Reply-Message").unwrap(), "not reported");
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (_, avps) = ask(&c, &h, 3, &probe).await.unwrap();
    assert_eq!(text(&dict, &avps, "Reply-Message").unwrap(), "reported");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn accounting_failure_is_not_acknowledged() {
    let (h, dict) = start(&config("users", 2, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let ok = ask(
        &c,
        &h,
        1,
        &[("Acct-Status-Type", "Start"), ("Acct-Session-Id", "s1")],
    )
    .await;
    assert_eq!(ok.unwrap().0, Code::ACCOUNTING_RESPONSE);
    let fail = ask(
        &c,
        &h,
        2,
        &[("Acct-Status-Type", "Start"), ("Acct-Session-Id", "fail")],
    )
    .await;
    assert!(fail.is_none());
    h.shutdown().await;
}

async fn edge(c: &TestClient, h: &ServerHandle, id: u8, case: &str) -> Option<Code> {
    ask(c, h, id, &[("User-Name", case)]).await.map(|r| r.0)
}

#[tokio::test(flavor = "multi_thread")]
async fn runaway_steps_are_stopped_without_collateral_damage() {
    let (h, dict) = start(&config("edge", 1, "")).await;
    for (i, case) in ["loop", "pcall_loop", "sort_loop", "memory"]
        .iter()
        .enumerate()
    {
        let bad = TestClient::new(dict.clone()).await;
        let good = TestClient::new(dict.clone()).await;
        let t0 = Instant::now();
        let (bad_reply, good_reply) = tokio::join!(edge(&bad, &h, i as u8, case), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let r = edge(&good, &h, i as u8, "fast").await;
            (r, t0.elapsed())
        });
        // on_fail = "reject"; a step past its deadline counts as fail.
        assert_eq!(bad_reply, Some(Code::ACCESS_REJECT), "{case}");
        assert_eq!(good_reply.0, Some(Code::ACCESS_ACCEPT), "{case}");
        assert!(
            good_reply.1 < Duration::from_millis(150),
            "{case}: other request waited {:?}",
            good_reply.1
        );
    }
    // The VM is still usable afterwards.
    let c = TestClient::new(dict.clone()).await;
    assert_eq!(edge(&c, &h, 99, "fast").await, Some(Code::ACCESS_ACCEPT));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_follow_on_fail() {
    let (h, dict) = start(&config("edge", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    for (i, case) in ["global", "error", "bad_rcode", "unknown_attr", "read_only"]
        .iter()
        .enumerate()
    {
        assert_eq!(
            edge(&c, &h, i as u8, case).await,
            Some(Code::ACCESS_REJECT),
            "{case}"
        );
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn request_fields_and_methods() {
    let (h, dict) = start(&config("edge", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    assert_eq!(edge(&c, &h, 1, "fields").await, Some(Code::ACCESS_ACCEPT));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn handled_step_sends_challenge() {
    let (h, dict) = start(&config("edge", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let (code, avps) = ask(&c, &h, 1, &[("User-Name", "challenge")]).await.unwrap();
    assert_eq!(code, Code::ACCESS_CHALLENGE);
    assert_eq!(text(&dict, &avps, "State").unwrap(), "round-1");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sleeping_requests_interleave_on_one_worker() {
    let (h, dict) = start(&config("edge", 1, "")).await;
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let c = TestClient::new(dict.clone()).await;
        let addr = h.addr("auth").unwrap();
        tasks.push(tokio::spawn(async move {
            let (wire, auth) = c.build(Code::ACCESS_REQUEST, 1, &[("User-Name", "sleep")], true);
            let reply = c.exchange(addr, &wire).await.unwrap();
            c.check_reply(&reply, &auth).0.code
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), Code::ACCESS_ACCEPT);
    }
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "took {:?}",
        t0.elapsed()
    );
    h.shutdown().await;
}

#[test]
fn bad_policies_fail_at_load() {
    let dir = std::env::temp_dir().join(format!("xradius-lua-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases = [
        (
            "unknown_key",
            "return require('radius').policy { authorise = {} }",
            "unknown policy key",
        ),
        ("syntax", "return {", "syntax"),
        ("escape", "require('../etc/passwd')", "invalid module name"),
        ("missing", "require('nope')", "not found"),
        ("io", "io.open('/etc/passwd')", "io"),
        (
            "init",
            "return { init = function() error('no db') end }",
            "no db",
        ),
    ];
    for (name, src, expected) in cases {
        std::fs::write(dir.join(format!("{name}.lua")), src).unwrap();
        let mut cfg = config(name, 1, "");
        cfg.base_dir = dir.clone();
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        let err = match f.create(0) {
            Ok(_) => panic!("{name}: loaded"),
            Err(e) => e,
        };
        assert!(err.contains(expected), "{name}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_version(dir: &std::path::Path, body: &str) {
    std::fs::write(
        dir.join("reload.lua"),
        format!(
            r#"local radius = require("radius")
return radius.policy {{ authorize = {{ function(req)
  req.control.auth_type = "accept"
  time.sleep_ms(20)
  {body}
  return "ok"
end }} }}"#
        ),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_under_load_loses_nothing() {
    let dir = std::env::temp_dir().join(format!("xradius-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    write_version(&dir, r#"req.reply["Reply-Message"] = "v0""#);
    let mut cfg = config("reload", 2, "");
    cfg.base_dir = dir.clone();
    let (h, dict) = start(&cfg).await;
    let h = Arc::new(h);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut load = Vec::new();
    for _ in 0..4 {
        let (h, dict, stop) = (h.clone(), dict.clone(), stop.clone());
        load.push(tokio::spawn(async move {
            let c = TestClient::new(dict).await;
            let (mut sent, mut lost, mut id) = (0u32, 0u32, 0u8);
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                id = id.wrapping_add(1);
                sent += 1;
                match ask(&c, &h, id, &[("User-Name", "x")]).await {
                    Some((Code::ACCESS_ACCEPT, _)) => {}
                    _ => lost += 1,
                }
            }
            (sent, lost)
        }));
    }

    for v in 1..=5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        write_version(&dir, &format!(r#"req.reply["Reply-Message"] = "v{v}""#));
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        h.reload(Arc::new(f)).await.unwrap();
    }
    // A broken version is refused and the running one keeps serving.
    write_version(&dir, "this is not lua");
    let f = LuaPolicyFactory::from_config(&cfg).unwrap();
    assert!(h.reload(Arc::new(f)).await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (mut sent, mut lost) = (0, 0);
    for l in load {
        let (s, l) = l.await.unwrap();
        sent += s;
        lost += l;
    }
    assert!(sent > 100, "only {sent} requests");
    assert_eq!(lost, 0, "{lost} of {sent} requests lost");

    let c = TestClient::new(dict.clone()).await;
    let (_, avps) = ask(&c, &h, 1, &[("User-Name", "x")]).await.unwrap();
    assert_eq!(text(&dict, &avps, "Reply-Message").unwrap(), "v5");
    let stats = h.stats();
    assert_eq!((stats.reloads, stats.reload_failures), (5, 1));
    Arc::into_inner(h).unwrap().shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lua_test_files_pass() {
    let cfg = config("users", 1, "");
    let f = LuaPolicyFactory::from_config(&cfg).unwrap();
    let files = f.test_files();
    assert!(!files.is_empty());
    let dict = Arc::new(Dictionary::embedded().unwrap());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async {
        let policy: std::rc::Rc<dyn xradius_core::Policy> = std::rc::Rc::from(f.create(0).unwrap());
        for file in &files {
            for r in f
                .run_test_file(policy.clone(), dict.clone(), file)
                .await
                .unwrap()
            {
                assert!(
                    r.error.is_none(),
                    "{}: {}: {:?}",
                    file.display(),
                    r.name,
                    r.error
                );
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn native_mab_detector_matches_the_lua_one() {
    let (h, dict) = start(&config("mabcheck", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let chap = |pw: &str| {
        let challenge = [5u8; 16];
        let mut input = vec![9u8];
        input.extend_from_slice(pw.as_bytes());
        input.extend_from_slice(&challenge);
        let mut v = vec![9u8];
        v.extend_from_slice(&xradius_proto::crypto::md5(&[&input]));
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        (format!("0x{}", hex(&v)), format!("0x{}", hex(&challenge)))
    };
    let (good_chap, ch) = chap("aabbccddeeff");
    let (bad_chap, _) = chap("wrong");
    let cases: Vec<(Vec<(&str, &str)>, bool)> = vec![
        (
            vec![
                ("User-Name", "aabbccddeeff"),
                ("User-Password", "AA-BB-CC-DD-EE-FF"),
                ("Calling-Station-Id", "aa:bb:cc:dd:ee:ff"),
            ],
            true,
        ),
        (vec![("User-Name", "aabb.ccdd.eeff")], true),
        (
            vec![
                ("User-Name", "aabbccddeeff"),
                ("Calling-Station-Id", "00-00-00-00-00-01"),
            ],
            false,
        ),
        (
            vec![("User-Name", "aabbccddeeff"), ("User-Password", "secret")],
            false,
        ),
        (
            vec![
                ("User-Name", "aabbccddeeff"),
                ("CHAP-Password", &good_chap),
                ("CHAP-Challenge", &ch),
            ],
            true,
        ),
        (
            vec![
                ("User-Name", "aabbccddeeff"),
                ("CHAP-Password", &bad_chap),
                ("CHAP-Challenge", &ch),
            ],
            false,
        ),
        (vec![("User-Name", "alice"), ("User-Password", "x")], false),
        (
            vec![
                ("User-Name", "aabbccddeeff"),
                ("User-Password", "secret"),
                ("NAS-Identifier", "ignore"),
            ],
            true,
        ),
    ];
    for (i, (attrs, mab)) in cases.iter().enumerate() {
        let (_, avps) = ask(&c, &h, i as u8, attrs).await.unwrap();
        let msg = text(&dict, &avps, "Reply-Message").unwrap();
        let (native, lua) = msg.split_once('|').unwrap();
        assert_eq!(native, lua, "case {i}: {attrs:?}");
        assert_eq!(native.starts_with("updated"), *mab, "case {i}: {native}");
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mschapv2_without_eap() {
    use xradius_eap::mschapv2;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let dir = std::env::temp_dir().join(format!("xradius-mschap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let auth = [0x11u8; 16];
    let peer = [0x22u8; 16];
    // A stand-in for Samba's ntlm_auth that accepts exactly erin's correct response.
    let erin_hash = mschapv2::nt_hash("winbind-pw");
    let erin_nt = mschapv2::nt_response(&auth, &peer, "erin", &erin_hash);
    let script = dir.join("ntlm_auth");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncase \"$*\" in *--username=erin*--challenge={}*--nt-response={}*--domain=LAB*) echo \"NT_KEY: {}\"; exit 0;; esac\necho 'Logon failure (0xc000006d)'; exit 1\n",
            hex(&mschapv2::challenge_hash(&peer, &auth, "erin")),
            hex(&erin_nt),
            hex(&mschapv2::nt_hash_hash(&erin_hash)).to_uppercase(),
        ),
    )
    .unwrap();
    std::process::Command::new("chmod")
        .arg("+x")
        .arg(&script)
        .status()
        .unwrap();
    // macOS checks a new executable on its first start, which can take longer than this
    // test's 200 ms deadline; start it once beforehand.
    let _ = std::process::Command::new(&script).output();
    let extra = format!(
        "[lua.config]\nntlm_auth = \"{}\"\ndave_nt_hash = \"{}\"",
        script.display(),
        hex(&mschapv2::nt_hash("secret2"))
    );
    let (h, dict) = start(&config("mschap", 1, &extra)).await;
    let c = TestClient::new(dict.clone()).await;
    let cases = [
        ("carol", "secret1", true),
        ("carol", "wrong", false),
        ("dave", "secret2", true),
        ("dave", "secret1", false),
        ("erin", "winbind-pw", true),
        ("erin", "nope", false),
    ];
    for (i, (user, pw, ok)) in cases.iter().enumerate() {
        let nt = mschapv2::nt_response(&auth, &peer, user, &mschapv2::nt_hash(pw));
        let mut r = vec![9u8, 0];
        r.extend_from_slice(&peer);
        r.extend_from_slice(&[0; 8]);
        r.extend_from_slice(&nt);
        let (ch, rs) = (format!("0x{}", hex(&auth)), format!("0x{}", hex(&r)));
        let (code, avps) = ask(
            &c,
            &h,
            i as u8,
            &[
                ("User-Name", user),
                ("MS-CHAP-Challenge", &ch),
                ("MS-CHAP2-Response", &rs),
            ],
        )
        .await
        .unwrap();
        assert_eq!(code == Code::ACCESS_ACCEPT, *ok, "{user}/{pw}");
        if *ok {
            let id = dict.attr("MS-CHAP2-Success").unwrap().id;
            let s = avps
                .iter()
                .find(|a| a.id == id)
                .unwrap()
                .value
                .as_bytes()
                .unwrap()
                .to_vec();
            let expected = mschapv2::authenticator_response(
                &mschapv2::nt_hash_hash(&mschapv2::nt_hash(pw)),
                &nt,
                &peer,
                &auth,
                user,
            );
            assert_eq!(s[0], 9);
            assert_eq!(String::from_utf8_lossy(&s[1..]), expected, "{user}");
        }
    }
    h.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn password_then_totp_over_access_challenge() {
    use hmac::{Hmac, KeyInit, Mac};
    let totp = |t: u64| {
        let mut m = Hmac::<sha1::Sha1>::new_from_slice(b"12345678901234567890").unwrap();
        m.update(&(t / 30).to_be_bytes());
        let h = m.finalize().into_bytes();
        let o = usize::from(h[19] & 0x0f);
        let v = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]) % 1_000_000;
        format!("{v:06}")
    };
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let (h, dict) = start(&config("mfa", 1, "")).await;
    let c = TestClient::new(dict.clone()).await;
    let state_id = dict.attr("State").unwrap().id;
    let (cr, hr) = (&c, &h);
    let first = |id: u8| {
        ask(
            cr,
            hr,
            id,
            &[("User-Name", "alice"), ("User-Password", "pw")],
        )
    };

    let (code, avps) = first(1).await.unwrap();
    assert_eq!(code, Code::ACCESS_CHALLENGE);
    assert_eq!(
        text(&dict, &avps, "Reply-Message").unwrap(),
        "Enter your one-time code"
    );
    let state = avps
        .iter()
        .find(|a| a.id == state_id)
        .unwrap()
        .value
        .as_bytes()
        .unwrap()
        .to_vec();
    let hex = |b: &[u8]| {
        format!(
            "0x{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
    };
    let otp = totp(now());
    let second = |id: u8, code: String, st: String| async move {
        ask(
            cr,
            hr,
            id,
            &[
                ("User-Name", "alice"),
                ("User-Password", &code),
                ("State", &st),
            ],
        )
        .await
    };
    assert_eq!(
        second(2, otp.clone(), hex(&state)).await.unwrap().0,
        Code::ACCESS_ACCEPT
    );
    // The State is single use: a replay starts over, and the code is no password.
    assert_eq!(
        second(3, otp, hex(&state)).await.unwrap().0,
        Code::ACCESS_REJECT
    );
    // A wrong code is refused.
    let (_, avps) = first(4).await.unwrap();
    let state = avps
        .iter()
        .find(|a| a.id == state_id)
        .unwrap()
        .value
        .as_bytes()
        .unwrap()
        .to_vec();
    assert_eq!(
        second(5, "000000".into(), hex(&state)).await.unwrap().0,
        Code::ACCESS_REJECT
    );
    h.shutdown().await;
}
