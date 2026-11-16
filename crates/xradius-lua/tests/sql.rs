#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The SQL presets against a real PostgreSQL. Runs when XRADIUS_TEST_PG holds a DSN
//! (the database is wiped); the lab (lab/run.sh) runs them too.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use xradius_core::config::MaPolicy;
use xradius_core::{Client, Config, Outcome, Policy, PolicyFactory, Request};
use xradius_lua::LuaPolicyFactory;
use xradius_proto::{Avp, Code, Dictionary, SharedSecret, Value};

fn dsn() -> Option<String> {
    std::env::var("XRADIUS_TEST_PG")
        .ok()
        .filter(|s| !s.is_empty())
}

async fn reset(dsn: &str) {
    let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(conn);
    let sql = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../lab/sql");
    client
        .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .unwrap();
    for f in ["01-schema.sql", "02-seed.sql"] {
        client
            .batch_execute(&std::fs::read_to_string(sql.join(f)).unwrap())
            .await
            .unwrap();
    }
}

async fn query_i64(dsn: &str, sql: &str) -> i64 {
    let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(conn);
    client.query_one(sql, &[]).await.unwrap().get(0)
}

fn config(dsn: &str) -> Config {
    let mut cfg = Config::parse(&format!(
        r#"
[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "sql"
[lua]
state_dir = "/tmp"
[pg.radius]
dsn = "{dsn}"
[policy.sql]
preset = "freeradius-sql"
db = "radius"
[policy.ppp]
preset = "isp-pppoe"
db = "radius"
subscriber_query = "SELECT * FROM subscribers WHERE username = $1"
suspended = {{ pool = "walled", rate_up = 256, rate_down = 256 }}
[policy.ppp_pool]
preset = "isp-pppoe"
db = "radius"
subscriber_query = "SELECT * FROM subscribers WHERE username = $1"
ippool_db = "radius"
accounting_db = "radius"
simultaneous_use = 1
[policy.ipoe]
preset = "isp-ipoe-opt82"
db = "radius"
subscriber_query = "SELECT * FROM lines WHERE circuit_id = $1"
unknown = {{ pool = "unregistered", rate_up = 512, rate_down = 512 }}
"#
    ))
    .unwrap();
    cfg.base_dir = std::env::temp_dir();
    cfg
}

struct Ctx {
    dict: Arc<Dictionary>,
    policy: Rc<dyn Policy>,
}

impl Ctx {
    async fn ask(&self, policy: &str, nas_type: &str, attrs: &[(&str, &str)]) -> Outcome {
        let mut client = Client::new("bng1", SharedSecret::new(*b"s"), MaPolicy::Optional);
        client.nas_type = Some(nas_type.into());
        let attributes = attrs
            .iter()
            .map(|(n, v)| {
                let d = self.dict.attr(n).unwrap();
                Avp::new(d.id, Value::parse(&self.dict, d, v).unwrap())
            })
            .collect::<Vec<_>>();
        let code = if attrs.iter().any(|(n, _)| *n == "Acct-Status-Type") {
            Code::ACCOUNTING_REQUEST
        } else {
            Code::ACCESS_REQUEST
        };
        let req = Request {
            code,
            identifier: 1,
            authenticator: [7; 16],
            src: SocketAddr::from(([192, 0, 2, 1], 50000)),
            listener: Arc::from("auth"),
            policy: Arc::from(policy),
            client: Arc::new(client),
            dict: self.dict.clone(),
            attributes,
            received: Instant::now(),
        };
        self.policy.handle(&req).await
    }

    fn reply(&self, o: &Outcome, name: &str) -> Vec<String> {
        let id = self.dict.attr(name).unwrap().id;
        let avps = match o {
            Outcome::Accept(a) | Outcome::Reject(a) => a,
            _ => return Vec::new(),
        };
        avps.iter()
            .filter(|a| a.id == id)
            .map(|a| a.value.display(&self.dict, id))
            .collect()
    }
}

fn accepted(o: &Outcome) -> bool {
    matches!(o, Outcome::Accept(_))
}

#[test]
fn sql_presets() {
    let Some(dsn) = dsn() else {
        eprintln!("XRADIUS_TEST_PG not set; skipping");
        return;
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&rt, async {
        reset(&dsn).await;
        let f = LuaPolicyFactory::from_config(&config(&dsn)).unwrap();
        let c = Ctx {
            dict: Arc::new(Dictionary::embedded().unwrap()),
            policy: Rc::from(f.create(0).unwrap()),
        };
        let pap = |u: &'static str, p: &'static str| [("User-Name", u), ("User-Password", p)];

        // freeradius-sql: own reply, group replies, '=' does not override.
        let o = c.ask("sql", "mikrotik", &pap("alice", "wonderland")).await;
        assert!(accepted(&o), "{o:?}");
        assert_eq!(c.reply(&o, "Framed-IP-Address"), ["192.0.2.10"]);
        assert_eq!(c.reply(&o, "Mikrotik-Rate-Limit"), ["10M/10M"]);
        assert_eq!(c.reply(&o, "Session-Timeout"), ["3600"]);
        assert_eq!(c.reply(&o, "Idle-Timeout"), ["600"]);
        assert!(!accepted(
            &c.ask("sql", "mikrotik", &pap("alice", "nope")).await
        ));
        assert!(
            !accepted(&c.ask("sql", "mikrotik", &pap("carol", "x")).await),
            "Auth-Type Reject"
        );
        assert!(!accepted(
            &c.ask("sql", "mikrotik", &pap("nobody", "x")).await
        ));
        let dave = |t: &'static str| {
            [
                ("User-Name", "dave"),
                ("User-Password", "ethernet-only"),
                ("NAS-Port-Type", t),
            ]
        };
        assert!(
            accepted(&c.ask("sql", "x", &dave("Ethernet")).await),
            "== check matches"
        );
        assert!(
            !accepted(&c.ask("sql", "x", &dave("Virtual")).await),
            "== check fails"
        );

        // Pool-Name: an address from radippool, the same one again (sticky).
        let o = c.ask("sql", "x", &pap("bob", "builder")).await;
        let ip = c.reply(&o, "Framed-IP-Address");
        assert_eq!(ip.len(), 1, "{o:?}");
        assert!(ip[0].starts_with("100.64.0."));
        let acct = |s: &'static str, user: &'static str| {
            [
                ("Acct-Status-Type", s),
                ("User-Name", user),
                ("Acct-Session-Id", "sess-1"),
                ("NAS-IP-Address", "192.0.2.1"),
                ("Acct-Session-Time", "60"),
                ("Acct-Input-Octets", "100"),
                ("Acct-Input-Gigawords", "1"),
            ]
        };
        assert!(matches!(
            c.ask("sql", "x", &acct("Stop", "bob")).await,
            Outcome::AccountingResponse(_)
        ));
        let again = c.ask("sql", "x", &pap("bob", "builder")).await;
        assert_eq!(
            c.reply(&again, "Framed-IP-Address"),
            ip,
            "sticky after Stop"
        );

        // Simultaneous-Use 1 from radacct.
        assert!(matches!(
            c.ask("sql", "x", &acct("Start", "alice")).await,
            Outcome::AccountingResponse(_)
        ));
        let o = c.ask("sql", "x", &pap("alice", "wonderland")).await;
        assert!(!accepted(&o), "second session refused: {o:?}");
        assert_eq!(c.reply(&o, "Reply-Message"), ["Already logged in"]);
        assert!(matches!(
            c.ask("sql", "x", &acct("Interim-Update", "alice")).await,
            Outcome::AccountingResponse(_)
        ));
        assert_eq!(
            query_i64(
                &dsn,
                "SELECT acctinputoctets FROM radacct WHERE username = 'alice'"
            )
            .await,
            4_294_967_396
        );
        assert!(matches!(
            c.ask("sql", "x", &acct("Stop", "alice")).await,
            Outcome::AccountingResponse(_)
        ));
        assert!(
            accepted(&c.ask("sql", "x", &pap("alice", "wonderland")).await),
            "after Stop"
        );

        // isp-pppoe: one plan, rendered per vendor.
        let o = c.ask("ppp", "mikrotik", &pap("sub1", "p1")).await;
        assert_eq!(c.reply(&o, "Mikrotik-Rate-Limit"), ["20000k/100000k"]);
        assert_eq!(c.reply(&o, "Framed-Pool"), ["main"]);
        assert_eq!(c.reply(&o, "Mikrotik-Address-List"), ["customers"]);
        let o = c.ask("ppp", "cisco", &pap("sub1", "p1")).await;
        assert_eq!(
            c.reply(&o, "Cisco-AVPair"),
            [
                "ip:sub-qos-policy-in=SILVER-IN",
                "ip:sub-qos-policy-out=SILVER-OUT"
            ]
        );
        let o = c.ask("ppp", "accel-ppp", &pap("sub1", "p1")).await;
        assert_eq!(c.reply(&o, "Filter-Id"), ["100000/20000"]);
        // Vendor dictionaries absent here (embedded set only): skipped, not failed.
        assert!(accepted(&c.ask("ppp", "juniper", &pap("sub1", "p1")).await));
        let o = c.ask("ppp", "mikrotik", &pap("sub2", "p2")).await;
        assert_eq!(c.reply(&o, "Framed-Pool"), ["walled"], "suspended");
        assert_eq!(c.reply(&o, "Mikrotik-Rate-Limit"), ["256k/256k"]);
        assert!(!accepted(
            &c.ask("ppp", "mikrotik", &pap("sub1", "wrong")).await
        ));

        // Server-side pool and Simultaneous-Use for isp-pppoe.
        let o = c.ask("ppp_pool", "mikrotik", &pap("sub1", "p1")).await;
        assert!(
            c.reply(&o, "Framed-IP-Address")[0].starts_with("100.64.0."),
            "{o:?}"
        );
        assert!(c.reply(&o, "Framed-Pool").is_empty());
        let start = [
            ("Acct-Status-Type", "Start"),
            ("User-Name", "sub1"),
            ("Acct-Session-Id", "s-9"),
            ("NAS-IP-Address", "192.0.2.1"),
        ];
        assert!(matches!(
            c.ask("ppp_pool", "x", &start).await,
            Outcome::AccountingResponse(_)
        ));
        assert!(!accepted(
            &c.ask("ppp_pool", "mikrotik", &pap("sub1", "p1")).await
        ));

        // isp-ipoe-opt82: by circuit ID, unknown lines into the walled garden.
        let o = c
            .ask(
                "ipoe",
                "juniper",
                &[
                    ("ADSL-Agent-Circuit-Id", "olt1 eth 1/1/1:100"),
                    ("ADSL-Agent-Remote-Id", "ont-0001"),
                ],
            )
            .await;
        assert_eq!(c.reply(&o, "Framed-IP-Address"), ["198.51.100.7"]);
        let o = c
            .ask(
                "ipoe",
                "mikrotik",
                &[("ADSL-Agent-Circuit-Id", "olt9 eth 9/9/9:9")],
            )
            .await;
        assert_eq!(c.reply(&o, "Framed-Pool"), ["unregistered"]);
        assert_eq!(c.reply(&o, "Mikrotik-Rate-Limit"), ["512k/512k"]);
    });
}

#[test]
fn bad_statements_fail_at_load() {
    let Some(dsn) = dsn() else { return };
    let mut cfg = config(&dsn);
    cfg.policies.retain(|k, _| k == "ppp");
    cfg.policies.get_mut("ppp").unwrap().insert(
        "subscriber_query".into(),
        "SELECT * FROM no_such_table WHERE x = $1".into(),
    );
    let f = LuaPolicyFactory::from_config(&cfg).unwrap();
    let err = match f.create(0) {
        Ok(_) => panic!("loaded"),
        Err(e) => e,
    };
    assert!(err.contains("no_such_table"), "{err}");
}
