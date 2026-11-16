//! EAP and MS-CHAPv2 authenticators: `radius.auth.eap`, `radius.auth.mschap` and
//! `radius.auth.ntlm_auth`.
//!
//! PEAP/TTLS phase 2 runs the inner identity through a policy (`[eap] inner_policy`,
//! default: the same policy) as an ordinary Access-Request on the listener
//! `"eap-inner"`, with User-Password (TTLS-PAP) or MS-CHAP-Challenge and
//! MS-CHAP2-Response. Its accept reply (a VLAN, say) goes into the outer accept.

use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use mlua::{Lua, Table};
use serde::Deserialize;
use xradius_core::{Outcome, Request};
use xradius_eap::{EapConfig, EapServer, InnerRequest, InnerResult, Method, Step, mschapv2};
use xradius_proto::{Avp, Value};

use crate::request::{Shared, state};
use crate::util::spawn_io;

/// `[eap]` in the configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EapSettings {
    #[serde(default = "default_methods")]
    pub methods: Vec<String>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
    #[serde(default = "default_fragment")]
    pub fragment_size: usize,
    /// Policy for PEAP/TTLS inner identities; default: the policy handling the request.
    pub inner_policy: Option<String>,
}

fn default_methods() -> Vec<String> {
    vec!["peap".into(), "ttls".into(), "tls".into(), "md5".into()]
}
fn default_fragment() -> usize {
    1024
}

/// Shared by all workers (sessions continue on any worker).
#[derive(Debug, Clone)]
pub(crate) struct EapHandle {
    pub server: Arc<EapServer>,
    pub inner_policy: Option<String>,
}

impl EapSettings {
    pub fn build(&self, base: &std::path::Path) -> Result<EapHandle, String> {
        let abs = |p: &PathBuf| {
            if p.is_relative() {
                base.join(p)
            } else {
                p.clone()
            }
        };
        let methods = self
            .methods
            .iter()
            .map(|m| Method::parse(m).ok_or_else(|| format!("[eap]: unknown method {m:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        let cfg = EapConfig {
            methods,
            cert_file: self.cert_file.as_ref().map(abs),
            key_file: self.key_file.as_ref().map(abs),
            ca_file: self.ca_file.as_ref().map(abs),
            crl_files: self.crl_files.iter().map(abs).collect(),
            fragment_size: self.fragment_size,
        };
        Ok(EapHandle {
            server: Arc::new(EapServer::new(&cfg).map_err(|e| format!("[eap]: {e}"))?),
            inner_policy: self.inner_policy.clone(),
        })
    }
}

/// Runs a request through a policy of the same VM (for inner identities).
pub(crate) type InnerRunner = Weak<dyn InnerRun>;

pub(crate) trait InnerRun {
    fn run_inner(self: Rc<Self>, req: Request) -> xradius_core::LocalBoxFuture<'static, Outcome>;
}

fn avp(req: &Request, name: &str, v: Value) -> Option<Avp> {
    req.dict.attr(name).map(|d| Avp::new(d.id, v))
}

fn bytes(req: &Request, name: &str) -> Option<Vec<u8>> {
    req.get(name).and_then(Value::as_bytes).map(<[u8]>::to_vec)
}

fn set_reply(st: &Shared, name: &str, v: Value) {
    let mut s = st.borrow_mut();
    let Some(def) = s.req.dict.attr(name).map(|d| d.id) else {
        return;
    };
    s.reply.retain(|a| a.id != def);
    s.reply.push(Avp::new(def, v));
}

/// Inner Access-Request: the outer NAS attributes plus the inner credentials.
fn inner_request(outer: &Request, policy: &str, ireq: &InnerRequest) -> Request {
    let mut attrs: Vec<Avp> = [
        "NAS-IP-Address",
        "NAS-IPv6-Address",
        "NAS-Identifier",
        "NAS-Port",
        "NAS-Port-Id",
        "NAS-Port-Type",
        "Called-Station-Id",
        "Calling-Station-Id",
        "Service-Type",
    ]
    .iter()
    .filter_map(|n| {
        let def = outer.dict.attr(n)?;
        outer.attributes.iter().find(|a| a.id == def.id).cloned()
    })
    .collect();
    let identity = match ireq {
        InnerRequest::Pap { identity, .. } | InnerRequest::Mschapv2 { identity, .. } => identity,
    };
    attrs.extend(avp(
        outer,
        "User-Name",
        Value::Bytes(identity.as_bytes().to_vec()),
    ));
    match ireq {
        InnerRequest::Pap { password, .. } => {
            attrs.extend(avp(outer, "User-Password", Value::Bytes(password.clone())));
        }
        InnerRequest::Mschapv2 {
            auth_challenge,
            peer_challenge,
            nt_response,
            ident,
            ..
        } => {
            attrs.extend(avp(
                outer,
                "MS-CHAP-Challenge",
                Value::Bytes(auth_challenge.to_vec()),
            ));
            let mut r = vec![*ident, 0];
            r.extend_from_slice(peer_challenge);
            r.extend_from_slice(&[0u8; 8]);
            r.extend_from_slice(nt_response);
            attrs.extend(avp(outer, "MS-CHAP2-Response", Value::Bytes(r)));
        }
    }
    Request {
        code: outer.code,
        identifier: outer.identifier,
        authenticator: outer.authenticator,
        src: outer.src,
        listener: Arc::from("eap-inner"),
        policy: Arc::from(policy),
        client: outer.client.clone(),
        dict: outer.dict.clone(),
        attributes: attrs,
        received: outer.received,
    }
}

fn inner_result(dict: &xradius_proto::Dictionary, o: Outcome) -> InnerResult {
    let Outcome::Accept(mut reply) = o else {
        return InnerResult::Reject;
    };
    let success = dict.attr("MS-CHAP2-Success").map(|d| d.id);
    let mut mschap_success = None;
    reply.retain(|a| {
        if Some(a.id) == success {
            // ident(1) + "S=..."
            mschap_success = a
                .value
                .as_bytes()
                .and_then(|b| b.get(1..))
                .map(|s| String::from_utf8_lossy(s).into_owned());
            false
        } else {
            true
        }
    });
    InnerResult::Accept {
        reply,
        mschap_success,
    }
}

/// Reply attributes from an inner policy that must not reach the outer reply.
const NOT_FROM_INNER: &[&str] = &[
    "EAP-Message",
    "State",
    "Message-Authenticator",
    "MS-MPPE-Send-Key",
    "MS-MPPE-Recv-Key",
    "MS-CHAP2-Success",
];

async fn eap(lua: Lua, t: Table) -> mlua::Result<&'static str> {
    let handle = lua
        .app_data_ref::<EapHandle>()
        .map(|h| (*h).clone())
        .ok_or_else(|| {
            mlua::Error::runtime("EAP is not configured ([eap] in the configuration)")
        })?;
    let runner = lua.app_data_ref::<InnerRunner>().map(|r| (*r).clone());
    let st = state(&t)?;
    let control: Table = t.raw_get("control")?;
    let password: Option<mlua::LuaString> = control.raw_get("cleartext_password")?;
    let (eap_msg, state_attr, outer) = {
        let s = st.borrow();
        (
            bytes(&s.req, "EAP-Message").ok_or_else(|| mlua::Error::runtime("no EAP-Message"))?,
            bytes(&s.req, "State"),
            s.req.clone(),
        )
    };
    let pw = password.map(|p| p.as_bytes().to_vec());
    let mut step = handle
        .server
        .process(state_attr.as_deref(), &eap_msg, pw.as_deref());
    loop {
        match step {
            Step::Inner(pending, ireq) => {
                let policy = handle
                    .inner_policy
                    .clone()
                    .unwrap_or_else(|| outer.policy.to_string());
                let inner = inner_request(&outer, &policy, &ireq);
                let outcome = match runner.as_ref().and_then(Weak::upgrade) {
                    Some(vm) => vm.run_inner(inner).await,
                    None => Outcome::Drop("no VM".into()),
                };
                step = handle
                    .server
                    .resume(pending, inner_result(&outer.dict, outcome));
            }
            Step::Challenge { eap, state: s } => {
                set_reply(&st, "EAP-Message", Value::Bytes(eap));
                set_reply(&st, "State", Value::Bytes(s.to_vec()));
                control.raw_set("response", "challenge")?;
                return Ok("handled");
            }
            Step::Accept {
                eap,
                method,
                identity,
                msk,
                inner_reply,
            } => {
                {
                    let mut s = st.borrow_mut();
                    let dict = s.req.dict.clone();
                    let skip: Vec<_> = NOT_FROM_INNER
                        .iter()
                        .filter_map(|n| dict.attr(n).map(|d| d.id))
                        .collect();
                    s.reply
                        .extend(inner_reply.into_iter().filter(|a| !skip.contains(&a.id)));
                }
                set_reply(&st, "EAP-Message", Value::Bytes(eap));
                if let Some(k) = msk.filter(|k| k.len() >= 64) {
                    set_reply(&st, "MS-MPPE-Recv-Key", Value::Bytes(k[..32].to_vec()));
                    set_reply(&st, "MS-MPPE-Send-Key", Value::Bytes(k[32..64].to_vec()));
                }
                let vars: Table = t.raw_get("vars")?;
                let info = lua.create_table()?;
                info.raw_set("method", method.name())?;
                info.raw_set("identity", identity)?;
                vars.raw_set("eap", info)?;
                return Ok("ok");
            }
            Step::Reject { eap, reason } => {
                let mut s = st.borrow_mut();
                if let Some(d) = s.req.dict.attr("EAP-Message").map(|d| d.id) {
                    s.reject_keep.push(Avp::new(d, Value::Bytes(eap)));
                }
                drop(s);
                tracing::info!(target: "xradius::lua", reason, "EAP authentication rejected");
                return Ok("reject");
            }
        }
    }
}

/// MS-CHAP2 fields of a RADIUS request.
struct MsChap {
    user: String,
    chal: [u8; 16],
    ident: u8,
    peer: [u8; 16],
    resp: [u8; 24],
}

fn mschap_fields(req: &Request) -> Option<MsChap> {
    let user = req.get_string("User-Name")?;
    let chal: [u8; 16] = bytes(req, "MS-CHAP-Challenge")?.try_into().ok()?;
    let r = bytes(req, "MS-CHAP2-Response")?;
    if r.len() != 50 {
        return None;
    }
    let mut peer = [0u8; 16];
    peer.copy_from_slice(&r[2..18]);
    let mut nt = [0u8; 24];
    nt.copy_from_slice(&r[26..50]);
    Some(MsChap {
        user,
        chal,
        ident: r[0],
        peer,
        resp: nt,
    })
}

fn success_reply(st: &Shared, ident: u8, s: &str) {
    let mut v = vec![ident];
    v.extend_from_slice(s.as_bytes());
    set_reply(st, "MS-CHAP2-Success", Value::Bytes(v));
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `radius.auth.mschap`: MS-CHAPv2 against control.cleartext_password or
/// control.nt_hash (32 hex digits).
fn mschap(_: &Lua, t: Table) -> mlua::Result<&'static str> {
    let st = state(&t)?;
    let control: Table = t.raw_get("control")?;
    let nt = match control.raw_get::<Option<mlua::LuaString>>("cleartext_password")? {
        Some(p) => mschapv2::nt_hash(&p.to_str()?),
        None => match control
            .raw_get::<Option<String>>("nt_hash")?
            .as_deref()
            .and_then(hex16)
        {
            Some(h) => h,
            None => return Ok("reject"),
        },
    };
    let Some(MsChap {
        user,
        chal,
        ident,
        peer,
        resp,
    }) = mschap_fields(&st.borrow().req)
    else {
        return Ok("reject");
    };
    match mschapv2::verify(&nt, &chal, &peer, &user, &resp) {
        Some(s) => {
            success_reply(&st, ident, &s);
            Ok("ok")
        }
        None => Ok("reject"),
    }
}

/// `radius.auth.ntlm_auth`: MS-CHAPv2 checked by Samba's `ntlm_auth` (winbind, Active
/// Directory). control.ntlm_auth (path) and control.ntlm_domain are optional.
async fn ntlm_auth(_: Lua, t: Table) -> mlua::Result<&'static str> {
    let st = state(&t)?;
    let control: Table = t.raw_get("control")?;
    let path: String = control
        .raw_get::<Option<String>>("ntlm_auth")?
        .unwrap_or_else(|| "/usr/bin/ntlm_auth".into());
    let domain: Option<String> = control.raw_get("ntlm_domain")?;
    let Some(MsChap {
        user,
        chal,
        ident,
        peer,
        resp,
    }) = mschap_fields(&st.borrow().req)
    else {
        return Ok("reject");
    };
    let (dom, bare) = match user.split_once('\\') {
        Some((d, u)) => (Some(d.to_string()), u.to_string()),
        None => (domain, user.clone()),
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut args = vec![
        "--request-nt-key".to_string(),
        "--allow-mschapv2".to_string(),
        format!("--username={bare}"),
        format!(
            "--challenge={}",
            hex(&mschapv2::challenge_hash(&peer, &chal, &user))
        ),
        format!("--nt-response={}", hex(&resp)),
    ];
    if let Some(d) = dom {
        args.push(format!("--domain={d}"));
    }
    let out = spawn_io(async move {
        tokio::process::Command::new(&path)
            .args(&args)
            .kill_on_drop(true)
            .output()
            .await
    })
    .await?;
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(target: "xradius::lua", error = %e, "cannot run ntlm_auth");
            return Ok("fail");
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let key = text
        .lines()
        .find_map(|l| l.strip_prefix("NT_KEY: "))
        .and_then(hex16);
    match (out.status.success(), key) {
        (true, Some(nt_hash_hash)) => {
            let s = mschapv2::authenticator_response(&nt_hash_hash, &resp, &peer, &chal, &user);
            success_reply(&st, ident, &s);
            Ok("ok")
        }
        _ => Ok("reject"),
    }
}

pub(crate) fn install(lua: &Lua, native: &Table) -> mlua::Result<()> {
    native.raw_set("eap", lua.create_async_function(eap)?)?;
    native.raw_set("mschap", lua.create_function(mschap)?)?;
    native.raw_set("ntlm_auth", lua.create_async_function(ntlm_auth)?)?;
    Ok(())
}
