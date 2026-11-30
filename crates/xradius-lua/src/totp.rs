//! `totp.verify(secret, code [, opts])` and `totp.generate(secret [, opts])` (RFC 6238,
//! HMAC-SHA1). The secret is Base32 as authenticator apps use it. `verify` returns
//! true and the matched time step, which a policy can store to refuse a replay.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use mlua::{Lua, Table};
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// RFC 4648 Base32, case-insensitive, padding and spaces ignored.
fn base32(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    // HMAC accepts keys of any length.
    let Ok(mut m) = Hmac::<Sha1>::new_from_slice(key) else {
        return String::new();
    };
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let off = usize::from(h[19] & 0x0f);
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(digits),
        width = digits as usize
    )
}

struct Opts {
    period: u64,
    digits: u32,
    window: u64,
    time: u64,
}

fn opts(t: Option<Table>) -> mlua::Result<Opts> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let get = |k: &str, d: u64| -> mlua::Result<u64> {
        Ok(match &t {
            Some(t) => t.get::<Option<u64>>(k)?.unwrap_or(d),
            None => d,
        })
    };
    let o = Opts {
        period: get("period", 30)?.max(1),
        digits: get("digits", 6)?.clamp(6, 8) as u32,
        window: get("window", 1)?.min(10),
        time: get("time", now)?,
    };
    Ok(o)
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    t.raw_set(
        "verify",
        lua.create_function(|_, (secret, code, o): (String, String, Option<Table>)| {
            let o = opts(o)?;
            let Some(key) = base32(&secret).filter(|k| !k.is_empty()) else {
                return Err(mlua::Error::runtime("totp.verify: secret is not Base32"));
            };
            let code = code.trim();
            let now = o.time / o.period;
            for step in now.saturating_sub(o.window)..=now + o.window {
                let c = hotp(&key, step, o.digits);
                if bool::from(c.as_bytes().ct_eq(code.as_bytes())) {
                    return Ok((true, Some(step)));
                }
            }
            Ok((false, None))
        })?,
    )?;
    t.raw_set(
        "generate",
        lua.create_function(|_, (secret, o): (String, Option<Table>)| {
            let o = opts(o)?;
            let key = base32(&secret)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| mlua::Error::runtime("totp.generate: secret is not Base32"))?;
            Ok(hotp(&key, o.time / o.period, o.digits))
        })?,
    )?;
    lua.globals().raw_set("totp", t)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA1 (secret "12345678901234567890").
    #[test]
    fn rfc6238() {
        let key = base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(key, b"12345678901234567890");
        for (t, code) in [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1234567890, "89005924"),
        ] {
            assert_eq!(hotp(&key, t / 30, 8), code);
        }
    }
}
