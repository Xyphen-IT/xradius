//! Dictionary in FreeRADIUS v3 format: ATTRIBUTE, VALUE, VENDOR, BEGIN-VENDOR/END-VENDOR, $INCLUDE.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::error::DictError;

/// Attribute identity. `vendor == 0` is the standard attribute space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttrId {
    pub vendor: u32,
    pub code: u32,
}

impl AttrId {
    pub const fn std(code: u32) -> Self {
        Self { vendor: 0, code }
    }
    pub const fn vsa(vendor: u32, code: u32) -> Self {
        Self { vendor, code }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    String,
    Octets,
    IpAddr,
    Ipv6Addr,
    Ipv4Prefix,
    Ipv6Prefix,
    Integer,
    Integer64,
    Signed,
    Byte,
    Short,
    Date,
    IfId,
    Ether,
}

impl DataType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "string" => Self::String,
            "octets" | "abinary" | "vsa" => Self::Octets,
            "ipaddr" | "ipv4addr" => Self::IpAddr,
            "ipv6addr" => Self::Ipv6Addr,
            "ipv4prefix" => Self::Ipv4Prefix,
            "ipv6prefix" => Self::Ipv6Prefix,
            "integer" | "uint32" => Self::Integer,
            "integer64" | "uint64" => Self::Integer64,
            "signed" | "int32" => Self::Signed,
            "byte" | "uint8" => Self::Byte,
            "short" | "uint16" => Self::Short,
            "date" => Self::Date,
            "ifid" => Self::IfId,
            "ether" => Self::Ether,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encrypt {
    #[default]
    None,
    /// RFC 2865 User-Password hiding.
    UserPassword,
    /// RFC 2868 salted encryption (Tunnel-Password, MS-MPPE keys).
    Salted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrDef {
    pub name: String,
    pub id: AttrId,
    pub typ: DataType,
    pub has_tag: bool,
    pub encrypt: Encrypt,
    pub concat: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorDef {
    pub name: String,
    pub id: u32,
    /// Width of the sub-attribute type field: 1, 2 or 4.
    pub type_len: u8,
    /// Width of the sub-attribute length field: 0, 1 or 2.
    pub len_len: u8,
}

#[derive(Debug, Default, Clone)]
struct ValueMap {
    by_name: HashMap<String, u64>,
    by_num: HashMap<u64, String>,
}

#[derive(Debug, Default, Clone)]
pub struct Dictionary {
    attrs: Vec<AttrDef>,
    by_name: HashMap<String, usize>,
    by_id: HashMap<AttrId, usize>,
    values: HashMap<AttrId, ValueMap>,
    vendors: Vec<VendorDef>,
    vendor_by_name: HashMap<String, usize>,
    vendor_by_id: HashMap<u32, usize>,
}

/// Core dictionaries embedded in the binary.
const EMBEDDED: &[(&str, &str)] = &[
    ("dictionary", include_str!("../dictionaries/dictionary")),
    (
        "dictionary.rfc2865",
        include_str!("../dictionaries/dictionary.rfc2865"),
    ),
    (
        "dictionary.rfc2866",
        include_str!("../dictionaries/dictionary.rfc2866"),
    ),
    (
        "dictionary.rfc2867",
        include_str!("../dictionaries/dictionary.rfc2867"),
    ),
    (
        "dictionary.rfc2868",
        include_str!("../dictionaries/dictionary.rfc2868"),
    ),
    (
        "dictionary.rfc2869",
        include_str!("../dictionaries/dictionary.rfc2869"),
    ),
    (
        "dictionary.rfc3162",
        include_str!("../dictionaries/dictionary.rfc3162"),
    ),
    (
        "dictionary.rfc4372",
        include_str!("../dictionaries/dictionary.rfc4372"),
    ),
    (
        "dictionary.rfc4675",
        include_str!("../dictionaries/dictionary.rfc4675"),
    ),
    (
        "dictionary.rfc4818",
        include_str!("../dictionaries/dictionary.rfc4818"),
    ),
    (
        "dictionary.rfc5176",
        include_str!("../dictionaries/dictionary.rfc5176"),
    ),
    (
        "dictionary.rfc5580",
        include_str!("../dictionaries/dictionary.rfc5580"),
    ),
    (
        "dictionary.rfc6911",
        include_str!("../dictionaries/dictionary.rfc6911"),
    ),
    (
        "dictionary.cisco",
        include_str!("../dictionaries/dictionary.cisco"),
    ),
    (
        "dictionary.microsoft",
        include_str!("../dictionaries/dictionary.microsoft"),
    ),
    (
        "dictionary.mikrotik",
        include_str!("../dictionaries/dictionary.mikrotik"),
    ),
    (
        "dictionary.dslforum",
        include_str!("../dictionaries/dictionary.dslforum"),
    ),
    (
        "dictionary.wispr",
        include_str!("../dictionaries/dictionary.wispr"),
    ),
];

const MAX_INCLUDE_DEPTH: usize = 16;

impl Dictionary {
    pub fn new() -> Self {
        Self::default()
    }

    /// The embedded core set (RFC attributes plus common vendors).
    pub fn embedded() -> Result<Self, DictError> {
        let mut d = Self::new();
        d.load_with("dictionary", &mut |name: &str| {
            EMBEDDED
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, c)| (*c).to_string())
                .ok_or_else(|| DictError::Include(name.to_string()))
        })?;
        Ok(d)
    }

    /// Loads a dictionary file and its includes from disk (relative includes resolve
    /// against the including file's directory).
    pub fn load_file(&mut self, path: &Path) -> Result<(), DictError> {
        let base: PathBuf = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let start = path.to_string_lossy().to_string();
        self.load_with(&start, &mut |name: &str| {
            let p = Path::new(name);
            let full = if p.is_absolute() || name == start {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            std::fs::read_to_string(&full)
                .map_err(|e| DictError::Include(format!("{}: {e}", full.display())))
        })
    }

    /// Loads `name` through `read`, which maps an include name to file contents.
    pub fn load_with(
        &mut self,
        name: &str,
        read: &mut dyn FnMut(&str) -> Result<String, DictError>,
    ) -> Result<(), DictError> {
        let mut pending = Vec::new();
        self.load_inner(name, read, 0, &mut pending)?;
        for (file, line, attr, vname, num) in pending {
            let id = self
                .by_name
                .get(&attr.to_ascii_lowercase())
                .map(|&i| self.attrs[i].id)
                .ok_or_else(|| DictError::Parse {
                    file,
                    line,
                    msg: format!("VALUE for unknown attribute {attr}"),
                })?;
            let m = self.values.entry(id).or_default();
            m.by_name.insert(vname.to_ascii_lowercase(), num);
            m.by_num.entry(num).or_insert(vname);
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn load_inner(
        &mut self,
        file: &str,
        read: &mut dyn FnMut(&str) -> Result<String, DictError>,
        depth: usize,
        pending: &mut Vec<(String, usize, String, String, u64)>,
    ) -> Result<(), DictError> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(DictError::Include(format!(
                "{file}: includes nested too deep"
            )));
        }
        let content = read(file)?;
        let mut vendor_ctx: Option<u32> = None;
        for (i, raw) in content.lines().enumerate() {
            let lineno = i + 1;
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let err = |msg: String| DictError::Parse {
                file: file.to_string(),
                line: lineno,
                msg,
            };
            match f[0] {
                "$INCLUDE" | "$INCLUDE-" => {
                    let target = f.get(1).ok_or_else(|| err("missing include name".into()))?;
                    let res = self.load_inner(target, read, depth + 1, pending);
                    if f[0] == "$INCLUDE-" && matches!(res, Err(DictError::Include(_))) {
                        continue;
                    }
                    res?;
                }
                "VENDOR" => {
                    let (name, id) = match (f.get(1), f.get(2)) {
                        (Some(n), Some(id)) => (
                            n,
                            parse_num(id).ok_or_else(|| err(format!("bad vendor id {id}")))?,
                        ),
                        _ => return Err(err("VENDOR needs name and id".into())),
                    };
                    let (mut type_len, mut len_len) = (1u8, 1u8);
                    if let Some(fmt) = f.get(3).and_then(|s| s.strip_prefix("format=")) {
                        let mut it = fmt.split(',');
                        type_len = it.next().and_then(|s| s.parse().ok()).unwrap_or(1);
                        len_len = it.next().and_then(|s| s.parse().ok()).unwrap_or(1);
                        if !matches!(type_len, 1 | 2 | 4) || !matches!(len_len, 0..=2) {
                            return Err(err(format!("unsupported vendor format {fmt}")));
                        }
                    }
                    self.add_vendor(VendorDef {
                        name: name.to_string(),
                        id: id as u32,
                        type_len,
                        len_len,
                    });
                }
                "BEGIN-VENDOR" => {
                    let name = f
                        .get(1)
                        .ok_or_else(|| err("BEGIN-VENDOR needs a name".into()))?;
                    let v = self
                        .vendor(name)
                        .ok_or_else(|| err(format!("unknown vendor {name}")))?;
                    vendor_ctx = Some(v.id);
                }
                "END-VENDOR" => vendor_ctx = None,
                "ATTRIBUTE" => {
                    let (name, num, typ) = match (f.get(1), f.get(2), f.get(3)) {
                        (Some(n), Some(c), Some(t)) => (*n, *c, *t),
                        _ => return Err(err("ATTRIBUTE needs name, number and type".into())),
                    };
                    if num.contains('.') || typ.eq_ignore_ascii_case("tlv") {
                        continue; // TLV children are not supported yet
                    }
                    let code = parse_num(num).ok_or_else(|| err(format!("bad number {num}")))?;
                    let typ =
                        DataType::parse(typ).ok_or_else(|| err(format!("unknown type {typ}")))?;
                    let mut def = AttrDef {
                        name: name.to_string(),
                        id: AttrId::vsa(vendor_ctx.unwrap_or(0), code as u32),
                        typ,
                        has_tag: false,
                        encrypt: Encrypt::None,
                        concat: false,
                    };
                    if let Some(extra) = f.get(4) {
                        for flag in extra.split(',') {
                            match flag {
                                "has_tag" => def.has_tag = true,
                                "concat" => def.concat = true,
                                "encrypt=1" => def.encrypt = Encrypt::UserPassword,
                                "encrypt=2" => def.encrypt = Encrypt::Salted,
                                "array" | "virtual" | "internal" => {}
                                other => match self.vendor(other) {
                                    Some(v) => def.id.vendor = v.id,
                                    None => return Err(err(format!("unknown flag {other}"))),
                                },
                            }
                        }
                    }
                    self.add_attr(def);
                }
                "VALUE" => {
                    let (attr, vname, num) = match (f.get(1), f.get(2), f.get(3)) {
                        (Some(a), Some(n), Some(v)) => (*a, *n, *v),
                        _ => return Err(err("VALUE needs attribute, name and number".into())),
                    };
                    let num = parse_num(num).ok_or_else(|| err(format!("bad value {num}")))?;
                    pending.push((
                        file.to_string(),
                        lineno,
                        attr.to_string(),
                        vname.to_string(),
                        num,
                    ));
                }
                // FreeRADIUS v3 directives without meaning for the codec.
                "BEGIN-TLV" | "END-TLV" | "PROTOCOL" | "BEGIN-PROTOCOL" | "END-PROTOCOL"
                | "FLAGS" => {}
                other => return Err(err(format!("unknown keyword {other}"))),
            }
        }
        Ok(())
    }

    fn add_vendor(&mut self, v: VendorDef) {
        let idx = self.vendors.len();
        self.vendor_by_name.insert(v.name.to_ascii_lowercase(), idx);
        self.vendor_by_id.insert(v.id, idx);
        self.vendors.push(v);
    }

    fn add_attr(&mut self, def: AttrDef) {
        let idx = self.attrs.len();
        self.by_name.insert(def.name.to_ascii_lowercase(), idx);
        self.by_id.insert(def.id, idx);
        self.attrs.push(def);
    }

    pub fn attr(&self, name: &str) -> Option<&AttrDef> {
        self.by_name
            .get(&name.to_ascii_lowercase())
            .map(|&i| &self.attrs[i])
    }

    pub fn attr_by_id(&self, id: AttrId) -> Option<&AttrDef> {
        self.by_id.get(&id).map(|&i| &self.attrs[i])
    }

    pub fn vendor(&self, name: &str) -> Option<&VendorDef> {
        self.vendor_by_name
            .get(&name.to_ascii_lowercase())
            .map(|&i| &self.vendors[i])
    }

    pub fn vendor_by_id(&self, id: u32) -> Option<&VendorDef> {
        self.vendor_by_id.get(&id).map(|&i| &self.vendors[i])
    }

    /// Enumerated value number for `name` on attribute `id`.
    pub fn value_num(&self, id: AttrId, name: &str) -> Option<u64> {
        self.values
            .get(&id)?
            .by_name
            .get(&name.to_ascii_lowercase())
            .copied()
    }

    /// Enumerated value name for `num` on attribute `id`.
    pub fn value_name(&self, id: AttrId, num: u64) -> Option<&str> {
        self.values.get(&id)?.by_num.get(&num).map(String::as_str)
    }

    pub fn attributes(&self) -> impl Iterator<Item = &AttrDef> {
        self.attrs.iter()
    }
}

fn parse_num(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_loads() {
        let d = Dictionary::embedded().unwrap();
        let un = d.attr("user-name").unwrap();
        assert_eq!(un.id, AttrId::std(1));
        let tpg = d.attr("Tunnel-Private-Group-Id").unwrap();
        assert!(tpg.has_tag);
        assert_eq!(
            d.attr("User-Password").unwrap().encrypt,
            Encrypt::UserPassword
        );
        assert_eq!(d.attr("Tunnel-Password").unwrap().encrypt, Encrypt::Salted);
        assert!(d.attr("EAP-Message").unwrap().concat);
        let tt = d.attr("Tunnel-Type").unwrap().id;
        assert_eq!(d.value_num(tt, "VLAN"), Some(13));
        assert_eq!(d.value_name(AttrId::std(6), 10), Some("Call-Check"));
        let rl = d.attr("Mikrotik-Rate-Limit").unwrap();
        assert_eq!(rl.id, AttrId::vsa(14988, 8));
        assert_eq!(d.vendor("Cisco").unwrap().id, 9);
    }

    #[test]
    fn parse_errors_carry_location() {
        let mut d = Dictionary::new();
        let e = d
            .load_with("x", &mut |_| Ok("ATTRIBUTE Foo 1 nonsense\n".to_string()))
            .unwrap_err();
        assert_eq!(
            e,
            DictError::Parse {
                file: "x".into(),
                line: 1,
                msg: "unknown type nonsense".into()
            }
        );
    }

    #[test]
    fn include_cycle_is_bounded() {
        let mut d = Dictionary::new();
        let e = d.load_with("a", &mut |_| Ok("$INCLUDE a\n".to_string()));
        assert!(matches!(e, Err(DictError::Include(_))));
    }

    #[test]
    fn vendor_formats() {
        let mut d = Dictionary::new();
        d.load_with("v", &mut |_| {
            Ok("VENDOR Wide 999 format=2,1\nBEGIN-VENDOR Wide\nATTRIBUTE Wide-A 300 integer\nEND-VENDOR Wide\n".into())
        })
        .unwrap();
        assert_eq!(d.vendor_by_id(999).unwrap().type_len, 2);
        assert_eq!(d.attr("Wide-A").unwrap().id, AttrId::vsa(999, 300));
    }
}
