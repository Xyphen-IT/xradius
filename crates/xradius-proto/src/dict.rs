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
        // Fixed sizes such as `octets[16]` are informational for us.
        let base = s.split_once('[').map_or(s, |(b, _)| b);
        Some(match base.to_ascii_lowercase().as_str() {
            "string" => Self::String,
            "octets" | "abinary" | "vsa" | "combo-ip" => Self::Octets,
            "ipaddr" | "ipv4addr" => Self::IpAddr,
            "ipv6addr" => Self::Ipv6Addr,
            "ipv4prefix" => Self::Ipv4Prefix,
            "ipv6prefix" => Self::Ipv6Prefix,
            "integer" | "uint32" => Self::Integer,
            "integer64" | "uint64" => Self::Integer64,
            "signed" | "int32" => Self::Signed,
            "byte" | "uint8" | "bool" => Self::Byte,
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
    /// Exact-case names, so the common lookup needs no lowercase copy. FxHash: short
    /// keys from configuration and policies, looked up on every attribute access.
    by_exact: rustc_hash::FxHashMap<String, usize>,
    by_id: HashMap<AttrId, usize>,
    values: HashMap<AttrId, ValueMap>,
    vendors: Vec<VendorDef>,
    vendor_by_name: HashMap<String, usize>,
    vendor_by_id: HashMap<u32, usize>,
    unsupported_vendors: Vec<String>,
    skipped: usize,
    skipped_examples: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VendorCtx {
    None,
    Vendor(u32),
    Unsupported,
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
        for (attr, vname, num) in pending {
            // Values of skipped attributes go with them; the attribute was already counted.
            let Some(id) = self
                .by_name
                .get(&attr.to_ascii_lowercase())
                .map(|&i| self.attrs[i].id)
            else {
                continue;
            };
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
        pending: &mut Vec<(String, String, u64)>,
    ) -> Result<(), DictError> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(DictError::Include(format!(
                "{file}: includes nested too deep"
            )));
        }
        let content = read(file)?;
        let mut vendor_ctx = VendorCtx::None;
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
                        // A third field ("c", WiMAX continuation) is not supported.
                        if !matches!(type_len, 1 | 2 | 4)
                            || !matches!(len_len, 0..=2)
                            || it.next().is_some()
                        {
                            self.note_skip(
                                file,
                                lineno,
                                format!("vendor {name}: unsupported format {fmt}"),
                            );
                            self.unsupported_vendors.push(name.to_ascii_lowercase());
                            continue;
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
                    // `format=Extended-Vendor-Specific-N` (RFC 6929 vendor space) is not supported.
                    vendor_ctx = if f.get(2).is_some()
                        || self
                            .unsupported_vendors
                            .contains(&name.to_ascii_lowercase())
                    {
                        self.note_skip(
                            file,
                            lineno,
                            format!("vendor block {name} uses an unsupported format"),
                        );
                        VendorCtx::Unsupported
                    } else {
                        let v = self
                            .vendor(name)
                            .ok_or_else(|| err(format!("unknown vendor {name}")))?;
                        VendorCtx::Vendor(v.id)
                    };
                }
                "END-VENDOR" => vendor_ctx = VendorCtx::None,
                "ATTRIBUTE" => {
                    let (name, num, typ) = match (f.get(1), f.get(2), f.get(3)) {
                        (Some(n), Some(c), Some(t)) => (*n, *c, *t),
                        _ => return Err(err("ATTRIBUTE needs name, number and type".into())),
                    };
                    if vendor_ctx == VendorCtx::Unsupported {
                        continue;
                    }
                    if num.contains('.') {
                        self.note_skip(
                            file,
                            lineno,
                            format!("{name}: TLV/extended attribute {num}"),
                        );
                        continue;
                    }
                    let code = parse_num(num).ok_or_else(|| err(format!("bad number {num}")))?;
                    let Some(dtype) = DataType::parse(typ) else {
                        self.note_skip(file, lineno, format!("{name}: unsupported type {typ}"));
                        continue;
                    };
                    let mut def = AttrDef {
                        name: name.to_string(),
                        id: AttrId::vsa(
                            match vendor_ctx {
                                VendorCtx::Vendor(v) => v,
                                _ => 0,
                            },
                            code as u32,
                        ),
                        typ: dtype,
                        has_tag: false,
                        encrypt: Encrypt::None,
                        concat: false,
                    };
                    let mut supported = true;
                    if let Some(extra) = f.get(4) {
                        for flag in extra.split(',') {
                            match flag {
                                "has_tag" => def.has_tag = true,
                                "concat" => def.concat = true,
                                "encrypt=1" => def.encrypt = Encrypt::UserPassword,
                                "encrypt=2" => def.encrypt = Encrypt::Salted,
                                "array" | "virtual" | "internal" | "secret" => {}
                                other => match self.vendor(other) {
                                    Some(v) => def.id.vendor = v.id,
                                    None if other.contains('=') => {
                                        // e.g. encrypt=3 (Ascend): keep the attribute, value stays raw.
                                        self.note_skip(
                                            file,
                                            lineno,
                                            format!("{name}: unsupported flag {other}"),
                                        );
                                        supported = !other.starts_with("format");
                                    }
                                    None => {
                                        self.note_skip(
                                            file,
                                            lineno,
                                            format!("{name}: unknown flag or vendor {other}"),
                                        );
                                        supported = false;
                                    }
                                },
                            }
                        }
                    }
                    let max_code = match def.id.vendor {
                        0 => 255,
                        v => self
                            .vendor_by_id(v)
                            .map_or(255, |vd| (1u64 << (8 * u32::from(vd.type_len))) - 1),
                    };
                    if supported && code > max_code {
                        // FreeRADIUS server-internal attributes (Auth-Type, Cleartext-Password, ...).
                        self.note_skip(
                            file,
                            lineno,
                            format!("{name}: not a wire attribute ({code})"),
                        );
                        supported = false;
                    }
                    if supported {
                        self.add_attr(def);
                    }
                }
                "VALUE" => {
                    let (attr, vname, num) = match (f.get(1), f.get(2), f.get(3)) {
                        (Some(a), Some(n), Some(v)) => (*a, *n, *v),
                        _ => return Err(err("VALUE needs attribute, name and number".into())),
                    };
                    let num = parse_num(num).ok_or_else(|| err(format!("bad value {num}")))?;
                    pending.push((attr.to_string(), vname.to_string(), num));
                }
                // FreeRADIUS directives without meaning for the codec (v3 TLVs, v4 syntax).
                "BEGIN-TLV" | "END-TLV" | "PROTOCOL" | "BEGIN-PROTOCOL" | "END-PROTOCOL"
                | "FLAGS" | "ALIAS" | "ENUM" | "DEFINE" | "MEMBER" | "STRUCT" | "BEGIN" | "END" => {
                    self.note_skip(file, lineno, format!("directive {}", f[0]))
                }
                other => return Err(err(format!("unknown keyword {other}"))),
            }
        }
        Ok(())
    }

    fn note_skip(&mut self, file: &str, line: usize, what: String) {
        self.skipped += 1;
        if self.skipped_examples.len() < 20 {
            self.skipped_examples.push(format!("{file}:{line}: {what}"));
        }
    }

    /// Number of definitions skipped because they use unsupported features.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// Up to 20 examples of skipped definitions, as `file:line: reason`.
    pub fn skipped_examples(&self) -> &[String] {
        &self.skipped_examples
    }

    fn add_vendor(&mut self, v: VendorDef) {
        let idx = self.vendors.len();
        self.vendor_by_name.insert(v.name.to_ascii_lowercase(), idx);
        self.vendor_by_id.insert(v.id, idx);
        self.vendors.push(v);
    }

    fn add_attr(&mut self, def: AttrDef) {
        let idx = self.attrs.len();
        if let Some(prev) = self.by_name.insert(def.name.to_ascii_lowercase(), idx) {
            // Overridden under another capitalisation: drop the stale exact entry.
            let prev_name = &self.attrs[prev].name;
            if *prev_name != def.name {
                self.by_exact.remove(prev_name);
            }
        }
        self.by_exact.insert(def.name.clone(), idx);
        self.by_id.insert(def.id, idx);
        self.attrs.push(def);
    }

    pub fn attr(&self, name: &str) -> Option<&AttrDef> {
        self.by_exact
            .get(name)
            .or_else(|| self.by_name.get(&name.to_ascii_lowercase()))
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
            .load_with("x", &mut |_| Ok("\nATTRIBUTE Foo one string\n".to_string()))
            .unwrap_err();
        assert_eq!(
            e,
            DictError::Parse {
                file: "x".into(),
                line: 2,
                msg: "bad number one".into()
            }
        );
    }

    #[test]
    fn freeradius_v3_constructs_are_skipped() {
        let src = r"
VENDOR		WiMAX		24757	format=1,1,c
BEGIN-VENDOR	WiMAX
ATTRIBUTE	WiMAX-Capability	1	tlv
ATTRIBUTE	WiMAX-Release		1.1	string
END-VENDOR	WiMAX
ATTRIBUTE	Extended-Attribute-1	241	extended
ATTRIBUTE	Frag-Status		241.1	integer
VALUE	Frag-Status	Reserved	0
VENDOR		Example		4242
BEGIN-VENDOR	Example	format=Extended-Vendor-Specific-1
ATTRIBUTE	Example-Ext		1	string
END-VENDOR	Example
ATTRIBUTE	Ascend-Send-Secret	214	string	encrypt=3
ATTRIBUTE	Auth-Type		1000	integer
VALUE	Auth-Type	Accept	254
BEGIN-TLV	Foo
END-TLV		Foo
ATTRIBUTE	ARAP-Password		70	octets[16]
ATTRIBUTE	Proxy-Rate-Limit	71	bool
VENDOR		Narrow		4343
BEGIN-VENDOR	Narrow
ATTRIBUTE	Narrow-Internal		256	integer
END-VENDOR	Narrow
";
        let mut d = Dictionary::new();
        d.load_with("fr", &mut |_| Ok(src.to_string())).unwrap();
        assert!(d.vendor("WiMAX").is_none());
        assert!(d.attr("Example-Ext").is_none());
        assert!(d.attr("Frag-Status").is_none());
        assert!(d.attr("Ascend-Send-Secret").is_some());
        assert!(d.attr("Auth-Type").is_none());
        assert!(d.attr("Narrow-Internal").is_none());
        assert_eq!(d.attr("ARAP-Password").unwrap().typ, DataType::Octets);
        assert_eq!(d.attr("Proxy-Rate-Limit").unwrap().typ, DataType::Byte);
        assert!(d.skipped() >= 8, "{:?}", d.skipped_examples());
    }

    #[test]
    fn include_cycle_is_bounded() {
        let mut d = Dictionary::new();
        let e = d.load_with("a", &mut |_| Ok("$INCLUDE a\n".to_string()));
        assert!(matches!(e, Err(DictError::Include(_))));
    }

    #[test]
    fn redefinition_with_other_case_wins() {
        let mut d = Dictionary::new();
        d.load_with("a", &mut |_| {
            Ok("ATTRIBUTE Foo-Bar 200 string\nATTRIBUTE FOO-BAR 201 integer\n".into())
        })
        .unwrap();
        for n in ["Foo-Bar", "FOO-BAR", "foo-bar"] {
            assert_eq!(d.attr(n).unwrap().id, AttrId::std(201), "{n}");
        }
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
