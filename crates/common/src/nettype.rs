use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3);
const DEFAULT_OVERRIDE_TTL_SECS: i64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Kind {
    Wifi,
    Ethernet,
    Cellular,
    #[default]
    Unknown,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Wifi => "wifi",
            Kind::Ethernet => "ethernet",
            Kind::Cellular => "cellular",
            Kind::Unknown => "unknown",
        }
    }

    pub fn parse(text: &str) -> Kind {
        match text.trim().to_ascii_lowercase().as_str() {
            "wifi" | "wi-fi" | "wlan" | "无线" => Kind::Wifi,
            "ethernet" | "以太网" | "有线" => Kind::Ethernet,
            "cellular" | "mobile" | "蜂窝" | "移动数据" => Kind::Cellular,
            _ => Kind::Unknown,
        }
    }
}

pub fn normalize_carrier(text: &str) -> String {
    let lower = text.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" | "-" | "unknown" => String::new(),
        "unicom" | "cu" | "联通" | "中国联通" => "unicom".into(),
        "telecom" | "ct" | "电信" | "中国电信" => "telecom".into(),
        "cmcc" | "mobile" | "chinamobile" | "移动" | "中国移动" => "cmcc".into(),
        "broadnet" | "广电" => "broadnet".into(),
        other => other.to_string(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub kind: Kind,
    pub carrier: String,
    pub interface: String,
    pub source: String,
}

impl Snapshot {
    /// Every key a `network` block should match, most specific first.
    pub fn keys(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(3);
        if self.kind != Kind::Unknown && !self.carrier.is_empty() {
            out.push(format!("{}-{}", self.kind.as_str(), self.carrier));
        }
        if !self.carrier.is_empty() {
            out.push(self.carrier.clone());
        }
        if self.kind != Kind::Unknown {
            out.push(self.kind.as_str().to_string());
        }
        out
    }

    /// True only when this names a real network the group may act on: Unknown is
    /// a failed probe, and cellular without a carrier is a guess on a carrier rule.
    pub fn is_concrete(&self) -> bool {
        if self.kind == Kind::Unknown {
            return false;
        }
        if self.kind == Kind::Cellular && self.carrier.is_empty() {
            return false;
        }
        true
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.carrier.is_empty() && self.kind != Kind::Unknown {
            write!(f, "{}-{}", self.kind.as_str(), self.carrier)
        } else if !self.carrier.is_empty() {
            f.write_str(&self.carrier)
        } else {
            f.write_str(self.kind.as_str())
        }
    }
}

struct State {
    over: Option<(Snapshot, Instant)>,
    cache: Snapshot,
    cache_at: Option<Instant>,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static GENERATION: AtomicU64 = AtomicU64::new(1);

fn state() -> &'static Mutex<State> {
    STATE.get_or_init(|| {
        Mutex::new(State {
            over: None,
            cache: Snapshot::default(),
            cache_at: None,
        })
    })
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn current() -> Snapshot {
    let mut guard = state().lock().unwrap_or_else(|err| err.into_inner());
    if let Some((snapshot, expires)) = &guard.over
        && Instant::now() < *expires
    {
        return snapshot.clone();
    }
    guard.over = None;
    if let Some(at) = guard.cache_at
        && at.elapsed() < DEFAULT_CACHE_TTL
    {
        return guard.cache.clone();
    }
    let next = detect_by_interface();
    let changed = next.kind != guard.cache.kind || next.carrier != guard.cache.carrier;
    guard.cache = next.clone();
    guard.cache_at = Some(Instant::now());
    if changed {
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
    next
}

/// Returns the snapshot in force after applying the override; `ttl_secs` of 0
/// uses ten minutes, negative clears it.
pub fn set_override(kind_text: &str, carrier_text: &str, ttl_secs: i64) -> Snapshot {
    if ttl_secs < 0 {
        return clear_override();
    }
    let mut kind = Kind::parse(kind_text);
    let carrier = normalize_carrier(carrier_text);
    if kind == Kind::Unknown && !carrier.is_empty() {
        kind = Kind::Cellular;
    }
    if kind == Kind::Unknown && carrier.is_empty() {
        return clear_override();
    }
    let ttl = if ttl_secs == 0 {
        DEFAULT_OVERRIDE_TTL_SECS
    } else {
        ttl_secs
    };
    let snapshot = Snapshot {
        kind,
        carrier,
        interface: String::new(),
        source: "api".into(),
    };
    let mut guard = state().lock().unwrap_or_else(|err| err.into_inner());
    let unchanged = guard
        .over
        .as_ref()
        .is_some_and(|(old, _)| old.kind == snapshot.kind && old.carrier == snapshot.carrier);
    guard.over = Some((
        snapshot.clone(),
        Instant::now() + Duration::from_secs(ttl.max(1) as u64),
    ));
    guard.cache_at = None;
    if !unchanged {
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
    snapshot
}

pub fn clear_override() -> Snapshot {
    {
        let mut guard = state().lock().unwrap_or_else(|err| err.into_inner());
        if guard.over.take().is_some() {
            GENERATION.fetch_add(1, Ordering::AcqRel);
        }
        guard.cache_at = None;
    }
    current()
}

fn classify(name: &str) -> Kind {
    let n = name.trim().to_ascii_lowercase();
    for prefix in [
        "tun",
        "utun",
        "tap",
        "meta",
        "wg",
        "ppp",
        "ipsec",
        "docker",
        "veth",
        "br-",
        "virbr",
        "vmnet",
        "tailscale",
        "zt",
        "nordlynx",
        "dummy",
    ] {
        if n.starts_with(prefix) {
            return Kind::Unknown;
        }
    }
    for prefix in ["rmnet", "ccmni", "pdp", "wwan", "seth", "cellular"] {
        if n.starts_with(prefix) {
            return Kind::Cellular;
        }
    }
    for prefix in ["wlan", "wl", "wifi", "wi-fi", "ap"] {
        if n.starts_with(prefix) {
            return Kind::Wifi;
        }
    }
    for prefix in ["eth", "en", "em", "ethernet"] {
        if n.starts_with(prefix) {
            return Kind::Ethernet;
        }
    }
    Kind::Unknown
}

fn score_of(kind: Kind) -> u8 {
    match kind {
        Kind::Wifi => 3,
        Kind::Ethernet => 2,
        Kind::Cellular => 1,
        Kind::Unknown => 0,
    }
}

fn is_up(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
        .map(|text| {
            let s = text.trim();
            s == "up" || s == "unknown"
        })
        .unwrap_or(false)
}

fn default_route_iface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u64, String)> = None;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 || fields[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
        if flags & 1 == 0 || fields[0] == "lo" {
            continue;
        }
        let metric: u64 = fields[6].parse().unwrap_or(u64::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, fields[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}

fn detect_by_interface() -> Snapshot {
    // 1) The interface with the default route in the main table.
    if let Some(name) = default_route_iface() {
        let kind = classify(&name);
        if kind != Kind::Unknown && is_up(&name) {
            return Snapshot {
                kind,
                carrier: String::new(),
                interface: name,
                source: "iface".into(),
            };
        }
    }

    // 2) Default route sits on tun0 (VPN): score the physical interfaces.
    let mut best: Option<(u8, String, Kind)> = None;
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" || !is_up(&name) {
                continue;
            }
            let kind = classify(&name);
            let score = score_of(kind);
            if score == 0 {
                continue;
            }
            if best.as_ref().is_none_or(|(s, _, _)| score > *s) {
                best = Some((score, name, kind));
            }
        }
    }
    match best {
        Some((_, interface, kind)) => Snapshot {
            kind,
            carrier: String::new(),
            interface,
            source: "iface".into(),
        },
        None => Snapshot {
            kind: Kind::Unknown,
            carrier: String::new(),
            interface: String::new(),
            source: "none".into(),
        },
    }
}

pub fn canonical_key(text: &str) -> String {
    let raw = text.trim();
    if raw == "default" {
        return "default".into();
    }
    let parts: Vec<&str> = raw.split('-').collect();
    if parts.len() == 2 {
        let kind = Kind::parse(parts[0]);
        if kind != Kind::Unknown {
            return format!("{}-{}", kind.as_str(), normalize_carrier(parts[1]));
        }
    }
    match Kind::parse(raw) {
        Kind::Unknown => normalize_carrier(raw),
        kind => kind.as_str().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_order_carrier_before_kind() {
        let s = Snapshot {
            kind: Kind::Cellular,
            carrier: "telecom".into(),
            interface: String::new(),
            source: "api".into(),
        };
        assert_eq!(s.keys(), vec!["cellular-telecom", "telecom", "cellular"]);
        assert!(s.is_concrete());
    }

    #[test]
    fn unconcrete_snapshots() {
        assert!(
            !Snapshot {
                kind: Kind::Unknown,
                ..Snapshot::default()
            }
            .is_concrete()
        );
        assert!(
            !Snapshot {
                kind: Kind::Cellular,
                ..Snapshot::default()
            }
            .is_concrete()
        );
        assert!(
            Snapshot {
                kind: Kind::Wifi,
                ..Snapshot::default()
            }
            .is_concrete()
        );
    }

    #[test]
    fn override_generation_only_moves_on_real_change() {
        clear_override();
        let g0 = generation();
        set_override("cellular", "telecom", 600);
        let g1 = generation();
        assert!(g1 > g0);
        set_override("cellular", "telecom", 600);
        assert_eq!(generation(), g1);
        set_override("cellular", "unicom", 600);
        assert!(generation() > g1);
        clear_override();
    }

    #[test]
    fn canonical_keys() {
        assert_eq!(canonical_key("cellular-电信"), "cellular-telecom");
        assert_eq!(canonical_key("Wi-Fi"), "wifi");
        assert_eq!(canonical_key("default"), "default");
    }
}
