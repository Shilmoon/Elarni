//! Geofiles (geosite.dat, geoip.dat) as Xray reads them: the lists a file holds, their sizes and
//! a few entries to show, and a list's entries to check a name or an address against.
//!
//! Ported from the desktop app's former `lib/geodata.dart`; this module is now the behavioural
//! specification.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a list in a geofile holds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    Sites,
    Networks,
}

/// Read status of one geofile asset, without exposing local filesystem paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GeoFileState {
    NotProvided,
    Ready,
    Missing,
    Unreadable,
}

/// Path-free status summary for one geofile asset (safe for FFI responses and cache keys).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoFileStatus {
    pub kind: ListKind,
    pub state: GeoFileState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
}

/// A geofile the reader refuses: its protobuf is cut short or malformed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FormatError(pub &'static str);

/// A list of a geofile: its code as the file writes it, how many entries it has, a few of them
/// to show, and where it is in the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoListInfo {
    pub code: String,
    pub count: usize,
    pub examples: Vec<String>,
    pub offset: usize,
    pub length: usize,
}

/// A name to show: its length in bytes, its place in the list, and the name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShownName {
    pub length: usize,
    pub position: usize,
    pub name: String,
}

/// The site entries of a list that have the same attributes: how many, and the shortest names
/// among them by length and then file position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoAttributeGroup {
    pub attributes: HashSet<String>,
    pub count: usize,
    pub examples: Vec<ShownName>,
}

/// When a file was read: a file whose size or modification time changed is read again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }
}

/// The lists of one geofile, by lowercase code in file order, and for each site list with
/// attributes its entries grouped by them.
#[derive(Debug)]
pub struct GeoIndex {
    pub path: String,
    pub kind: ListKind,
    stamp: Option<Stamp>,
    content_digest: Option<String>,
    lists: Vec<(String, GeoListInfo)>,
    codes: HashMap<String, usize>,
    attributes: HashMap<String, Vec<GeoAttributeGroup>>,
}

impl GeoIndex {
    /// An index of [lists], as a file would give them (for lists not read from a file).
    pub fn new(path: &str, kind: ListKind, lists: Vec<GeoListInfo>) -> Self {
        let mut index = Self {
            path: path.to_owned(),
            kind,
            stamp: None,
            content_digest: None,
            lists: Vec::new(),
            codes: HashMap::new(),
            attributes: HashMap::new(),
        };
        for info in lists {
            let code = info.code.to_lowercase();
            if index.codes.contains_key(&code) {
                continue;
            }
            index.codes.insert(code.clone(), index.lists.len());
            index.lists.push((code, info));
        }
        index
    }

    /// The lists and attribute groups of the geofile [bytes] at [path].
    pub fn read(path: &str, kind: ListKind, bytes: &[u8]) -> Result<Self, FormatError> {
        let mut attributes = HashMap::new();
        let lists = index_file(bytes, kind, Some(&mut attributes))?;
        let mut index = Self::new(path, kind, Vec::new());
        index.content_digest = Some(crate::catalog::sha256_hex(bytes));
        for (code, info) in lists {
            index.codes.insert(code.clone(), index.lists.len());
            index.lists.push((code, info));
        }
        index.attributes = attributes;
        Ok(index)
    }

    /// The lists by lowercase code, in file order.
    pub fn lists(&self) -> impl Iterator<Item = (&str, &GeoListInfo)> {
        self.lists.iter().map(|(code, info)| (code.as_str(), info))
    }

    /// Number of distinct lists indexed in this geofile.
    pub fn list_count(&self) -> usize {
        self.lists.len()
    }

    /// Byte length of the indexed file on disk, when loaded from disk.
    pub fn byte_length(&self) -> Option<u64> {
        self.stamp.map(|stamp| stamp.len)
    }

    /// SHA-256 content digest of the raw geofile bytes, when read from bytes or disk.
    pub fn content_digest(&self) -> Option<&str> {
        self.content_digest.as_deref()
    }

    /// The list [code] names, whatever its case.
    pub fn list(&self, code: &str) -> Option<&GeoListInfo> {
        self.codes
            .get(&code.to_lowercase())
            .map(|&index| &self.lists[index].1)
    }

    /// The attribute names the entries of list [code] have, sorted.
    pub fn attribute_names(&self, code: &str) -> Vec<String> {
        let names: BTreeSet<&String> = self
            .attributes
            .get(&code.to_lowercase())
            .into_iter()
            .flatten()
            .flat_map(|group| &group.attributes)
            .collect();
        names.into_iter().cloned().collect()
    }

    /// The info of list [code] as a rule that wants every one of [wanted] attributes sees it
    /// ("geosite:google@cn"): only the entries with them count and show, as the core loads only
    /// those.
    pub fn list_of(&self, code: &str, wanted: &[String]) -> Option<GeoListInfo> {
        let info = self.list(code)?;
        if wanted.is_empty() {
            return Some(info.clone());
        }
        let mut count = 0;
        let mut examples = Vec::new();
        for group in self
            .attributes
            .get(&code.to_lowercase())
            .into_iter()
            .flatten()
        {
            if !wanted.iter().all(|want| group.attributes.contains(want)) {
                continue;
            }
            count += group.count;
            examples.extend(group.examples.iter().cloned());
        }
        examples.sort_by_key(|example| (example.length, example.position));
        Some(GeoListInfo {
            code: info.code.clone(),
            count,
            examples: examples
                .into_iter()
                .take(4)
                .map(|example| example.name)
                .collect(),
            offset: info.offset,
            length: info.length,
        })
    }
}

/// How a site entry matches a name, as Xray's geodata Domain.Type.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SiteMatch {
    Substring,
    Regex,
    Domain,
    Full,
}

impl SiteMatch {
    fn from_type(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Substring),
            1 => Some(Self::Regex),
            2 => Some(Self::Domain),
            3 => Some(Self::Full),
            _ => None,
        }
    }
}

/// A site entry; [value] is in lower case unless it is a pattern.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteEntry {
    pub kind: SiteMatch,
    pub value: String,
    pub attributes: Vec<String>,
}

impl SiteEntry {
    pub fn new(kind: SiteMatch, value: &str) -> Self {
        Self {
            kind,
            value: value.to_owned(),
            attributes: Vec::new(),
        }
    }
}

/// An address of one family: IPv4 in the low 32 bits.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Addr {
    pub v6: bool,
    pub bits: u128,
}

impl Addr {
    pub fn v4(address: Ipv4Addr) -> Self {
        Self {
            v6: false,
            bits: u128::from(u32::from(address)),
        }
    }

    pub fn v6(address: Ipv6Addr) -> Self {
        Self {
            v6: true,
            bits: u128::from(address),
        }
    }

    /// [address] with an IPv4-mapped IPv6 address (::ffff:a.b.c.d) as its IPv4 address, as Xray
    /// reads addresses (net.IPAddress, netipx.FromStdIP).
    pub fn unmapped(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self::v4(address),
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map_or_else(|| Self::v6(address), Self::v4),
        }
    }

    /// The address as written, without unmapping.
    pub fn raw(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self::v4(address),
            IpAddr::V6(address) => Self::v6(address),
        }
    }

    pub fn width(self) -> u32 {
        width(self.v6)
    }

    pub fn ip(self) -> IpAddr {
        if self.v6 {
            IpAddr::V6(Ipv6Addr::from(self.bits))
        } else {
            IpAddr::V4(Ipv4Addr::from(self.bits as u32))
        }
    }
}

/// The bits of an address of the family.
pub fn width(v6: bool) -> u32 {
    if v6 { 128 } else { 32 }
}

/// The last address of the family.
pub fn last_address(v6: bool) -> u128 {
    if v6 { u128::MAX } else { u128::from(u32::MAX) }
}

/// The address after [address]; None after the last one.
pub fn next_address(address: u128, v6: bool) -> Option<u128> {
    (address < last_address(v6)).then(|| address + 1)
}

/// The address before [address]; None before the first one.
pub fn previous_address(address: u128) -> Option<u128> {
    address.checked_sub(1)
}

/// A network: its address and prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    pub address: Addr,
    pub prefix: u32,
}

/// The mask of the first [bits] bits of the family.
fn mask(bits: u32, v6: bool) -> u128 {
    let width = width(v6);
    let bits = bits.min(width);
    if bits == 0 {
        0
    } else {
        (u128::MAX << (128 - bits)) >> (128 - width)
    }
}

/// The first and the last address of the network [address]/[prefix].
pub fn network_range(address: Addr, prefix: u32) -> (u128, u128) {
    let mask = mask(prefix, address.v6);
    let first = address.bits & mask;
    (first, first | (!mask & last_address(address.v6)))
}

/// Whether [address] has the first [prefix] bits of [network].
pub fn in_network(address: Addr, network: Addr, prefix: u32) -> bool {
    if address.v6 != network.v6 {
        return false;
    }
    let mask = mask(prefix, address.v6);
    address.bits & mask == network.bits & mask
}

/// A network as its first address and prefix ("192.0.2.0/24").
pub fn format_network(network: Network) -> String {
    let (first, _) = network_range(network.address, network.prefix);
    format!(
        "{}/{}",
        Addr {
            v6: network.address.v6,
            bits: first
        }
        .ip(),
        network.prefix
    )
}

/// [ranges] of one family sorted, with ranges that overlap or touch joined.
pub fn merge_ranges(mut ranges: Vec<(u128, u128)>, v6: bool) -> Vec<(u128, u128)> {
    ranges.sort_by_key(|range| range.0);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut() {
            let after = next_address(last.1, v6);
            if after.is_none_or(|after| range.0 <= after) {
                if range.1 > last.1 {
                    last.1 = range.1;
                }
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

/// The range of sorted, disjoint [ranges] that holds [address], if any.
fn range_at(ranges: &[(u128, u128)], address: u128) -> Option<(u128, u128)> {
    // The last range that starts at or before the address.
    let after = ranges.partition_point(|range| range.0 <= address);
    let found = *ranges.get(after.checked_sub(1)?)?;
    (address <= found.1).then_some(found)
}

/// A list's site entries by how they match, to look a name up without going through each entry.
struct NameIndex {
    full: HashSet<String>,
    domains: HashSet<String>,
    patterns: Vec<(SiteMatch, String, Option<Arc<Regex>>)>,
}

impl NameIndex {
    /// Whether [lower] or a name it is under is a domain entry: a.b.c, b.c, c.
    fn domain_of(&self, lower: &str) -> bool {
        let mut suffix = lower;
        loop {
            if self.domains.contains(suffix) {
                return true;
            }
            match suffix.find('.') {
                Some(dot) => suffix = &suffix[dot + 1..],
                None => return false,
            }
        }
    }
}

/// The entries of one list, to check a name or an address against.
pub struct GeoEntries {
    pub sites: Vec<SiteEntry>,
    pub networks: Vec<Network>,
    names: Mutex<HashMap<Vec<String>, Arc<NameIndex>>>,
    patterns: Mutex<HashMap<String, Option<Arc<Regex>>>>,
    ranges: OnceLock<[Vec<(u128, u128)>; 2]>,
}

impl std::fmt::Debug for GeoEntries {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GeoEntries")
            .field("sites", &self.sites.len())
            .field("networks", &self.networks.len())
            .finish()
    }
}

impl GeoEntries {
    fn with(sites: Vec<SiteEntry>, networks: Vec<Network>) -> Self {
        Self {
            sites,
            networks,
            names: Mutex::new(HashMap::new()),
            patterns: Mutex::new(HashMap::new()),
            ranges: OnceLock::new(),
        }
    }

    pub fn sites(sites: Vec<SiteEntry>) -> Self {
        Self::with(sites, Vec::new())
    }

    pub fn networks(networks: Vec<Network>) -> Self {
        Self::with(Vec::new(), networks)
    }

    /// The entries of a list the file does not have: the core gives it none.
    pub fn empty() -> Self {
        Self::with(Vec::new(), Vec::new())
    }

    /// Whether [name] matches an entry that has every one of [attributes], as Xray's matchers
    /// do: names compare in lower case, and an entry whose pattern does not compile is ignored.
    pub fn matches_name(&self, name: &str, attributes: &[String]) -> bool {
        let lower = name.to_lowercase();
        let index = self.index(attributes);
        if index.full.contains(&lower) || index.domain_of(&lower) {
            return true;
        }
        index
            .patterns
            .iter()
            .any(|(kind, value, pattern)| match kind {
                SiteMatch::Regex => pattern
                    .as_ref()
                    .is_some_and(|pattern| pattern.is_match(&lower)),
                _ => lower.contains(value.as_str()),
            })
    }

    /// Whether every name that is [domain] or under it matches an entry that has every one of
    /// [attributes]: a domain entry it is under, or a substring entry it holds. A pattern proves
    /// nothing.
    pub fn matches_all_under(&self, domain: &str, attributes: &[String]) -> bool {
        let lower = domain.to_lowercase();
        let index = self.index(attributes);
        if index.domain_of(&lower) {
            return true;
        }
        index
            .patterns
            .iter()
            .any(|(kind, value, _)| *kind == SiteMatch::Substring && lower.contains(value.as_str()))
    }

    fn index(&self, attributes: &[String]) -> Arc<NameIndex> {
        let mut names = self.names.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(index) = names.get(attributes) {
            return index.clone();
        }
        let mut index = NameIndex {
            full: HashSet::new(),
            domains: HashSet::new(),
            patterns: Vec::new(),
        };
        for entry in &self.sites {
            if !attributes
                .iter()
                .all(|want| entry.attributes.contains(want))
            {
                continue;
            }
            match entry.kind {
                SiteMatch::Full => {
                    index.full.insert(entry.value.clone());
                }
                SiteMatch::Domain => {
                    index.domains.insert(entry.value.clone());
                }
                SiteMatch::Substring => {
                    index
                        .patterns
                        .push((SiteMatch::Substring, entry.value.clone(), None));
                }
                SiteMatch::Regex => {
                    let pattern = self.pattern(&entry.value);
                    index
                        .patterns
                        .push((SiteMatch::Regex, entry.value.clone(), pattern));
                }
            }
        }
        let index = Arc::new(index);
        names.insert(attributes.to_vec(), index.clone());
        index
    }

    fn pattern(&self, value: &str) -> Option<Arc<Regex>> {
        let mut patterns = self
            .patterns
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        patterns
            .entry(value.to_owned())
            .or_insert_with(|| Regex::new(value).ok().map(Arc::new))
            .clone()
    }

    /// Whether [address] is in one of the networks. As the core's matcher reads it, an
    /// IPv4-mapped IPv6 address is the IPv4 address it holds.
    pub fn matches_address(&self, address: IpAddr) -> bool {
        self.holds(Addr::unmapped(address))
    }

    /// Whether [address] (already unmapped) is in one of the networks.
    pub fn holds(&self, address: Addr) -> bool {
        range_at(self.ranges(address.v6), address.bits).is_some()
    }

    /// The networks of one family as sorted ranges of addresses, first to last, that do not
    /// overlap.
    pub fn ranges(&self, v6: bool) -> &[(u128, u128)] {
        let ranges = self.ranges.get_or_init(|| {
            [false, true].map(|v6| {
                merge_ranges(
                    self.networks
                        .iter()
                        .filter(|network| network.address.v6 == v6)
                        .map(|network| network_range(network.address, network.prefix))
                        .collect(),
                    v6,
                )
            })
        });
        &ranges[usize::from(v6)]
    }
}

/// Reads protobuf wire format, as far as geofiles use it.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], position: usize, end: usize) -> Self {
        Self {
            bytes,
            position,
            end,
        }
    }

    fn done(&self) -> bool {
        self.position >= self.end
    }

    fn varint(&mut self) -> Result<u64, FormatError> {
        let (mut value, mut shift) = (0u64, 0u32);
        loop {
            if self.position >= self.end || shift > 63 {
                return Err(FormatError("truncated varint"));
            }
            let byte = self.bytes[self.position];
            self.position += 1;
            // The tenth byte may hold only the top bit, as protowire.ConsumeVarint requires.
            if shift == 63 && byte > 0x01 {
                return Err(FormatError("varint overflow"));
            }
            value |= u64::from(byte & 0x7f).wrapping_shl(shift);
            if byte < 0x80 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    /// A length-delimited field's bounds; the position moves past it.
    fn delimited(&mut self) -> Result<(usize, usize), FormatError> {
        let length = self.varint()?;
        let start = self.position;
        if length > (self.end - start) as u64 {
            return Err(FormatError("truncated field"));
        }
        self.position = start + length as usize;
        Ok((start, self.position))
    }

    fn skip(&mut self, wire: u64) -> Result<(), FormatError> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.position = self.position.saturating_add(8),
            2 => {
                self.delimited()?;
            }
            5 => self.position = self.position.saturating_add(4),
            _ => return Err(FormatError("unknown wire type")),
        }
        if self.position > self.end {
            return Err(FormatError("truncated field"));
        }
        Ok(())
    }

    fn text(&self, start: usize, end: usize) -> String {
        String::from_utf8_lossy(&self.bytes[start..end]).into_owned()
    }
}

/// The lists in a GeoSiteList or GeoIPList [bytes], by lowercase code in file order: code, size,
/// and a few entries to show (the shortest site names; the first networks).
pub fn index_geodata(
    bytes: &[u8],
    kind: ListKind,
) -> Result<Vec<(String, GeoListInfo)>, FormatError> {
    index_file(bytes, kind, None)
}

type Attributes = HashMap<String, Vec<GeoAttributeGroup>>;

fn index_file(
    bytes: &[u8],
    kind: ListKind,
    mut attributes: Option<&mut Attributes>,
) -> Result<Vec<(String, GeoListInfo)>, FormatError> {
    let mut lists: Vec<(String, GeoListInfo)> = Vec::new();
    let mut seen = HashSet::new();
    let mut reader = Reader::new(bytes, 0, bytes.len());
    while !reader.done() {
        let tag = reader.varint()?;
        if tag >> 3 != 1 || tag & 7 != 2 {
            reader.skip(tag & 7)?;
            continue;
        }
        let (start, end) = reader.delimited()?;
        let mut groups: Vec<(String, AttributeGroupBuilder)> = Vec::new();
        let list = index_list(bytes, start, end, kind, &mut groups)?;
        // Xray reads the first list of a code.
        let code = list.code.to_lowercase();
        if !seen.insert(code.clone()) {
            continue;
        }
        if let Some(attributes) = attributes.as_deref_mut()
            && !groups.is_empty()
        {
            attributes.insert(
                code.clone(),
                groups
                    .into_iter()
                    .map(|(_, group)| GeoAttributeGroup {
                        attributes: group.attributes,
                        count: group.count,
                        examples: group
                            .shortest
                            .into_iter()
                            .map(|(length, position, from, to)| ShownName {
                                length,
                                position,
                                name: reader.text(from, to),
                            })
                            .collect(),
                    })
                    .collect(),
            );
        }
        lists.push((code, list));
    }
    Ok(lists)
}

/// The site entries of a list with the same attributes, while it is read.
struct AttributeGroupBuilder {
    attributes: HashSet<String>,
    count: usize,
    /// The shortest names: (length, position, start, end).
    shortest: Vec<(usize, usize, usize, usize)>,
}

/// Keeps the four shortest of the names, as (length, position, start, end), in file order on a
/// tie.
fn keep_shortest(
    names: &mut Vec<(usize, usize, usize, usize)>,
    name: (usize, usize, usize, usize),
) {
    let at = names.iter().position(|item| item.0 > name.0);
    if at.is_none() && names.len() >= 4 {
        return;
    }
    names.insert(at.unwrap_or(names.len()), name);
    names.truncate(4);
}

fn index_list(
    bytes: &[u8],
    start: usize,
    end: usize,
    kind: ListKind,
    groups: &mut Vec<(String, AttributeGroupBuilder)>,
) -> Result<GeoListInfo, FormatError> {
    let mut reader = Reader::new(bytes, start, end);
    let mut code = String::new();
    let mut count = 0;
    let mut shortest = Vec::new();
    let mut networks = Vec::new();
    while !reader.done() {
        let tag = reader.varint()?;
        if tag & 7 != 2 {
            reader.skip(tag & 7)?;
            continue;
        }
        let (field_start, field_end) = reader.delimited()?;
        if tag >> 3 == 1 {
            code = reader.text(field_start, field_end);
        } else if tag >> 3 == 2 {
            let position = count;
            count += 1;
            if kind == ListKind::Sites {
                let (name, attributes) = site_fields(bytes, field_start, field_end)?;
                let shown = name.map(|(from, to)| (to - from, position, from, to));
                if let Some(shown) = shown {
                    keep_shortest(&mut shortest, shown);
                }
                if !attributes.is_empty() {
                    let mut sorted: Vec<&String> = attributes.iter().collect();
                    sorted.sort();
                    let key = sorted
                        .iter()
                        .map(|name| name.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let group = match groups.iter().position(|(existing, _)| *existing == key) {
                        Some(at) => &mut groups[at].1,
                        None => {
                            groups.push((
                                key,
                                AttributeGroupBuilder {
                                    attributes,
                                    count: 0,
                                    shortest: Vec::new(),
                                },
                            ));
                            &mut groups.last_mut().expect("just pushed").1
                        }
                    };
                    group.count += 1;
                    if let Some(shown) = shown {
                        keep_shortest(&mut group.shortest, shown);
                    }
                }
            } else if networks.len() < 3
                && let Some(network) = network(bytes, field_start, field_end)?
            {
                networks.push(format_network(network));
            }
        }
    }
    Ok(GeoListInfo {
        code,
        count,
        examples: if kind == ListKind::Sites {
            shortest
                .into_iter()
                .map(|(_, _, from, to)| reader.text(from, to))
                .collect()
        } else {
            networks
        },
        offset: start,
        length: end - start,
    })
}

/// The bounds of a Domain entry's value when it names a site to show, and its attribute keys.
type SiteFields = (Option<(usize, usize)>, HashSet<String>);

/// A Domain entry's attribute keys, and the bounds of its value when it names a site to show
/// (domain or full, with a dot).
fn site_fields(bytes: &[u8], start: usize, end: usize) -> Result<SiteFields, FormatError> {
    let mut reader = Reader::new(bytes, start, end);
    let mut kind = 0;
    let mut value = None;
    let mut attributes = HashSet::new();
    while !reader.done() {
        let tag = reader.varint()?;
        if tag == 1 << 3 {
            kind = reader.varint()?;
        } else if tag == (2 << 3) | 2 {
            value = Some(reader.delimited()?);
        } else if tag == (3 << 3) | 2 {
            let (from, to) = reader.delimited()?;
            if let Some(key) = attribute_key(bytes, from, to)? {
                attributes.insert(key);
            }
        } else {
            reader.skip(tag & 7)?;
        }
    }
    // A name to show has a dot: a bare "psk" or "lan" says little.
    let shown = value.filter(|&(from, to)| {
        matches!(
            SiteMatch::from_type(kind),
            Some(SiteMatch::Domain | SiteMatch::Full)
        ) && bytes[from..to].contains(&b'.')
    });
    Ok((shown, attributes))
}

/// The key of an encoded Domain.Attribute, as the file writes it: the core compares it as is
/// with a rule's lowercased attributes.
fn attribute_key(bytes: &[u8], start: usize, end: usize) -> Result<Option<String>, FormatError> {
    let mut reader = Reader::new(bytes, start, end);
    let mut key = None;
    while !reader.done() {
        let tag = reader.varint()?;
        if tag == (1 << 3) | 2 {
            let (from, to) = reader.delimited()?;
            key = Some(reader.text(from, to));
        } else {
            reader.skip(tag & 7)?;
        }
    }
    Ok(key)
}

/// A CIDR entry as the core loads it (IPSetFactory.createFrom): an omitted prefix is 0, as
/// proto3 leaves zero out; an address that is not 4 or 16 bytes, or a prefix past its bits, is
/// dropped.
fn network(bytes: &[u8], start: usize, end: usize) -> Result<Option<Network>, FormatError> {
    let mut reader = Reader::new(bytes, start, end);
    let mut address = None;
    let mut prefix = 0u64;
    while !reader.done() {
        let tag = reader.varint()?;
        if tag == (1 << 3) | 2 {
            let (from, to) = reader.delimited()?;
            address = Some(&bytes[from..to]);
        } else if tag == 2 << 3 {
            // A uint32 field keeps the low 32 bits of the varint.
            prefix = reader.varint()? & 0xffff_ffff;
        } else {
            reader.skip(tag & 7)?;
        }
    }
    let address = match address {
        Some(raw) if raw.len() == 4 => {
            Addr::v4(Ipv4Addr::from(<[u8; 4]>::try_from(raw).expect("4 bytes")))
        }
        Some(raw) if raw.len() == 16 => {
            Addr::v6(Ipv6Addr::from(<[u8; 16]>::try_from(raw).expect("16 bytes")))
        }
        _ => return Ok(None),
    };
    if prefix > u64::from(address.width()) {
        return Ok(None);
    }
    Ok(Some(Network {
        address,
        prefix: prefix as u32,
    }))
}

/// The entries of one GeoSite or GeoIP message [bytes]. A GeoIP's own reverse_match is not
/// read: the core's loadIP keeps only its networks.
pub fn decode_geo_list(bytes: &[u8], kind: ListKind) -> Result<GeoEntries, FormatError> {
    let mut reader = Reader::new(bytes, 0, bytes.len());
    let mut sites = Vec::new();
    let mut networks = Vec::new();
    while !reader.done() {
        let tag = reader.varint()?;
        if tag != (2 << 3) | 2 {
            reader.skip(tag & 7)?;
            continue;
        }
        let (start, end) = reader.delimited()?;
        if kind == ListKind::Networks {
            if let Some(network) = network(bytes, start, end)? {
                networks.push(network);
            }
            continue;
        }
        let mut entry = Reader::new(bytes, start, end);
        let mut site_type = 0;
        let mut value = String::new();
        let mut attributes = Vec::new();
        while !entry.done() {
            let field = entry.varint()?;
            if field == 1 << 3 {
                site_type = entry.varint()?;
            } else if field == (2 << 3) | 2 {
                let (from, to) = entry.delimited()?;
                value = entry.text(from, to);
            } else if field == (3 << 3) | 2 {
                let (from, to) = entry.delimited()?;
                if let Some(key) = attribute_key(bytes, from, to)? {
                    attributes.push(key);
                }
            } else {
                entry.skip(field & 7)?;
            }
        }
        if let Some(site) = SiteMatch::from_type(site_type) {
            sites.push(SiteEntry {
                kind: site,
                // Xray compares names in lower case; a pattern stays as written.
                value: if site == SiteMatch::Regex {
                    value
                } else {
                    value.to_lowercase()
                },
                attributes,
            });
        }
    }
    Ok(if kind == ListKind::Sites {
        GeoEntries::sites(sites)
    } else {
        GeoEntries::networks(networks)
    })
}

/// The shortest [limit] site names (domain or full, with a dot) of a GeoSite message [bytes]
/// among the entries with every one of [wanted] attributes, as the file writes them: by length,
/// then file position. For a GeoIP message, its first [limit] networks.
pub fn list_examples(
    bytes: &[u8],
    kind: ListKind,
    wanted: &[String],
    limit: usize,
) -> Result<Vec<String>, FormatError> {
    let mut reader = Reader::new(bytes, 0, bytes.len());
    let mut names = Vec::new();
    let mut networks = Vec::new();
    let mut position = 0;
    while !reader.done() {
        let tag = reader.varint()?;
        if tag != (2 << 3) | 2 {
            reader.skip(tag & 7)?;
            continue;
        }
        let (start, end) = reader.delimited()?;
        if kind == ListKind::Networks {
            if networks.len() < limit
                && let Some(network) = network(bytes, start, end)?
            {
                networks.push(format_network(network));
            }
            continue;
        }
        let (name, attributes) = site_fields(bytes, start, end)?;
        if let Some((from, to)) = name
            && wanted.iter().all(|want| attributes.contains(want))
        {
            names.push((to - from, position, from, to));
        }
        position += 1;
    }
    if kind == ListKind::Networks {
        return Ok(networks);
    }
    names.sort_by_key(|&(length, position, _, _)| (length, position));
    Ok(names
        .into_iter()
        .take(limit)
        .map(|(_, _, from, to)| reader.text(from, to))
        .collect())
}

/// A geofile read into the cache: its index, and the entries of its lists read so far.
struct CachedFile {
    path: String,
    index: Arc<GeoIndex>,
    entries: HashMap<String, Arc<GeoEntries>>,
}

/// The geofiles on disk, each read once per path while its size and modification time stay
/// the same: a revision's files never change, a new revision has a new path. Only the files used
/// last stay read, so a revision no profile has any more is let go.
pub struct GeodataFiles {
    // The one used last at the end.
    files: Mutex<Vec<CachedFile>>,
}

/// The files every request reads through.
pub static GEODATA: GeodataFiles = GeodataFiles::new();

impl Default for GeodataFiles {
    fn default() -> Self {
        Self::new()
    }
}

impl GeodataFiles {
    // How many files stay read: a profile's two, and another's.
    const KEEP: usize = 4;

    // A downloaded original may be far larger than the core loads; past this it stays unread.
    const MAX_BYTES: u64 = 512 << 20;

    pub const fn new() -> Self {
        Self {
            files: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<CachedFile>> {
        self.files.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// The paths of the files that stay read, the one used last at the end.
    pub fn cached_files(&self) -> Vec<String> {
        self.lock().iter().map(|file| file.path.clone()).collect()
    }

    /// Forgets every file read.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Inspects the geofile at [path] and returns its path-free [`GeoFileStatus`] alongside the
    /// loaded [`GeoIndex`] when readable.
    pub fn inspect(
        &self,
        path: Option<&str>,
        kind: ListKind,
    ) -> (GeoFileStatus, Option<Arc<GeoIndex>>) {
        let Some(path) = path.filter(|path| !path.is_empty()) else {
            return (
                GeoFileStatus {
                    kind,
                    state: GeoFileState::NotProvided,
                    list_count: None,
                    byte_length: None,
                },
                None,
            );
        };
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (
                    GeoFileStatus {
                        kind,
                        state: GeoFileState::Missing,
                        list_count: None,
                        byte_length: None,
                    },
                    None,
                );
            }
            Err(_) => {
                return (
                    GeoFileStatus {
                        kind,
                        state: GeoFileState::Unreadable,
                        list_count: None,
                        byte_length: None,
                    },
                    None,
                );
            }
        };
        if !metadata.is_file() || metadata.len() > Self::MAX_BYTES {
            return (
                GeoFileStatus {
                    kind,
                    state: GeoFileState::Unreadable,
                    list_count: None,
                    byte_length: None,
                },
                None,
            );
        }
        match self.index(path, kind) {
            Some(index) => (
                GeoFileStatus {
                    kind,
                    state: GeoFileState::Ready,
                    list_count: Some(index.list_count()),
                    byte_length: index.byte_length().or(Some(metadata.len())),
                },
                Some(index),
            ),
            None => (
                GeoFileStatus {
                    kind,
                    state: GeoFileState::Unreadable,
                    list_count: None,
                    byte_length: None,
                },
                None,
            ),
        }
    }

    /// The lists in the file at [path], or None when it cannot be read: missing, too large or
    /// damaged. A file that could not be read is tried again next time.
    pub fn index(&self, path: &str, kind: ListKind) -> Option<Arc<GeoIndex>> {
        let metadata = fs::metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() > Self::MAX_BYTES {
            return None;
        }
        let stamp = Stamp::of(&metadata);
        {
            let mut files = self.lock();
            if let Some(at) = files.iter().position(|file| file.path == path) {
                let file = files.remove(at);
                if file.index.kind == kind && file.index.stamp == Some(stamp) {
                    let index = file.index.clone();
                    files.push(file);
                    return Some(index);
                }
            }
        }
        // Read without the lock: another request may use the cache meanwhile.
        let bytes = fs::read(path).ok()?;
        let stamp = fs::metadata(path).ok().map(|metadata| Stamp::of(&metadata));
        let mut index = GeoIndex::read(path, kind, &bytes).ok()?;
        index.stamp = stamp;
        let index = Arc::new(index);
        let mut files = self.lock();
        files.retain(|file| file.path != path);
        // Profiles share one folder of revisions, so a revision cannot tell it replaced another;
        // the one used longest ago goes.
        while files.len() >= Self::KEEP {
            files.remove(0);
        }
        files.push(CachedFile {
            path: path.to_owned(),
            index: index.clone(),
            entries: HashMap::new(),
        });
        Some(index)
    }

    /// The bytes of list [code] in [index]'s file; None when it has no such list or the file
    /// cannot be read or changed since [index] was read.
    fn region(index: &GeoIndex, code: &str) -> Option<Vec<u8>> {
        let list = index.list(code)?;
        let mut file = File::open(&index.path).ok()?;
        let metadata = file.metadata().ok()?;
        if index
            .stamp
            .is_some_and(|stamp| stamp != Stamp::of(&metadata))
        {
            return None;
        }
        file.seek(SeekFrom::Start(list.offset as u64)).ok()?;
        let mut bytes = vec![0; list.length];
        file.read_exact(&mut bytes).ok()?;
        Some(bytes)
    }

    /// The entries of [code] in [index]'s file, or None when it has no such list or the file
    /// cannot be read.
    pub fn entries(&self, index: &Arc<GeoIndex>, code: &str) -> Option<Arc<GeoEntries>> {
        let list = index.list(code)?;
        let key = list.code.clone();
        let kept = {
            let mut files = self.lock();
            match files
                .iter()
                .position(|file| Arc::ptr_eq(&file.index, index))
            {
                Some(at) => {
                    let file = files.remove(at);
                    let cached = file.entries.get(&key).cloned();
                    files.push(file);
                    if cached.is_some() {
                        return cached;
                    }
                    true
                }
                // A file no longer kept is read again for whoever still shows it, and not kept.
                None => false,
            }
        };
        let bytes = Self::region(index, code)?;
        let entries = Arc::new(decode_geo_list(&bytes, index.kind).ok()?);
        if kept {
            let mut files = self.lock();
            if let Some(file) = files
                .iter_mut()
                .find(|file| Arc::ptr_eq(&file.index, index))
            {
                return Some(file.entries.entry(key).or_insert(entries).clone());
            }
        }
        Some(entries)
    }

    /// The shortest [limit] names of list [code] with the [wanted] attributes, or its first
    /// [limit] networks; None when the file cannot be read.
    pub fn examples(
        &self,
        index: &GeoIndex,
        code: &str,
        wanted: &[String],
        limit: usize,
    ) -> Option<Vec<String>> {
        let bytes = Self::region(index, code)?;
        list_examples(&bytes, index.kind, wanted, limit).ok()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RelatedGeodataProfile {
    pub route_model: Value,
    pub servers: Vec<Value>,
}

/// Request payload for the v1 `geodataRequirements` domain operation.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GeodataRequirementsRequest {
    pub route_model: Value,
    pub servers: Vec<Value>,
    pub related_profiles: Vec<RelatedGeodataProfile>,
    pub include_related: Option<bool>,
    pub include_related_external: Option<bool>,
    pub preserve_external_case: Option<bool>,
}

/// Canonical geodata requirements for a profile, its servers, and optional related profiles.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeodataRequirements {
    pub selectors: Vec<String>,
    pub optional: Vec<String>,
    pub lists: Vec<String>,
    pub has_external: bool,
    pub digest: String,
}

/// Canonical list name (`geoip:<code>` or `geosite:<code>`, lowercase, without `!` or `@attr`),
/// or `None` for external, non-list, or empty-code selectors.
pub fn geodata_list(selector: &str) -> Option<String> {
    parse_selector(selector, false).and_then(|(v, ext, _)| (!ext).then_some(v))
}

fn parse_selector(raw: &str, preserve_external_case: bool) -> Option<(String, bool, bool)> {
    let bare = raw.trim_start_matches('!');
    let lower = bare.to_lowercase();
    let (kind, rest) = lower.split_once(':')?;
    let neg = bare.len() != raw.len();
    match kind {
        "ext" | "ext-ip" | "ext-site" | "ext-domain" => Some((
            if preserve_external_case {
                bare.to_owned()
            } else {
                lower
            },
            true,
            neg,
        )),
        "geoip" | "geosite" => {
            let after = rest.trim_start_matches('!');
            let code = after.split('@').next().unwrap_or("");
            (!code.is_empty()).then(|| {
                (
                    format!("{kind}:{code}"),
                    false,
                    neg || rest.len() != after.len(),
                )
            })
        }
        _ => None,
    }
}

// scope: 0 = routeModel root, 1 = dnsPolicy, 2 = dns lookup, 3 = required, 4 = skippable.
fn walk(value: &Value, scope: u8, visit: &mut impl FnMut(&str, bool)) {
    match value {
        Value::String(s) => visit(s, scope == 4),
        Value::Array(items) => items.iter().for_each(|v| walk(v, scope, visit)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            visit(k, scope == 4);
            let skip = |r: &Value| {
                matches!(
                    r["action"]
                        .as_str()
                        .or_else(|| r["target"]["kind"].as_str()),
                    Some("direct" | "block")
                )
            };
            match (scope, k.as_str(), v) {
                (0, "rules", Value::Array(rs)) => rs
                    .iter()
                    .for_each(|r| walk(r, if skip(r) { 4 } else { 3 }, visit)),
                (0, "dnsPolicy", Value::Object(_)) => walk(v, 1, visit),
                (1, "domesticDomains", _) | (2, "domains", _) => walk(v, 4, visit),
                (1, "lookups", Value::Array(ls)) => ls
                    .iter()
                    .for_each(|l| walk(l, if l.is_object() { 2 } else { 3 }, visit)),
                _ => walk(v, if scope == 4 { 4 } else { 3 }, visit),
            }
        }),
        _ => {}
    }
}

/// Computes canonical required/optional geodata selectors, own lists, external flag, and digest.
pub fn geodata_requirements(
    req: &GeodataRequirementsRequest,
) -> Result<GeodataRequirements, &'static str> {
    let ok = |m: &Value| m.is_object() || m.is_null();
    if !ok(&req.route_model) || req.related_profiles.iter().any(|p| !ok(&p.route_model)) {
        return Err("routeModel must be an object or null");
    }
    let include_related_external = req.include_related_external.unwrap_or(true);
    let preserve_external_case = req.preserve_external_case.unwrap_or(false);
    let (mut sel, mut opt, mut lists) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut has_external = false;
    let mut collect = |model: &Value, servers: &[Value], own: bool| {
        let mut visit = |raw: &str, skip: bool| {
            let Some((val, ext, neg)) = parse_selector(raw, preserve_external_case) else {
                return;
            };
            if !own {
                if !ext || include_related_external {
                    opt.insert(val);
                }
            } else if ext {
                has_external = true;
                sel.insert(val);
            } else {
                lists.insert(val.clone());
                (if !skip || neg { &mut sel } else { &mut opt }).insert(val);
            }
        };
        walk(model, 0, &mut visit);
        servers.iter().for_each(|s| walk(s, 3, &mut visit));
    };
    collect(&req.route_model, &req.servers, true);
    if req.include_related.unwrap_or(true) {
        req.related_profiles
            .iter()
            .for_each(|r| collect(&r.route_model, &r.servers, false));
    }
    opt.retain(|item| !sel.contains(item));
    let selectors: Vec<String> = sel.into_iter().collect();
    let optional: Vec<String> = opt.into_iter().collect();
    let canon =
        serde_json::to_vec(&serde_json::json!({"optional": &optional, "selectors": &selectors}))
            .expect("json");
    Ok(GeodataRequirements {
        digest: sha256_hex(&canon),
        selectors,
        optional,
        lists: lists.into_iter().collect(),
        has_external,
    })
}

/// FIPS 180-4 SHA-256 hex digest (kept dependency-free inside `elarni-domain`).
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use std::num::Wrapping as W;
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    #[rustfmt::skip]
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19].map(W);
    let mut buf = [data, &[0x80]].concat();
    buf.resize((buf.len() + 8).div_ceil(64) * 64 - 8, 0);
    buf.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [W(0u32); 64];
        for (s, b) in w[..16].iter_mut().zip(chunk.as_chunks::<4>().0) {
            *s = W(u32::from_be_bytes(*b));
        }
        for i in 16..64 {
            let (p, q) = (w[i - 15].0, w[i - 2].0);
            w[i] = w[i - 16]
                + W(p.rotate_right(7) ^ p.rotate_right(18) ^ (p >> 3))
                + w[i - 7]
                + W(q.rotate_right(17) ^ q.rotate_right(19) ^ (q >> 10));
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let t1 = hh
                + W(e.0.rotate_right(6) ^ e.0.rotate_right(11) ^ e.0.rotate_right(25))
                + ((e & f) ^ ((!e) & g))
                + W(K[i])
                + w[i];
            let t2 = W(a.0.rotate_right(2) ^ a.0.rotate_right(13) ^ a.0.rotate_right(22))
                + ((a & b) ^ (a & c) ^ (b & c));
            (hh, g, f, e, d, c, b, a) = (g, f, e, d + t1, c, b, a, t1 + t2);
        }
        h.iter_mut()
            .zip([a, b, c, d, e, f, g, hh])
            .for_each(|(s, x)| *s += x);
    }
    h.iter().fold(String::with_capacity(64), |mut s, w| {
        let _ = write!(s, "{:08x}", w.0);
        s
    })
}
