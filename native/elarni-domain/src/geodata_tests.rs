//! Ported from the desktop app's test/geodata_test.dart.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK};
use crate::geodata::{
    Addr, GeoEntries, GeodataFiles, ListKind, Network, SiteEntry, SiteMatch, decode_geo_list,
    geodata_list, in_network, index_geodata, sha256_hex,
};
use crate::routing_explain::{GeoFiles, ProfileLists};
use crate::test_support::{WorkClock, assert_golden, ffi, fixture_text};

// Protobuf wire format, as geofiles write it.
pub(crate) fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

pub(crate) fn bytes(field: u64, value: &[u8]) -> Vec<u8> {
    let mut out = varint((field << 3) | 2);
    out.extend(varint(value.len() as u64));
    out.extend_from_slice(value);
    out
}

pub(crate) fn text(field: u64, value: &str) -> Vec<u8> {
    bytes(field, value.as_bytes())
}

pub(crate) fn number(field: u64, value: u64) -> Vec<u8> {
    let mut out = varint(field << 3);
    out.extend(varint(value));
    out
}

pub(crate) fn domain(kind: SiteMatch, value: &str, attributes: &[&str]) -> Vec<u8> {
    let mut out = number(1, kind as u64);
    out.extend(text(2, value));
    for attribute in attributes {
        let mut encoded = text(1, attribute);
        encoded.extend(number(2, 1));
        out.extend(bytes(3, &encoded));
    }
    out
}

pub(crate) fn site(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
    let mut body = text(1, code);
    for domain in domains {
        body.extend(bytes(2, domain));
    }
    bytes(1, &body)
}

pub(crate) fn raw_address(address: &str) -> Vec<u8> {
    match address.parse::<IpAddr>().unwrap() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

pub(crate) fn cidr(address: &str, prefix: u64) -> Vec<u8> {
    let mut out = bytes(1, &raw_address(address));
    out.extend(number(2, prefix));
    out
}

pub(crate) fn ip(code: &str, cidrs: &[Vec<u8>], reverse: bool) -> Vec<u8> {
    let mut body = text(1, code);
    for cidr in cidrs {
        body.extend(bytes(2, cidr));
    }
    if reverse {
        body.extend(number(3, 1));
    }
    bytes(1, &body)
}

pub(crate) fn file(entries: &[Vec<u8>]) -> Vec<u8> {
    entries.concat()
}

fn entries(file: &[u8], kind: ListKind, code: &str) -> GeoEntries {
    let lists = index_geodata(file, kind).unwrap();
    let (_, list) = lists.iter().find(|(key, _)| key == code).unwrap();
    decode_geo_list(&file[list.offset..list.offset + list.length], kind).unwrap()
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

pub(crate) fn sites_file() -> Vec<u8> {
    file(&[
        site(
            "YOUTUBE",
            &[
                domain(SiteMatch::Domain, "youtube.com", &[]),
                domain(SiteMatch::Full, "yt.be", &[]),
                domain(SiteMatch::Regex, r"^yt[0-9]+\.example$", &[]),
                domain(SiteMatch::Substring, "ab", &[]),
                domain(SiteMatch::Domain, "googlevideo.com", &[]),
                domain(SiteMatch::Domain, "youtu.be", &[]),
                domain(SiteMatch::Domain, "ytimg.com", &[]),
            ],
        ),
        // An unknown top-level field is skipped.
        number(7, 3),
        site(
            "Google",
            &[
                domain(SiteMatch::Domain, "google.cn", &["cn"]),
                domain(SiteMatch::Domain, "gstatic.cn", &["cn", "ads"]),
                domain(SiteMatch::Full, "Mail.Google.COM", &[]),
                domain(SiteMatch::Regex, "(?i)broken[", &[]),
            ],
        ),
        // Xray reads the first list of a code.
        site("youtube", &[domain(SiteMatch::Full, "later.example", &[])]),
    ])
}

pub(crate) fn networks_file() -> Vec<u8> {
    file(&[
        ip(
            "RU",
            &[
                cidr("203.0.113.0", 24),
                cidr("198.51.96.0", 20),
                cidr("2001:db8::", 32),
                cidr("192.0.2.7", 32),
            ],
            false,
        ),
        ip("NOT-LOCAL", &[cidr("10.0.0.0", 8)], true),
    ])
}

/// A folder of its own under the system's temporary folder, removed on drop.
pub(crate) struct TempDir(pub PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "elarni-geodata-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn write(&self, relative: &str, bytes: &[u8]) -> String {
        let path = self.0.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Entries that each have their own attributes cost about as much to read as entries that share
/// them. On the processor time of one thread, so a busy machine slows both.
#[test]
fn entries_with_many_attribute_sets_are_grouped_in_one_pass() {
    let read = |sets: usize| {
        let entries: Vec<Vec<u8>> = (0..20_000)
            .map(|index| {
                domain(
                    SiteMatch::Domain,
                    "a.example",
                    &[&format!("set{}", index % sets)],
                )
            })
            .collect();
        let file = file(&[site("x", &entries)]);
        let started = WorkClock::start();
        assert_eq!(
            index_geodata(&file, ListKind::Sites).unwrap()[0].1.count,
            20_000
        );
        started.elapsed()
    };
    let (shared, own) = (read(1), read(20_000));
    assert!(own < shared * 15, "{own:?} against {shared:?}");
}

#[test]
fn the_index_names_each_list_once_with_its_size_and_short_names() {
    let lists = index_geodata(&sites_file(), ListKind::Sites).unwrap();
    let keys: Vec<&str> = lists.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(keys, ["youtube", "google"]);
    let youtube = &lists[0].1;
    assert_eq!(youtube.code, "YOUTUBE");
    assert_eq!(youtube.count, 7);
    // Domain and full names only, shortest first, file order on a tie.
    assert_eq!(
        youtube.examples,
        ["yt.be", "youtu.be", "ytimg.com", "youtube.com"]
    );
    assert_eq!(lists[1].1.count, 4);
}

#[test]
fn site_entries_match_as_xray_matches_them() {
    let sites = sites_file();
    let youtube = entries(&sites, ListKind::Sites, "youtube");
    assert!(youtube.matches_name("youtube.com", &[]));
    assert!(youtube.matches_name("WWW.YouTube.com", &[]));
    assert!(!youtube.matches_name("notyoutube.com", &[]));
    assert!(youtube.matches_name("yt.be", &[]));
    assert!(!youtube.matches_name("a.yt.be", &[]));
    assert!(youtube.matches_name("yt42.example", &[]));
    assert!(youtube.matches_name("lab.example", &[]), "substring");
    assert!(!youtube.matches_name("later.example", &[]));

    let google = entries(&sites, ListKind::Sites, "google");
    assert!(google.matches_name("mail.google.com", &[]));
    // A pattern that does not compile matches nothing.
    assert!(!google.matches_name("broken[", &[]));
    // @cn keeps the entries with that attribute; @cn@ads needs both.
    let cn = ["cn".to_owned()];
    let both = ["cn".to_owned(), "ads".to_owned()];
    assert!(google.matches_name("www.google.cn", &cn));
    assert!(!google.matches_name("mail.google.com", &cn));
    assert!(!google.matches_name("google.cn", &both));
    assert!(google.matches_name("gstatic.cn", &both));
}

#[test]
fn network_lists_show_their_first_networks_and_match_addresses() {
    let networks = networks_file();
    let lists = index_geodata(&networks, ListKind::Networks).unwrap();
    let ru = &lists.iter().find(|(key, _)| key == "ru").unwrap().1;
    assert_eq!(ru.count, 4);
    assert_eq!(
        ru.examples,
        ["203.0.113.0/24", "198.51.96.0/20", "2001:db8::/32"]
    );
    let ru = entries(&networks, ListKind::Networks, "ru");
    let has = |text: &str| ru.matches_address(address(text));
    assert!(has("203.0.113.200"));
    assert!(!has("203.0.114.1"));
    assert!(has("198.51.111.255"), "inside /20");
    assert!(!has("198.51.112.0"), "past /20");
    assert!(has("2001:db8:ffff::1"));
    assert!(!has("2001:db9::1"));
    assert!(has("192.0.2.7"));
    assert!(!has("192.0.2.8"));
    // The core reads an IPv4-mapped address as the IPv4 address it holds (netipx.FromStdIP
    // unmaps it).
    assert!(has("::ffff:203.0.113.1"));
    assert!(!has("::ffff:203.0.114.1"));

    // The core's loadIP keeps only a list's networks: its own reverse_match is not read, and a
    // list inverts only by its rule (geoip:!code).
    let reverse = entries(&networks, ListKind::Networks, "not-local");
    assert!(reverse.matches_address(address("10.1.2.3")));
    assert!(!reverse.matches_address(address("8.8.8.8")));
}

#[test]
fn network_prefixes_read_as_the_core_reads_them() {
    let file = file(&[
        // proto3 leaves a zero prefix out: the network is every address.
        ip("ALL", &[bytes(1, &raw_address("198.51.100.7"))], false),
        ip(
            "BAD",
            &[
                cidr("203.0.113.0", 33),
                cidr("2001:db8::", 129),
                cidr("192.0.2.0", 24),
            ],
            false,
        ),
    ]);
    let all = entries(&file, ListKind::Networks, "all");
    assert!(all.matches_address(address("8.8.8.8")));
    assert!(!all.matches_address(address("2001:db8::1")));
    let lists = index_geodata(&file, ListKind::Networks).unwrap();
    assert_eq!(lists[0].1.examples, ["0.0.0.0/0"]);
    // A prefix longer than the address is dropped, not shortened.
    let bad = entries(&file, ListKind::Networks, "bad");
    assert!(!bad.matches_address(address("203.0.113.1")));
    assert!(!bad.matches_address(address("2001:db8::1")));
    assert!(bad.matches_address(address("192.0.2.1")));
    assert_eq!(lists[1].1.examples, ["192.0.2.0/24"]);
}

#[test]
fn a_list_rule_with_attributes_counts_and_shows_only_its_entries() {
    let directory = TempDir::new("attributes");
    let path = directory.write("attributes/geosite.dat", &sites_file());
    let files = GeodataFiles::new();
    let lists = ProfileLists::open(
        &files,
        &GeoFiles {
            sites: Some(path),
            networks: None,
        },
    );
    let info = |rule: &str| lists.list(rule).unwrap().info.unwrap();
    assert_eq!(info("geosite:google@cn").count, 2);
    assert_eq!(
        info("geosite:google@cn").examples,
        ["google.cn", "gstatic.cn"]
    );
    assert_eq!(info("geosite:google@cn@ads").count, 1);
    assert_eq!(info("geosite:google@CN@ads").examples, ["gstatic.cn"]);
    assert_eq!(info("geosite:google").count, 4);
    // The Dart counts map reads each rule's size the same way.
    assert_eq!(info("geosite:google@none").count, 0);
}

/// Two requests that read a new file at once leave one of them with lists of a file no longer kept,
/// as other files do here.
#[test]
fn a_request_reads_each_list_once() {
    let directory = TempDir::new("read-once");
    let list = file(&[ip("a", &[cidr("192.0.2.0", 24)], false)]);
    let files = GeodataFiles::new();
    let networks = directory.write("geoip.dat", &list);
    let lists = ProfileLists::open(
        &files,
        &GeoFiles {
            sites: None,
            networks: Some(networks.clone()),
        },
    );
    for other in 0..4 {
        let other = directory.write(&format!("{other}.dat"), &list);
        assert!(files.index(&other, ListKind::Networks).is_some());
    }
    assert!(!files.cached_files().contains(&networks));
    let read = |code| lists.lookup(ListKind::Networks, code).unwrap();
    assert!(Arc::ptr_eq(&read("a"), &read("A")));
    assert!(Arc::ptr_eq(&read("none"), &read("other")));
}

#[test]
fn a_damaged_file_is_refused() {
    let sites = sites_file();
    assert!(index_geodata(&sites[..sites.len() - 3], ListKind::Sites).is_err());
}

// Ported from the overflow cases of test/geodata_test.dart; protowire.ConsumeVarint, which Xray reads geofiles
// with, refuses the same bytes.
#[test]
fn an_overflowing_varint_is_refused_and_a_negative_site_type_skipped() {
    // A length of 0x7fff_ffff_ffff_ffff runs past the file.
    let mut max_length = vec![(2 << 3) | 2];
    max_length.extend([0xff; 8]);
    max_length.push(0x7f);
    assert!(decode_geo_list(&max_length, ListKind::Sites).is_err());

    // A tenth byte above 0x01 holds bits past the 64th.
    let mut bad_terminal = vec![(2 << 3) | 2];
    bad_terminal.extend([0x80; 9]);
    bad_terminal.push(0x02);
    assert!(decode_geo_list(&bad_terminal, ListKind::Sites).is_err());
    assert!(index_geodata(&bad_terminal, ListKind::Sites).is_err());

    // -1 as a site type (ten bytes, the last 0x01) is no type Xray knows: the entry is skipped.
    let mut entry = vec![1 << 3];
    entry.extend([0xff; 9]);
    entry.push(0x01);
    entry.extend(bytes(2, b"a.local"));
    let negative = bytes(2, &entry);
    let decoded = decode_geo_list(&negative, ListKind::Sites).unwrap();
    assert!(!decoded.matches_name("a.local", &[]));
}

#[test]
fn files_on_disk_are_read_once_and_an_unreadable_one_is_retried() {
    let directory = TempDir::new("once");
    let path = directory
        .0
        .join("geosite.dat")
        .to_string_lossy()
        .into_owned();
    let source = GeodataFiles::new();
    assert!(source.index(&path, ListKind::Sites).is_none());
    directory.write("geosite.dat", &sites_file());
    let index = source.index(&path, ListKind::Sites).unwrap();
    assert_eq!(index.list("google").unwrap().count, 4);
    assert!(Arc::ptr_eq(
        &source.index(&path, ListKind::Sites).unwrap(),
        &index
    ));
    let entries = source.entries(&index, "GOOGLE").unwrap();
    assert!(entries.matches_name("mail.google.com", &[]));
    assert!(source.entries(&index, "missing").is_none());
}

#[test]
fn few_files_stay_read_the_one_used_longest_ago_goes() {
    let directory = TempDir::new("lru");
    let source = GeodataFiles::new();
    let write =
        |revision: &str, name: &str| directory.write(&format!("{revision}/{name}"), &sites_file());

    let first = write("r1", "geosite.original.dat");
    let old = source.index(&first, ListKind::Sites).unwrap();
    let networks = write("r1", "geoip.original.dat");
    source.index(&networks, ListKind::Networks);
    assert_eq!(source.cached_files(), [first.clone(), networks.clone()]);

    // Another profile's revision in the same folder does not push it out.
    let second = write("r2", "geosite.original.dat");
    let current = source.index(&second, ListKind::Sites).unwrap();
    assert_eq!(
        source.cached_files(),
        [first.clone(), networks.clone(), second.clone()]
    );
    assert!(source.entries(&old, "google").is_some());
    assert_eq!(
        source.cached_files(),
        [networks.clone(), second.clone(), first.clone()]
    );
    assert!(Arc::ptr_eq(
        &source.entries(&current, "google").unwrap(),
        &source.entries(&current, "google").unwrap()
    ));
    assert_eq!(
        source.cached_files(),
        [networks.clone(), first.clone(), second.clone()]
    );

    // Past four files, the one used longest ago goes.
    let others: Vec<String> = ["a", "b", "c"]
        .iter()
        .map(|name| write("r3", &format!("{name}.original.dat")))
        .collect();
    for path in &others {
        source.index(path, ListKind::Sites);
    }
    let mut expected = vec![second.clone()];
    expected.extend(others.iter().cloned());
    assert_eq!(source.cached_files(), expected);
    // Whoever still shows a file let go reads it again; it is not kept.
    assert!(source.entries(&old, "google").is_some());
    assert_eq!(source.cached_files(), expected);
    source.index(&second, ListKind::Sites);
    let mut expected = others.clone();
    expected.push(second);
    assert_eq!(source.cached_files(), expected);
}

#[test]
fn a_file_whose_size_or_time_changes_is_read_again() {
    let directory = TempDir::new("changed");
    let source = GeodataFiles::new();
    let path = directory.write("geosite.dat", &sites_file());
    let before = source.index(&path, ListKind::Sites).unwrap();
    assert!(before.list("google").is_some());

    // Another size.
    directory.write(
        "geosite.dat",
        &file(&[site("OTHER", &[domain(SiteMatch::Full, "a.example", &[])])]),
    );
    let resized = source.index(&path, ListKind::Sites).unwrap();
    assert!(!Arc::ptr_eq(&before, &resized));
    assert!(resized.list("google").is_none());
    assert_eq!(resized.list("other").unwrap().count, 1);
    // Entries of the replaced index are not read from the new file.
    assert!(source.entries(&before, "google").is_none());

    // The same size, written at another time.
    directory.write(
        "geosite.dat",
        &file(&[site("OTHRR", &[domain(SiteMatch::Full, "a.example", &[])])]),
    );
    let later = SystemTime::now() + Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let rewritten = source.index(&path, ListKind::Sites).unwrap();
    assert!(!Arc::ptr_eq(&resized, &rewritten));
    assert!(rewritten.list("othrr").is_some());
    assert_eq!(source.cached_files(), [path]);
}

#[test]
fn a_missing_or_too_large_path_is_unread_not_an_error() {
    let source = GeodataFiles::new();
    assert!(
        source
            .index("/nonexistent/elarni/geosite.dat", ListKind::Sites)
            .is_none()
    );
    let directory = TempDir::new("folder");
    let folder = directory.0.to_string_lossy().into_owned();
    assert!(source.index(&folder, ListKind::Sites).is_none());
    assert!(Path::new(&folder).is_dir());
    assert!(source.cached_files().is_empty());
}

/// A small deterministic generator, as the Dart test's Random(7).
struct Random(u64);

impl Random {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

#[test]
fn looking_a_name_or_an_address_up_agrees_with_each_entry() {
    let mut random = Random(7);
    let label = |random: &mut Random| -> String {
        (0..1 + random.next(2))
            .map(|_| char::from(b'a' + random.next(4) as u8))
            .collect()
    };
    let name = |random: &mut Random| -> String {
        (0..1 + random.next(3))
            .map(|_| label(random))
            .collect::<Vec<_>>()
            .join(".")
    };
    let kinds = [
        SiteMatch::Substring,
        SiteMatch::Regex,
        SiteMatch::Domain,
        SiteMatch::Full,
    ];
    let sites: Vec<SiteEntry> = (0..60)
        .map(|_| {
            let kind = kinds[random.next(4) as usize];
            let value = match random.next(3) {
                0 => "^a.*b$".to_owned(),
                _ => name(&mut random),
            };
            SiteEntry::new(kind, &value)
        })
        .collect();
    let list = GeoEntries::sites(sites.clone());
    let each = |lower: &str| {
        sites.iter().any(|entry| match entry.kind {
            SiteMatch::Substring => lower.contains(entry.value.as_str()),
            SiteMatch::Domain => {
                lower == entry.value || lower.ends_with(&format!(".{}", entry.value))
            }
            SiteMatch::Full => lower == entry.value,
            SiteMatch::Regex => regex::Regex::new(&entry.value).unwrap().is_match(lower),
        })
    };
    for _ in 0..2000 {
        let probe = name(&mut random);
        assert_eq!(list.matches_name(&probe, &[]), each(&probe), "{probe}");
    }
    let networks: Vec<Network> = (0..40)
        .map(|_| Network {
            address: Addr::unmapped(IpAddr::from([
                10,
                random.next(4) as u8,
                random.next(256) as u8,
                0,
            ])),
            prefix: 14 + random.next(14) as u32,
        })
        .collect();
    let list = GeoEntries::networks(networks.clone());
    for _ in 0..2000 {
        let raw = IpAddr::from([
            10,
            random.next(5) as u8,
            random.next(256) as u8,
            random.next(256) as u8,
        ]);
        let inside = networks
            .iter()
            .any(|network| in_network(Addr::unmapped(raw), network.address, network.prefix));
        assert_eq!(list.matches_address(raw), inside, "{raw}");
    }
}

#[test]
fn geodata_requirements_helpers_and_validation() {
    #[rustfmt::skip]
    let list_cases = [
        ("geoip:RU", Some("geoip:ru")), ("!geoip:RU", Some("geoip:ru")), ("!!geoip:!!cn", Some("geoip:cn")),
        ("geoip:!cn", Some("geoip:cn")), ("geosite:Google@cn", Some("geosite:google")),
        ("geosite:Google@!ads", Some("geosite:google")), ("GEOIP:Private", Some("geoip:private")),
        ("geoip:cn!", Some("geoip:cn!")), ("geoip:", None), ("geoip:!", None), ("geosite:@cn", None),
        ("ext:custom.dat:foo", None), ("!ext-ip:geoip.dat:ru", None), ("domain:example.com", None), (" geoip:ru", None),
    ];
    for (s, w) in list_cases {
        assert_eq!(geodata_list(s).as_deref(), w, "{s}");
    }
    #[rustfmt::skip]
    let hash_cases: [(&[u8], &str); 3] = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ];
    for (s, w) in hash_cases {
        assert_eq!(sha256_hex(s), w);
    }
    #[rustfmt::skip]
    let bad_cases = [
        json!({"routeModel": {}, "unknownField": true}),
        json!({"routeModel": {}, "relatedProfiles": [{"routeModel": {}, "extra": 1}]}),
        json!({"routeModel": "bad"}),
        json!({"routeModel": {}, "relatedProfiles": [{"routeModel": 42}]}),
        json!({"routeModel": {}, "includeRelated": "yes"}),
        json!({"routeModel": {}, "includeRelatedExternal": "yes"}),
        json!({"routeModel": {}, "preserveExternalCase": 1}),
    ];
    for bad in bad_cases {
        assert_eq!(
            ffi("geodataRequirements", bad).0,
            ELARNI_STATUS_INVALID_ARGUMENT
        );
    }
}

#[test]
fn geodata_requirements_fixture_matches_the_library() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/geodata_requirements.json"
    );
    let text = std::fs::read_to_string(path).expect("fixture");
    let committed: Value = serde_json::from_str(&text).unwrap();
    let cases = committed["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    let (mut seen, mut updated) = (HashSet::new(), Vec::new());
    let mut by = std::collections::HashMap::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(seen.insert(name), "duplicate: {name}");
        let (status, actual) = ffi("geodataRequirements", case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        by.insert(name, actual.clone());
        updated.push(json!({"name": name, "payload": case["payload"], "response": actual}));
    }
    let d = |k| &by[k]["digest"];
    #[rustfmt::skip]
    let checks = [
        by["assigned servers as full config JSON"] == by["assigned servers as pre-extracted selector strings"],
        by["related profiles included by default"] == by["related profiles include external selectors for Dart/Android"],
        d("related profiles included by default") != d("related profiles excluded for iOS"),
        d("related profiles include external selectors for Dart/Android") != d("related profiles exclude external selectors for macOS"),
        d("mixed-case external selectors normalize to lowercase for Go reducer") != d("mixed-case external selectors preserve case for Dart/Android"),
        d("mixed-case external selector with list preserves case for Dart/Android") != d("mixed-case external selector with list lowercases for Apple"),
        d("refresh invalidation: baseline") != d("refresh invalidation: related profile adds list"),
        d("refresh invalidation: baseline") == d("refresh invalidation: unrelated edit preserves digest"),
    ];
    assert!(checks.into_iter().all(|ok| ok));
    let about = [("about", json!(committed["about"].as_str().unwrap()))];
    let expected = fixture_text(&about, &[("cases", &updated)], 1);
    assert_golden(path, &expected, "geodata_requirements_fixture", |case| {
        ffi("geodataRequirements", case["payload"].clone())
    });
}

#[test]
fn geodata_requirements_route_model_v2_direct_and_block_rules_are_optional() {
    let (status, actual) = ffi(
        "geodataRequirements",
        json!({
            "routeModel": {
                "version": 2,
                "rules": [
                    {
                        "id": "r-direct",
                        "target": {"kind": "direct"},
                        "domains": ["geosite:cn"],
                        "ips": ["geoip:cn"],
                        "origin": "user"
                    },
                    {
                        "id": "r-block",
                        "target": {"kind": "block"},
                        "domains": ["geosite:category-ads-all"],
                        "ips": ["!geoip:private"],
                        "origin": "user"
                    },
                    {
                        "id": "r-proxy",
                        "target": {"kind": "proxy"},
                        "domains": ["geosite:google"],
                        "ips": [],
                        "origin": "user"
                    },
                    {
                        "id": "r-group",
                        "target": {"kind": "group", "slot": 0},
                        "domains": [],
                        "ips": ["geoip:us"],
                        "origin": "user"
                    }
                ]
            }
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{actual}");
    assert_eq!(
        actual["optional"],
        json!(["geoip:cn", "geosite:category-ads-all", "geosite:cn"])
    );
    assert_eq!(
        actual["selectors"],
        json!(["geoip:private", "geoip:us", "geosite:google"])
    );
}
