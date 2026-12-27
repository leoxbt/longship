//! `longship restore <file>` (D182): the real binary puts a downloaded **Backup** back as a new
//! vault. The hostile zips are written byte by byte here, because no zip library writes them.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use store::Store;

const PASSWORD: &str = "restore-test-password";

/// A folder with a vault directory in it (not made yet) and room for backup files.
struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap() }
    }
    fn vaults(&self) -> PathBuf {
        self.dir.path().join("vaults")
    }
    /// A backup file with these bytes.
    fn file(&self, bytes: &[u8]) -> PathBuf {
        let path = self.dir.path().join("backup.zip");
        std::fs::write(&path, bytes).unwrap();
        path
    }
    fn restore(&self, file: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_longship"))
            .arg("restore").arg(file).arg("--vault-dir").arg(self.vaults())
            .env_remove("LONGSHIP_PASSPHRASE")
            .output().unwrap()
    }
    /// Everything in the vault directory, hidden names too; `None` when there is no directory.
    fn left(&self) -> Option<Vec<String>> {
        let mut names: Vec<String> = std::fs::read_dir(self.vaults()).ok()?
            .map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        Some(names)
    }
    /// Restoring `bytes` is refused with exactly this line, and nothing is left behind.
    #[track_caller]
    fn refuses(&self, bytes: &[u8], said: &str) {
        let before = self.left();
        let out = self.restore(&self.file(bytes));
        assert_eq!(stderr(&out), format!("Nothing was restored. {said}\n"));
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(self.left(), before, "something was left behind");
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// A real backup of a new vault with this name, holding one setting to know it by.
fn backup_of(name: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join(format!("{name}.db"));
    let store = Store::create(&db, PASSWORD).unwrap();
    store.set_setting("known-by", name).unwrap();
    store.backup(&db).unwrap()
}

#[test]
fn a_backup_comes_back_as_a_vault_that_opens_with_its_password() {
    let place = Place::new();
    let out = place.restore(&place.file(&backup_of("My savings 2.0")));
    assert_eq!(stderr(&out), "");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "Restored the vault \"My savings 2.0\". Open it in the page with its password.\n\
         Never run two copies of the same vault: each would send on a schedule of its own.\n"
    );
    assert_eq!(place.left().unwrap(), ["My savings 2.0.db", "My savings 2.0.db.salt"]);
    #[cfg(unix)]
    for name in place.left().unwrap() {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(place.vaults().join(&name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    let vault = Store::open(&place.vaults().join("My savings 2.0.db"), PASSWORD).unwrap();
    assert_eq!(vault.get_setting("known-by").unwrap().as_deref(), Some("My savings 2.0"));
}

const NOT_A_BACKUP: &str = "This is not a longship backup, or it is damaged or incomplete. Use the .zip file as Download backup gave it.";
const WRONG_CONTENTS: &str = "This is not a longship backup: a backup holds one vault's .db file and its .db.salt file, both at the top or both in one folder, and nothing else. Use the .zip file as Download backup gave it, or zip a folder with only those two files in it.";
const WRONG_NAME: &str = "The vault name inside this file is not one longship accepts.";
const PACKED_OTHERWISE: &str = "This .zip file has a password of its own, or is compressed in a way longship does not read. Use the .zip file as Download backup gave it, or zip the folder again as an ordinary .zip without a password.";
const TOO_LARGE: &str = "This file holds more than a longship backup can.";

/// One entry of a hand-made zip. `method`, `declared` and `crc` can lie.
struct Entry {
    name: Vec<u8>,
    data: Vec<u8>,
    method: u16,
    flags: u16,
    declared: u32,
    crc: u32,
}

fn entry(name: &str, data: &[u8]) -> Entry {
    Entry { name: name.into(), data: data.to_vec(), method: 0, flags: 0, declared: data.len() as u32, crc: crc32(data) }
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |c, _| if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 })
    })
}

/// The entry as a zip program compresses it.
fn deflated(name: &str, data: &[u8]) -> Entry {
    use std::io::Write;
    let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    packed.write_all(data).unwrap();
    Entry { data: packed.finish().unwrap(), method: 8, ..entry(name, data) }
}

/// A zip file of `entries`, written by the format's own rules (APPNOTE 4.3).
fn zip_of(entries: &[Entry]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for e in entries {
        let offset = out.len() as u32;
        let mut shared = Vec::new();
        for v in [20u16, e.flags, e.method, 0, 0x21] { shared.extend(v.to_le_bytes()); }
        for v in [e.crc, e.data.len() as u32, e.declared] { shared.extend(v.to_le_bytes()); }
        shared.extend((e.name.len() as u16).to_le_bytes());
        shared.extend(0u16.to_le_bytes());
        out.extend(b"PK\x03\x04");
        out.extend(&shared);
        out.extend(&e.name);
        out.extend(&e.data);
        directory.extend(b"PK\x01\x02\x14\x03");
        directory.extend(&shared);
        directory.extend([0u8; 10]); // no comment, disk 0, no attributes
        directory.extend(offset.to_le_bytes());
        directory.extend(&e.name);
    }
    let (at, count) = (out.len() as u32, entries.len() as u16);
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    for v in [count, count] { out.extend(v.to_le_bytes()); }
    for v in [directory.len() as u32, at] { out.extend(v.to_le_bytes()); }
    out.extend(0u16.to_le_bytes());
    out
}

/// A salt file longship takes: a very old vault's is 16 plain bytes.
const SALT: &[u8] = b"0123456789abcdef";

fn pair(name: &str) -> Vec<Entry> {
    vec![entry(&format!("{name}.db"), &[7; 4096]), entry(&format!("{name}.db.salt"), SALT)]
}

/// The hand-made zips are good ones apart from what each test changes in them.
#[test]
fn an_honest_hand_made_backup_is_taken() {
    let place = Place::new();
    let out = place.restore(&place.file(&zip_of(&pair("old"))));
    assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""));
    assert_eq!(std::fs::read(place.vaults().join("old.db")).unwrap(), [7; 4096]);
    assert_eq!(std::fs::read(place.vaults().join("old.db.salt")).unwrap(), SALT);
}

#[test]
fn a_file_that_is_no_backup_is_refused() {
    let place = Place::new();
    place.refuses(b"", NOT_A_BACKUP);
    place.refuses(b"just some text, long enough to be anything at all", NOT_A_BACKUP);
    place.refuses(&zip_of(&[]), WRONG_CONTENTS);
    place.refuses(&zip_of(&[entry("photo.jpg", b"x"), entry("letter.txt", b"y")]), WRONG_CONTENTS);
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096])]), WRONG_CONTENTS);
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), entry("other.db.salt", SALT)]), WRONG_CONTENTS);
    // Two vaults, a saved key beside the vault, and the same name twice.
    for extra in ["w.db", "v.db.resume", "v.db", "v.db.salt"] {
        let mut entries = pair("v");
        entries.push(entry(extra, b"more"));
        place.refuses(&zip_of(&entries), WRONG_CONTENTS);
    }
    let twice = [entry("v.db", &[7; 4096]), entry("v.db", &[8; 4096])];
    place.refuses(&zip_of(&twice), WRONG_CONTENTS);
}

#[test]
fn a_damaged_backup_is_refused() {
    let place = Place::new();
    let good = backup_of("v");
    place.refuses(&good[..good.len() / 2], NOT_A_BACKUP);
    place.refuses(&good[..good.len() - 1], NOT_A_BACKUP);
    place.refuses(&[&good[..], b"more"].concat(), NOT_A_BACKUP);
    let mut flipped = good.clone();
    flipped[2000] ^= 1; // inside the database
    place.refuses(&flipped, NOT_A_BACKUP);
    // The vault's files are whole, but empty, or the salt is none a vault opens with.
    place.refuses(&zip_of(&[entry("v.db", b""), entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), entry("v.db.salt", b"no salt")]), NOT_A_BACKUP);
}

#[test]
fn a_name_that_leads_out_of_the_vault_directory_is_refused() {
    let place = Place::new();
    let absolute = place.dir.path().join("escaped").to_str().unwrap().to_string();
    for name in [".hidden", "", "v\n\u{1b}[2J", "v\0", "é", &"x".repeat(65), "box/.hidden", "box/"] {
        place.refuses(&zip_of(&pair(name)), WRONG_NAME);
    }
    for name in ["../escaped", "a/../../escaped", "./v", "/v", "//v", "a//v", "..\\escaped", "box\\v", "C:\\v", &absolute] {
        place.refuses(&zip_of(&pair(name)), WRONG_CONTENTS);
    }
    let mut outside: Vec<String> = std::fs::read_dir(place.dir.path()).unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    outside.sort();
    assert_eq!(outside, ["backup.zip"]);
}

/// The sizes a zip declares are not trusted: what is really in it is counted while reading.
#[test]
fn a_file_larger_than_a_backup_is_refused_whatever_it_declares() {
    let place = Place::new();
    // The salt file: 1,024 bytes at most.
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), entry("v.db.salt", &[b'0'; 1025])]), TOO_LARGE);
    let lying = Entry { declared: 16, ..entry("v.db.salt", &[b'0'; 1025]) };
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), lying]), TOO_LARGE);
    let lying = Entry { declared: 1025, ..entry("v.db.salt", SALT) };
    place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), lying]), TOO_LARGE);
    // The database: 1 GiB at most. One byte more, only declared.
    let lying = Entry { declared: 1_073_741_825, ..entry("v.db", &[7; 4096]) };
    place.refuses(&zip_of(&[lying, entry("v.db.salt", SALT)]), TOO_LARGE);
    // A declared size that is only wrong.
    let lying = Entry { declared: 4095, ..entry("v.db", &[7; 4096]) };
    place.refuses(&zip_of(&[lying, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    // A file of 2 GiB (empty space, so it takes no room on the disk).
    let big = place.file(b"PK");
    std::fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(2_147_483_648).unwrap();
    let out = place.restore(&big);
    assert_eq!(stderr(&out), format!("Nothing was restored. {TOO_LARGE}\n"));
    assert_eq!(place.left(), None);
}

/// Only what a zip program does by itself is read: storing and deflating.
#[test]
fn another_compression_or_a_password_on_the_zip_is_refused() {
    let place = Place::new();
    for method in [1, 9, 12, 14, 93, 99] {
        let other = Entry { method, ..entry("v.db", &[7; 4096]) };
        place.refuses(&zip_of(&[other, entry("v.db.salt", SALT)]), PACKED_OTHERWISE);
    }
    for flags in [1, 1 << 6, 1 << 13] {
        let encrypted = Entry { flags, ..entry("v.db.salt", SALT) };
        place.refuses(&zip_of(&[entry("v.db", &[7; 4096]), encrypted]), PACKED_OTHERWISE);
    }
    // Also where nothing would be unpacked.
    let mut entries = pair("v");
    entries.push(Entry { flags: 1, ..entry(".DS_Store", b"x") });
    place.refuses(&zip_of(&entries), PACKED_OTHERWISE);
}

/// The layouts of the ticket's table, by hand, so that they are tested on every system.
#[test]
fn a_backup_that_was_packed_again_is_restored() {
    let db = [7u8; 300_000]; // more than one read
    let finder = vec![
        entry("box/", b""), deflated("box/v.db", &db), entry("__MACOSX/", b""), entry("__MACOSX/box/", b""),
        deflated("__MACOSX/box/._v.db", b"attributes"), deflated("box/v.db.salt", SALT),
        deflated("__MACOSX/box/._v.db.salt", b"attributes"),
    ];
    let mut with_ds_store = vec![deflated(".DS_Store", b"view"), deflated("box/.DS_Store", b"view")];
    with_ds_store.extend([entry("box/", b""), deflated("box/v.db", &db), deflated("box/v.db.salt", SALT)]);
    let mut other_name = entry("x/v.db.salt", SALT);
    other_name.name = b"caf\xe9 (2)/v.db.salt".to_vec(); // no UTF-8: nothing uses the folder's name
    let mut other_db = deflated("x/v.db", &db);
    other_db.name = b"caf\xe9 (2)/v.db".to_vec();
    for (layout, entries) in [
        ("Finder", finder),
        ("zip -r", vec![entry("box/", b""), entry("box/v.db.salt", SALT), deflated("box/v.db", &db)]),
        ("zip -r -0", vec![entry("box/", b""), entry("box/v.db", &db), entry("box/v.db.salt", SALT)]),
        ("zip", vec![deflated("v.db", &db), entry("v.db.salt", SALT)]),
        (".DS_Store", with_ds_store),
        ("a folder named otherwise", vec![other_name, other_db]),
    ] {
        let place = Place::new();
        let out = place.restore(&place.file(&zip_of(&entries)));
        assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""), "{layout}");
        assert_eq!(place.left().unwrap(), ["v.db", "v.db.salt"], "{layout}");
        assert!(std::fs::read(place.vaults().join("v.db")).unwrap() == db, "{layout}");
        assert_eq!(std::fs::read(place.vaults().join("v.db.salt")).unwrap(), SALT, "{layout}");
    }
}

/// The real programs of a Mac, from a real backup to a vault that opens.
#[cfg(target_os = "macos")]
#[test]
fn what_a_mac_packs_again_is_restored() {
    fn run(dir: &Path, program: &str, args: &[&str]) -> String {
        let out = Command::new(program).current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", stderr(&out));
        String::from_utf8(out.stdout).unwrap()
    }
    let backup = backup_of("My savings");
    let pack = |program: &str, args: &[&str], mac_entries: bool| {
        let place = Place::new();
        let dir = place.dir.path();
        place.file(&backup);
        run(dir, "/usr/bin/ditto", &["-x", "-k", "backup.zip", "box"]);
        // What a browser puts on a download; it is why Finder adds the __MACOSX entries.
        run(dir, "/usr/bin/xattr", &["-w", "com.example.from", "somewhere", "box/My savings.db"]);
        std::fs::write(dir.join("box/.DS_Store"), b"view").unwrap();
        run(dir, program, args);
        let list = run(dir, "/usr/bin/unzip", &["-Z1", "again.zip"]);
        assert_eq!(list.contains("__MACOSX/box/._My savings.db\n"), mac_entries, "{program} {args:?}: {list}");
        let out = place.restore(&dir.join("again.zip"));
        assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""), "{program} {args:?}: {list}");
        assert_eq!(place.left().unwrap(), ["My savings.db", "My savings.db.salt"]);
        let vault = Store::open(&place.vaults().join("My savings.db"), PASSWORD).unwrap();
        assert_eq!(vault.get_setting("known-by").unwrap().as_deref(), Some("My savings"));
    };
    // Side by side: opening a vault takes seconds in a test build.
    std::thread::scope(|s| {
        // Finder's Compress.
        s.spawn(|| pack("/usr/bin/ditto", &["-c", "-k", "--sequesterRsrc", "--keepParent", "box", "again.zip"], true));
        s.spawn(|| pack("/usr/bin/zip", &["-r", "again.zip", "box"], false));
        s.spawn(|| pack("/usr/bin/zip", &["-r", "-0", "again.zip", "box"], false));
        s.spawn(|| pack("/usr/bin/zip", &["-j", "again.zip", "box/My savings.db", "box/My savings.db.salt"], false));
    });
}

/// Nothing wider than those layouts.
#[test]
fn any_other_layout_is_refused() {
    let place = Place::new();
    for extra in [
        "box/w.db", "box/w.db.salt", "box/v.db.resume", "box/photo.jpg", "v.db", "photo.jpg", "other/", "box/sub/",
        "box/sub/.DS_Store", "other/.DS_Store", "box/.DS_Store/", "box/._v.db", "__MACOSX", "__MACOSX/../v.db",
        "__MACOSX/a\\b", "/.DS_Store", "box//", "box/../", "", "/",
        "box/", "box/v.db", "box/v.db.salt", // a second time
    ] {
        let mut entries = vec![entry("box/", b"")];
        entries.extend(pair("box/v"));
        entries.push(entry(extra, b""));
        place.refuses(&zip_of(&entries), WRONG_CONTENTS);
    }
    // Two of one name among those that are skipped.
    let mut entries = pair("v");
    entries.extend([entry(".DS_Store", b"a"), entry(".DS_Store", b"b")]);
    place.refuses(&zip_of(&entries), WRONG_CONTENTS);
    // A folder that holds neither file.
    let mut entries = pair("v");
    entries.push(entry("box/", b""));
    place.refuses(&zip_of(&entries), WRONG_CONTENTS);
    // Two folders, a folder in a folder, and the files macOS keeps its own things in.
    for (db, salt) in [("a/v.db", "b/v.db.salt"), ("v.db", "a/v.db.salt"), ("a/v.db", "v.db.salt"),
                       ("a/b/v.db", "a/b/v.db.salt"), ("__MACOSX/v.db", "__MACOSX/v.db.salt")] {
        place.refuses(&zip_of(&[entry(db, &[7; 4096]), entry(salt, SALT)]), WRONG_CONTENTS);
    }
}

/// A deflated entry can unpack to a thousand times its size. It is cut off at the limit, and at
/// what it declares.
#[test]
fn a_deflated_entry_that_unpacks_to_more_is_refused() {
    let place = Place::new();
    let db = || deflated("v.db", &[7; 4096]);
    place.refuses(&zip_of(&[db(), deflated("v.db.salt", &[b'0'; 1025])]), TOO_LARGE);
    let bomb = Entry { declared: 16, ..deflated("v.db.salt", &vec![b'0'; 50_000_000]) };
    place.refuses(&zip_of(&[db(), bomb]), TOO_LARGE);
    let honest = Entry { declared: 1_073_741_825, ..db() };
    place.refuses(&zip_of(&[honest, entry("v.db.salt", SALT)]), TOO_LARGE);
    for declared in [4095, 4097, 0] {
        let lying = Entry { declared, ..db() };
        place.refuses(&zip_of(&[lying, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    }
    let bomb = Entry { declared: 4096, ..deflated("v.db", &vec![7; 50_000_000]) };
    place.refuses(&zip_of(&[bomb, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    // Not deflated at all, cut short, and with another checksum.
    let not = Entry { method: 8, ..entry("v.db", &[7; 4096]) };
    place.refuses(&zip_of(&[not, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    let mut cut = db();
    cut.data.truncate(cut.data.len() / 2);
    place.refuses(&zip_of(&[cut, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
    let other = Entry { crc: 1, ..db() };
    place.refuses(&zip_of(&[other, entry("v.db.salt", SALT)]), NOT_A_BACKUP);
}

/// The list is read only when it is short, and only the one at the very end of the file.
#[test]
fn a_long_or_a_second_list_is_not_read() {
    let place = Place::new();
    let with_extras = |count: usize| {
        let mut entries = pair("v");
        entries.extend((0..count).map(|i| entry(&format!("__MACOSX/{i}"), b"")));
        zip_of(&entries)
    };
    place.refuses(&with_extras(31), TOO_LARGE);
    place.refuses(&with_extras(60_000), TOO_LARGE);
    // Few entries, with names of 60,000 bytes.
    let mut entries = pair("v");
    entries.push(entry(&format!("__MACOSX/{}", "x".repeat(60_000)), b""));
    place.refuses(&zip_of(&entries), TOO_LARGE);

    // A whole good backup, then an end record of its own whose list is not one. A reader that
    // looks further back finds the good one, or one of any length.
    let good = zip_of(&pair("v"));
    let (at, junk) = (good.len() as u32, [0u8; 100]);
    let mut two = [&good[..], &junk[..]].concat();
    two.extend(b"PK\x05\x06\0\0\0\0\x02\0\x02\0");
    for v in [junk.len() as u32, at] { two.extend(v.to_le_bytes()); }
    two.extend([0, 0]);
    place.refuses(&two, NOT_A_BACKUP);

    // The end record counts one entry fewer, or one more, than its list has.
    let end = good.len() - 22;
    for count in [1u8, 3] {
        let mut wrong = good.clone();
        (wrong[end + 8], wrong[end + 10]) = (count, count);
        place.refuses(&wrong, NOT_A_BACKUP);
    }
    // An entry that lies outside the file, or inside the list itself.
    let list = u32::from_le_bytes(good[end + 16..end + 20].try_into().unwrap());
    for offset in [u32::MAX, list, list - 10] {
        let mut wrong = good.clone();
        wrong[list as usize + 42..][..4].copy_from_slice(&offset.to_le_bytes());
        place.refuses(&wrong, NOT_A_BACKUP);
    }
    // An entry whose data goes on into the list: one byte, with the right checksum.
    let mut wrong = zip_of(&[entry("v.db.salt", SALT), entry("v.db", &[7; 4096])]);
    let record = wrong.len() - 22 - (46 + "v.db".len());
    let crc = crc32(&[&[7; 4096][..], b"P"].concat());
    for (at, v) in [(16, crc), (20, 4097), (24, 4097)] {
        wrong[record + at..][..4].copy_from_slice(&v.to_le_bytes());
    }
    place.refuses(&wrong, NOT_A_BACKUP);
}

/// The most entries a backup packed again may have.
#[test]
fn a_list_of_32_entries_is_read() {
    let place = Place::new();
    let mut entries = pair("v");
    entries.extend((0..30).map(|i| entry(&format!("__MACOSX/{i}"), b"")));
    let out = place.restore(&place.file(&zip_of(&entries)));
    assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""));
}

#[test]
fn a_vault_is_never_replaced() {
    let place = Place::new();
    let backup = backup_of("v");
    assert_eq!(place.restore(&place.file(&backup)).status.code(), Some(0));
    let db = place.vaults().join("v.db");
    Store::open(&db, PASSWORD).unwrap().set_setting("known-by", "the newer one").unwrap();
    place.refuses(&backup, "A vault named \"v\" is already here, and a restore never replaces a vault.");
    let vault = Store::open(&db, PASSWORD).unwrap();
    assert_eq!(vault.get_setting("known-by").unwrap().as_deref(), Some("the newer one"));
}

/// Without its database there is no vault, but a file beside it can still matter: a journal
/// would be played into the restored database, and a salt may belong to a copy elsewhere.
#[test]
fn files_left_from_an_earlier_vault_of_that_name_are_not_touched() {
    for left in ["v.db.salt", "v.db-journal", "v.db-wal", "v.db-shm", "v.db.resume", "v.db.resume.tmp"] {
        let place = Place::new();
        std::fs::create_dir(place.vaults()).unwrap();
        std::fs::write(place.vaults().join(left), b"earlier").unwrap();
        place.refuses(&backup_of("v"), &format!(
            "\"{left}\" is left in the vault folder from an earlier vault of this name. Move it away, then restore again."
        ));
        assert_eq!(std::fs::read(place.vaults().join(left)).unwrap(), b"earlier");
    }
}

/// The salt goes in first, so a restore cut off in between leaves only that. Trying again works.
#[test]
fn a_restore_that_was_cut_off_can_be_done_again() {
    let place = Place::new();
    std::fs::create_dir(place.vaults()).unwrap();
    std::fs::write(place.vaults().join("v.db.salt"), SALT).unwrap();
    let out = place.restore(&place.file(&zip_of(&pair("v"))));
    assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(0), ""));
    assert_eq!(place.left().unwrap(), ["v.db", "v.db.salt"]);
}

/// A restore that was killed can leave files as large as the vault under a hidden name. A later
/// one clears them, but not those of a restore that may still run.
#[test]
fn what_a_killed_restore_left_is_cleared_later() {
    let place = Place::new();
    for (name, minutes) in [(".restore-old", 61), (".restore-running", 1)] {
        let dir = place.vaults().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("db"), b"half a vault").unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(minutes * 60);
        std::fs::File::open(&dir).unwrap().set_modified(then).unwrap();
    }
    assert_eq!(place.restore(&place.file(&backup_of("v"))).status.code(), Some(0));
    assert_eq!(place.left().unwrap(), [".restore-running", "v.db", "v.db.salt"]);
}

#[test]
fn a_path_that_is_no_readable_file_is_refused_in_plain_words() {
    let place = Place::new();
    let missing = place.dir.path().join("missing.zip");
    assert_eq!(stderr(&place.restore(&missing)), format!("Nothing was restored. There is no file at {}.\n", missing.display()));
    let folder = place.dir.path().join("folder.zip");
    std::fs::create_dir(&folder).unwrap();
    assert_eq!(stderr(&place.restore(&folder)), format!(
        "Nothing was restored. {} is a folder, not a file. Docker makes an empty folder when there is no file at the path you gave: check that path.\n",
        folder.display()
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = place.file(&backup_of("v"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads everything, so there this cannot be shown.
        if std::fs::File::open(&file).is_err() {
            assert_eq!(stderr(&place.restore(&file)), format!(
                "Nothing was restored. longship may not read {}. Allow every user of this computer to read the file (on Mac and Linux: chmod a+r), then try again.\n",
                file.display()
            ));
        }
    }
    assert_eq!(place.left(), None);
}

/// Two restores of one backup at the same moment: one vault, one refusal, nothing else left.
#[test]
fn of_two_restores_at_once_one_wins() {
    let place = Place::new();
    let file = place.file(&backup_of("v"));
    let mut codes: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..4).map(|_| s.spawn(|| place.restore(&file).status.code())).collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    });
    codes.sort();
    assert_eq!(codes, [Some(0), Some(1), Some(1), Some(1)]);
    assert_eq!(place.left().unwrap(), ["v.db", "v.db.salt"]);
    Store::open(&place.vaults().join("v.db"), PASSWORD).unwrap();
}

#[test]
fn a_wrong_command_line_is_refused_with_the_right_one() {
    const USAGE: &str = "usage: longship restore <backup.zip> [--vault-dir DIR]\n";
    for line in [&["restore"][..], &["restore", "a.zip", "b.zip"], &["restore", "--force", "a.zip"], &["restore", "a.zip", "--vault-dir"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_longship")).args(line).output().unwrap();
        assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(2), USAGE), "{line:?}");
    }
}
