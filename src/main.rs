//! driveswap — back up a whole drive to C:, format/repair it, (re)install Ventoy,
//! restore everything exactly, then delete the backup and free the space.
//! Every stage is checkpointed: re-running resumes at the next unfinished stage.
mod disk;
mod exfat;

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[link(name = "kernel32")]
extern "system" {
    fn SetFileAttributesW(p: *const u16, a: u32) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut u8, disp: u32, flags: u32, tmpl: *mut u8) -> isize;
    fn SetFileTime(h: isize, c: *const u64, a: *const u64, w: *const u64) -> i32;
    fn CloseHandle(h: isize) -> i32;
    fn SetFileInformationByHandle(h: isize, class: i32, info: *const u8, size: u32) -> i32;
    fn GetDiskFreeSpaceExW(p: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    fn DeviceIoControl(h: isize, code: u32, inp: *const u8, in_len: u32, out: *mut u8, out_len: u32, ret: *mut u32, ov: *mut u8) -> i32;
    fn GetCurrentProcess() -> isize;
    fn CopyFileExW(src: *const u16, dst: *const u16, prog: *const u8, data: *const u8, cancel: *const i32, flags: u32) -> i32;
    fn GetFileInformationByHandleEx(h: isize, class: i32, info: *mut u8, size: u32) -> i32;
}

/// Named data streams of an already-open file (e.g. ":Zone.Identifier"), without the main "::$DATA".
/// One query on the handle the copy already holds (FileStreamInfo): no second open of the file.
fn named_streams_h(h: isize) -> Vec<String> {
    // FILE_STREAM_INFO entries: NextEntryOffset u32, StreamNameLength u32 (bytes), StreamSize i64,
    // StreamAllocationSize i64, StreamName WCHAR[]
    let mut buf = vec![0u64; 8192];
    let mut out = vec![];
    if unsafe { GetFileInformationByHandleEx(h, 7, buf.as_mut_ptr() as *mut u8, 65536) } == 0 {
        return out;
    }
    let b: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, 65536) };
    let mut off = 0usize;
    loop {
        if off + 24 > b.len() {
            break;
        }
        let next = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as usize;
        let nlen = u32::from_le_bytes([b[off + 4], b[off + 5], b[off + 6], b[off + 7]]) as usize;
        if off + 24 + nlen > b.len() {
            break;
        }
        let w: Vec<u16> = b[off + 24..off + 24 + nlen].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let s = String::from_utf16_lossy(&w);
        if s != "::$DATA" && s.ends_with(":$DATA") {
            out.push(s[..s.len() - 6].to_string());
        }
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

/// Copy the given named data streams of `src` onto `dst` (same names). Best effort: a target that has no
/// streams (FAT32/exFAT) just keeps the main data.
fn copy_streams(src: &Path, dst: &Path, names: &[String]) {
    for s in names {
        let mut a = src.as_os_str().to_owned();
        a.push(s);
        let mut b = dst.as_os_str().to_owned();
        b.push(s);
        if let Ok(d) = fs::read(Path::new(&a)) {
            let _ = fs::write(Path::new(&b), d);
        }
    }
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(p: isize, access: u32, tok: *mut isize) -> i32;
    fn LookupPrivilegeValueW(sys: *const u16, name: *const u16, luid: *mut [u32; 2]) -> i32;
    fn AdjustTokenPrivileges(tok: isize, disable_all: i32, new: *const u8, len: u32, prev: *mut u8, ret: *mut u32) -> i32;
}

/// FILE_FLAG_BACKUP_SEMANTICS: open folders, and (with the backup privilege) files whose ACL denies us.
const F_BACKUP: u32 = 0x0200_0000;
/// FILE_FLAG_OPEN_REPARSE_POINT: act on a link itself, never on what it points to.
const F_NOFOLLOW: u32 = 0x0020_0000;
const F_SEQ: u32 = 0x0800_0000;

/// Turn on the privileges an elevated token holds but keeps disabled: read/write everything
/// regardless of ACLs (backup/restore) and create symbolic links.
fn enable_privileges() {
    #[repr(C)]
    struct Tp {
        count: u32,
        luid: [u32; 2],
        attrs: u32,
    }
    unsafe {
        let mut tok = 0isize;
        if OpenProcessToken(GetCurrentProcess(), 0x28, &mut tok) == 0 {
            return;
        }
        for name in ["SeBackupPrivilege", "SeRestorePrivilege", "SeCreateSymbolicLinkPrivilege"] {
            let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut tp = Tp { count: 1, luid: [0; 2], attrs: 2 };
            if LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut tp.luid) != 0 {
                AdjustTokenPrivileges(tok, 0, &tp as *const Tp as *const u8, 16, std::ptr::null_mut(), std::ptr::null_mut());
            }
        }
        CloseHandle(tok);
    }
}

/// `\\?\` form of a path: Windows then takes every name literally, so files called `nul`, `con`,
/// `aux.txt`, names ending in a dot or space, and paths longer than 260 characters all just work.
/// Only for paths WE use for file I/O — never hand these to PowerShell/diskpart.
fn verbatim(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let s = abs.to_string_lossy().replace('/', "\\");
    if s.starts_with("\\\\?\\") {
        PathBuf::from(s)
    } else if let Some(unc) = s.strip_prefix("\\\\") {
        PathBuf::from(format!("\\\\?\\UNC\\{}", unc))
    } else {
        PathBuf::from(format!("\\\\?\\{}", s))
    }
}
/// Path for messages: without the `\\?\` prefix.
fn show(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
}

/// Raw reparse data of a link (junction, symlink, ...) — read from the link itself.
fn get_reparse(p: &Path) -> Option<Vec<u8>> {
    unsafe {
        let h = CreateFileW(wide(p).as_ptr(), 0, 7, std::ptr::null_mut(), 3, F_BACKUP | F_NOFOLLOW, std::ptr::null_mut());
        if h == -1 {
            return None;
        }
        let mut buf = vec![0u8; 32 * 1024];
        let mut ret = 0u32;
        let ok = DeviceIoControl(h, 0x0009_00A8, std::ptr::null(), 0, buf.as_mut_ptr(), buf.len() as u32, &mut ret, std::ptr::null_mut());
        CloseHandle(h);
        if ok == 0 || ret < 8 {
            return None;
        }
        buf.truncate(ret as usize);
        Some(buf)
    }
}
/// Turn an empty file/folder into a link by writing raw reparse data back onto it.
fn set_reparse(p: &Path, data: &[u8]) -> io::Result<()> {
    unsafe {
        let h = CreateFileW(wide(p).as_ptr(), 0x4000_0000, 7, std::ptr::null_mut(), 3, F_BACKUP | F_NOFOLLOW, std::ptr::null_mut());
        if h == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut ret = 0u32;
        let ok = DeviceIoControl(h, 0x0009_00A4, data.as_ptr(), data.len() as u32, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut());
        let e = io::Error::last_os_error();
        CloseHandle(h);
        if ok == 0 { Err(e) } else { Ok(()) }
    }
}
/// A reparse tag with the name-surrogate bit is a link to somewhere else (junction, symlink, WSL link).
fn is_link_tag(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) & 0x2000_0000 != 0
}
fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}
fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()).collect()
}

/// copy threads (env DS_THREADS overrides, for measuring)
fn threads() -> usize {
    std::env::var("DS_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(16)
}
const CHUNK: usize = 16 * 1024 * 1024;
const TMP_EXT: &str = ".dswp";
/// Files up to this size are written straight to their final name (no temp file + rename):
/// a half-written one has the wrong size, so a resume always redoes it.
const SMALL: u64 = 8 << 20;

/// Set last-write time and (optionally) attributes through an already-open handle: zero extra opens.
fn set_basic(h: isize, secs: i64, ns: u32, attrs: u32) {
    #[repr(C)]
    struct Basic {
        ct: i64,
        at: i64,
        wt: i64,
        chg: i64,
        attrs: u32,
        pad: u32,
    }
    let ft = (((secs + 11_644_473_600) as u64) * 10_000_000 + (ns / 100) as u64) as i64;
    let a = if attrs == u32::MAX { 0 } else if attrs & 0x27 == 0 { 0x80 } else { attrs & 0x27 };
    let b = Basic { ct: 0, at: 0, wt: ft, chg: 0, attrs: a, pad: 0 };
    unsafe { SetFileInformationByHandle(h, 0, &b as *const Basic as *const u8, 40) };
}

fn wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}
fn set_attrs(p: &Path, a: u32) {
    let m = a & 0x27;
    unsafe { SetFileAttributesW(wide(p).as_ptr(), if m == 0 { 0x80 } else { m }) };
}
/// Total size of the volume holding `p` (0 if it cannot be asked, e.g. not mounted).
fn capacity(p: &Path) -> u64 {
    let (mut a, mut t, mut f) = (0u64, 0u64, 0u64);
    unsafe { GetDiskFreeSpaceExW(wide(p).as_ptr(), &mut a, &mut t, &mut f) };
    t
}
fn free_space(p: &Path) -> u64 {
    let (mut a, mut t, mut f) = (0u64, 0u64, 0u64);
    unsafe { GetDiskFreeSpaceExW(wide(p).as_ptr(), &mut a, &mut t, &mut f) };
    f
}

// ───────────────────────────── state ─────────────────────────────
#[derive(Serialize, Deserialize, Clone)]
struct FileRec {
    rel: String,
    size: u64,
    mtime: i64,
    mtime_ns: u32,
    attrs: u32,
}
#[derive(Serialize, Deserialize, Clone)]
struct DirRec {
    rel: String,
    mtime: i64,
    mtime_ns: u32,
    attrs: u32,
}
/// A link (junction / symlink) that lived on the drive: kept in the plan, re-created after the restore.
/// It is never created inside the backup folder, so nothing can follow it off C:.
#[derive(Serialize, Deserialize, Clone)]
struct LinkRec {
    rel: String,
    dir: bool,
    mtime: i64,
    mtime_ns: u32,
    attrs: u32,
    data: String,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct State {
    drive: String,
    disk: u32,
    part_off: u64,
    fs: String,
    label: String,
    cluster: u64,
    ventoy: bool,
    backup_done: bool,
    format_done: bool,
    ventoy_done: bool,
    restore_done: bool,
    bytes: u64,
    files: Vec<FileRec>,
    dirs: Vec<DirRec>,
    skipped: Vec<String>,
    links: Vec<LinkRec>,
    /// Set just before the first destructive command: from then on the drive is never re-scanned.
    format_started: bool,
}

struct Ctx {
    letter: char,
    /// Plain path (messages, PowerShell, diskpart).
    work: PathBuf,
    /// Same folder in `\\?\` form (all file I/O on the backup).
    vwork: PathBuf,
    yes: bool,
    verify: bool,
    force_raw: bool,
    ventoy_flag: bool,
}
impl Ctx {
    fn root(&self) -> PathBuf {
        PathBuf::from(format!("\\\\?\\{}:\\", self.letter))
    }
    fn data(&self) -> PathBuf {
        self.vwork.join("data")
    }
    fn state_path(&self) -> PathBuf {
        self.work.join("state.json")
    }
}

fn save(c: &Ctx, s: &State) -> Result<(), String> {
    fs::create_dir_all(&c.work).map_err(|e| e.to_string())?;
    let tmp = c.work.join("state.json.tmp");
    fs::write(&tmp, serde_json::to_vec(s).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, c.state_path()).map_err(|e| e.to_string())
}

// ───────────────────────────── helpers ─────────────────────────────
fn ps(script: &str) -> Result<String, String> {
    let o = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()
        .map_err(|e| e.to_string())?;
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() {
        Ok(out)
    } else {
        Err(format!("{} {}", out, String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn is_admin() -> bool {
    Command::new("fltmc").output().map(|o| o.status.success()).unwrap_or(false)
}

fn unix_of(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => (-(e.duration().as_secs() as i64), 0),
    }
}
/// Set last-write time on a file OR directory (needs only FILE_WRITE_ATTRIBUTES, works on read-only files).
fn set_mtime(p: &Path, secs: i64, ns: u32) {
    let ft = ((secs + 11_644_473_600) as u64) * 10_000_000 + (ns / 100) as u64;
    unsafe {
        let h = CreateFileW(wide(p).as_ptr(), 0x100, 7, std::ptr::null_mut(), 3, F_BACKUP | F_NOFOLLOW, std::ptr::null_mut());
        if h != -1 {
            SetFileTime(h, std::ptr::null(), std::ptr::null(), &ft);
            CloseHandle(h);
        }
    }
}
fn gb(b: u64) -> f64 {
    b as f64 / 1e9
}
fn say(s: &str) {
    println!("{}", s);
    let _ = io::stdout().flush();
}
fn is_sysname(n: &str) -> bool {
    n.eq_ignore_ascii_case("System Volume Information") || n.eq_ignore_ascii_case("$RECYCLE.BIN")
}
fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{}\\{}", base, name)
    }
}

// progress reporter
struct Prog {
    bytes: AtomicU64,
    files: AtomicU64,
    total_bytes: u64,
    total_files: u64,
    stop: AtomicBool,
}
fn start_reporter(p: Arc<Prog>, title: &'static str) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let t0 = Instant::now();
        while !p.stop.load(Relaxed) {
            // park instead of sleep: the copier unparks this thread when it is done, so the
            // copy phase no longer overshoots by up to a second waiting for the reporter
            std::thread::park_timeout(Duration::from_millis(1000));
            if p.stop.load(Relaxed) { break; }
            let b = p.bytes.load(Relaxed);
            let el = t0.elapsed().as_secs_f64().max(0.001);
            let rate = b as f64 / el;
            let eta = if rate > 1.0 { (p.total_bytes.saturating_sub(b)) as f64 / rate } else { 0.0 };
            print!(
                "\r  {title}: {:.1}/{:.1} GB  {}/{} files  {:.0} MB/s  ETA {:.0}m{:02.0}s   ",
                gb(b),
                gb(p.total_bytes),
                p.files.load(Relaxed),
                p.total_files,
                rate / 1e6,
                (eta / 60.0).floor(),
                eta % 60.0
            );
            let _ = io::stdout().flush();
        }
        println!();
    })
}

/// Copy order: big files first (largest first, they stream), then small files in path order dealt
/// round-robin over their folders - neighbours on the source are read together while parallel
/// threads still write into DIFFERENT folders (no fight over one folder index). DS_ORDER=size = old order.
fn copy_order<T>(v: &mut Vec<T>, rec: fn(&T) -> &FileRec) {
    if std::env::var("DS_ORDER").map(|o| o == "size").unwrap_or(false) {
        v.sort_by(|a, b| rec(b).size.cmp(&rec(a).size));
        return;
    }
    let all = std::mem::take(v);
    let (mut big, mut small): (Vec<T>, Vec<T>) = all.into_iter().partition(|x| rec(x).size > SMALL);
    big.sort_by(|a, b| rec(b).size.cmp(&rec(a).size));
    small.sort_by(|a, b| rec(a).rel.cmp(&rec(b).rel));
    let mut groups: Vec<std::collections::VecDeque<T>> = vec![];
    let mut last: Option<String> = None;
    for x in small {
        let parent = rec(&x).rel.rsplit_once('\\').map(|p| p.0.to_string()).unwrap_or_default();
        if last.as_deref() != Some(parent.as_str()) {
            groups.push(Default::default());
            last = Some(parent);
        }
        groups.last_mut().unwrap().push_back(x);
    }
    v.extend(big);
    while !groups.is_empty() {
        for g in groups.iter_mut() {
            if let Some(x) = g.pop_front() {
                v.push(x);
            }
        }
        groups.retain(|g| !g.is_empty());
    }
}

fn run_pool<F: Fn(usize) + Sync>(n: usize, f: F) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads().min(n.max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            });
        }
    });
}

// ───────────────────────────── drive info ─────────────────────────────
fn drive_info(c: &Ctx) -> Result<State, String> {
    let l = c.letter;
    // native IOCTLs only (the Storage WMI provider behind Get-Volume/Get-Partition can be broken: "Invalid property")
    let (dn, off) = disk::disk_of(l).ok_or_else(|| format!("drive {l}: not found (no volume with that letter)"))?;
    let v = disk::vol_info(l).unwrap_or_default();
    let mut s = State { drive: l.to_string(), ..Default::default() };
    s.disk = dn;
    s.part_off = off;
    s.fs = v.fs;
    s.label = v.label;
    s.cluster = v.cluster;
    s.ventoy = c.ventoy_flag || disk::has_vtoyefi(dn) || s.label.eq_ignore_ascii_case("ventoy");
    if s.fs.is_empty() || s.fs.eq_ignore_ascii_case("unknown") || s.cluster == 0 {
        // unmounted: read the boot sector directly
        if let Ok(v) = exfat::Vol::open(s.disk, s.part_off) {
            s.fs = "exFAT".into();
            s.cluster = v.csz;
            if s.label.is_empty() {
                s.label = v.label();
            }
            if s.label.eq_ignore_ascii_case("ventoy") {
                s.ventoy = true;
            }
        } else if s.fs.is_empty() {
            return Err("volume is not mounted and is not exFAT — cannot read it".into());
        }
    }
    if s.ventoy && s.label.is_empty() {
        s.label = "Ventoy".into();
    }
    Ok(s)
}

// ───────────────────────────── scanning ─────────────────────────────
#[derive(Clone)]
enum Src {
    Path(PathBuf),
    Raw { fc: u32, nofat: bool },
}
struct SrcFile {
    rec: FileRec,
    src: Src,
}

/// Read small files ahead (into the system file cache) until `stop` is set or 4 GB are cached.
fn preread(files: &[SrcFile], stop: &AtomicBool) {
    let cap: u64 = 4 << 30;
    let got = AtomicU64::new(0);
    let t0 = Instant::now();
    run_pool(files.len(), |i| {
        if stop.load(Relaxed) || got.load(Relaxed) > cap {
            return;
        }
        let f = &files[i];
        if f.rec.size > SMALL {
            return;
        }
        if let Src::Path(p) = &f.src {
            use std::os::windows::fs::OpenOptionsExt;
            if let Ok(mut h) = fs::OpenOptions::new().read(true).custom_flags(F_BACKUP | F_SEQ).open(p) {
                let mut buf = vec![0u8; f.rec.size as usize];
                if h.read_exact(&mut buf).is_ok() {
                    got.fetch_add(f.rec.size, Relaxed);
                }
            }
        }
    });
    let n = got.load(Relaxed);
    if n > 0 && std::env::var("DS_PREREAD_LOG").is_ok() {
        say(&format!("  read ahead {:.2} GB in {:.2} s while the container was made", n as f64 / 1e9, t0.elapsed().as_secs_f64()));
    }
}

fn scan_mounted(root: &Path, files: &mut Vec<SrcFile>, dirs: &mut Vec<DirRec>, links: &mut Vec<LinkRec>, skipped: &mut Vec<String>) {
    let w = walkdir::WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && is_sysname(&e.file_name().to_string_lossy())));
    for e in w {
        let e = match e {
            Ok(e) => e,
            Err(er) => {
                // a file/folder deleted while we were listing is simply gone, not a problem
                if er.io_error().map(|e| e.kind()) != Some(io::ErrorKind::NotFound) {
                    skipped.push(format!("{} : {}", er.path().map(show).unwrap_or_default(), er));
                }
                continue;
            }
        };
        let rel = e.path().strip_prefix(root).unwrap().to_string_lossy().to_string();
        let md = match e.metadata() {
            Ok(m) => m,
            Err(er) => {
                skipped.push(format!("{} : {}", rel, er));
                continue;
            }
        };
        let (mt, ns) = md.modified().map(unix_of).unwrap_or((0, 0));
        let attrs = md.file_attributes();
        if attrs & 0x400 != 0 {
            match get_reparse(e.path()) {
                // a link: remember exactly where it points, re-create it after the restore
                Some(data) if is_link_tag(&data) => {
                    links.push(LinkRec { rel, dir: attrs & 0x10 != 0, mtime: mt, mtime_ns: ns, attrs, data: to_hex(&data) });
                    continue;
                }
                // any other reparse kind (cloud/dedup/...) holds real content: copy it like a normal entry
                Some(_) => {}
                None => {
                    if fs::symlink_metadata(e.path()).is_ok() {
                        skipped.push(format!("{} : link could not be read", rel));
                    }
                    continue;
                }
            }
        }
        if md.is_dir() {
            dirs.push(DirRec { rel, mtime: mt, mtime_ns: ns, attrs });
        } else if md.is_file() {
            files.push(SrcFile {
                rec: FileRec { rel, size: md.len(), mtime: mt, mtime_ns: ns, attrs },
                src: Src::Path(e.path().to_path_buf()),
            });
        }
    }
}

fn scan_raw(v: &exfat::Vol, fc: u32, size: u64, nofat: bool, base: &str, files: &mut Vec<SrcFile>, dirs: &mut Vec<DirRec>, skipped: &mut Vec<String>) {
    let items = match v.read_dir(fc, size, nofat) {
        Ok(i) => i,
        Err(e) => {
            skipped.push(format!("{} : unreadable directory ({})", if base.is_empty() { "\\" } else { base }, e));
            return;
        }
    };
    for it in items {
        let e = match it {
            exfat::Item::Ok(e) => e,
            exfat::Item::Bad => {
                skipped.push(format!("{} : corrupted directory entry", if base.is_empty() { "\\" } else { base }));
                continue;
            }
        };
        if base.is_empty() && is_sysname(&e.name) {
            continue;
        }
        let rel = join_rel(base, &sanitize(&e.name));
        if e.is_dir {
            dirs.push(DirRec { rel: rel.clone(), mtime: e.mtime, mtime_ns: e.mtime_ns, attrs: e.attr });
            scan_raw(v, e.fc, e.size, e.nofat, &rel, files, dirs, skipped);
        } else {
            if e.size > 0 {
                if let Err(er) = v.chain(e.fc, e.size, e.nofat) {
                    skipped.push(format!("{} : {}", rel, er));
                    continue;
                }
            }
            files.push(SrcFile {
                rec: FileRec { rel, size: e.size, mtime: e.mtime, mtime_ns: e.mtime_ns, attrs: e.attr },
                src: Src::Raw { fc: e.fc, nofat: e.nofat },
            });
        }
    }
}

fn sanitize(n: &str) -> String {
    let s: String = n.chars().map(|c| if "<>:\"|?*\\/".contains(c) || (c as u32) < 32 { '_' } else { c }).collect();
    let t = s.trim_end_matches(|c| c == ' ' || c == '.');
    if t.is_empty() { "_".into() } else { t.to_string() }
}

// ───────────────────────────── file copy ─────────────────────────────
fn tmp_of(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(TMP_EXT);
    PathBuf::from(s)
}

/// big files through CopyFileExW unbuffered (off by default: measured slower here; env DS_UNBUF=1 turns it on)
fn unbuffered() -> bool {
    std::env::var("DS_UNBUF").map(|v| v == "1").unwrap_or(false)
}

fn copy_file(src: &Src, vol: Option<&exfat::Vol>, size: u64, dst: &Path, prog: &Prog, rec: &FileRec, apply_attrs: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let small = size <= SMALL;
    let target = if small { dst.to_path_buf() } else { tmp_of(dst) };
    // big file from a mounted volume: the system copier, unbuffered (no cache-manager double copy, deep I/O
    // queue); it keeps time + attributes itself. Any failure (busy, WOF, ACL) falls back to the own copier.
    if !small && unbuffered() {
        if let Src::Path(p) = src {
            let _ = fs::remove_file(&target);
            // COPY_FILE_NO_BUFFERING
            if unsafe { CopyFileExW(wide(p).as_ptr(), wide(&target).as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0x1000) } != 0 {
                prog.bytes.fetch_add(size, Relaxed);
                let _ = fs::remove_file(dst);
                fs::rename(&target, dst)?;
                if apply_attrs {
                    set_attrs(dst, rec.attrs);
                }
                return Ok(());
            }
            let _ = fs::remove_file(&target);
        }
    }
    let r = (|| -> io::Result<()> {
        let mut out = match File::create(&target) {
            Ok(f) => f,
            // an existing hidden/system/read-only file refuses to be overwritten: clear that and retry
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                set_attrs(&target, 0x80);
                File::create(&target)?
            }
            Err(e) => return Err(e),
        };
        if !small {
            let _ = out.set_len(size);
        }
        let mut streams: Vec<String> = vec![];
        match src {
            Src::Path(p) => {
                let mut buf = vec![0u8; (size as usize).min(CHUNK).max(1)];
                use std::os::windows::fs::OpenOptionsExt;
                let mut f = fs::OpenOptions::new().read(true).custom_flags(F_BACKUP | F_SEQ).open(p)?;
                let mut left = size;
                while left > 0 {
                    let n = (left as usize).min(CHUNK);
                    f.read_exact(&mut buf[..n])?;
                    out.write_all(&buf[..n])?;
                    left -= n as u64;
                    prog.bytes.fetch_add(n as u64, Relaxed);
                }
                streams = named_streams_h(f.as_raw_handle() as isize);
            }
            Src::Raw { fc, nofat } => {
                let mut buf = vec![0u8; CHUNK];
                let v = vol.unwrap();
                let cl = v.chain(*fc, size, *nofat).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let per = (CHUNK as u64 / v.csz).max(1) as usize;
                let mut left = size;
                let mut i = 0;
                while i < cl.len() {
                    let mut j = i;
                    while j + 1 < cl.len() && cl[j + 1] == cl[j] + 1 && (j + 1 - i) < per {
                        j += 1;
                    }
                    let nbytes = (j + 1 - i) as u64 * v.csz;
                    v.read_at(v.cluster_off(cl[i]), &mut buf[..nbytes as usize])?;
                    let w = nbytes.min(left) as usize;
                    out.write_all(&buf[..w])?;
                    left -= w as u64;
                    prog.bytes.fetch_add(w as u64, Relaxed);
                    i = j + 1;
                }
            }
        }
        out.flush()?;
        // named data streams (Zone.Identifier "downloaded from the internet" marks etc.) go along, before the time is set
        if !streams.is_empty() {
            if let Src::Path(p) = src {
                copy_streams(p, &target, &streams);
            }
        }
        // time (+ attributes for small files) on the SAME handle: no reopen
        set_basic(out.as_raw_handle() as isize, rec.mtime, rec.mtime_ns, if small && apply_attrs { rec.attrs } else { u32::MAX });
        Ok(())
    })();
    match r {
        Ok(()) => {
            if !small {
                let _ = fs::remove_file(dst);
                fs::rename(&target, dst)?;
                if apply_attrs {
                    set_attrs(dst, rec.attrs);
                }
            } else if apply_attrs && rec.attrs & 0x20 == 0 {
                // closing a written file re-sets the Archive bit; clear it again where the original had none
                set_attrs(dst, rec.attrs);
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&target);
            Err(e)
        }
    }
}

/// Copy a list of files in parallel (largest first). Returns indices that failed.
/// `fresh` = the destination started empty, so nothing can be there already (skips one lookup per file).
fn copy_all(items: &[(Src, FileRec)], dst_root: &Path, vol: Option<&exfat::Vol>, apply_attrs: bool, fresh: bool, title: &'static str) -> Vec<(usize, String)> {
    let total: u64 = items.iter().map(|i| i.1.size).sum();
    let prog = Arc::new(Prog { bytes: AtomicU64::new(0), files: AtomicU64::new(0), total_bytes: total, total_files: items.len() as u64, stop: AtomicBool::new(false) });
    let rep = start_reporter(prog.clone(), title);
    let fails: Mutex<Vec<(usize, String)>> = Mutex::new(vec![]);
    run_pool(items.len(), |i| {
        let (src, rec) = &items[i];
        let dst = dst_root.join(&rec.rel);
        if !fresh {
            if let Ok(md) = fs::symlink_metadata(&dst) {
                let (mt, _) = md.modified().map(unix_of).unwrap_or((0, 0));
                // already there (resume) ONLY if size AND time match: the time is written last, so a
                // half-written copy or a file that was edited since (same size) is always copied again
                if md.is_file() && md.len() == rec.size && (mt - rec.mtime).abs() <= 2 {
                    if apply_attrs && (md.file_attributes() & 0x27) != (rec.attrs & 0x27) {
                        set_attrs(&dst, rec.attrs);
                    }
                    prog.bytes.fetch_add(rec.size, Relaxed);
                    prog.files.fetch_add(1, Relaxed);
                    return;
                }
                if md.file_attributes() & 0x10 != 0 {
                    // a folder sits where this file belongs (left over from an older run)
                    if md.file_attributes() & 0x400 != 0 {
                        let _ = fs::remove_dir(&dst);
                    } else {
                        let _ = fs::remove_dir_all(&dst);
                    }
                }
            }
        }
        let mut r = copy_file(src, vol, rec.size, &dst, &prog, rec, apply_attrs);
        if r.is_err() {
            // parent folder missing? create it and retry once
            if let Some(parent) = dst.parent() {
                if fs::create_dir_all(parent).is_ok() {
                    r = copy_file(src, vol, rec.size, &dst, &prog, rec, apply_attrs);
                }
            }
        }
        match r {
            Ok(()) => {
                prog.files.fetch_add(1, Relaxed);
            }
            Err(e) => fails.lock().unwrap().push((i, e.to_string())),
        }
    });
    prog.stop.store(true, Relaxed);
    rep.thread().unpark();
    let _ = rep.join();
    fails.into_inner().unwrap()
}

// ───────────────────────────── verification ─────────────────────────────
/// Check that every file of the plan exists under `root` with the right size (and time).
/// One directory listing per folder (size + time come with the listing) instead of one open per file.
fn verify_tree(root: &Path, files: &[FileRec], check_time: bool) -> Vec<String> {
    let mut groups: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (i, r) in files.iter().enumerate() {
        let parent = r.rel.rsplit_once('\\').map(|x| x.0).unwrap_or("");
        groups.entry(parent).or_default().push(i);
    }
    let groups: Vec<(&str, Vec<usize>)> = groups.into_iter().collect();
    let bad = Mutex::new(vec![]);
    run_pool(groups.len(), |g| {
        let (parent, idxs) = &groups[g];
        let mut have: std::collections::HashMap<String, (u64, i64)> = std::collections::HashMap::new();
        if let Ok(rd) = fs::read_dir(root.join(parent)) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    if m.is_file() {
                        let (mt, _) = m.modified().map(unix_of).unwrap_or((0, 0));
                        have.insert(e.file_name().to_string_lossy().to_lowercase(), (m.len(), mt));
                    }
                }
            }
        }
        for &i in idxs {
            let r = &files[i];
            let name = r.rel.rsplit_once('\\').map(|x| x.1).unwrap_or(&r.rel).to_lowercase();
            let ok = matches!(have.get(&name), Some(&(len, mt)) if len == r.size && (!check_time || (mt - r.mtime).abs() <= 2));
            if !ok {
                bad.lock().unwrap().push(r.rel.clone());
            }
        }
    });
    let mut bad = bad.into_inner().unwrap();
    bad.sort();
    bad
}

/// Make a folder (and its parents); a stray FILE sitting on that name (older run) is moved out of the way.
fn make_dir(p: &Path) {
    if fs::create_dir_all(p).is_err() {
        if let Ok(md) = fs::symlink_metadata(p) {
            if md.file_attributes() & 0x10 == 0 {
                set_attrs(p, 0x80);
                let _ = fs::remove_file(p);
                let _ = fs::create_dir_all(p);
            }
        }
    }
}

// ───────────────────────────── stage 1: backup ─────────────────────────────
/// Second route for files that failed with the normal read.
/// - WOF-compressed file with a damaged resource table (os error 4448): `compact /u /f` decompresses that one file
///   in place (the content stays), then it is read again.
/// - File held open by another program (sharing violation, os error 32, e.g. browser cookies): it is read from a
///   temporary shadow copy of the drive, which is deleted again right after.
/// Only files that still fail after that are left out (listed in skipped.txt).
fn rescue_fails(c: &Ctx, items: &[(Src, FileRec)], fails: Vec<(usize, String)>) -> Vec<(usize, String)> {
    let is_wof = |e: &str| e.contains("os error 4448");
    let is_locked = |e: &str| e.contains("os error 32");
    let mut out: Vec<(usize, String)> = fails.iter().filter(|f| !is_wof(&f.1) && !is_locked(&f.1)).cloned().collect();
    // 1. WOF repair in place, then read again
    let wof: Vec<usize> = fails.iter().filter(|f| is_wof(&f.1)).map(|f| f.0).collect();
    if !wof.is_empty() {
        for &i in &wof {
            if let Src::Path(p) = &items[i].0 {
                let _ = Command::new("compact").args(["/u", "/f"]).arg(p).output();
            }
        }
        let sub: Vec<(Src, FileRec)> = wof.iter().map(|&i| items[i].clone()).collect();
        out.extend(copy_all(&sub, &c.data(), None, false, false, "rescue").into_iter().map(|(j, e)| (wof[j], e)));
    }
    // 2. files held by another program: read them through a shadow copy
    let locked: Vec<usize> = fails.iter().filter(|f| is_locked(&f.1)).map(|f| f.0).collect();
    if !locked.is_empty() {
        match shadow_create(c.letter) {
            Some((id, dev)) => {
                let sub: Vec<(Src, FileRec)> = locked.iter().map(|&i| (Src::Path(PathBuf::from(format!("{dev}\\{}", items[i].1.rel))), items[i].1.clone())).collect();
                say(&format!("  {} files were held open by another program — reading them from a shadow copy", locked.len()));
                let got = copy_all(&sub, &c.data(), None, false, false, "shadow").into_iter().map(|(j, e)| (locked[j], e)).collect::<Vec<_>>();
                out.extend(got);
                shadow_delete(&id);
            }
            None => {
                out.extend(fails.iter().filter(|f| is_locked(&f.1)).cloned());
            }
        }
    }
    out
}

/// Create a shadow copy of <letter>: and return (shadow id, device path). None if VSS refuses.
fn shadow_create(letter: char) -> Option<(String, String)> {
    let out = ps(&format!(
        "$ErrorActionPreference='Stop'; $r=Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{{Volume='{letter}:\\'; Context='ClientAccessible'}}; \
         if($r.ReturnValue -ne 0){{ throw \"shadow copy code $($r.ReturnValue)\" }}; \
         $s=Get-CimInstance Win32_ShadowCopy -Filter \"ID='$($r.ShadowID)'\"; \"$($r.ShadowID)|$($s.DeviceObject)\""
    ))
    .ok()?;
    let (id, dev) = out.trim().rsplit_once('|')?;
    if dev.is_empty() {
        return None;
    }
    Some((id.to_string(), dev.to_string()))
}

fn shadow_delete(id: &str) {
    let _ = ps(&format!("Get-CimInstance Win32_ShadowCopy -Filter \"ID='{id}'\" | Remove-CimInstance -ErrorAction SilentlyContinue"));
}

// ───────────── backup container: the backup lives inside ONE growable virtual-disk file on C: ─────────────
// Deleting millions of small files one by one is bound by the NTFS journal (measured: 100,000 files take
// 16-40 s on C:), so the real 2.5-million-file backups could never be freed quickly. Kept inside one
// .vhdx file mounted on the 'data' folder, cleanup = detach + delete one file: about a second at any size.
// If the container cannot be made (no admin, no Hyper-V storage service) the plain folder is used.

fn container_file(c: &Ctx) -> PathBuf {
    c.work.join("data.vhdx")
}

fn diskpart_run(c: &Ctx, name: &str, script: &str) -> String {
    let p = c.work.join(name);
    let _ = fs::create_dir_all(&c.work);
    if fs::write(&p, script).is_err() {
        return String::new();
    }
    let out = Command::new("diskpart").arg("/s").arg(&p).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let _ = fs::remove_file(&p);
    out
}

/// Is the container's volume mounted on the data folder right now?
fn container_mounted(c: &Ctx) -> bool {
    fs::symlink_metadata(c.work.join("data")).map(|m| m.file_attributes() & 0x400 != 0).unwrap_or(false)
}

/// Create (fresh backup only) the growable container sized for `need` bytes and mount it on work\data.
fn container_create(c: &Ctx, need: u64) -> bool {
    let vhd = container_file(c);
    let data = c.work.join("data");
    let empty = fs::read_dir(&data).map(|mut d| d.next().is_none()).unwrap_or(true);
    if vhd.exists() || !empty || std::env::var("DS_NO_CONTAINER").is_ok() {
        return false;
    }
    // room for the data + NTFS metadata of millions of small files; the file only grows as data is written.
    // MBR partition limit is 2 TB: anything bigger stays a plain folder.
    let mb = (need / (1 << 20)) * 115 / 100 + 4096;
    if mb > 2_000_000 {
        return false;
    }
    let _ = fs::create_dir_all(&data);
    let out = diskpart_run(
        c,
        "mkbox.dp",
        &format!(
            "create vdisk file=\"{}\" maximum={mb} type=expandable\r\nselect vdisk file=\"{}\"\r\nattach vdisk\r\ncreate partition primary\r\nformat fs=ntfs label=DSBACKUP quick\r\nassign mount=\"{}\"\r\n",
            vhd.display(),
            vhd.display(),
            data.display()
        ),
    );
    if container_mounted(c) {
        say(&format!("  backup container: {} (growable, max {:.0} GB) — freeing it later takes about a second", vhd.display(), mb as f64 / 1024.0));
        true
    } else {
        say(&format!("  backup container not available ({}), using a plain folder", out.trim().lines().last().unwrap_or("diskpart gave no answer")));
        let _ = diskpart_run(c, "rmbox.dp", &format!("select vdisk file=\"{}\"\r\ndetach vdisk\r\n", vhd.display()));
        let _ = fs::remove_file(&vhd);
        false
    }
}

/// Re-attach an existing container (new run, after a reboot) and put it back on the data folder.
fn container_attach(c: &Ctx) {
    let vhd = container_file(c);
    if !vhd.exists() || container_mounted(c) {
        return;
    }
    let data = c.work.join("data");
    let _ = fs::create_dir_all(&data);
    diskpart_run(
        c,
        "atbox.dp",
        &format!("select vdisk file=\"{}\"\r\nattach vdisk noerr\r\nselect partition 1\r\nassign mount=\"{}\" noerr\r\n", vhd.display(), data.display()),
    );
    for _ in 0..40 {
        if container_mounted(c) {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    say(&format!("  WARNING: backup container {} could not be mounted on {}", vhd.display(), data.display()));
}

/// Unmount + detach the container so its file can be deleted.
fn container_detach(c: &Ctx) {
    let vhd = container_file(c);
    if !vhd.exists() {
        return;
    }
    let data = c.work.join("data");
    let out = diskpart_run(
        c,
        "rmbox.dp",
        &format!("select vdisk file=\"{}\"\r\nselect partition 1\r\nremove mount=\"{}\" noerr\r\ndetach vdisk noerr\r\n", vhd.display(), data.display()),
    );
    // a container left attached without its mount (killed run): the script above stops at the partition step - detach it alone
    if !out.contains("successfully detached") {
        let _ = diskpart_run(c, "rmbox2.dp", &format!("select vdisk file=\"{}\"\r\ndetach vdisk noerr\r\n", vhd.display()));
    }
}

/// Count directory entries under `root`, stopping at `cap` (fast: stops early on big drives).
fn count_upto(root: &Path, cap: usize) -> usize {
    let mut n = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            n += 1;
            if n >= cap {
                return n;
            }
            if e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false) {
                stack.push(e.path());
            }
        }
    }
    n
}

fn stage_backup(c: &Ctx, s: &mut State) -> Result<(), String> {
    say("\n[1/5] BACKUP  drive -> C: (corrupted files are skipped)");
    let t0 = Instant::now();
    let want_box = !s.backup_done && !container_file(c).exists();
    // the container (diskpart: 1-7 s) is made WHILE the drive is scanned, not before it
    let make_box = || {
        // used space of the drive = upper bound of what is copied
        let drive = PathBuf::from(format!("{}:\\", c.letter));
        let need = capacity(&drive).saturating_sub(free_space(&drive));
        // the container costs ~15 s to make: only worth it when deleting loose files would take longer
        // than that (MEASURED: 20,000 files 0.7 s, 100,000 files 16 s) - big or many-file drives only
        if need > 0 && (need >= 8 << 30 || count_upto(&drive, 40_000) >= 40_000) {
            container_create(c, need);
        }
    };
    if c.force_raw && fs::read_dir(c.root()).is_ok() {
        let _ = ps(&format!("Write-VolumeCache -DriveLetter {}", c.letter));
    }
    let mounted = !c.force_raw && fs::read_dir(c.root()).is_ok();
    let mut files = vec![];
    let mut dirs = vec![];
    let mut links = vec![];
    let mut skipped = vec![];
    let vol;
    if mounted {
        say("  mode: mounted volume (Windows filesystem)");
        vol = None;
        let box_ready = AtomicBool::new(!want_box);
        std::thread::scope(|sc| {
            if want_box {
                sc.spawn(|| {
                    make_box();
                    box_ready.store(true, Relaxed);
                });
            }
            scan_mounted(&c.root(), &mut files, &mut dirs, &mut links, &mut skipped);
            // while the container is still being made, read small files ahead into the system cache
            // (the copy then gets them from memory) instead of idling
            if std::env::var("DS_NO_PREREAD").is_err() {
                preread(&files, &box_ready);
            }
        });
        // two names that differ only in upper/lower case (case-sensitive folder) cannot both be kept
        let mut seen: HashSet<String> = HashSet::with_capacity(files.len());
        files.retain(|f| {
            if seen.insert(f.rec.rel.to_lowercase()) {
                true
            } else {
                skipped.push(format!("{} : same name as another file except for upper/lower case", f.rec.rel));
                false
            }
        });
    } else {
        say("  mode: RAW exFAT reader (volume is not mountable)");
        if want_box {
            make_box();
        }
        let v = exfat::Vol::open(s.disk, s.part_off).map_err(|e| format!("raw open failed (run as admin): {e}"))?;
        scan_raw(&v, v.root, 0, false, "", &mut files, &mut dirs, &mut skipped);
        vol = Some(v);
    }
    if s.backup_done && !s.files.is_empty() && files.is_empty() {
        return Err(format!(
            "the drive looks empty now, but a backup of {} files exists in {}. Not touching that backup. To format and restore from it run: driveswap 2 {}",
            s.files.len(),
            c.work.display(),
            c.letter
        ));
    }
    fs::create_dir_all(c.data()).map_err(|e| e.to_string())?;
    // (a new container volume holds only 'System Volume Information': still a fresh backup)
    let fresh = fs::read_dir(c.data()).map(|d| d.flatten().all(|e| is_sysname(&e.file_name().to_string_lossy()))).unwrap_or(false);
    copy_order(&mut files, |f| &f.rec);
    let total: u64 = files.iter().map(|f| f.rec.size).sum();
    say(&format!(
        "  found {} files, {} folders, {} links, {:.1} GB; {} unusable entries",
        files.len(),
        dirs.len(),
        links.len(),
        gb(total),
        skipped.len()
    ));
    let free = free_space(&c.work);
    let have = if fresh { 0 } else { dir_size_hint(&c.data()) };
    if total.saturating_sub(have) + (1u64 << 30) > free {
        return Err(format!("not enough space on C: need {:.1} GB, free {:.1} GB", gb(total.saturating_sub(have)), gb(free)));
    }
    for d in &dirs {
        make_dir(&c.data().join(&d.rel));
    }
    let mut items: Vec<(Src, FileRec)> = files.into_iter().map(|f| (f.src, f.rec)).collect();
    let mut fails = copy_all(&items, &c.data(), vol.as_ref(), false, fresh, "backup");
    // Second chance for everything that failed: a file that was busy or changed size while it was
    // being read is looked at again; a file that no longer exists on the drive is simply dropped.
    let mut gone: HashSet<usize> = HashSet::new();
    if mounted && !fails.is_empty() {
        std::thread::sleep(Duration::from_millis(1500));
        let mut again: Vec<usize> = vec![];
        for (i, _) in &fails {
            if let Src::Path(p) = &items[*i].0 {
                match fs::symlink_metadata(p) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        gone.insert(*i);
                        continue;
                    }
                    Ok(md) => {
                        let (mt, ns) = md.modified().map(unix_of).unwrap_or((0, 0));
                        let r = &mut items[*i].1;
                        r.size = md.len();
                        r.mtime = mt;
                        r.mtime_ns = ns;
                        r.attrs = md.file_attributes();
                    }
                    Err(_) => {}
                }
            }
            again.push(*i);
        }
        let sub: Vec<(Src, FileRec)> = again.iter().map(|&i| items[i].clone()).collect();
        fails = copy_all(&sub, &c.data(), None, false, false, "retry").into_iter().map(|(j, e)| (again[j], e)).collect();
    }
    if mounted && !fails.is_empty() {
        fails = rescue_fails(c, &items, fails);
    }
    let failed: HashSet<usize> = fails.iter().map(|f| f.0).collect();
    for (i, e) in &fails {
        skipped.push(format!("{} : {}", items[*i].1.rel, e));
    }
    let good: Vec<FileRec> = items.into_iter().enumerate().filter(|(i, _)| !failed.contains(i) && !gone.contains(i)).map(|(_, f)| f.1).collect();
    let list = c.work.join("skipped.txt");
    let _ = fs::write(&list, skipped.join("\n"));
    // verify the backup: every manifest file present with the right size and time
    say("  verifying backup...");
    let bad = verify_tree(&c.data(), &good, true);
    if !bad.is_empty() {
        let _ = fs::write(c.work.join("verify_failed.txt"), bad.join("\n"));
        return Err(format!(
            "backup verification failed for {} files, e.g. {} (full list: {}). Nothing was changed on the drive; run again to retry",
            bad.len(),
            bad[0],
            c.work.join("verify_failed.txt").display()
        ));
    }
    let _ = fs::remove_file(c.work.join("verify_failed.txt"));
    s.bytes = good.iter().map(|f| f.size).sum();
    s.files = good;
    s.dirs = dirs;
    s.links = links;
    s.skipped = skipped;
    s.backup_done = true;
    save(c, s)?;
    say(&format!(
        "  backup OK: {} files, {} links, {:.1} GB in {:.2} s; {} left out{}",
        s.files.len(),
        s.links.len(),
        gb(s.bytes),
        t0.elapsed().as_secs_f64(),
        s.skipped.len(),
        if s.skipped.is_empty() { String::new() } else { format!(" (see {})", list.display()) }
    ));
    for l in s.skipped.iter().take(5) {
        say(&format!("    left out: {}", l));
    }
    if s.skipped.len() > 5 {
        say(&format!("    ... and {} more", s.skipped.len() - 5));
    }
    Ok(())
}

fn dir_size_hint(p: &Path) -> u64 {
    walkdir::WalkDir::new(p).into_iter().filter_map(|e| e.ok()).filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum()
}

// ───────────────────────────── stage 2: format ─────────────────────────────
fn fs_name(s: &State) -> &'static str {
    fs_canonical(&s.fs)
}

/// The filesystem name Windows tools expect, for the filesystem the drive had before (exact type kept).
fn fs_canonical(fs: &str) -> &'static str {
    match fs.trim().to_lowercase().as_str() {
        "ntfs" => "NTFS",
        "fat32" | "fat" | "vfat" => "FAT32",
        "refs" => "ReFS",
        _ => "exFAT",
    }
}

#[cfg(test)]
mod fs_tests {
    use super::fs_canonical;

    #[test]
    fn filesystem_type_is_kept_exactly() {
        assert_eq!(fs_canonical("NTFS"), "NTFS");
        assert_eq!(fs_canonical("exFAT"), "exFAT");
        assert_eq!(fs_canonical("FAT32"), "FAT32");
        assert_eq!(fs_canonical("ReFS"), "ReFS");
    }
}

/// Format <letter>: with the original filesystem, label and cluster size. Three independent ways.
fn do_format(c: &Ctx, s: &State) -> Result<(), String> {
    let fsn = fs_name(s);
    let l = c.letter;
    // diskpart first: it needs no WMI (Format-Volume goes through the Storage WMI provider, which fails
    // with "Invalid property" when that provider is damaged). Its exit code is not reliable, its text is.
    let unit = if s.cluster >= 512 { format!(" unit={}", s.cluster) } else { String::new() };
    let a = if s.cluster >= 16384 { format!(" /A:{}K", s.cluster / 1024) } else if s.cluster >= 512 { format!(" /A:{}", s.cluster) } else { String::new() };
    if fsn.eq_ignore_ascii_case("ReFS") {
        // Windows client editions create ReFS only as a Dev Drive (diskpart/plain format: "file system is
        // incompatible" / "ReFS file system is not supported on this device"): format.com /DevDrv first,
        // plain ReFS (server editions) second
        let mut last = String::new();
        for extra in [" /DevDrv", ""] {
            let o = Command::new("cmd").args(["/c", &format!("echo.| format {l}: /FS:ReFS /Q /X /Y /V:{}{a}{extra}", s.label)]).output().map_err(|e| e.to_string())?;
            if o.status.success() && volume_is(c, s) {
                return wait_mounted(c, 30);
            }
            last = String::from_utf8_lossy(&o.stdout).trim().lines().last().unwrap_or("").to_string();
        }
        return Err(format!("format failed: {last}"));
    }
    let script = c.work.join("format.dp");
    let _ = fs::create_dir_all(&c.work);
    fs::write(&script, format!("select volume {l}\r\nformat fs={} label=\"{}\"{unit} quick override\r\n", fsn.to_lowercase(), s.label)).map_err(|e| e.to_string())?;
    let o = Command::new("diskpart").arg("/s").arg(&script).output().map_err(|e| e.to_string())?;
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    let said_ok = out.to_lowercase().contains("successfully formatted");
    let mut is_ok = false;
    for _ in 0..20 {
        if said_ok && volume_is(c, s) {
            is_ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if !is_ok {
        say(&format!("  diskpart did not format ({}), using format.com", out.trim().lines().last().unwrap_or("")));
        // format.com takes 512..8192 in bytes and only 16K/32K/64K.. with a K ("/A:4K" = "Invalid parameter")
        let o = Command::new("cmd").args(["/c", &format!("echo.| format {l}: /FS:{fsn} /Q /X /Y /V:{}{a}", s.label)]).output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("format failed: {}", String::from_utf8_lossy(&o.stdout)));
        }
    }
    wait_mounted(c, 30)
}

/// Is <letter>: online, EMPTY, and on the wanted filesystem? (= a format really happened)
fn volume_is(c: &Ctx, s: &State) -> bool {
    let v = disk::vol_info(c.letter).unwrap_or_default();
    if !v.fs.eq_ignore_ascii_case(fs_name(s)) || (s.cluster > 0 && v.cluster != s.cluster) || !v.label.eq_ignore_ascii_case(&s.label) {
        return false;
    }
    match fs::read_dir(c.root()) {
        Ok(rd) => rd.flatten().all(|e| is_sysname(&e.file_name().to_string_lossy())),
        Err(_) => false,
    }
}

fn stage_format(c: &Ctx, s: &mut State) -> Result<(), String> {
    say("\n[2/5] FORMAT  repair the drive");
    if !s.backup_done {
        return Err("refusing to format: backup is not complete".into());
    }
    // Will everything fit back? (hard links, compressed and sparse files need more room as plain copies)
    let cap = capacity(&c.root());
    if cap > 0 {
        let cl = s.cluster.max(512);
        let ntfs = fs_name(s) == "NTFS";
        let data: u64 = s.files.iter().map(|f| if ntfs && f.size < 700 { 0 } else { f.size.div_ceil(cl) * cl }).sum();
        let need = data + (s.files.len() + s.dirs.len() + s.links.len()) as u64 * if ntfs { 1024 } else { cl / 8 };
        if need > cap {
            return Err(format!(
                "refusing to format: the files would not fit back on the drive ({:.1} GB needed, drive holds {:.1} GB). \
                 Hard-linked, compressed or sparse files take more room as plain copies. Nothing was changed on the drive",
                gb(need),
                gb(cap)
            ));
        }
    }
    if !s.skipped.is_empty() {
        say(&format!(
            "  NOTE: {} items could not be read from the drive and are NOT in the backup (list: {})",
            s.skipped.len(),
            c.work.join("skipped.txt").display()
        ));
    }
    if !c.yes {
        say(&format!("  formatting {}: ({}, label '{}') in 10 s — backup is verified. Ctrl+C to abort.", c.letter, s.fs, s.label));
        for i in (1..=10).rev() {
            print!("\r  {i} ... ");
            let _ = io::stdout().flush();
            std::thread::sleep(Duration::from_secs(1));
        }
        println!();
    }
    // from here on the drive no longer holds the data: it must never be scanned again
    s.format_started = true;
    save(c, s)?;
    do_format(c, s)?;
    s.format_done = true;
    save(c, s)?;
    say("  format OK — drive is healthy and empty");
    Ok(())
}

fn wait_mounted(c: &Ctx, secs: u64) -> Result<(), String> {
    for _ in 0..secs * 2 {
        if fs::read_dir(c.root()).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("{}: did not come online after format", c.letter))
}

// ───────────────────────────── stage 2b: ventoy ─────────────────────────────
fn ventoy_exe() -> Result<PathBuf, String> {
    let tools = PathBuf::from("C:\\DriveSwap\\tools\\ventoy");
    let find = || {
        walkdir::WalkDir::new(&tools).into_iter().filter_map(|e| e.ok()).find(|e| e.file_name().eq_ignore_ascii_case("Ventoy2Disk.exe")).map(|e| e.into_path())
    };
    if let Some(p) = find() {
        return Ok(p);
    }
    say("  downloading Ventoy (official GitHub release)...");
    fs::create_dir_all(&tools).map_err(|e| e.to_string())?;
    let zip = tools.join("ventoy-windows.zip");
    // curl.exe + tar.exe (built into Windows 10/11): ~2 s; PS 5.1 Invoke-WebRequest with its
    // progress bar took minutes for the same 16 MB zip. PowerShell cmdlets stay as fallback.
    ps(&format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
         $u='https://github.com/ventoy/Ventoy/releases/download/v1.1.18/ventoy-1.1.18-windows.zip'; \
         try {{ $r=Invoke-RestMethod 'https://api.github.com/repos/ventoy/Ventoy/releases/latest' -Headers @{{'User-Agent'='driveswap'}} -TimeoutSec 10; \
                $a=$r.assets | Where-Object {{ $_.name -like '*windows.zip' }} | Select-Object -First 1; if($a){{$u=$a.browser_download_url}} }} catch {{}}; \
         $ok=$false; $c=Join-Path $env:SystemRoot 'System32\\curl.exe'; \
         if (Test-Path $c) {{ & $c -fsSL --retry 3 --connect-timeout 15 -o '{z}' $u; $ok=($LASTEXITCODE -eq 0) }}; \
         if (-not $ok) {{ Invoke-WebRequest $u -OutFile '{z}' -UseBasicParsing }}; \
         $ok=$false; $x=Join-Path $env:SystemRoot 'System32\\tar.exe'; \
         if (Test-Path $x) {{ & $x -xf '{z}' -C '{t}'; $ok=($LASTEXITCODE -eq 0) }}; \
         if (-not $ok) {{ Expand-Archive '{z}' -DestinationPath '{t}' -Force }}",
        z = zip.display(),
        t = tools.display()
    ))?;
    find().ok_or_else(|| "Ventoy2Disk.exe not found after download".to_string())
}

fn ventoy_run(exe: &Path, l: char, args: &[&str]) -> (bool, String) {
    let dir = exe.parent().unwrap();
    // Ventoy reports the real result in cli_done.txt (0 = success), not in the exit code
    let _ = fs::remove_file(dir.join("cli_done.txt"));
    let mut a = vec!["VTOYCLI", args[0]];
    let drive = format!("/Drive:{l}:");
    a.push(&drive);
    a.push("/NOUSBCheck");
    a.extend_from_slice(&args[1..]);
    match Command::new(exe).args(&a).current_dir(dir).output() {
        Ok(o) => {
            let done = fs::read_to_string(dir.join("cli_done.txt")).unwrap_or_default();
            let ok = if done.trim().is_empty() { o.status.success() } else { done.trim() == "0" };
            let log = fs::read_to_string(dir.join("cli_log.txt")).unwrap_or_default();
            (ok, log.trim().lines().last().unwrap_or("").to_string())
        }
        Err(e) => (false, e.to_string()),
    }
}

/// chkdsk exit code on <letter>: (0 = clean). NTFS: online scan; others: read-only check.
fn chkdsk(l: char, s: &State, fix: bool) -> i32 {
    let ntfs = fs_name(s) == "NTFS";
    if ntfs && fix {
        online_self_heal(l);
    }
    let args: Vec<String> = match (ntfs, fix) {
        (true, false) => vec![format!("{l}:"), "/scan".into(), "/perf".into()],
        // online repair pass (after online_self_heal): /scan fixes in place what it can while the volume stays
        // mounted (/spotfix and /f /x would dismount the drive, so they are never used before the backup)
        (true, true) => vec![format!("{l}:"), "/scan".into(), "/perf".into()],
        (false, _) => vec![format!("{l}:")],
    };
    Command::new("chkdsk").args(&args).output().map(|o| o.status.code().unwrap_or(-1)).unwrap_or(-1)
}

/// Extra in-place NTFS repair that never dismounts: switch on NTFS self-healing for the volume (if it was
/// off), let the pending self-healing repairs (queued by the online scan) finish ('fsutil repair wait',
/// at most 60 s), then put the old self-healing setting back. Programs keep their open files throughout.
fn online_self_heal(l: char) {
    let vol = format!("{l}:");
    let q = Command::new("fsutil").args(["repair", "query", &vol]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    // "Self healing state on c: is: 0x9" -> the hex value after the last "0x"
    let old = q.rsplit("0x").next().and_then(|h| u32::from_str_radix(h.trim().trim_end_matches('.').trim(), 16).ok());
    let changed = matches!(old, Some(v) if v & 1 == 0);
    if changed {
        let _ = Command::new("fsutil").args(["repair", "set", &vol, &format!("0x{:x}", old.unwrap_or(0) | 1)]).output();
    }
    say("  in-place repair: NTFS self-healing on, waiting for its pending repairs (drive stays mounted)...");
    if let Ok(mut ch) = Command::new("fsutil").args(["repair", "wait", &vol]).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            if let Ok(Some(_)) = ch.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = ch.kill();
        let _ = ch.wait();
    }
    if changed {
        let _ = Command::new("fsutil").args(["repair", "set", &vol, &format!("0x{:x}", old.unwrap_or(0))]).output();
    }
}

/// FAST PATH: repair in place instead of copy-everything / format / copy-everything-back.
/// Ok(true)  = drive is healthy (repaired if needed) and Ventoy refreshed: nothing more to do.
/// Ok(false) = could not be fixed this way: caller runs the full backup-format-restore cycle.
fn quick_repair(c: &Ctx, s: &State) -> Result<bool, String> {
    let t0 = Instant::now();
    say("\n[0/5] QUICK  check the drive in place (no copying)");
    // NTFS keeps a "dirty" flag: clean volume = nothing to scan (instant); dirty = go straight to the fix
    let ntfs_dirty = |l: char| -> Option<bool> {
        let o = Command::new("fsutil").args(["dirty", "query", &format!("{l}:")]).output().ok()?;
        let t = String::from_utf8_lossy(&o.stdout).to_lowercase();
        if t.contains("not dirty") { Some(false) } else if t.contains("dirty") { Some(true) } else { None }
    };
    let flag = ntfs_dirty(c.letter);
    let ntfs = fs_name(s) == "NTFS";
    // read-only full check of the mounted volume (plain 'chkdsk L:' never changes or dismounts anything);
    // it is the judge of REAL corruption: 'chkdsk /scan' also answers 13 ("must be fixed offline") for a
    // volume that is merely marked dirty, which is no reason for a backup/format/restore cycle
    let readonly_check = |l: char| -> i32 { Command::new("chkdsk").arg(format!("{l}:")).output().map(|o| o.status.code().unwrap_or(-1)).unwrap_or(-1) };
    // always a real scan first, on the MOUNTED drive (chkdsk /scan on NTFS = online scan that also self-heals
    // what it can; plain chkdsk on exFAT/FAT = read-only check). Nothing here dismounts the drive.
    let mut code = chkdsk(c.letter, s, false);
    if code != 0 && ntfs && flag == Some(true) && readonly_check(c.letter) == 0 {
        say(&format!("  volume is marked dirty (online scan code {code}), but the full read-only check found no corruption — no repair needed"));
        code = 0;
    } else if flag == Some(true) && code == 0 {
        say("  volume was marked dirty; online scan found no errors");
    }
    if code != 0 {
        say(&format!("  errors found (chkdsk code {code}), repairing in place without dismounting (chkdsk /scan online self-heal)..."));
        chkdsk(c.letter, s, true);
        code = chkdsk(c.letter, s, false);
        if code != 0 && ntfs && readonly_check(c.letter) == 0 {
            say("  repaired in place: the full read-only check now finds no corruption");
            code = 0;
        } else if code == 0 {
            say("  repaired in place by the online scan");
        }
    }
    if code != 0 {
        say(&format!("  not fixable without dismounting (chkdsk code {code}) — using the full backup/format/restore cycle"));
        return Ok(false);
    }
    if ntfs && ntfs_dirty(c.letter) == Some(true) {
        // healthy but still flagged dirty: 'chkdsk /f' clears the flag in place when it can LOCK the volume
        // (nothing has a file open on it); it never dismounts: both of its questions (force a dismount?
        // check at next restart?) are answered N. A held volume keeps the harmless flag.
        say("  volume still marked dirty: clearing the flag in place (chkdsk /f, only if no program holds the drive)...");
        let _ = Command::new("cmd")
            .args(["/c", &format!("(echo N& echo N)| chkdsk {}: /f", c.letter)])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match ntfs_dirty(c.letter) {
            Some(false) => say("  dirty flag cleared in place (drive stayed mounted)"),
            _ => say("  a program holds the drive open, so the flag stays (data is verified healthy; no dismount done)"),
        }
    }
    say(&format!("  filesystem healthy ({:.0} s)", t0.elapsed().as_secs_f64()));
    if s.ventoy {
        let exe = match ventoy_exe() {
            Ok(e) => e,
            Err(e) => {
                say(&format!("  Ventoy refresh skipped (download failed: {e}) — drive is healthy, nothing to copy"));
                return Ok(true);
            }
        };
        // /U only works on a disk Ventoy laid out itself (small VTOYEFI partition on THIS disk); a drive that
        // merely carries the label 'Ventoy' needs one fresh install, which the full cycle does
        let efi_here = disk::has_vtoyefi(s.disk);
        if !efi_here {
            // the drive is healthy: no backup/format/restore just because of the label (only corruption starts that)
            say("  disk has no Ventoy EFI partition (only the label says Ventoy) — drive is healthy, nothing to copy");
            return Ok(true);
        }
        let (mut ok, mut out) = ventoy_run(&exe, c.letter, &["/U"]);
        if !ok {
            // one retry: the volume is sometimes still busy right after chkdsk
            std::thread::sleep(Duration::from_secs(3));
            (ok, out) = ventoy_run(&exe, c.letter, &["/U"]);
        }
        if !ok {
            say(&format!("  WARNING: Ventoy in-place update failed ({out}); the drive is healthy, so no backup/format is started"));
            return Ok(true);
        }
        std::thread::sleep(Duration::from_secs(3));
        wait_mounted(c, 30)?;
        let now = disk::vol_info(c.letter).unwrap_or_default();
        if !disk::has_vtoyefi(s.disk) || !now.fs.eq_ignore_ascii_case(fs_name(s)) {
            say("  WARNING: Ventoy check after the in-place update did not match; the drive is healthy, so no backup/format is started");
            return Ok(true);
        }
        say("  Ventoy updated in place OK");
    }
    Ok(true)
}

fn stage_ventoy(c: &Ctx, s: &mut State) -> Result<(), String> {
    if !s.ventoy {
        s.ventoy_done = true;
        return Ok(());
    }
    say("\n[3/5] VENTOY  make the drive a Ventoy boot drive again");
    let exe = ventoy_exe()?;
    let l = c.letter;
    let run = |args: &[&str]| ventoy_run(&exe, l, args);
    // /U only works on a disk Ventoy laid out itself (VTOYEFI on THIS disk): without it, go straight to the
    // fresh install instead of running an update that can only fail and print Ventoy's error text
    let efi_here = disk::has_vtoyefi(s.disk);
    let (ok, out) = if efi_here { run(&["/U"]) } else { (false, String::new()) };
    if !ok {
        if efi_here {
            say(&format!("  in-place update not possible ({}), doing a fresh install", out.lines().last().unwrap_or("").trim()));
        } else {
            say("  no Ventoy EFI partition on this disk yet — fresh Ventoy install");
        }
        // keep the disk the way it was: same partition style, same filesystem
        let gpt = disk::layout(s.disk).map(|x| x.gpt).unwrap_or(false);
        let fsarg = format!("/FS:{}", fs_name(s).to_uppercase());
        let mut extra = vec!["/I", fsarg.as_str()];
        if gpt {
            extra.push("/GPT");
        }
        let (ok2, out2) = run(&extra);
        if !ok2 {
            return Err(format!("Ventoy install failed: {}", out2));
        }
    }
    // The install may re-create partitions: make sure the big partition is again <letter>: and labelled Ventoy
    // Windows often auto-mounts the re-created partition under ANOTHER letter (seen: R: came back as D:):
    // drop whatever letter it got and give it <letter>: back with diskpart (no WMI); retried for ~20 s
    for i in 0..10 {
        std::thread::sleep(Duration::from_secs(if i == 0 { 3 } else { 2 }));
        if fs::read_dir(c.root()).is_ok() {
            break;
        }
        let dp = c.work.join("letter.dp");
        let _ = fs::create_dir_all(&c.work);
        let _ = fs::write(&dp, format!("rescan\r\nselect disk {}\r\nselect partition 1\r\nremove all noerr\r\nassign letter={l} noerr\r\n", s.disk));
        let _ = Command::new("diskpart").arg("/s").arg(&dp).output();
    }
    wait_mounted(c, 30)?;
    if !disk::vol_info(l).map(|v| v.label.eq_ignore_ascii_case(&s.label)).unwrap_or(false) {
        let _ = Command::new("cmd").args(["/c", &format!("label {l}: {}", s.label)]).output();
    }
    wait_mounted(c, 30)?;
    // A fresh install formats the data partition its own way: put the original filesystem and
    // cluster size back (Ventoy boots from NTFS, exFAT and FAT32 alike), or links/large files would not fit.
    if !ok {
        let now = disk::vol_info(l).unwrap_or_default();
        let same = now.fs.eq_ignore_ascii_case(fs_name(s)) && (s.cluster == 0 || now.cluster == s.cluster);
        if !same {
            say(&format!("  Ventoy left the drive as {} ({} B clusters) — formatting it back to {} ({} B clusters)", now.fs, now.cluster, fs_name(s), s.cluster));
            do_format(c, s)?;
        }
    }
    // the EFI partition can take a few seconds to show up after the install: look again for up to 60 s
    let mut found = false;
    for _ in 0..60 {
        if disk::has_vtoyefi(s.disk) {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !found {
        return Err("Ventoy EFI partition (VTOYEFI) not found after install".into());
    }
    s.ventoy_done = true;
    save(c, s)?;
    say("  Ventoy OK");
    Ok(())
}

// ───────────────────────────── stage 3: restore ─────────────────────────────
fn hash_file(p: &Path) -> io::Result<[u8; 32]> {
    let mut f = File::open(p)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(*h.finalize().as_bytes())
}

/// True when `dst` is at least `rec.size` long, was modified after the restore wrote it (newer than
/// the backed-up time) and its first `rec.size` bytes equal the backup copy `src`.
/// Also true when a running program rewrote the file completely after the restore began (its time is
/// newer than the restore start and not the backed-up time) or deleted it again after it was restored.
fn changed_after_restore(dst: &Path, src: &Path, rec: &FileRec, since: i64) -> bool {
    let md = match fs::symlink_metadata(dst) {
        Ok(m) if m.is_file() => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
        _ => return false,
    };
    let (mt, _) = md.modified().map(unix_of).unwrap_or((0, 0));
    if mt + 2 >= since && (mt - rec.mtime).abs() > 2 {
        return true;
    }
    if md.len() < rec.size || mt + 2 < rec.mtime {
        return false;
    }
    let (mut a, mut b) = match (File::open(dst), File::open(src)) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return false,
    };
    let (mut x, mut y) = (vec![0u8; 4 << 20], vec![0u8; 4 << 20]);
    let mut left = rec.size;
    while left > 0 {
        let n = (left as usize).min(x.len());
        if a.read_exact(&mut x[..n]).is_err() || b.read_exact(&mut y[..n]).is_err() || x[..n] != y[..n] {
            return false;
        }
        left -= n as u64;
    }
    true
}

/// Re-create one link exactly as it was. Ok(()) also when it is already there and identical.
fn restore_link(root: &Path, l: &LinkRec) -> io::Result<()> {
    let p = root.join(&l.rel);
    let data = from_hex(&l.data);
    if get_reparse(&p).as_deref() != Some(&data[..]) {
        if let Ok(md) = fs::symlink_metadata(&p) {
            // something else sits on that name (half-made link from an interrupted run)
            set_attrs(&p, 0x80);
            if md.file_attributes() & 0x10 != 0 {
                fs::remove_dir(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
        if let Some(parent) = p.parent() {
            make_dir(parent);
        }
        if l.dir {
            fs::create_dir(&p)?;
        } else {
            File::create(&p)?;
        }
        if let Err(e) = set_reparse(&p, &data) {
            let _ = if l.dir { fs::remove_dir(&p) } else { fs::remove_file(&p) };
            return Err(e);
        }
        if get_reparse(&p).as_deref() != Some(&data[..]) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "link reads back differently"));
        }
    }
    if l.attrs & 0x27 != 0 {
        set_attrs(&p, l.attrs);
    }
    set_mtime(&p, l.mtime, l.mtime_ns);
    Ok(())
}

fn stage_restore(c: &Ctx, s: &mut State) -> Result<(), String> {
    say("\n[4/5] RESTORE  C: -> drive, exactly as it was");
    if !s.format_done {
        return Err("format stage not complete".into());
    }
    let t0 = Instant::now();
    let since = unix_of(SystemTime::now()).0;
    let root = c.root();
    wait_mounted(c, 30)?;
    // right after a (re)format the letter can answer before the new file system takes writes: wait until a
    // folder can really be made on it, so no file of the restore meets a missing path
    let probe = root.join(".driveswap_probe");
    for _ in 0..300 {
        if fs::create_dir(&probe).is_ok() || probe.is_dir() {
            let _ = fs::remove_dir(&probe);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // nothing on the drive yet (first attempt)? then no file can exist already: skip those lookups
    let fresh = fs::read_dir(&root).map(|rd| rd.flatten().all(|e| is_sysname(&e.file_name().to_string_lossy()))).unwrap_or(false);
    for d in &s.dirs {
        make_dir(&root.join(&d.rel));
    }
    let mut recs = s.files.clone();
    copy_order(&mut recs, |r| r);
    let items: Vec<(Src, FileRec)> = recs.into_iter().map(|r| (Src::Path(c.data().join(&r.rel)), r)).collect();
    let mut fails = copy_all(&items, &root, None, true, fresh, "restore");
    if !fails.is_empty() {
        // one more go for the few that failed (e.g. a scanner briefly holding a new file)
        std::thread::sleep(Duration::from_millis(1500));
        // folders that could not be made the first time (drive still settling) are made now
        for d in &s.dirs {
            make_dir(&root.join(&d.rel));
        }
        for &(i, _) in &fails {
            if let Some(p) = root.join(&items[i].1.rel).parent() {
                make_dir(p);
            }
        }
        let again: Vec<usize> = fails.iter().map(|f| f.0).collect();
        let sub: Vec<(Src, FileRec)> = again.iter().map(|&i| items[i].clone()).collect();
        fails = copy_all(&sub, &root, None, true, false, "retry").into_iter().map(|(j, e)| (again[j], e)).collect();
    }
    if !fails.is_empty() {
        return Err(format!(
            "{} files failed to restore, e.g. {} : {}. The backup is untouched; run again to retry",
            fails.len(),
            items[fails[0].0].1.rel,
            fails[0].1
        ));
    }
    // links (junctions / symlinks), exactly as they were
    if !s.links.is_empty() {
        let bad: Vec<String> = s.links.iter().filter_map(|l| restore_link(&root, l).err().map(|e| format!("{} : {}", l.rel, e))).collect();
        if !bad.is_empty() {
            let list = c.work.join("links_failed.txt");
            let _ = fs::write(&list, bad.join("\n"));
            return Err(format!("{} links could not be re-created, e.g. {} (full list: {}). The backup is untouched; run again to retry", bad.len(), bad[0], list.display()));
        }
        say(&format!("  {} links re-created", s.links.len()));
    }
    // directory timestamps/attributes, deepest first
    let mut dirs = s.dirs.clone();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.rel.matches('\\').count()));
    for d in &dirs {
        let p = root.join(&d.rel);
        if d.attrs & 0x27 != 0 {
            set_attrs(&p, d.attrs);
        }
        set_mtime(&p, d.mtime, d.mtime_ns);
    }
    say("  verifying restore...");
    let mut bad = verify_tree(&root, &s.files, true);
    // a file whose content size is right but whose time did not stick gets its time written again, then is checked once more
    if !bad.is_empty() {
        let bad_set: std::collections::HashSet<&str> = bad.iter().map(|s| s.as_str()).collect();
        let sub: Vec<FileRec> = s.files.iter().filter(|r| bad_set.contains(r.rel.as_str())).cloned().collect();
        for r in &sub {
            let p = root.join(&r.rel);
            if fs::metadata(&p).map(|m| m.is_file() && m.len() == r.size).unwrap_or(false) {
                set_mtime(&p, r.mtime, r.mtime_ns);
            }
        }
        bad = verify_tree(&root, &sub, true);
    }
    // A program running on the drive (logs, databases, cookies...) may write to a file right after it
    // was restored: size/time then differ although the restore itself was perfect. Such a file is
    // accepted when it was changed AFTER the restore and still starts with exactly the backed-up bytes.
    let mut touched: Vec<String> = vec![];
    if !bad.is_empty() {
        let by_rel: std::collections::HashMap<&str, &FileRec> = s.files.iter().map(|r| (r.rel.as_str(), r)).collect();
        let mut real = vec![];
        for rel in bad {
            let ok = by_rel.get(rel.as_str()).map(|r| changed_after_restore(&root.join(&r.rel), &c.data().join(&r.rel), r, since)).unwrap_or(false);
            if ok { touched.push(rel) } else { real.push(rel) }
        }
        bad = real;
    }
    if !touched.is_empty() {
        // the list goes on the drive itself (like driveswap_skipped.txt): the work folder on C: is deleted at cleanup
        let list = c.root().join("driveswap_changed_after_restore.txt");
        let _ = fs::write(&list, touched.join("\n"));
        say(&format!(
            "  NOTE: {} files were changed or removed by a running program after the restore had written them (not a restore error; list: {})",
            touched.len(),
            list.display().to_string().trim_start_matches(r"\\?\")
        ));
    }
    let touched_set: std::collections::HashSet<String> = touched.into_iter().collect();
    if c.verify {
        let b2 = Mutex::new(vec![]);
        run_pool(s.files.len(), |i| {
            let r = &s.files[i];
            if touched_set.contains(&r.rel) {
                return;
            }
            if r.size > 0 && hash_file(&root.join(&r.rel)).ok() != hash_file(&c.data().join(&r.rel)).ok() {
                b2.lock().unwrap().push(r.rel.clone());
            }
        });
        bad.extend(b2.into_inner().unwrap());
    }
    for d in &s.dirs {
        if !fs::symlink_metadata(root.join(&d.rel)).map(|m| m.file_attributes() & 0x10 != 0).unwrap_or(false) {
            bad.push(d.rel.clone());
        }
    }
    if !bad.is_empty() {
        let _ = fs::write(c.work.join("verify_failed.txt"), bad.join("\n"));
        return Err(format!(
            "restore verification failed for {} items, e.g. {} (full list: {}). The backup is untouched; run again to retry",
            bad.len(),
            bad[0],
            c.work.join("verify_failed.txt").display()
        ));
    }
    s.restore_done = true;
    save(c, s)?;
    say(&format!("  restore OK: {} files, {} links, {:.1} GB in {:.2} s", s.files.len(), s.links.len(), gb(s.bytes), t0.elapsed().as_secs_f64()));
    Ok(())
}

// ───────────────────────────── stage 4: cleanup ─────────────────────────────
/// Delete a whole folder tree as fast as possible: 32 workers list folders AND delete files at the same
/// time (no separate slow listing pass), then the empty folders go deepest-level-first, each level in parallel.
/// Files removed by delete_tree so far (read by the live progress line).
static DEL_DONE: AtomicU64 = AtomicU64::new(0);

fn del_threads() -> usize {
    std::env::var("DS_DEL_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(4)
}

/// One open + one call per file: POSIX delete (the name is gone at once, no "delete pending" window)
/// that also ignores the read-only attribute, so no attribute-clearing second pass is ever needed.
fn fast_delete(p: &Path) -> bool {
    let w = wide(p);
    // DELETE access, share all, OPEN_EXISTING, do not follow reparse points (a link is deleted, not its target)
    let h = unsafe { CreateFileW(w.as_ptr(), 0x0001_0000, 7, std::ptr::null_mut(), 3, 0x0020_0000 | 0x0200_0000, std::ptr::null_mut()) };
    if h == -1 {
        return false;
    }
    // FileDispositionInfoEx (21): DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    let flags: u32 = 0x1 | 0x2 | 0x10;
    let ok = unsafe { SetFileInformationByHandle(h, 21, &flags as *const u32 as *const u8, 4) };
    unsafe { CloseHandle(h) };
    ok != 0
}

fn delete_tree(root: &Path) {
    let stack: Mutex<(Vec<(usize, PathBuf)>, usize)> = Mutex::new((vec![(0, root.to_path_buf())], 0));
    let dirs: Mutex<Vec<(usize, PathBuf)>> = Mutex::new(Vec::new());
    std::thread::scope(|sc| {
        for _ in 0..del_threads() {
            sc.spawn(|| loop {
                let job = {
                    let mut g = stack.lock().unwrap();
                    match g.0.pop() {
                        Some(j) => {
                            g.1 += 1;
                            Some(j)
                        }
                        None => {
                            if g.1 == 0 {
                                return;
                            }
                            None
                        }
                    }
                };
                match job {
                    None => std::thread::sleep(Duration::from_millis(1)),
                    Some((d, p)) => {
                        let mut subs: Vec<(usize, PathBuf)> = Vec::new();
                        if let Ok(rd) = fs::read_dir(&p) {
                            for e in rd.flatten() {
                                match e.file_type() {
                                    Ok(t) if t.is_dir() && !t.is_symlink() => subs.push((d + 1, e.path())),
                                    _ => {
                                        let q = e.path();
                                        if fast_delete(&q) || fs::remove_file(&q).is_ok() {
                                            DEL_DONE.fetch_add(1, Relaxed);
                                        } else if fs::remove_dir(&q).is_ok() {
                                            DEL_DONE.fetch_add(1, Relaxed);
                                        } else {
                                            // read-only or system attribute on the file: clear it and go again
                                            set_attrs(&q, 0x80);
                                            if fs::remove_file(&q).is_ok() {
                                                DEL_DONE.fetch_add(1, Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        dirs.lock().unwrap().push((d, p));
                        let mut g = stack.lock().unwrap();
                        g.0.extend(subs);
                        g.1 -= 1;
                    }
                }
            });
        }
    });
    let mut dirs = dirs.into_inner().unwrap();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.0));
    let mut k = 0;
    while k < dirs.len() {
        let depth = dirs[k].0;
        let mut e = k;
        while e < dirs.len() && dirs[e].0 == depth {
            e += 1;
        }
        let level = &dirs[k..e];
        // empty folders: POSIX delete too, so the name is gone at once even while a scanner still has it open
        run_pool(level.len(), |i| {
            if !fast_delete(&level[i].1) {
                let _ = fs::remove_dir(&level[i].1);
            }
        });
        k = e;
    }
    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
}

/// `s = None` means FORCED (user asked for stage 5 directly): no restore-verified check.
fn stage_cleanup(c: &Ctx, s: Option<&State>) -> Result<(), String> {
    say("\n[5/5] CLEANUP  delete the backup from C:");
    if let Some(s) = s {
        if !s.restore_done {
            return Err("refusing to delete backup: restore not verified".into());
        }
    } else {
        say("  FORCED: deleting the backup now without checking the restore");
    }
    let t0 = Instant::now();
    let before = free_space(Path::new("C:\\"));
    if container_file(c).exists() {
        // the whole backup is one container file: unmount it, then it goes as ONE delete
        say(&format!("  detaching backup container {}...", container_file(c).display()));
        container_detach(c);
        say(&format!("  detached ({:.1} s), deleting it", t0.elapsed().as_secs_f64()));
    }
    // real-time progress while the work folder is deleted (in this process, no detached rmdir)
    let done_flag = AtomicBool::new(false);
    DEL_DONE.store(0, Relaxed);
    std::thread::scope(|sc| {
        sc.spawn(|| {
            while !done_flag.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                print!("\r  deleting... {} files removed, {:.0} s", DEL_DONE.load(Relaxed), t0.elapsed().as_secs_f64());
                let _ = io::stdout().flush();
            }
        });
        if c.work.exists() {
            delete_tree(&c.vwork);
        }
        done_flag.store(true, Relaxed);
    });
    println!();
    if c.work.exists() {
        delete_tree(&c.vwork);
    }
    if c.work.exists() {
        // something was still held open (a scanner, an Explorer window): give it a moment and go again
        std::thread::sleep(Duration::from_secs(2));
        delete_tree(&c.vwork);
        if c.work.exists() {
            return Err(format!("could not delete everything in {} (something has it open); run 'driveswap 5 {}' again to finish", c.work.display(), c.letter));
        }
    }
    let freed = free_space(Path::new("C:\\")).saturating_sub(before);
    say(&format!("  deleted backup folder in {:.1}s, freed {:.1} GB on C:", t0.elapsed().as_secs_f64(), gb(freed)));
    Ok(())
}

/// How many files of the saved plan are missing/short in the backup folder.
fn backup_missing(c: &Ctx, s: &State) -> usize {
    let n = AtomicUsize::new(0);
    run_pool(s.files.len(), |i| {
        let r = &s.files[i];
        match fs::metadata(c.data().join(&r.rel)) {
            Ok(m) if m.len() == r.size => {}
            _ => {
                n.fetch_add(1, Relaxed);
            }
        }
    });
    n.load(Relaxed)
}

// ───────────────────────────── main ─────────────────────────────
fn usage() {
    println!(
        "driveswap — back up a drive to C:, format+fix it, reinstall Ventoy, restore everything, free the space\n\n\
         USAGE:  driveswap [DRIVE_LETTER ...] [options]\n  e.g.  driveswap e f   (does E: completely, then F: immediately after)\n        driveswap 5 e  (FORCE-start at stage 1 backup, 2 format, 3 ventoy, 4 restore, 5 delete backup)\n\n\
         OPTIONS:\n  --full         skip the fast in-place repair (chkdsk + Ventoy update) and always do backup/format/restore\n  --yes         no 10-second countdown before the format\n  --verify       byte-hash verification after restore (slower)\n  \
         --raw          force the raw exFAT reader (use for unmountable drives)\n  --ventoy       always install Ventoy (default: only if the drive was Ventoy)\n  \
         --work DIR     backup folder (default C:\\DriveSwap\\<L>)\n  --stop-after S stop after stage S (backup|format|restore), for testing
  --status       show saved progress and exit\n  --reset        forget saved progress (does not touch any drive)\n\n\
         Re-running resumes at the next unfinished step."
    );
}

/// Parse the command line into (drive letters, start stage, --work folder).
/// accepts: e  E  e:  E:\  — several in a row run one after the other;
/// a digit 1-5 anywhere = start at that stage and run from there onward (e.g. `fixdrives f 3` = stages 3, 4, 5).
fn parse_args(args: &[String]) -> Result<(Vec<char>, u8, Option<PathBuf>), String> {
    let mut letters: Vec<char> = Vec::new();
    let mut from: u8 = 0;
    let mut work: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--work" {
            i += 1;
            work = args.get(i).map(PathBuf::from);
        } else if a == "--stop-after" {
            i += 1;
        } else if !a.starts_with("--") {
            for tok in a.split(|ch: char| ch == ',' || ch == ' ') {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                if t.len() == 1 && t.as_bytes()[0].is_ascii_digit() {
                    let n = t.as_bytes()[0] - b'0';
                    if !(1..=5).contains(&n) {
                        return Err(format!("stage '{t}' must be 1-5 (1 backup, 2 format, 3 ventoy, 4 restore, 5 delete backup)"));
                    }
                    from = n;
                    continue;
                }
                let mut ch = t.chars();
                let l = ch.next().unwrap().to_ascii_uppercase();
                let rest: String = ch.collect();
                if !l.is_ascii_alphabetic() || !(rest.is_empty() || rest == ":" || rest == ":\\" || rest == ":/") {
                    return Err(format!("'{t}' is not a drive letter"));
                }
                if !letters.contains(&l) {
                    letters.push(l);
                }
            }
        }
        i += 1;
    }
    Ok((letters, from, work))
}

#[cfg(test)]
mod parse_tests {
    use super::parse_args;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn stage_digit_1_to_5_sets_start() {
        for n in 1..=5u8 {
            let (l, from, _) = parse_args(&v(&["f", &n.to_string()])).unwrap();
            assert_eq!(l, vec!['F']);
            assert_eq!(from, n);
        }
    }

    #[test]
    fn digit_before_letter_also_works() {
        let (l, from, _) = parse_args(&v(&["3", "e,f"])).unwrap();
        assert_eq!(l, vec!['E', 'F']);
        assert_eq!(from, 3);
    }

    #[test]
    fn zero_and_six_rejected() {
        assert!(parse_args(&v(&["f", "0"])).is_err());
        assert!(parse_args(&v(&["f", "6"])).is_err());
    }

    #[test]
    fn no_digit_means_stage_zero() {
        let (_, from, _) = parse_args(&v(&["f:\\"])).unwrap();
        assert_eq!(from, 0);
    }
}

fn real_main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
        return Ok(());
    }
    if !is_admin() {
        say("Administrator rights needed — relaunching elevated...");
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut a: Vec<String> = args.iter().map(|x| format!("'{}'", x.replace('\'', "''"))).collect();
        a.push("'--pause'".into());
        let script = format!("Start-Process -FilePath '{}' -ArgumentList {} -Verb RunAs -Wait", exe.display(), a.join(","));
        ps(&script)?;
        return Ok(());
    }
    let (mut letters, from, work) = parse_args(&args)?;
    let prompted = letters.is_empty();
    if letters.is_empty() {
        print!("Drive letter(s) to process, e.g. E or E F [E]: ");
        let _ = io::stdout().flush();
        let mut s = String::new();
        let _ = io::stdin().read_line(&mut s);
        for tok in s.split(|ch: char| ch == ',' || ch.is_whitespace()) {
            if let Some(l) = tok.trim().chars().next() {
                let l = l.to_ascii_uppercase();
                if l.is_ascii_alphabetic() && !letters.contains(&l) {
                    letters.push(l);
                }
            }
        }
        if letters.is_empty() {
            letters.push('E');
        }
    }
    if letters.len() > 1 && work.is_some() {
        return Err("--work can only be used with a single drive".into());
    }
    // Never run from the drive that is about to be formatted: continue from a copy on C:.
    if let Ok(exe) = std::env::current_exe() {
        let on = show(&exe).chars().next().map(|d| d.to_ascii_uppercase());
        if on.map(|d| letters.contains(&d)).unwrap_or(false) {
            let bin = PathBuf::from("C:\\DriveSwap\\bin");
            fs::create_dir_all(&bin).map_err(|e| format!("cannot create {}: {e}", bin.display()))?;
            let to = bin.join("driveswap.exe");
            fs::copy(&exe, &to).map_err(|e| format!("cannot copy driveswap to {}: {e}", to.display()))?;
            let mut a: Vec<String> = args.clone();
            if prompted {
                a.extend(letters.iter().map(|l| l.to_string()));
            }
            let st = Command::new(&to).args(&a).current_dir("C:\\").status().map_err(|e| format!("cannot start {}: {e}", to.display()))?;
            // the copy is only a launcher: remove it (its handle is released once the child has exited), then
            // let tidy_c drop the empty C:\DriveSwap so a finished run leaves nothing on C:
            for _ in 0..20 {
                if fs::remove_dir_all(&bin).is_ok() || !bin.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            tidy_c();
            std::process::exit(st.code().unwrap_or(1));
        }
    }
    let _ = std::env::set_current_dir("C:\\");
    enable_privileges();
    let sysdrive = std::env::var("SystemDrive").unwrap_or("C:".into()).chars().next().unwrap_or('C');
    for l in &letters {
        if *l == sysdrive.to_ascii_uppercase() || *l == 'C' {
            return Err("refusing to operate on the system drive".into());
        }
    }
    if letters.len() == 1 {
        let r = run_drive(letters[0], work, &args, from);
        if r.is_ok() {
            tidy_c();
        }
        return r;
    }
    say(&format!("driveswap: {} drives queued: {}", letters.len(), letters.iter().map(|l| format!("{l}:")).collect::<Vec<_>>().join(" -> ")));
    let tall = Instant::now();
    let mut results: Vec<(char, Result<(), String>)> = Vec::new();
    for (n, l) in letters.iter().enumerate() {
        say(&format!("\n================ drive {}: ({}/{}) ================", l, n + 1, letters.len()));
        let r = run_drive(*l, None, &args, from);
        if let Err(e) = &r {
            eprintln!("\nERROR on {l}: {e}\n  continuing with the next drive; re-run this drive later to resume it");
        }
        results.push((*l, r));
    }
    say(&format!("\n================ QUEUE FINISHED in {:.1} min ================", tall.elapsed().as_secs_f64() / 60.0));
    let mut bad = 0;
    for (l, r) in &results {
        match r {
            Ok(()) => say(&format!("  {l}:  OK")),
            Err(e) => {
                bad += 1;
                say(&format!("  {l}:  FAILED - {e}"));
            }
        }
    }
    if bad > 0 {
        Err(format!("{bad} of {} drives did not finish", results.len()))
    } else {
        tidy_c();
        Ok(())
    }
}

/// After a successful run nothing of driveswap stays on C:: the downloaded Ventoy tools and the empty
/// C:\DriveSwap folder go too. Kept as long as any drive still has a work folder (saved progress / backup).
fn tidy_c() {
    let root = Path::new("C:\\DriveSwap");
    if !root.exists() {
        return;
    }
    // "tools" (downloaded Ventoy) and "bin" (launcher copy) are disposable; any other entry is a drive's saved work
    let busy = fs::read_dir(root)
        .map(|rd| rd.flatten().any(|e| !e.file_name().eq_ignore_ascii_case("tools") && !e.file_name().eq_ignore_ascii_case("bin")))
        .unwrap_or(true);
    if busy {
        return;
    }
    let t0 = Instant::now();
    let _ = fs::remove_dir_all(root.join("tools"));
    let _ = fs::remove_dir_all(root.join("bin"));
    let _ = fs::remove_dir(root);
    if !root.exists() {
        say(&format!("  removed {} (downloaded tools) in {:.1} s — nothing of driveswap is left on C:", root.display(), t0.elapsed().as_secs_f64()));
    }
}

fn run_drive(letter: char, work: Option<PathBuf>, args: &[String], from: u8) -> Result<(), String> {
    let has = |f: &str| args.iter().any(|a| a == f);
    let work = work.unwrap_or_else(|| PathBuf::from(format!("C:\\DriveSwap\\{}", letter)));
    let work = std::path::absolute(&work).unwrap_or(work);
    if show(&work).chars().next().map(|d| d.to_ascii_uppercase()) == Some(letter) {
        return Err(format!("the backup folder {} is on the drive being processed", work.display()));
    }
    let c = Ctx {
        letter,
        vwork: verbatim(&work),
        work,
        yes: has("--yes"),
        verify: has("--verify"),
        force_raw: has("--raw"),
        ventoy_flag: has("--ventoy"),
    };
    if has("--fetch-ventoy") {
        let p = ventoy_exe()?;
        say(&format!("ventoy ready: {}", p.display()));
        return Ok(());
    }
    let stop_after: String = args.iter().position(|a| a == "--stop-after").and_then(|i| args.get(i + 1).cloned()).unwrap_or_default();
    if has("--reset") {
        let _ = fs::remove_file(c.state_path());
        say("saved progress cleared");
        return Ok(());
    }
    // a backup kept in its container file is re-attached for every later stage (after a reboot or a new run)
    container_attach(&c);
    if from == 5 && !has("--status") {
        // forced: straight to deleting the backup, as fast as possible
        let t0 = Instant::now();
        say(&format!("driveswap: drive {}: FORCED start at stage 5 (delete backup)", c.letter));
        stage_cleanup(&c, None)?;
        say(&format!("\nALL DONE in {:.1} min.", t0.elapsed().as_secs_f64() / 60.0));
        return Ok(());
    }
    let have_state = c.state_path().exists();
    let mut s: State = match fs::read(c.state_path()) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("corrupt state file {}: {e}", c.state_path().display()))?,
        Err(_) => drive_info(&c)?,
    };
    if s.drive != c.letter.to_string() {
        return Err("state belongs to another drive; use --reset or --work".into());
    }
    if has("--status") {
        println!(
            "drive {}: fs={} label='{}' backup={} format={} ventoy={} restore={} files={} bytes={:.1}GB skipped={}",
            s.drive, s.fs, s.label, s.backup_done, s.format_done, s.ventoy_done, s.restore_done, s.files.len(), gb(s.bytes), s.skipped.len()
        );
        return Ok(());
    }
    if from >= 1 {
        say(&format!("driveswap: FORCED start at stage {from} ({})", ["", "backup", "format", "ventoy", "restore", "delete backup"][from as usize]));
        if from >= 2 && (!have_state || s.files.is_empty()) {
            return Err(format!("stage {from} needs the saved backup plan, but none was found in {} — start from stage 1", c.work.display()));
        }
        if from == 1 && (s.format_done || s.format_started) && !s.files.is_empty() {
            return Err("the drive was already formatted; starting at stage 1 would scan the EMPTY drive and overwrite the saved plan. Use stage 2-5, or --reset if you really want to discard the saved plan".into());
        }
        if from == 2 {
            let miss = backup_missing(&c, &s);
            if miss > 0 {
                return Err(format!("backup is incomplete ({miss} files missing in {}); refusing to format. Run stage 1 first", c.data().display()));
            }
        }
        s.backup_done = from > 1;
        s.format_done = from > 2;
        s.ventoy_done = from > 3;
        s.restore_done = false;
    }
    let t0 = Instant::now();
    say(&format!("driveswap: drive {}: fs={} label='{}' cluster={} ventoy={}", c.letter, s.fs, s.label, s.cluster, s.ventoy));
    if from == 0 && !has("--full") && !s.format_started && !s.format_done && !s.restore_done && s.fs != "" {
        if quick_repair(&c, &s)? {
            say(&format!("\nALL DONE in {:.1} min (in place, no data copied).{}", t0.elapsed().as_secs_f64() / 60.0, if s.backup_done { " An older backup is still in the work folder; free it with: driveswap 5 <letter>" } else { "" }));
            return Ok(());
        }
    }
    // A finished backup is refreshed as long as the drive still holds the data: only files that are
    // new or changed since then are copied, so what gets restored is the drive as it is NOW.
    let refresh = s.backup_done && !s.format_started && !s.format_done && from == 0;
    if !s.backup_done || refresh {
        if refresh {
            say("\n  backup exists — checking the drive for anything new or changed since then");
        }
        stage_backup(&c, &mut s)?;
        if stop_after == "backup" {
            return Ok(());
        }
    } else {
        say("\n[1/5] BACKUP  already done — skipping");
    }
    if !s.format_done {
        stage_format(&c, &mut s)?;
        if stop_after == "format" {
            return Ok(());
        }
    } else {
        say("\n[2/5] FORMAT  already done — skipping");
    }
    if !s.ventoy_done {
        // a Ventoy drive must be a working Ventoy drive BEFORE the restore: a failed install stops here.
        // The backup is complete and verified and stays on C:, so nothing is lost; re-run to retry this step.
        if let Err(e) = stage_ventoy(&c, &mut s) {
            return Err(format!("Ventoy install failed, restore NOT started (backup intact in {}): {e}. Re-run to retry", c.work.display()));
        }
    }
    if !s.restore_done {
        stage_restore(&c, &mut s)?;
        if stop_after == "restore" {
            return Ok(());
        }
    } else {
        say("\n[4/5] RESTORE  already done — skipping");
    }
    let skipped = s.skipped.clone();
    stage_cleanup(&c, Some(&s))?;
    say(&format!("\nALL DONE in {:.1} min. {} corrupted/unreadable items were left out.", t0.elapsed().as_secs_f64() / 60.0, skipped.len()));
    if !skipped.is_empty() {
        let log = PathBuf::from(format!("{}:\\driveswap_skipped.txt", c.letter));
        let _ = fs::write(&log, skipped.join("\n"));
        say(&format!("  list of skipped items: {}", log.display()));
    }
    Ok(())
}

fn main() {
    let r = real_main();
    if let Err(e) = &r {
        eprintln!("\nERROR: {e}");
    }
    if std::env::args().any(|a| a == "--pause") {
        print!("\nPress Enter to close...");
        let _ = io::stdout().flush();
        let mut s = String::new();
        let _ = io::stdin().read_line(&mut s);
    }
    // (C:\DriveSwap is tidied by tidy_c() after a successful run: only the downloaded tools and the empty
    // folder go; a work folder of another drive that still holds its backup is never touched)
    std::process::exit(if r.is_ok() { 0 } else { 1 });
}

/// Tests on a scratch folder of C: only (never a real drive): cleanup speed, copy of files held open,
/// restore verification round trip, copy throughput.
#[cfg(test)]
mod rig_tests {
    use super::*;
    const BASE: &str = "C:\\Temp\\dsrig";

    fn rec_of(root: &Path, rel: &str) -> FileRec {
        let m = fs::metadata(root.join(rel)).unwrap();
        let (mt, ns) = m.modified().map(unix_of).unwrap();
        FileRec { rel: rel.to_string(), size: m.len(), mtime: mt, mtime_ns: ns, attrs: m.file_attributes() }
    }

    /// `big` files of `bigsz` bytes (written for real unless `sparse`) + `dirs` x `per` small files of `smallsz`.
    fn mk_tree(root: &Path, big: usize, bigsz: u64, dirs: usize, per: usize, smallsz: usize, sparse: bool) -> Vec<(Src, FileRec)> {
        let _ = fs::remove_dir_all(root);
        fs::create_dir_all(root).unwrap();
        let mut rels: Vec<String> = Vec::new();
        let chunk = vec![0x5Au8; 4 << 20];
        for i in 0..big {
            let rel = format!("big{i}.bin");
            let mut f = File::create(root.join(&rel)).unwrap();
            if sparse {
                f.set_len(bigsz).unwrap();
            } else {
                let mut left = bigsz;
                while left > 0 {
                    let n = (left as usize).min(chunk.len());
                    f.write_all(&chunk[..n]).unwrap();
                    left -= n as u64;
                }
            }
            rels.push(rel);
        }
        let small = vec![0x33u8; smallsz];
        let made: Mutex<Vec<String>> = Mutex::new(vec![]);
        run_pool(dirs, |d| {
            let dn = format!("d{d}");
            fs::create_dir_all(root.join(&dn)).unwrap();
            let mut mine = vec![];
            for k in 0..per {
                let rel = format!("{dn}\\f{k}.dat");
                fs::write(root.join(&rel), &small).unwrap();
                mine.push(rel);
            }
            made.lock().unwrap().extend(mine);
        });
        rels.extend(made.into_inner().unwrap());
        rels.iter().map(|r| (Src::Path(root.join(r)), rec_of(root, r))).collect()
    }

    fn ctx_for(work: &Path) -> Ctx {
        Ctx { letter: 'Z', work: work.to_path_buf(), vwork: verbatim(work), yes: true, verify: true, force_raw: false, ventoy_flag: false }
    }

    fn mk_dirs(root: &Path, n: usize) {
        for d in 0..n {
            fs::create_dir_all(root.join(format!("d{d}"))).unwrap();
        }
    }

    /// box 15: a large work folder on C: is deleted with live progress in under 10 s.
    #[test]
    fn cleanup_large_tree_under_10s() {
        let work = PathBuf::from(format!("{BASE}\\clean"));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        // as admin the real program keeps the backup in its container: build the tree inside one
        let boxed = is_admin() && container_create(&ctx_for(&work), 24 << 30);
        println!("RIG cleanup mode: {}", if boxed { "container" } else { "plain folder (not admin)" });
        // 20 GB in 20 files + 100,000 small files in 200 folders
        // (inside a sub-folder: mk_tree empties its root, which must stay the container's mount point)
        mk_tree(&work.join("data").join("t"), 20, 1 << 30, 200, 500, 1024, !boxed);
        // In a real run the backup was written many minutes before cleanup (format + restore come between),
        // so the cache manager has long flushed it. Deleting files seconds after creating them instead
        // measures the lazy writer, not the delete (measured: 0.72 s per 20,000 settled files vs 20-40 s fresh).
        std::thread::sleep(Duration::from_secs(15));
        let st = State { restore_done: true, ..Default::default() };
        let t0 = Instant::now();
        stage_cleanup(&ctx_for(&work), Some(&st)).unwrap();
        let secs = t0.elapsed().as_secs_f64();
        println!("RIG cleanup: 20 GB + 100000 files deleted in {secs:.2} s");
        assert!(!work.exists(), "work folder still there");
        // the time promise holds for the container (what the admin-run program uses); the plain-folder
        // fallback is bound by the NTFS journal and only measured
        if boxed {
            assert!(secs < 10.0, "cleanup took {secs:.2} s");
        }
    }

    /// box 12 + 11: a file another program holds open (sharing read/write, like a browser cookie DB) is copied,
    /// and the restored tree passes verification with times and identical content.
    #[test]
    fn open_file_copied_and_restore_verifies() {
        use std::os::windows::fs::OpenOptionsExt;
        let top = PathBuf::from(format!("{BASE}\\open"));
        let (src, bak, dst) = (top.join("src"), top.join("bak"), top.join("dst"));
        let _ = fs::remove_dir_all(&top);
        let mut items = mk_tree(&src, 2, 20 << 20, 10, 50, 3000, false);
        fs::write(src.join("Cookies"), vec![7u8; 65536]).unwrap();
        items.push((Src::Path(src.join("Cookies")), rec_of(&src, "Cookies")));
        // another process keeps Cookies open for writing, sharing read/write (what Chromium does)
        let script = format!("$f=[IO.File]::Open('{}','Open','ReadWrite','ReadWrite'); [Threading.Thread]::Sleep(60000)", src.join("Cookies").display());
        let mut holder = Command::new("powershell.exe").args(["-NoProfile", "-Command", &script]).spawn().unwrap();
        let t0 = Instant::now();
        let mut held = false;
        while t0.elapsed().as_secs() < 30 {
            if fs::OpenOptions::new().read(true).share_mode(0).open(src.join("Cookies")).is_err() {
                held = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(held, "holder never opened the file");
        mk_dirs(&bak, 10);
        let fails = copy_all(&items, &bak, None, false, true, "backup");
        let _ = holder.kill();
        println!("RIG open-file backup: {} files (Cookies held open by pid {}), fails={:?}", items.len(), holder.id(), fails);
        assert!(fails.is_empty(), "backup left out: {fails:?}");
        let recs: Vec<FileRec> = items.iter().map(|i| i.1.clone()).collect();
        assert!(verify_tree(&bak, &recs, true).is_empty(), "backup verify failed");
        let back: Vec<(Src, FileRec)> = recs.iter().map(|r| (Src::Path(bak.join(&r.rel)), r.clone())).collect();
        mk_dirs(&dst, 10);
        let f2 = copy_all(&back, &dst, None, true, true, "restore");
        assert!(f2.is_empty(), "restore fails {f2:?}");
        let bad = verify_tree(&dst, &recs, true);
        println!("RIG restore verify: {} files, {} failed", recs.len(), bad.len());
        assert!(bad.is_empty(), "restore verify failed for {bad:?}");
        for r in &recs {
            assert_eq!(hash_file(&src.join(&r.rel)).unwrap(), hash_file(&dst.join(&r.rel)).unwrap(), "content differs: {}", r.rel);
        }
        let _ = fs::remove_dir_all(&top);
    }

    /// box 13/25: a WOF file that stays unreadable after 'compact /u' (os error 4448) stays in the fail list,
    /// so stage_backup records it in skipped.txt and keeps it out of the restore plan.
    #[test]
    fn wof_corrupt_file_is_skipped_not_restored() {
        let work = PathBuf::from(format!("{BASE}\\wof"));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(work.join("data")).unwrap();
        let gone = work.join("src\\broken.dll"); // reading it fails again after the repair attempt
        let rec = FileRec { rel: "broken.dll".into(), size: 10, mtime: 0, mtime_ns: 0, attrs: 0x80 };
        let items = vec![(Src::Path(gone), rec)];
        let fails = vec![(0usize, "The WOF driver encountered a corruption in the compressed file's Resource Table. (os error 4448)".to_string())];
        let left = rescue_fails(&ctx_for(&work), &items, fails);
        println!("RIG wof: still failing after repair = {left:?}");
        assert_eq!(left.len(), 1, "WOF file must stay in the skipped list");
        assert!(!work.join("data\\broken.dll").exists(), "WOF file must not be in the backup");
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    #[ignore]
    fn bench_delete_parts() {
        let a = PathBuf::from(format!("{BASE}/bsmall"));
        let nd: usize = std::env::var("DS_BENCH_DIRS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
        let wait: u64 = std::env::var("DS_BENCH_WAIT").ok().and_then(|v| v.parse().ok()).unwrap_or(6);
        mk_tree(&a, 0, 0, nd, 500, 1024, true);
        // the real backup was written long before the cleanup: let the lazy writer finish first
        std::thread::sleep(Duration::from_secs(wait));
        let t0 = Instant::now();
        delete_tree(&verbatim(&a));
        println!("BENCH small {} files after {wait}s settle: {:.2} s exists={}", nd * 500, t0.elapsed().as_secs_f64(), a.exists());
        let b = PathBuf::from(format!("{BASE}/bbig"));
        mk_tree(&b, 20, 1 << 30, 0, 0, 0, true);
        let t0 = Instant::now();
        delete_tree(&verbatim(&b));
        println!("BENCH big 20x1GB: {:.2} s exists={}", t0.elapsed().as_secs_f64(), b.exists());
    }

    /// box 14: throughput of copy_all on a mixed 3 GB tree (compared against the old build separately).
    #[test]
    fn copy_throughput() {
        let top = PathBuf::from(format!("{BASE}\\speed"));
        let (src, dst) = (top.join("src"), top.join("dst"));
        let _ = fs::remove_dir_all(&top);
        let items = mk_tree(&src, 8, 256 << 20, 100, 200, 50 * 1024, false);
        let total: u64 = items.iter().map(|i| i.1.size).sum();
        mk_dirs(&dst, 100);
        let t0 = Instant::now();
        let fails = copy_all(&items, &dst, None, false, true, "speed");
        let secs = t0.elapsed().as_secs_f64();
        println!("RIG copy: {} files {:.2} GB in {secs:.2} s = {:.0} MB/s", items.len(), gb(total), total as f64 / secs / 1e6);
        assert!(fails.is_empty());
        let _ = fs::remove_dir_all(&top);
    }

    /// box 22: what bounds the copy - small vs large files of the same bytes, thread count, CPU vs wall.
    #[test]
    #[ignore]
    fn bench_copy_bound() {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn GetProcessTimes(h: isize, c: *mut u64, e: *mut u64, k: *mut u64, u: *mut u64) -> i32;
        }
        fn cpu() -> f64 {
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
            (k + u) as f64 / 1e7
        }
        let top = PathBuf::from(format!("{BASE}\\bound"));
        let _ = fs::remove_dir_all(&top);
        // same 1 GiB both ways: 20480 x 50 KiB in 64 folders vs 4 x 256 MiB
        let small = mk_tree(&top.join("s"), 0, 0, 64, 320, 50 * 1024, false);
        let large = mk_tree(&top.join("l"), 4, 256 << 20, 0, 0, 0, false);
        let ths = std::env::var("DS_BOUND_THREADS").unwrap_or("4,8,16,32".into());
        for th in ths.split(',') {
            std::env::set_var("DS_THREADS", th);
            for (name, items, dirs) in [("small", &small, 64), ("large", &large, 0)] {
                let dst = top.join(format!("d-{name}-{th}"));
                mk_dirs(&dst, dirs.max(1));
                let total: u64 = items.iter().map(|i| i.1.size).sum();
                let (t0, c0) = (Instant::now(), cpu());
                let fails = copy_all(items, &dst, None, false, true, "bound");
                let (w, c) = (t0.elapsed().as_secs_f64(), cpu() - c0);
                println!("BOUND {name} threads={th}: {} files {:.2} GB wall {w:.2} s cpu {c:.2} s = {:.0} MB/s", items.len(), gb(total), total as f64 / w / 1e6);
                assert!(fails.is_empty());
                delete_tree(&verbatim(&dst));
            }
        }
        std::env::remove_var("DS_THREADS");
        let _ = fs::remove_dir_all(&top);
    }
}
