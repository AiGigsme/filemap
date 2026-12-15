//! Filesystem scan model + file operations. GUI-free so everything here is
//! unit-testable against temp dirs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

// ---------------------------------------------------------------- node

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub name: String,
    pub path: PathBuf,
    pub kind: Kind,
    /// Apparent size: file length; for dirs the sum of children.
    pub size: u64,
    /// On-disk blocks (Unix `blocks * 512`); dirs are the sum of children.
    pub allocated: u64,
    /// Full Unix mode including file-type and setuid/setgid/sticky bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: Option<SystemTime>,
    pub btime: Option<SystemTime>,
    pub link_target: Option<PathBuf>,
    /// Name starts with '.'.
    pub hidden_name: bool,
    /// macOS UF_HIDDEN flag (chflags), where reported by stat.
    pub hidden_flag: bool,
    /// Files in this subtree, including self when a file.
    pub subtree_files: usize,
    /// Directories in this subtree, including self when a dir.
    pub subtree_dirs: usize,
    pub children: Vec<Node>,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Dir
    }
    pub fn is_hidden(&self) -> bool {
        self.hidden_name || self.hidden_flag
    }
    pub fn map_size(&self, use_allocated: bool) -> u64 {
        if use_allocated {
            self.allocated
        } else {
            self.size
        }
    }
    pub fn extension(&self) -> String {
        self.path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    }
    pub fn find<'a>(&'a self, path: &Path) -> Option<&'a Node> {
        if self.path == path {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.find(path))
    }
    pub fn find_mut<'a>(&'a mut self, path: &Path) -> Option<&'a mut Node> {
        if self.path == path {
            return Some(self);
        }
        self.children.iter_mut().find_map(|c| c.find_mut(path))
    }
    /// Pre-order walk including self.
    pub fn walk<'a>(&'a self, out: &mut Vec<&'a Node>) {
        out.push(self);
        for c in &self.children {
            c.walk(out);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub hidden: usize,
    pub total_apparent: u64,
    pub total_allocated: u64,
}

pub fn collect_stats(root: &Node) -> Stats {
    let all: Vec<&Node> = {
        let mut v = Vec::new();
        root.walk(&mut v);
        v
    };
    let mut s = Stats::default();
    for n in &all {
        match n.kind {
            Kind::File => s.files += 1,
            Kind::Dir => s.dirs += 1,
            Kind::Symlink => s.symlinks += 1,
            Kind::Other => {}
        }
        if n.is_hidden() {
            s.hidden += 1;
        }
    }
    s.total_apparent = root.size;
    s.total_allocated = root.allocated;
    s
}

/// Largest regular files under `root`, descending by the chosen metric.
pub fn largest_files<'a>(root: &'a Node, n: usize, use_allocated: bool) -> Vec<&'a Node> {
    let mut all = Vec::new();
    root.walk(&mut all);
    let mut files: Vec<&Node> = all
        .into_iter()
        .filter(|x| x.kind == Kind::File)
        .collect();
    files.sort_by_key(|x| std::cmp::Reverse(x.map_size(use_allocated)));
    files.truncate(n);
    files
}

/// (extension-or-kind label, count, apparent+allocated size) descending.
pub fn extension_stats(root: &Node, use_allocated: bool) -> Vec<(String, usize, u64)> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut all = Vec::new();
    root.walk(&mut all);
    for n in all {
        if n.kind != Kind::File {
            continue;
        }
        let ext = n.extension();
        let label = if ext.is_empty() {
            "(no ext)".to_string()
        } else {
            ext
        };
        let e = map.entry(label).or_default();
        e.0 += 1;
        e.1 += n.map_size(use_allocated);
    }
    let mut v: Vec<(String, usize, u64)> =
        map.into_iter().map(|(k, (c, s))| (k, c, s)).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.2));
    v
}

// ---------------------------------------------------------------- scan

#[derive(Debug, Clone, Copy)]
pub struct ScanSettings {
    /// Descend into symlinked directories / count symlink target sizes.
    /// Default false: symlinks are leaves (loop- and blow-up-safe).
    pub follow_symlinks: bool,
    /// 0 = unlimited.
    pub max_depth: usize,
    /// Include dotfiles and UF_HIDDEN entries in the scan.
    pub include_hidden: bool,
    /// Stop recording new entries after this many (memory guard for
    /// pathological trees). 0 = unlimited. Result is marked partial.
    pub max_entries: usize,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            follow_symlinks: false,
            max_depth: 0,
            include_hidden: true,
            max_entries: 1_000_000,
        }
    }
}

pub struct ScanResult {
    pub root: Node,
    pub stats: Stats,
    /// First `MAX_ERRORS` error messages (for display).
    pub errors: Vec<String>,
    /// Total errors seen, including ones not stored (first-run scans of
    /// a whole home disk exceed the display cap; don't hide that count).
    pub error_count: usize,
    pub duration: Duration,
    /// True when the scan was cancelled or hit the entry limit: counts
    /// are lower bounds and some folders weren't descended into.
    pub partial: bool,
}

const MAX_ERRORS: usize = 200;

struct Ctx {
    settings: ScanSettings,
    errors: Vec<String>,
    error_count: usize,
    cancelled: bool,
    truncated: bool,
}

impl Ctx {
    fn err(&mut self, msg: String) {
        self.error_count += 1;
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(msg);
        }
    }
}

/// Scan `root` (safety: never follows a symlink unless asked; ancestor
/// canonical-path loop guard; unreadable entries recorded, not fatal).
pub fn scan(
    root: &Path,
    settings: ScanSettings,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &mut dyn FnMut(usize),
) -> Result<ScanResult, String> {
    let start = SystemTime::now();
    let mut ctx = Ctx {
        settings,
        errors: Vec::new(),
        error_count: 0,
        cancelled: false,
        truncated: false,
    };
    let mut ancestors: HashSet<(u64, u64)> = HashSet::new();
    let mut count: usize = 0;
    let node = build(root, 0, &mut ctx, &mut ancestors, &mut count, progress, cancel);
    let errors = std::mem::take(&mut ctx.errors);
    let error_count = ctx.error_count;
    // Cancel/limit no longer discards the tree: partial results are far
    // more useful (and less alarming) than an empty screen.
    let partial = ctx.cancelled || ctx.truncated;
    let mut node = node.ok_or_else(|| format!("cannot read {}", root.display()))?;
    recompute_sizes(&mut node);
    let stats = collect_stats(&node);
    Ok(ScanResult {
        root: node,
        stats,
        errors,
        error_count,
        partial,
        duration: start.elapsed().unwrap_or_default(),
    })
}

fn build(
    path: &Path,
    depth: usize,
    ctx: &mut Ctx,
    ancestors: &mut HashSet<(u64, u64)>,
    count: &mut usize,
    progress: &mut dyn FnMut(usize),
    cancel: &std::sync::atomic::AtomicBool,
) -> Option<Node> {
    use std::sync::atomic::Ordering;
    // No early cancel return: unwinding returns the partial tree built
    // so far instead of discarding the whole scan.
    *count += 1;
    if *count % 512 == 0 {
        progress(*count);
    }
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            ctx.err(format!("{}: {e}", path.display()));
            return None;
        }
    };
    #[cfg(unix)]
    let (mode, uid, gid, allocated) = (
        md.mode(),
        md.uid(),
        md.gid(),
        md.blocks().saturating_mul(512),
    );
    #[cfg(not(unix))]
    let (mode, uid, gid, allocated) = (0u32, 0u32, 0u32, md.len());

    let ft = md.file_type();
    let (kind, link_target) = if ft.is_symlink() {
        (Kind::Symlink, fs::read_link(path).ok())
    } else if ft.is_dir() {
        (Kind::Dir, None)
    } else if ft.is_file() {
        (Kind::File, None)
    } else {
        (Kind::Other, None)
    };

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let hidden_name = name.starts_with('.') && name != "." && name != "..";

    let mut node = Node {
        name,
        path: path.to_path_buf(),
        kind,
        size: md.len(),
        allocated,
        mode,
        uid,
        gid,
        mtime: md.modified().ok(),
        btime: md.created().ok(),
        link_target,
        hidden_name,
        // Dotfiles are already known-hidden; skip the extra lstat there.
        hidden_flag: !hidden_name && uf_hidden(path),
        subtree_files: if kind == Kind::File { 1 } else { 0 },
        subtree_dirs: if kind == Kind::Dir { 1 } else { 0 },
        children: Vec::new(),
    };

    if ctx.settings.max_entries > 0 && *count > ctx.settings.max_entries {
        ctx.truncated = true;
        if kind == Kind::Dir {
            node.size = 0;
            node.allocated = 0;
        }
        return Some(node);
    }

    let descend = kind == Kind::Dir
        && (ctx.settings.max_depth == 0 || depth < ctx.settings.max_depth);
    if descend {
        // Loop guard: never re-enter an ancestor directory. (dev, ino)
        // from the metadata we already have — canonicalize() per directory
        // was a major cost on whole-home scans.
        #[cfg(unix)]
        let dir_key = (md.dev(), md.ino());
        #[cfg(unix)]
        if ancestors.contains(&dir_key) {
            ctx.err(format!("{}: skipped (directory loop)", path.display()));
            node.size = 0;
            node.allocated = 0;
            return Some(node);
        }
        #[cfg(unix)]
        ancestors.insert(dir_key);
        let mut apparent: u64 = 0;
        let mut alloc: u64 = 0;
        match fs::read_dir(path) {
            Ok(rd) => {
                // No sort here: children are sorted by size below anyway,
                // and sorting every directory's entries is pure overhead
                // on cache dirs with 100k entries.
                let mut entries: Vec<PathBuf> = Vec::new();
                for entry in rd.flatten() {
                    entries.push(entry.path());
                }
                for child_path in entries {
                    if cancel.load(Ordering::Relaxed) {
                        ctx.cancelled = true;
                        break;
                    }
                    if ctx.truncated {
                        break;
                    }
                    let child_name = child_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let child_hidden =
                        child_name.starts_with('.') && child_name != "." && child_name != "..";
                    if child_hidden && !ctx.settings.include_hidden {
                        continue;
                    }
                    if let Some(child) =
                        build(&child_path, depth + 1, ctx, ancestors, count, progress, cancel)
                    {
                        apparent = apparent.saturating_add(child.size);
                        alloc = alloc.saturating_add(child.allocated);
                        node.children.push(child);
                    }
                    if ctx.cancelled || ctx.truncated {
                        break;
                    }
                }
            }
            Err(e) => {
                ctx.err(format!("{}: {e}", path.display()));
            }
        }
        #[cfg(unix)]
        ancestors.remove(&dir_key);
        node.children
            .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
        node.size = apparent;
        node.allocated = alloc;
    } else if kind == Kind::Dir {
        node.size = 0;
        node.allocated = 0;
    }
    Some(node)
}

/// Scan a single subtree into a fresh Node (used after copy/create ops).
pub fn scan_subtree(path: &Path) -> Option<Node> {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    scan(path, ScanSettings::default(), &cancel, &mut |_| {}).ok().map(|r| r.root)
}

#[cfg(target_os = "macos")]
fn uf_hidden(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::lstat(c.as_ptr(), &mut st) == 0 {
            return st.st_flags & 0x8000 != 0; // UF_HIDDEN
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
fn uf_hidden(_path: &Path) -> bool {
    false
}

// ------------------------------------------------------------ formatting

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// `rwxrwxrwx` from the low 9 permission bits.
pub fn perm_string(mode: u32) -> String {
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    bits.iter()
        .map(|&(bit, ch)| if mode & bit != 0 { ch } else { '-' })
        .collect()
}

/// `-rwxr-xr-x`-style string including the file-type char (and s/t bits).
pub fn perm_string_full(kind: Kind, mode: u32) -> String {
    let mut s = String::with_capacity(10);
    s.push(match kind {
        Kind::Dir => 'd',
        Kind::Symlink => 'l',
        Kind::File => '-',
        Kind::Other => 'o',
    });
    let mut p: Vec<char> = perm_string(mode).chars().collect();
    // setuid / setgid / sticky fold into the owner/group/other x slots.
    if mode & 0o4000 != 0 {
        p[2] = if p[2] == 'x' { 's' } else { 'S' };
    }
    if mode & 0o2000 != 0 {
        p[5] = if p[5] == 'x' { 's' } else { 'S' };
    }
    if mode & 0o1000 != 0 {
        p[8] = if p[8] == 'x' { 't' } else { 'T' };
    }
    s.extend(p);
    s
}

/// [owner r,w,x, group r,w,x, other r,w,x] from a mode.
pub fn mode_to_perm9(mode: u32) -> [bool; 9] {
    let bits = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001];
    std::array::from_fn(|i| mode & bits[i] != 0)
}

/// Rebuild a mode from 9 permission checkboxes, preserving high bits
/// (file type, setuid/setgid/sticky) from `preserve`.
pub fn perm9_to_mode(perm9: [bool; 9], preserve: u32) -> u32 {
    let bits = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001];
    let mut m = preserve & !0o777;
    for (i, &on) in perm9.iter().enumerate() {
        if on {
            m |= bits[i];
        }
    }
    m
}

/// UTC `YYYY-MM-DD HH:MM:SS` from epoch seconds (no chrono dependency).
pub fn fmt_time(t: SystemTime) -> String {
    let Ok(d) = t.duration_since(UNIX_EPOCH) else {
        return "—".to_string();
    };
    fmt_epoch(d.as_secs() as i64)
}

pub fn fmt_epoch(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // civil_from_days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

pub fn category_label(node: &Node) -> &'static str {
    if node.is_dir() {
        return "Folder";
    }
    let ext = node.extension();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" | "heic" | "tif"
        | "tiff" => "Image",
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" => "Video",
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "aif" | "aiff" => "Audio",
        "rs" | "py" | "js" | "ts" | "jsx" | "tsx" | "c" | "h" | "cpp" | "hpp" | "cc" | "java"
        | "go" | "rb" | "php" | "swift" | "kt" | "scala" | "sh" | "html" | "css" | "scss" => {
            "Code"
        }
        "pdf" | "doc" | "docx" | "txt" | "md" | "rtf" | "pages" | "xls" | "xlsx" | "csv" | "key"
        | "ppt" | "pptx" | "odt" | "json" | "toml" | "yaml" | "yml" | "xml" => "Doc/Data",
        "zip" | "tar" | "gz" | "bz2" | "xz" | "7z" | "rar" | "dmg" | "iso" | "pkg" | "tgz" => {
            "Archive"
        }
        "db" | "sqlite" | "sqlite3" | "parquet" | "dat" => "Database",
        "exe" | "dll" | "so" | "dylib" | "o" | "a" | "app" => "App/Binary",
        _ => {
            #[cfg(unix)]
            {
                if node.kind == Kind::File && node.mode & 0o111 != 0 {
                    return "App/Binary";
                }
            }
            "Other"
        }
    }
}

/// Total / free bytes of the volume containing `path` (Unix statvfs).
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut st) == 0 {
                let unit = if st.f_frsize != 0 {
                    st.f_frsize
                } else {
                    st.f_bsize
                } as u64;
                return Some((
                    (st.f_blocks as u64).saturating_mul(unit),
                    (st.f_bavail as u64).saturating_mul(unit),
                ));
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

// ------------------------------------------------------------ tree edits

pub fn recompute_sizes(node: &mut Node) -> (u64, u64) {
    if node.kind == Kind::Dir {
        // Dirs are always the sum of children (size, allocated, counts).
        let mut s: u64 = 0;
        let mut a: u64 = 0;
        let mut fc: usize = 0;
        let mut dc: usize = 1; // self
        for c in &mut node.children {
            let (cs, ca) = recompute_sizes(c);
            s = s.saturating_add(cs);
            a = a.saturating_add(ca);
            fc += c.subtree_files;
            dc += c.subtree_dirs;
        }
        node.size = s;
        node.allocated = a;
        node.subtree_files = fc;
        node.subtree_dirs = dc;
        (s, a)
    } else {
        node.subtree_files = if node.kind == Kind::File { 1 } else { 0 };
        node.subtree_dirs = 0;
        (node.size, node.allocated)
    }
}

/// Remove the node at `path` from its parent; returns true if removed.
/// The scan root itself cannot be removed this way.
pub fn remove_from_tree(root: &mut Node, path: &Path) -> bool {
    fn rec(node: &mut Node, path: &Path) -> bool {
        if let Some(pos) = node.children.iter().position(|c| c.path == path) {
            node.children.remove(pos);
            return true;
        }
        for c in &mut node.children {
            if rec(c, path) {
                return true;
            }
        }
        false
    }
    if rec(root, path) {
        recompute_sizes(root);
        true
    } else {
        false
    }
}

/// Remove every node whose path is in `paths` in ONE tree traversal
/// (bulk counterpart of [`remove_from_tree`], which re-walks the whole
/// tree and recomputes sizes per removal — prohibitive for thousands
/// of bulk-trash items). The scan root itself is never removed.
/// Returns true if anything was removed.
pub fn remove_paths_from_tree(root: &mut Node, paths: &std::collections::HashSet<PathBuf>) -> bool {
    fn rec(node: &mut Node, set: &std::collections::HashSet<PathBuf>) -> bool {
        let before = node.children.len();
        node.children.retain(|c| !set.contains(&c.path));
        let mut changed = node.children.len() != before;
        for c in &mut node.children {
            if rec(c, set) {
                changed = true;
            }
        }
        changed
    }
    if paths.is_empty() {
        return false;
    }
    if rec(root, paths) {
        recompute_sizes(root);
        true
    } else {
        false
    }
}

/// Insert `child` under `parent_path` (freshly scanned subtree works).
pub fn insert_into_tree(root: &mut Node, parent_path: &Path, child: Node) -> bool {
    let Some(parent) = root.find_mut(parent_path) else {
        return false;
    };
    parent.children.push(child);
    parent
        .children
        .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    recompute_sizes(root);
    true
}

/// Order paths so children come before their parents (deepest first) —
/// required when bulk-deleting a selection containing nested paths.
pub fn sort_for_removal(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });
}

/// Rewrite `old` prefix to `new_path` through a subtree (after rename/move).
pub fn rewrite_paths(node: &mut Node, old: &Path, new_path: &Path) {
    if let Ok(rel) = node.path.strip_prefix(old) {
        node.path = new_path.join(rel);
    }
    for c in &mut node.children {
        rewrite_paths(c, old, new_path);
    }
}

// ------------------------------------------------------------------- ops

pub fn validate_name(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("name is empty".into());
    }
    if n == "." || n == ".." {
        return Err("name cannot be . or ..".into());
    }
    if n.contains('/') || n.contains('\\') || n.contains('\0') {
        return Err("name cannot contain path separators".into());
    }
    Ok(())
}

pub fn rename_path(path: &Path, new_name: &str) -> Result<PathBuf, String> {
    validate_name(new_name)?;
    let Some(parent) = path.parent() else {
        return Err("path has no parent directory".into());
    };
    let dest = parent.join(new_name.trim());
    if dest == path {
        return Ok(dest);
    }
    if dest.exists() || dest.symlink_metadata().is_ok() {
        return Err(format!("“{}” already exists", new_name.trim()));
    }
    fs::rename(path, &dest)
        .map_err(|e| format!("rename {} → {}: {e}", path.display(), dest.display()))?;
    Ok(dest)
}

pub fn create_folder(dir: &Path, name: &str) -> Result<PathBuf, String> {
    validate_name(name)?;
    let dest = dir.join(name.trim());
    fs::create_dir(&dest).map_err(|e| format!("create folder {}: {e}", dest.display()))?;
    Ok(dest)
}

pub fn create_file(dir: &Path, name: &str) -> Result<PathBuf, String> {
    validate_name(name)?;
    let dest = dir.join(name.trim());
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    opts.open(&dest)
        .map_err(|e| format!("create file {}: {e}", dest.display()))?;
    Ok(dest)
}

/// Trash with platform semantics: Recycle Bin on Windows, `~/.Trash`
/// elsewhere. The returned path is where the item went (display only).
pub fn trash_path_default(path: &Path) -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        send_to_recycle_bin(path)?;
        Ok(PathBuf::from("Recycle Bin"))
    }
    #[cfg(not(windows))]
    {
        trash_path(path, &default_trash_dir())
    }
}

#[cfg(windows)]
fn send_to_recycle_bin(path: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    let is_dir = md.file_type().is_dir();
    let script = if is_dir {
        "Add-Type -AssemblyName Microsoft.VisualBasic; \
         [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($env:FILEMAP_SRC, \
         [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs, \
         [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)"
    } else {
        "Add-Type -AssemblyName Microsoft.VisualBasic; \
         [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($env:FILEMAP_SRC, \
         [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs, \
         [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)"
    };
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("FILEMAP_SRC", path)
        .output()
        .map_err(|e| format!("run powershell for Recycle Bin: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "send {} to Recycle Bin failed: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn default_trash_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".Trash");
        }
    }
    PathBuf::from("/tmp/.Trash")
}

/// Move to trash (undoable via Finder/Trash). Falls back to copy+remove
/// across volumes. `trash_dir` is a parameter so tests never touch the
/// real Trash.
pub fn trash_path(path: &Path, trash_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(trash_dir)
        .map_err(|e| format!("create trash {}: {e}", trash_dir.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let dest = unique_dest(trash_dir, &name);
    move_path_to(path, &dest)?;
    Ok(dest)
}

/// Permanent delete. Refuses "/" outright.
pub fn delete_permanent(path: &Path) -> Result<(), String> {
    if path == Path::new("/") {
        return Err("refusing to delete /".into());
    }
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if md.is_dir() && !md.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
    .map_err(|e| format!("delete {}: {e}", path.display()))
}

pub fn unique_dest(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() && first.symlink_metadata().is_err() {
        return first;
    }
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string());
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for i in 2..10000 {
        let cand = dir.join(format!("{stem} {i}{ext}"));
        if !cand.exists() && cand.symlink_metadata().is_err() {
            return cand;
        }
    }
    dir.join(format!("{name} (copy)"))
}

/// Duplicate beside the original: "foo copy", "foo copy 2", …
pub fn duplicate_path(path: &Path) -> Result<PathBuf, String> {
    let parent = path.parent().ok_or("no parent directory")?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let p = Path::new(&name);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let mut cand = parent.join(format!("{stem} copy{ext}"));
    let mut i = 2;
    while cand.exists() || cand.symlink_metadata().is_ok() {
        cand = parent.join(format!("{stem} copy {i}{ext}"));
        i += 1;
        if i > 10000 {
            return Err("too many copies".into());
        }
    }
    copy_recursive(path, &cand)
        .map_err(|e| format!("duplicate {}: {e}", path.display()))?;
    Ok(cand)
}

pub fn copy_to_folder(src: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let dest = unique_dest(dest_dir, &name);
    copy_recursive(src, &dest).map_err(|e| format!("copy {}: {e}", src.display()))?;
    Ok(dest)
}

pub fn move_to_folder(src: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    if dest_dir == src.parent().unwrap_or(Path::new("")) {
        return Err("already in that folder".into());
    }
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let dest = unique_dest(dest_dir, &name);
    move_path_to(src, &dest)?;
    Ok(dest)
}

fn move_path_to(src: &Path, dest: &Path) -> Result<(), String> {
    match fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(18) => {
            // EXDEV: cross-volume.
            copy_recursive(src, dest)
                .map_err(|e| format!("copy {} → {}: {e}", src.display(), dest.display()))?;
            delete_permanent(src)
        }
        Err(e) => Err(format!("move {} → {}: {e}", src.display(), dest.display())),
    }
}

pub fn copy_recursive(src: &Path, dest: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, dest).map_err(|e| e.to_string())?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            let _ = target;
            return Err("symlink copy unsupported here".into());
        }
    }
    if ft.is_dir() {
        fs::create_dir(dest).map_err(|e| e.to_string())?;
        for entry in
            fs::read_dir(src).map_err(|e| e.to_string())?.flatten()
        {
            copy_recursive(&entry.path(), &dest.join(entry.file_name()))?;
        }
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(dest, fs::Permissions::from_mode(md.mode()));
        }
        return Ok(());
    }
    if ft.is_file() {
        fs::copy(src, dest).map_err(|e| e.to_string())?;
        return Ok(());
    }
    Err("special file (device/socket/fifo) not copied".into())
}

#[cfg(unix)]
pub fn set_permissions_mode(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

#[cfg(not(unix))]
pub fn set_permissions_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Err("chmod unsupported on this platform".into())
}

/// macOS `chflags hidden|nohidden` for selected item (display-only hidden
/// flag is toggled here; dotfiles stay dotfiles).
#[cfg(target_os = "macos")]
pub fn set_hidden_flag(path: &Path, hidden: bool) -> Result<(), String> {
    let out = std::process::Command::new("/usr/bin/chflags")
        .arg(if hidden { "hidden" } else { "nohidden" })
        .arg(path)
        .output()
        .map_err(|e| format!("run chflags: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "chflags failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(not(target_os = "macos"))]
pub fn set_hidden_flag(_path: &Path, _hidden: bool) -> Result<(), String> {
    Err("hidden flag (chflags) is macOS-only".into())
}

pub fn open_path(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("/usr/bin/open");
        c.arg(path);
        c
    };
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]);
        c.arg(path);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("open {}: {e}", path.display()))
}

pub fn reveal_path(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("reveal {path:?}: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let parent = path.parent().unwrap_or(Path::new("/"));
        std::process::Command::new("xdg-open")
            .arg(parent)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("reveal parent: {e}"))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg("/select,")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("reveal: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        open_path(path.parent().unwrap_or(Path::new("/")))
    }
}

pub const TEXT_EDIT_LIMIT: u64 = 5 * 1024 * 1024;

pub fn read_text_file(path: &Path) -> Result<String, String> {
    let md = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if md.len() > TEXT_EDIT_LIMIT {
        return Err(format!(
            "file is {} — larger than the {} built-in editor limit; use Open instead",
            human_size(md.len()),
            human_size(TEXT_EDIT_LIMIT)
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.contains(&0) {
        return Err("binary file (contains NUL bytes) — use Open instead".into());
    }
    String::from_utf8(bytes).map_err(|_| "not valid UTF-8 text — use Open instead".to_string())
}

/// Atomic save: sibling temp file + rename, original mode preserved.
pub fn save_text_file(path: &Path, text: &str) -> Result<(), String> {
    let parent = path.parent().ok_or("no parent directory")?;
    let tmp = parent.join(format!(
        ".{}.filemap-tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        std::process::id()
    ));
    fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    if let Ok(md) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(md.mode() & 0o7777));
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(format!("save {}: {e}", path.display()))
        }
    }
}

/// Streaming FNV-1a 64-bit content hash (duplicate detection only).
pub fn content_hash(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut f = fs::File::open(path).ok()?;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut buf = [0u8; 65_536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x100_0000_01b3);
                }
            }
            Err(_) => return None,
        }
    }
    Some(hash)
}

fn lsof_path() -> &'static str {
    if Path::new("/usr/sbin/lsof").exists() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    }
}

/// Parse `lsof -F cn` field output into path -> process names.
/// Lines: `p<pid>` starts a process, `c<command>` names it, `n<name>`
/// is one open file (the rest of the line, so paths with spaces are
/// preserved). Pure function so the parsing is unit-testable.
pub fn parse_lsof_field_output(text: &str) -> HashMap<PathBuf, Vec<String>> {
    let mut out: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (tag, rest) = line.split_at(1);
        match tag {
            "p" => current = None,
            "c" => current = Some(rest.to_string()),
            "n" => {
                if let Some(cmd) = &current {
                    let names = out.entry(PathBuf::from(rest)).or_default();
                    if !names.iter().any(|n| n == cmd) {
                        names.push(cmd.clone());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Snapshot of every currently-open file -> process names, from ONE
/// `lsof` run. The analyzer checks up to 200 candidates; spawning
/// `lsof -- <file>` per candidate (see [`open_by`], still used for
/// single-file lookups) cost a process spawn + full kernel scan each.
pub fn lsof_open_files() -> HashMap<PathBuf, Vec<String>> {
    let out = std::process::Command::new(lsof_path())
        .args(["-n", "-P", "-F", "cn"])
        .output();
    let Ok(out) = out else {
        return HashMap::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_lsof_field_output(&text)
}

/// Process names with `path` open, via `lsof` (empty = not in use / unreadable).
/// Used by the analyzer so "safe to delete" never means "currently open".
pub fn open_by(path: &Path) -> Vec<String> {
    let lsof = lsof_path();
    let out = std::process::Command::new(lsof)
        .arg("--")
        .arg(path)
        .output();
    let Ok(out) = out else { return Vec::new() };
    if !out.status.success() && out.stdout.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut names: Vec<String> = Vec::new();
    for line in text.lines().skip(1) {
        // lsof default output: COMMAND PID USER FD TYPE ... NAME; first col = command.
        if let Some(cmd) = line.split_whitespace().next() {
            if !names.iter().any(|n| n == cmd) {
                names.push(cmd.to_string());
            }
        }
    }
    names
}

/// Zip `src` (file or folder) into `archive_dir`; returns the zip path.
/// The original is NOT touched — the caller moves it to Trash separately.
/// Uses the system `zip` (present on macOS/Linux).
pub fn archive_to_zip(src: &Path, archive_dir: &Path) -> Result<PathBuf, String> {
    if archive_dir.starts_with(src) && src.is_dir() {
        return Err("archive folder is inside the item being archived".into());
    }
    fs::create_dir_all(archive_dir)
        .map_err(|e| format!("create archive dir {}: {e}", archive_dir.display()))?;
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let dest = unique_dest(archive_dir, &format!("{name}.zip"));
    let zip = if Path::new("/usr/bin/zip").exists() {
        "/usr/bin/zip"
    } else {
        "zip"
    };
    let out = std::process::Command::new(zip)
        .arg("-r")
        .arg("-q")
        .arg(&dest)
        .arg(src)
        .output()
        .map_err(|e| format!("run zip: {e} (is /usr/bin/zip available?)"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&dest);
        return Err(format!(
            "zip failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let md = fs::metadata(&dest).map_err(|e| format!("stat zip: {e}"))?;
    if md.len() == 0 {
        let _ = fs::remove_file(&dest);
        return Err("zip produced an empty file — archive aborted, original untouched".into());
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_file(path: &Path, bytes: &[u8]) -> u64 {
        let mut f = fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
        bytes.len() as u64
    }

    #[test]
    fn perm_rendering_and_round_trip() {
        assert_eq!(perm_string(0o644), "rw-r--r--");
        assert_eq!(perm_string(0o755), "rwxr-xr-x");
        assert_eq!(perm_string(0o600), "rw-------");
        assert_eq!(perm_string_full(Kind::Dir, 0o755), "drwxr-xr-x");
        assert_eq!(perm_string_full(Kind::File, 0o4755), "-rwsr-xr-x");
        // Round-trip preserving setuid/high bits.
        let m = perm9_to_mode([true, true, false, false, false, false, false, false, false], 0o104_755);
        assert_eq!(m & 0o7777, 0o4600);
        assert_eq!(mode_to_perm9(0o640), [true, true, false, true, false, false, false, false, false]);
    }

    #[test]
    fn human_size_and_time() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(1024 * 1024), "1.0 MiB");
        assert_eq!(fmt_epoch(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_epoch(1_700_000_000), "2023-11-14 22:13:20");
    }

    #[test]
    fn scan_sizes_sum_children_counts_hidden_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("a.txt"), b"hello"); // 5
        write_file(&root.join(".hidden"), b"1234567"); // 7
        fs::create_dir(root.join("sub")).unwrap();
        write_file(&root.join("sub/b.bin"), b"1234567890"); // 10
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt")).unwrap();

        let node = scan_subtree(root).unwrap();
        let sub = node.find(&root.join("sub")).unwrap();
        assert_eq!(sub.size, 10);
        assert_eq!(sub.subtree_files, 1);
        assert_eq!(sub.subtree_dirs, 1);
        assert_eq!(node.subtree_files, 3); // a.txt + .hidden + sub/b.bin
        assert!(node.subtree_dirs >= 2, "root+sub dirs: {}", node.subtree_dirs);
        let stats = collect_stats(&node);
        assert_eq!(stats.files, 3);
        assert!(stats.dirs >= 1);
        #[cfg(unix)]
        assert_eq!(stats.symlinks, 1);
        assert!(stats.hidden >= 1, "hidden count: {}", stats.hidden);
        let largest = largest_files(&node, 1, false);
        assert_eq!(largest[0].name, "b.bin");
        // Hidden entries are skipped entirely when requested.
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let no_hidden = scan(
            root,
            ScanSettings {
                include_hidden: false,
                ..Default::default()
            },
            &cancel,
            &mut |_| {},
        )
        .unwrap();
        assert!(no_hidden.root.find(&root.join(".hidden")).is_none());
    }

    #[test]
    fn ops_rename_trash_duplicate_chmod_create() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        write_file(&root.join("old.txt"), b"data");
        let renamed = rename_path(&root.join("old.txt"), "new.txt").unwrap();
        assert_eq!(renamed, root.join("new.txt"));
        assert!(root.join("new.txt").exists());
        assert!(rename_path(&root.join("new.txt"), "a/b").is_err());
        assert!(rename_path(&root.join("new.txt"), "").is_err());

        let dup = duplicate_path(&root.join("new.txt")).unwrap();
        assert_eq!(dup.file_name().unwrap(), "new copy.txt");
        assert!(dup.exists());

        let nf = create_file(&root, "made.txt").unwrap();
        assert!(nf.exists());
        assert!(create_file(&root, "made.txt").is_err());
        let nd = create_folder(&root, "made-dir").unwrap();
        assert!(nd.is_dir());

        #[cfg(unix)]
        {
            set_permissions_mode(&root.join("new.txt"), 0o100_600).unwrap();
            let m = fs::metadata(root.join("new.txt")).unwrap().mode();
            assert_eq!(m & 0o777, 0o600);
        }

        let trash = root.join("trash");
        let trashed = trash_path(&root.join("new.txt"), &trash).unwrap();
        assert!(trashed.exists());
        assert!(!root.join("new.txt").exists());
        // Second trash of same name gets a unique slot.
        write_file(&root.join("new.txt"), b"x");
        let trashed2 = trash_path(&root.join("new.txt"), &trash).unwrap();
        assert_ne!(trashed, trashed2);

        // Text save round-trip through atomic write.
        let p = root.join("note.txt");
        write_file(&p, b"before");
        save_text_file(&p, "after").unwrap();
        assert_eq!(read_text_file(&p).unwrap(), "after");
        write_file(&p, &[0u8, 1, 2]);
        assert!(read_text_file(&p).is_err());

        assert!(delete_permanent(Path::new("/")).is_err());
    }

    #[test]
    fn tree_remove_and_insert_update_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        write_file(&root_path.join("a.txt"), b"12345");
        let mut node = scan_subtree(&root_path).unwrap();
        assert_eq!(node.size, 5);
        let extra = root_path.join("b.txt");
        write_file(&extra, b"1234567");
        let fresh = scan_subtree(&extra).unwrap();
        assert!(insert_into_tree(&mut node, &root_path, fresh));
        assert_eq!(node.size, 12);
        assert!(remove_from_tree(&mut node, &root_path.join("a.txt")));
        assert_eq!(node.size, 7);
        assert!(!remove_from_tree(&mut node, &root_path)); // root protected
    }

    #[test]
    fn remove_paths_from_tree_bulk() {
        let dir = tempfile::tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        write_file(&root_path.join("a.txt"), b"12345");
        std::fs::create_dir_all(root_path.join("sub")).unwrap();
        write_file(&root_path.join("sub/b.txt"), b"123");
        write_file(&root_path.join("sub/c.txt"), b"12");
        write_file(&root_path.join("keep.txt"), b"1");
        let mut node = scan_subtree(&root_path).unwrap();
        assert_eq!(node.size, 11);
        let set: std::collections::HashSet<PathBuf> = [
            root_path.join("a.txt"),
            root_path.join("sub"),
            root_path.clone(), // root itself must survive (as in remove_from_tree)
        ]
        .into_iter()
        .collect();
        assert!(remove_paths_from_tree(&mut node, &set));
        assert_eq!(node.size, 1, "only keep.txt remains, sizes recomputed once");
        assert!(node.find(&root_path.join("keep.txt")).is_some());
        assert!(node.find(&root_path.join("a.txt")).is_none());
        assert!(node.find(&root_path.join("sub/b.txt")).is_none());
        assert_eq!(node.path, root_path);
        // Empty / no-match sets report false and change nothing.
        assert!(!remove_paths_from_tree(&mut node, &std::collections::HashSet::new()));
        assert!(!remove_paths_from_tree(
            &mut node,
            &std::collections::HashSet::from([root_path.join("nope.txt")])
        ));
    }

    #[test]
    fn hash_archive_and_not_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = root.join("a.bin");
        let b = root.join("b.bin");
        let c = root.join("c.bin");
        write_file(&a, b"identical-bytes");
        write_file(&b, b"identical-bytes");
        write_file(&c, b"different-bytes!");
        assert_eq!(content_hash(&a), content_hash(&b));
        assert_ne!(content_hash(&a), content_hash(&c));
        assert!(content_hash(&root.join("missing")).is_none());
        // A plain closed temp file must not report as in-use.
        assert!(open_by(&a).is_empty(), "open_by: {:?}", open_by(&a));
        // Archive zips and leaves the original alone.
        if Path::new("/usr/bin/zip").exists() {
            let arch = root.join("archive");
            let zip = archive_to_zip(&a, &arch).unwrap();
            assert!(zip.exists() && fs::metadata(&zip).unwrap().len() > 0);
            assert!(a.exists(), "original must remain until caller trashes it");
        }
    }

    #[test]
    fn lsof_field_output_parses_paths_with_spaces() {
        // `lsof -n -P -F cn` shape: p<pid> / c<command> / n<path> lines.
        let text = "p123\ncCode\nn/Users/x/a file.txt\nn/Users/x/b.bin\np124\ncFinder\nn/Users/x/a file.txt\n";
        let map = parse_lsof_field_output(text);
        assert_eq!(
            map.get(Path::new("/Users/x/a file.txt")).unwrap(),
            &vec!["Code".to_string(), "Finder".to_string()]
        );
        assert_eq!(
            map.get(Path::new("/Users/x/b.bin")).unwrap(),
            &vec!["Code".to_string()]
        );
        assert!(parse_lsof_field_output("").is_empty());
        assert!(parse_lsof_field_output("\n\n").is_empty());
    }

    #[test]
    fn error_count_exceeds_stored_cap() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().to_path_buf();
            let mut locked: Vec<PathBuf> = Vec::new();
            for i in 0..260 {
                let d = root.join(format!("d{i}"));
                let inner = d.join("inner");
                fs::create_dir_all(&inner).unwrap();
                write_file(&inner.join("f.txt"), b"x");
                fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
                locked.push(d);
            }
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let res = scan(root.as_path(), ScanSettings::default(), &cancel, &mut |_| {});
            for d in &locked {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
            }
            // Running as root would bypass permissions — then there are no
            // errors and the cap logic can't be exercised. Accept either.
            if let Ok(res) = res {
                if res.error_count > 0 {
                    assert!(res.error_count > 200, "count {}", res.error_count);
                    assert_eq!(res.errors.len(), 200);
                }
            }
        }
    }

    #[test]
    fn partial_on_cancel_and_entry_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for i in 0..10 {
            write_file(&root.join(format!("f{i}.txt")), b"12345");
        }
        // Pre-set cancel: still returns a (partial) tree, not an error.
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let res = scan(root, ScanSettings::default(), &cancel, &mut |_| {}).unwrap();
        assert!(res.partial);
        assert_eq!(res.root.path, root);

        // Entry limit: partial, bounded node count.
        let cancel2 = std::sync::atomic::AtomicBool::new(false);
        let res2 = scan(
            root,
            ScanSettings {
                max_entries: 3,
                ..Default::default()
            },
            &cancel2,
            &mut |_| {},
        )
        .unwrap();
        assert!(res2.partial);
        let mut all = Vec::new();
        res2.root.walk(&mut all);
        assert!(all.len() <= 4, "nodes {}", all.len());

        // Normal scan is not partial.
        let cancel3 = std::sync::atomic::AtomicBool::new(false);
        let res3 = scan(root, ScanSettings::default(), &cancel3, &mut |_| {}).unwrap();
        assert!(!res3.partial);
        assert_eq!(res3.stats.files, 10);
    }

    #[test]
    fn trash_default_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("victim.txt");
        write_file(&p, b"bye");
        let dest = trash_path_default(&p).unwrap();
        assert!(!p.exists(), "original must be gone after trash");
        #[cfg(windows)]
        assert_eq!(dest, PathBuf::from("Recycle Bin"));
        #[cfg(not(windows))]
        {
            assert!(dest.exists(), "trashed copy should exist under ~/.Trash");
            let _ = fs::remove_file(&dest); // don't leave test litter in the real Trash
        }
    }

    #[test]
    fn removal_order_children_first() {
        let mut v = vec![
            PathBuf::from("/a"),
            PathBuf::from("/a/b/c.txt"),
            PathBuf::from("/a/b"),
            PathBuf::from("/x.txt"),
        ];
        sort_for_removal(&mut v);
        assert_eq!(v[0], PathBuf::from("/a/b/c.txt"));
        assert_eq!(v[1], PathBuf::from("/a/b"));
        // Root-level ties may order either way, but every parent must
        // come after all of its descendants.
        let pos = |p: &str| v.iter().position(|x| x == Path::new(p)).unwrap();
        assert!(pos("/a/b") < pos("/a"));
        assert!(pos("/a/b/c.txt") < pos("/a"));
    }

    #[test]
    fn category_and_disk_space() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("song.mp3"), b"x");
        write_file(&root.join("main.rs"), b"x");
        let node = scan_subtree(root).unwrap();
        assert_eq!(category_label(node.find(&root.join("song.mp3")).unwrap()), "Audio");
        assert_eq!(category_label(node.find(&root.join("main.rs")).unwrap()), "Code");
        if let Some((total, free)) = disk_space(root) {
            assert!(total > 0 && free <= total);
        }
    }
}
