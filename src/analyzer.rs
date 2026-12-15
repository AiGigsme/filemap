//! Delete/archive advisor: classifies scanned files with evidence so a
//! non-expert can tell "safe to remove" from "leave it alone".
//!
//! Every verdict carries human-readable reasons. Rules are ordered —
//! hard protections (system paths, app bundles, currently-open files)
//! always win over delete/archive hints. Duplicate detection groups by
//! size first, then a streaming content hash, so obviously-different
//! files are never hashed.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use crate::model::content_hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Regenerable / redundant — safe to move to Trash.
    Delete,
    /// Worth keeping, but zipping it away frees space / declutters.
    Archive,
    /// Uncertain — inspect manually, no one-click action offered.
    Caution,
    /// Protected by a rule (system, app bundle, in use, toolchain).
    Keep,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Delete => "Safe to delete",
            Verdict::Archive => "Safe to archive",
            Verdict::Caution => "Caution — review",
            Verdict::Keep => "Keep (protected)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnalyzerFile {
    pub path: PathBuf,
    pub size: u64,
    pub allocated: u64,
    pub mtime: Option<SystemTime>,
}

/// Why a candidate is flagged — the CleanUp view's filter chips
/// (Caches / Duplicates / Installers / Old & unused / …) group by this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CleanupKind {
    Cache,
    Duplicate,
    Installer,
    BuildOutput,
    RegenerableEnv,
    Log,
    Backup,
    OldLarge,
    Unknown,
}

impl CleanupKind {
    pub fn label(&self) -> &'static str {
        match self {
            CleanupKind::Cache => "Caches",
            CleanupKind::Duplicate => "Duplicates",
            CleanupKind::Installer => "Installers",
            CleanupKind::BuildOutput => "Build output",
            CleanupKind::RegenerableEnv => "Regenerable envs",
            CleanupKind::Log => "Logs",
            CleanupKind::Backup => "Backups",
            CleanupKind::OldLarge => "Old & unused",
            CleanupKind::Unknown => "Unknown",
        }
    }
    pub fn all() -> [CleanupKind; 8] {
        [
            CleanupKind::Cache,
            CleanupKind::Duplicate,
            CleanupKind::Installer,
            CleanupKind::OldLarge,
            CleanupKind::BuildOutput,
            CleanupKind::RegenerableEnv,
            CleanupKind::Log,
            CleanupKind::Backup,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub allocated: u64,
    pub age_days: Option<i64>,
    pub verdict: Verdict,
    pub kind: CleanupKind,
    pub reasons: Vec<String>,
    /// For duplicates: the copy kept, if this one is redundant.
    pub duplicate_of: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub candidates: Vec<Candidate>,
    /// Protected files that were large enough to matter (for the summary).
    pub kept_count: usize,
    pub kept_bytes: u64,
    pub delete_bytes: u64,
    pub archive_bytes: u64,
}

impl Analysis {
    /// Drop candidates at/under `removed` (after a trash/delete/archive
    /// action) and recompute totals, so the Analyzer list reflects the
    /// action immediately instead of showing stale entries.
    pub fn remove_under(&mut self, removed: &Path) {
        self.remove_paths(&std::collections::HashSet::from([removed.to_path_buf()]));
    }

    /// Bulk form of [`Self::remove_under`]: drop every candidate at or
    /// under any path in `removed` in ONE retain + ONE totals pass.
    /// (Per-item `remove_under` on a 3,175-file bulk Trash re-scanned
    /// all ~265k candidates 3,175 times on the UI thread.)
    pub fn remove_paths(&mut self, removed: &std::collections::HashSet<PathBuf>) {
        if removed.is_empty() {
            return;
        }
        self.candidates
            .retain(|c| !c.path.ancestors().any(|a| removed.contains(a)));
        self.recompute_totals();
    }

    fn recompute_totals(&mut self) {
        self.delete_bytes = 0;
        self.archive_bytes = 0;
        self.kept_count = 0;
        self.kept_bytes = 0;
        for c in &self.candidates {
            match c.verdict {
                Verdict::Keep => {
                    self.kept_count += 1;
                    self.kept_bytes = self.kept_bytes.saturating_add(c.size);
                }
                Verdict::Delete => {
                    self.delete_bytes = self.delete_bytes.saturating_add(c.size)
                }
                Verdict::Archive => {
                    self.archive_bytes = self.archive_bytes.saturating_add(c.size)
                }
                Verdict::Caution => {}
            }
        }
    }
}

pub struct AnalyzerOpts {
    /// Ignore files smaller than this (apparent bytes), except caches.
    pub min_size: u64,
    pub now: SystemTime,
    /// Lower-cased names of installed apps (from /Applications).
    pub installed_apps: Vec<String>,
    /// Max number of candidates to ask the in-use checker about.
    pub max_in_use_checks: usize,
}

impl Default for AnalyzerOpts {
    fn default() -> Self {
        Self {
            min_size: 50 * 1024 * 1024,
            now: SystemTime::now(),
            installed_apps: model_installed_apps(),
            max_in_use_checks: 200,
        }
    }
}

/// Names of apps in /Applications, lower-cased, ".app" stripped.
pub fn model_installed_apps() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/Applications") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            out.push(name.trim_end_matches(".app").to_string());
        }
    }
    out
}

const SYSTEM_PREFIXES: [&str; 8] = [
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/cores/",
    "/private/etc/",
    "/private/var/db/",
    "/Library/Apple/",
];

pub fn is_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    SYSTEM_PREFIXES.iter().any(|p| s.starts_with(p)) || s == "/System" || s == "/usr"
}

/// Any path component ending in `.app` (file lives inside an app bundle).
pub fn inside_app_bundle(path: &Path) -> bool {
    path.components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
}

fn age_days(now: SystemTime, mtime: Option<SystemTime>) -> Option<i64> {
    let m = mtime?;
    match now.duration_since(m) {
        Ok(d) => Some((d.as_secs() / 86_400) as i64),
        Err(_) => Some(0),
    }
}

fn ext_of(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn has_component(path: &Path, needle: &str) -> bool {
    path.components()
        .any(|c| c.as_os_str().to_string_lossy() == needle)
}

fn path_str(path: &Path) -> String {
    // Normalize to forward slashes: the needle checks below use
    // "/..." substrings, which never match Windows scan paths
    // (built with `\` separators) — that left protected model
    // stores unprotected (and hashed) on Windows.
    path.to_string_lossy().replace('\\', "/")
}

/// Why a file is protected (Keep), if any hard rule applies.
pub fn protected_reason(path: &Path) -> Option<String> {
    if is_system_path(path) {
        return Some("system location — part of macOS, never delete by hand".into());
    }
    if inside_app_bundle(path) {
        return Some("inside an app bundle (.app) — part of an installed program".into());
    }
    let s = path_str(path);
    for (needle, label) in [
        ("/.rustup/", "Rust toolchain (~/.rustup)"),
        ("/.cargo/registry/", "Rust cargo registry cache of crates in use by builds"),
        ("/site-packages/", "Python packages a program imports"),
        ("/dist-packages/", "Python packages a program imports"),
        // Content-addressed model stores: the hash IS the filename, and
        // manifests/other models may share the same blob. Deleting (or
        // zipping away) an individual blob corrupts the owning app.
        (
            "/.ollama/models/blobs/",
            "Ollama model blob (named by its SHA-256) — remove whole models with `ollama rm <model>`, never delete blobs by hand",
        ),
        (
            "/.ollama/models/manifests/",
            "Ollama model manifest (points at model blobs) — remove the model with `ollama rm <model>`",
        ),
        (
            "/huggingface/hub/",
            "Hugging Face cache blob (managed by the HF cache) — remove whole model folders / `huggingface-cli delete-cache`, not individual blobs",
        ),
        (
            "/.magnitude/models/",
            "Magnitude model-store blob — remove models through the Magnitude app/cache, not blob by blob",
        ),
        (
            "/.lmstudio/models/",
            "LM Studio model file — remove it from LM Studio (or delete the whole model folder)",
        ),
        (
            "/ComfyUI-Shared/models/",
            "ComfyUI shared model store — deleting breaks ComfyUI workflows that reference this model; retire it through ComfyUI if you mean to",
        ),
        ("/models/diffusion_models/", "diffusion-model store file — part of a model's weights; removing it breaks workflows/apps that reference it"),
        ("/models/checkpoints/", "model checkpoint store file — part of a model's weights; remove whole models through their app"),
        ("/models/loras/", "LoRA model store file — workflows referencing it will break if it's gone"),
        ("/models/controlnet/", "ControlNet model store file — workflows referencing it will break if it's gone"),
        ("/models/vae/", "VAE model store file — part of a model's weights"),
        ("/models/clip/", "CLIP/text-encoder model store file — part of a model's weights"),
        ("/models/unet/", "UNet model store file — part of a model's weights"),
        ("/models/embeddings/", "embedding model store file — part of a model's weights"),
        ("/_lima/_disks/", "Lima/Colima VM disk image — manage with `colima delete`/prune, never by hand"),
        ("/vm_bundles/", "app VM bundle disk (e.g. Claude desktop VM) — managed by that app"),
        ("/com.docker.docker/", "Docker Desktop VM disk — manage via Docker Desktop/prune"),
    ] {
        if s.contains(needle) {
            return Some(label.to_string());
        }
    }
    None
}

fn is_cache_path(path: &Path) -> Option<&'static str> {
    let s = path_str(path);
    if s.contains("/Library/Caches/") {
        return Some("macOS app cache (~/Library/Caches) — apps regenerate it");
    }
    if s.contains("/.Trash/") {
        return Some("already in the Trash");
    }
    for (comp, label) in [
        (".cache", "tool cache directory (.cache)"),
        ("__pycache__", "Python bytecode cache (__pycache__)"),
        (".pytest_cache", "pytest cache"),
        (".mypy_cache", "mypy cache"),
        (".tox", "tox environments (regenerable)"),
    ] {
        if has_component(path, comp) {
            return Some(label);
        }
    }
    if has_component(path, "target")
        && (has_component(path, "debug") || has_component(path, "release"))
    {
        return Some("Rust build output (target/debug|release) — `cargo build` regenerates it");
    }
    None
}

/// Plain-language explanation of a cache/build-output file: what it
/// is, which app/tool it belongs to, why deleting it is safe, and
/// the downside. Shown by the CleanUp view's ⓘ button and hover
/// text for Cache/BuildOutput candidates; `None` for other paths.
pub fn cache_explanation(path: &Path) -> Option<String> {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let after = |marker: &str| {
        comps
            .iter()
            .position(|c| c == marker)
            .and_then(|i| comps.get(i + 1))
            .cloned()
    };
    let s = path_str(path);
    if s.contains("/Library/Caches/") {
        let app = after("Caches").unwrap_or_else(|| "an app".to_string());
        return Some(format!(
            "macOS app cache for “{app}” (~/Library/Caches/{app}/…). Apps put temporary, rebuildable stuff here — downloaded installers and updates, browser/tool binaries, thumbnails, compiled helpers. Why safe to delete: none of it is your documents or settings, and the app recreates or re-downloads what it needs. Downside: first use afterwards may be slower, or need the internet to download again."
        ));
    }
    if s.contains("/.Trash/") {
        return Some(
            "Already in the Trash — this file was already deleted and is only waiting for the Trash to be emptied. Deleting it here just finishes the job (no app needs it).".into(),
        );
    }
    if has_component(path, "__pycache__") {
        return Some(
            "Python bytecode cache (__pycache__): compiled .pyc files Python generates from .py source so the next run starts faster. Why safe: Python rebuilds them automatically — deleting only makes the next run recompile (a moment slower). Your .py source files are untouched.".into(),
        );
    }
    if has_component(path, ".tox") {
        return Some(
            "tox test environment (.tox): a throwaway virtualenv tox creates to run tests. Why safe: `tox` recreates it on the next test run; the project source is untouched. Downside: recreating it takes a little time/network.".into(),
        );
    }
    if has_component(path, ".pytest_cache") {
        return Some(
            "pytest cache (.pytest_cache): pytest's own notes about previous test runs. Why safe: pytest recreates it and only uses it to remember things like the last failed tests.".into(),
        );
    }
    if has_component(path, ".mypy_cache") {
        return Some(
            "mypy cache (.mypy_cache): mypy's stored type-checking results. Why safe: mypy rebuilds it on the next type-check run (slower once, then fast again).".into(),
        );
    }
    if let Some(tool) = after(".cache") {
        return Some(format!(
            "Tool cache for “{tool}” (~/.cache/{tool}/…). Tools (pip, npm, huggingface, browsers…) park rebuildable downloads and intermediates here. Why safe: the tool re-downloads or rebuilds what it needs. Downside: first use afterwards may need the internet or take longer."
        ));
    }
    if has_component(path, "target")
        && (has_component(path, "debug") || has_component(path, "release"))
    {
        return Some(
            "Rust build output (target/debug or target/release): compiled binaries and intermediates from `cargo build`. Why safe: your source code is elsewhere — `cargo build` regenerates all of this. Downside: the next build recompiles from scratch, which can take minutes on big projects.".into(),
        );
    }
    None
}

fn has_seq(path: &Path, a: &str, b: &str) -> bool {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    comps.windows(2).any(|w| w[0] == a && w[1] == b)
}

/// Duplicate groups: (size, hash) -> paths. Only same-size files are hashed.
/// `progress(phase, done, total)` is called periodically (hashing can
/// read gigabytes on a whole-disk scan, so the UI needs a pulse);
/// returns `None` if `cancel` is set.
fn duplicate_map(
    files: &[&AnalyzerFile],
    min_hash_size: u64,
    progress: &dyn Fn(&str, usize, usize),
    cancel: &AtomicBool,
) -> Option<BTreeMap<(u64, u64), Vec<PathBuf>>> {
    let mut by_size: BTreeMap<u64, Vec<&AnalyzerFile>> = BTreeMap::new();
    for f in files {
        if f.size >= min_hash_size {
            by_size.entry(f.size).or_default().push(f);
        }
    }
    let total: usize = by_size
        .values()
        .filter(|g| g.len() > 1)
        .map(|g| g.len())
        .sum();
    let mut hashed = 0usize;
    let mut out: BTreeMap<(u64, u64), Vec<PathBuf>> = BTreeMap::new();
    for (_size, group) in by_size {
        if group.len() < 2 {
            continue;
        }
        for f in group {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(h) = content_hash(&f.path) {
                out.entry((f.size, h)).or_default().push(f.path.clone());
            }
            hashed += 1;
            if hashed % 64 == 0 || hashed == total {
                progress("hashing identical-size copies", hashed, total);
            }
        }
    }
    out.retain(|_, v| v.len() > 1);
    Some(out)
}

fn installer_match(path: &Path, installed_apps: &[String]) -> Option<String> {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    for app in installed_apps {
        if !app.is_empty() && stem.contains(app.as_str()) {
            return Some(app.clone());
        }
    }
    None
}

/// Classify every file. `in_use` returns process names holding the file
/// open (production: `lsof`); it's consulted only for the largest
/// delete/archive candidates, capped by `opts.max_in_use_checks`.
pub fn analyze_files(
    files: &[AnalyzerFile],
    opts: &AnalyzerOpts,
    in_use: &dyn Fn(&Path) -> Vec<String>,
) -> Analysis {
    analyze_files_with_progress(files, opts, in_use, &|_, _, _| {}, &AtomicBool::new(false))
        .unwrap_or_default()
}

/// Like [`analyze_files`], but reports `progress(phase, done, total)`
/// periodically (duplicate hashing, classification, in-use checks)
/// and returns `None` promptly when `cancel` is set, so a whole-disk
/// analysis can show live progress and be stopped instead of
/// appearing hung for minutes with no feedback.
pub fn analyze_files_with_progress(
    files: &[AnalyzerFile],
    opts: &AnalyzerOpts,
    in_use: &dyn Fn(&Path) -> Vec<String>,
    progress: &dyn Fn(&str, usize, usize),
    cancel: &AtomicBool,
) -> Option<Analysis> {
    let now = opts.now;
    // Protected files (model stores, toolchains, app bundles, system
    // paths) can never be verdict-Delete via the duplicate rule —
    // classification checks protection first — so hashing them is
    // pure waste (these are often the largest files in a scan).
    // Excluding them also keeps a local copy that merely matches a
    // protected store file from being flagged redundant.
    let dup_inputs: Vec<&AnalyzerFile> = files
        .iter()
        .filter(|f| protected_reason(&f.path).is_none())
        .collect();
    let dups = duplicate_map(&dup_inputs, 1_000_000, progress, cancel)?;
    // Which path is the "keeper" for each duplicate group: most recent
    // mtime wins (user-confirmed 2026-12-14: keep the newest-dated copy,
    // delete the older extra copies), then shortest path.
    // mtimes are indexed once in a HashMap: the previous linear
    // `files.iter().find(...)` per sort comparison cost
    // O(comparisons × files) — measured 31.7s for an 800-copy group
    // among 120k files in release, and minutes at home-scan scale.
    let mtime_map: HashMap<PathBuf, Option<SystemTime>> =
        files.iter().map(|f| (f.path.clone(), f.mtime)).collect();
    let mtime_of = |p: &Path| -> Option<SystemTime> { mtime_map.get(p).copied().flatten() };
    let mut keeper_of: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for (_k, group) in &dups {
        let mut sorted = group.clone();
        sorted.sort_by(|a, b| {
            mtime_of(b)
                .cmp(&mtime_of(a))
                .then_with(|| a.as_os_str().len().cmp(&b.as_os_str().len()))
        });
        if let Some(keeper) = sorted.first() {
            for extra in sorted.iter().skip(1) {
                keeper_of.insert(extra.clone(), keeper.clone());
            }
        }
    }

    let mut candidates: Vec<Candidate> = Vec::new();
    for (idx, f) in files.iter().enumerate() {
        if idx % 4096 == 0 {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            progress("classifying files", idx, files.len());
        }
        let age = age_days(now, f.mtime);
        let age_txt = match age {
            Some(d) => format!("not modified for {d} days"),
            None => "modification time unknown".into(),
        };
        let big_enough = f.size >= opts.min_size;
        let mut verdict: Option<Verdict> = None;
        let mut kind = CleanupKind::Unknown;
        let mut reasons: Vec<String> = Vec::new();
        let mut duplicate_of: Option<PathBuf> = None;

        if let Some(why) = protected_reason(&f.path) {
            verdict = Some(Verdict::Keep);
            reasons.push(why);
        } else if let Some(why) = is_cache_path(&f.path) {
            verdict = Some(Verdict::Delete);
            kind = if why.starts_with("Rust build output") {
                CleanupKind::BuildOutput
            } else {
                CleanupKind::Cache
            };
            reasons.push(why.into());
        } else if let Some(keeper) = keeper_of.get(&f.path) {
            verdict = Some(Verdict::Delete);
            kind = CleanupKind::Duplicate;
            duplicate_of = Some(keeper.clone());
            reasons.push(format!(
                "identical duplicate (same size + content hash) of {}",
                keeper.display()
            ));
            reasons.push("this copy is redundant — the most recent copy is kept".into());
        } else if ["dmg", "pkg", "iso", "msi"].contains(&ext_of(&f.path).as_str()) {
            kind = CleanupKind::Installer;
            let installed = installer_match(&f.path, &opts.installed_apps);
            if let Some(app) = installed {
                verdict = Some(Verdict::Delete);
                reasons.push(format!(
                    "installer image, and “{app}” is already installed in /Applications"
                ));
            } else if big_enough && age.map(|d| d >= 90).unwrap_or(false) {
                verdict = Some(Verdict::Archive);
                reasons.push(format!("installer image, {age_txt} — zip it away or delete"));
            } else if big_enough {
                verdict = Some(Verdict::Caution);
                reasons.push("installer image, but the app was not found in /Applications — it may still be waiting to be installed".into());
            }
        } else if has_component(&f.path, "node_modules") {
            kind = CleanupKind::RegenerableEnv;
            if big_enough {
                verdict = Some(if age.map(|d| d >= 90).unwrap_or(false) {
                    Verdict::Archive
                } else {
                    Verdict::Caution
                });
                reasons.push(format!(
                    "node_modules (regenerable with `npm install`), {age_txt}"
                ));
            }
        } else if has_component(&f.path, ".venv") || has_component(&f.path, "venv") {
            kind = CleanupKind::RegenerableEnv;
            if big_enough {
                verdict = Some(if age.map(|d| d >= 180).unwrap_or(false) {
                    Verdict::Archive
                } else {
                    Verdict::Caution
                });
                reasons.push(format!("Python virtual-env (recreatable), {age_txt}"));
            }
        } else if has_component(&f.path, ".next")
            || has_seq(&f.path, "build", "Release")
            || has_component(&f.path, "dist")
        {
            kind = CleanupKind::BuildOutput;
            if big_enough {
                verdict = Some(if age.map(|d| d >= 90).unwrap_or(false) {
                    Verdict::Archive
                } else {
                    Verdict::Caution
                });
                reasons.push(format!("build output folder, {age_txt}"));
            }
        } else if ext_of(&f.path) == "log" {
            kind = CleanupKind::Log;
            if age.map(|d| d >= 90).unwrap_or(false) && f.size >= 1_000_000 {
                verdict = Some(Verdict::Delete);
                reasons.push(format!("old log file, {age_txt}"));
            }
        } else if looks_like_backup(&f.path) && big_enough {
            kind = CleanupKind::Backup;
            verdict = Some(Verdict::Archive);
            reasons.push(format!(
                "looks like a backup/copy (name suggests it), {age_txt} — archive or trash after a glance"
            ));
        } else if big_enough {
            let in_downloads = has_component(&f.path, "Downloads")
                || has_component(&f.path, "Desktop");
            match age {
                Some(d) if d >= 365 => {
                    kind = CleanupKind::OldLarge;
                    verdict = Some(Verdict::Archive);
                    reasons.push(format!(
                        "large and untouched for {d} days — archive it (zip) to reclaim the space without losing it"
                    ));
                }
                Some(d) if d >= 180 && in_downloads => {
                    kind = CleanupKind::OldLarge;
                    verdict = Some(Verdict::Archive);
                    reasons.push(format!(
                        "old download, untouched for {d} days — archive or delete"
                    ));
                }
                Some(d) if d >= 180 => {
                    kind = CleanupKind::OldLarge;
                    verdict = Some(Verdict::Archive);
                    reasons.push(format!(
                        "no specific rule matched; large and untouched for {d} days — inspect, then archive if you don't need it handy"
                    ));
                }
                Some(d) if d < 30 => {
                    verdict = Some(Verdict::Caution);
                    reasons.push(format!(
                        "large but used recently ({d}d ago) — leave it alone for now"
                    ));
                }
                _ => {
                    verdict = Some(Verdict::Caution);
                    reasons.push(
                        "large, no rule matched — inspect before touching it".into(),
                    );
                }
            }
        }

        let Some(v) = verdict else { continue };
        candidates.push(Candidate {
            name: f.path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| f.path.display().to_string()),
            path: f.path.clone(),
            size: f.size,
            allocated: f.allocated,
            age_days: age,
            verdict: v,
            kind,
            reasons,
            duplicate_of,
        });
    }

    // In-use check (the "not part of a program / not in use" guarantee):
    // biggest delete/archive candidates first, capped.
    let mut to_check: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| matches!(c.verdict, Verdict::Delete | Verdict::Archive))
        .map(|(i, _)| i)
        .collect();
    to_check.sort_by_key(|&i| std::cmp::Reverse(candidates[i].size));
    to_check.truncate(opts.max_in_use_checks);
    let n_checks = to_check.len();
    for (done, i) in to_check.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        progress("checking open files", done, n_checks);
        let users = in_use(&candidates[i].path);
        if !users.is_empty() {
            candidates[i].verdict = Verdict::Keep;
            candidates[i].reasons = vec![format!(
                "currently open by: {} — in use right now, don't touch it",
                users.join(", ")
            )];
        }
    }

    // Sort: verdict group, then largest first.
    candidates.sort_by(|a, b| {
        a.verdict
            .cmp(&b.verdict)
            .then_with(|| b.size.cmp(&a.size))
    });
    let mut out = Analysis::default();
    for c in candidates {
        match c.verdict {
            Verdict::Keep => {
                out.kept_count += 1;
                out.kept_bytes = out.kept_bytes.saturating_add(c.size);
            }
            Verdict::Delete => out.delete_bytes = out.delete_bytes.saturating_add(c.size),
            Verdict::Archive => out.archive_bytes = out.archive_bytes.saturating_add(c.size),
            Verdict::Caution => {}
        }
        out.candidates.push(c);
    }
    let _ = Duration::ZERO;
    Some(out)
}

fn looks_like_backup(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    name.contains(".bak")
        || name.contains(" backup")
        || name.contains("-backup")
        || name.contains(" copy")
        || name.contains("_copy")
        || name.contains(" (1)")
        || name.contains(" (2)")
        || name.ends_with("~")
        || name.contains(".old")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn file(path: &Path, bytes: &[u8], age_days: i64) -> AnalyzerFile {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
        let now = SystemTime::now();
        AnalyzerFile {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            allocated: bytes.len() as u64,
            mtime: Some(now - Duration::from_secs((age_days.max(0) as u64) * 86_400)),
        }
    }

    fn opts(now_age: i64) -> AnalyzerOpts {
        AnalyzerOpts {
            min_size: 10,
            now: SystemTime::now() + Duration::from_secs((now_age.max(0) as u64) * 86_400),
            installed_apps: vec!["foo".into()],
            max_in_use_checks: 50,
        }
    }

    fn find<'a>(a: &'a Analysis, name: &str) -> Option<&'a Candidate> {
        a.candidates.iter().find(|c| c.name == name)
    }

    #[test]
    fn cache_and_duplicates_and_installer() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![
            file(&r.join("proj/__pycache__/m.pyc"), b"12345678901234567890", 5),
            file(&r.join("Downloads/Foo-1.2.dmg"), b"installer-bytes-here!!", 10),
            file(&r.join("a/report.pdf"), &vec![b'x'; 1_000_001], 400),
            file(&r.join("Downloads/report (1).pdf"), &vec![b'x'; 1_000_001], 2),
            file(&r.join("old/movie.mp4"), b"1234567890", 500),
            file(&r.join("new/big.zip"), b"1234567890abc", 1),
            file(&r.join("MyApp.app/Contents/MacOS/myapp"), b"binary-binary!!", 900),
        ];
        let a = analyze_files(&files, &opts(0), &|_| Vec::new());
        assert_eq!(find(&a, "m.pyc").unwrap().verdict, Verdict::Delete);
        assert_eq!(find(&a, "m.pyc").unwrap().kind, CleanupKind::Cache);
        assert_eq!(find(&a, "Foo-1.2.dmg").unwrap().kind, CleanupKind::Installer);
        let dmg = find(&a, "Foo-1.2.dmg").unwrap();
        assert_eq!(dmg.verdict, Verdict::Delete, "reasons: {:?}", dmg.reasons);
        // Identical pdfs: most recent copy wins — the Downloads copy
        // (age 2d) is kept, the older a/ copy (age 400d) is redundant.
        let dup = find(&a, "report.pdf").unwrap();
        assert_eq!(dup.verdict, Verdict::Delete);
        assert_eq!(
            dup.duplicate_of.as_deref(),
            Some(r.join("Downloads/report (1).pdf").as_path())
        );
        let orig = find(&a, "report (1).pdf").unwrap();
        assert_ne!(orig.verdict, Verdict::Delete);
        assert_eq!(find(&a, "movie.mp4").unwrap().verdict, Verdict::Archive);
        assert_eq!(find(&a, "movie.mp4").unwrap().kind, CleanupKind::OldLarge);
        assert_eq!(find(&a, "report.pdf").unwrap().kind, CleanupKind::Duplicate);
        assert_eq!(find(&a, "big.zip").unwrap().verdict, Verdict::Caution);
        assert_eq!(find(&a, "big.zip").unwrap().kind, CleanupKind::Unknown);
        assert_eq!(find(&a, "myapp").unwrap().verdict, Verdict::Keep);
    }

    #[test]
    fn in_use_protects_otherwise_deletable() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![file(&r.join("proj/__pycache__/m.pyc"), b"1234567890", 5)];
        let a = analyze_files(&files, &opts(0), &|_| vec!["Code".to_string()]);
        let c = find(&a, "m.pyc").unwrap();
        assert_eq!(c.verdict, Verdict::Keep);
        assert!(c.reasons[0].contains("Code"));
        assert!(a.delete_bytes == 0 && a.kept_count == 1);
    }

    #[test]
    fn uninstalled_installer_is_not_safe_delete() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![file(&r.join("Downloads/Zed-0.1.dmg"), b"1234567890ab", 5)];
        let a = analyze_files(&files, &opts(0), &|_| Vec::new());
        assert_eq!(find(&a, "Zed-0.1.dmg").unwrap().verdict, Verdict::Caution);
    }

    #[test]
    fn cache_explanations_name_owner_and_safety() {
        let app = cache_explanation(Path::new(
            "/Users/x/Library/Caches/ollama/updates/abc/Ollama-darwin.zip",
        ))
        .expect("Library/Caches path explained");
        assert!(app.contains("ollama"), "names the owning app: {app}");
        assert!(app.contains("Safe to delete") || app.contains("Why safe"), "{app}");

        let py = cache_explanation(Path::new("/x/proj/__pycache__/m.cpython-312.pyc"))
            .expect("__pycache__ explained");
        assert!(py.contains("Python"), "{py}");

        let tool =
            cache_explanation(Path::new("/Users/x/.cache/huggingface/hub/model.bin"))
                .expect(".cache path explained");
        assert!(tool.contains("huggingface"), "names the tool: {tool}");

        let rust = cache_explanation(Path::new("/x/proj/target/release/filemap"))
            .expect("target/release explained");
        assert!(rust.contains("cargo build"), "{rust}");

        assert!(cache_explanation(Path::new("/Users/x/Documents/report.pdf")).is_none());
        assert!(cache_explanation(Path::new("/Users/x/Downloads/movie.mp4")).is_none());
    }

    #[test]
    fn system_and_toolchain_paths_protected() {
        assert!(is_system_path(Path::new("/System/Library/CoreServices/x")));
        assert!(is_system_path(Path::new("/usr/bin/foo")));
        assert!(!is_system_path(Path::new("/Users/x/Downloads/foo")));
        assert!(protected_reason(Path::new("/Users/x/.rustup/toolchains/y")).is_some());
        assert!(protected_reason(Path::new("/Applications/Foo.app/Contents/x")).is_some());
        assert!(protected_reason(Path::new("/Users/x/Documents/notes.txt")).is_none());
        // Content-addressed model stores + VM disks from real scans:
        // Windows-style separators must match the "/" needles too.
        assert!(
            protected_reason(Path::new(r"C:\Users\x\models\diffusion_models\m.bin")).is_some(),
            "backslash path not protected"
        );
        for p in [
            "/Users/x/.ollama/models/blobs/sha256-30e51a7cb1cf1333b9e298b90b4c7790fe2572d8736b002482a0ac96328a2ffb",
            "/Users/x/.cache/huggingface/hub/models--m--x/blobs/abc123",
            "/Users/x/.magnitude/models/hub/models--m--x/blobs/lfs-sha256-69820c02ec",
            "/Users/x/.lmstudio/models/pub/model/file.gguf",
            "/Users/x/ComfyUI-Shared/models/diffusion_models/minimax_h3_fl2va_pruned_int8_convrot.safetensors",
            "/Users/x/ComfyUI/models/checkpoints/model.safetensors",
            "/Users/x/project/models/loras/style.safetensors",
            "/Users/x/.colima/_lima/_disks/colima/datadisk",
            "/Users/x/Library/Application Support/Claude/vm_bundles/claudevm.bundle/rootfs.img",
        ] {
            assert!(protected_reason(Path::new(p)).is_some(), "not protected: {p}");
        }
    }

    #[test]
    fn remove_under_prunes_and_recomputes() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![
            file(&r.join("__pycache__/a.pyc"), b"1234567890", 1),
            file(&r.join("old/b.mp4"), b"1234567890", 800),
        ];
        let mut a = analyze_files(&files, &opts(0), &|_| Vec::new());
        assert_eq!(a.delete_bytes, 10);
        a.remove_under(&r.join("__pycache__/a.pyc"));
        assert_eq!(a.delete_bytes, 0);
        assert!(find(&a, "a.pyc").is_none());
        assert_eq!(a.archive_bytes, 10);
        // Removing a parent dir prunes everything beneath it.
        a.remove_under(&r.join("old"));
        assert!(a.candidates.is_empty());
        assert_eq!(a.archive_bytes, 0);
    }

    #[test]
    fn remove_paths_bulk_prunes_and_recomputes_once() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![
            file(&r.join("__pycache__/a.pyc"), b"1234567890", 1),
            file(&r.join("old/b.mp4"), b"1234567890", 800),
            file(&r.join("old/c.mp4"), b"1234567890", 800),
            file(&r.join("keep/d.mp4"), b"1234567890", 800),
        ];
        let mut a = analyze_files(&files, &opts(0), &|_| Vec::new());
        let before = a.candidates.len();
        let set: std::collections::HashSet<PathBuf> = [
            r.join("__pycache__/a.pyc"),
            r.join("old"),
        ]
        .into_iter()
        .collect();
        a.remove_paths(&set);
        assert_eq!(a.candidates.len(), before - 3, "bulk prune drops exact + under-dir");
        assert!(find(&a, "d.mp4").is_some(), "unrelated candidate survives");
        assert_eq!(a.archive_bytes, 10, "totals recomputed after bulk prune");
        assert_eq!(a.delete_bytes, 0);
        a.remove_paths(&std::collections::HashSet::new());
        assert_eq!(a.archive_bytes, 10, "empty set is a no-op");
    }

    #[test]
    fn cancelled_analysis_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let files = vec![file(&dir.path().join("a.bin"), b"0123456789", 1)];
        let cancel = AtomicBool::new(true);
        let out =
            analyze_files_with_progress(&files, &opts(0), &|_| Vec::new(), &|_, _, _| {}, &cancel);
        assert!(out.is_none(), "pre-set cancel must abort the analysis");
    }

    #[test]
    fn progress_reports_and_protected_files_are_not_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let big = vec![b'x'; 1_000_001];
        // Two identical normal copies (newest = keeper) ...
        let files = vec![
            file(&r.join("a/copy1.bin"), &big, 2),
            file(&r.join("b/copy2.bin"), &big, 1),
            // ... plus an identical protected model-store copy, which
            // must be excluded from hashing work entirely.
            file(&r.join("models/diffusion_models/copy3.bin"), &big, 0),
        ];
        let seen = std::cell::RefCell::new(Vec::new());
        let cancel = AtomicBool::new(false);
        let a = analyze_files_with_progress(
            &files,
            &opts(0),
            &|_| Vec::new(),
            &|phase, done, total| {
                seen.borrow_mut().push((phase.to_string(), done, total));
            },
            &cancel,
        )
        .expect("analysis should complete");
        let seen = seen.into_inner();
        let hashing = seen
            .iter()
            .filter(|(ph, _, _)| ph.contains("hashing"))
            .collect::<Vec<_>>();
        assert!(
            !hashing.is_empty(),
            "no hashing progress reported: {seen:?}"
        );
        assert_eq!(
            hashing[0].2, 2,
            "only the 2 unprotected copies should be hashed (protected copy excluded): {seen:?}"
        );
        let keeper = find(&a, "copy2.bin").unwrap();
        assert_ne!(keeper.verdict, Verdict::Delete, "newest copy is the keeper");
        let dup = find(&a, "copy1.bin").unwrap();
        assert_eq!(dup.verdict, Verdict::Delete);
        assert_eq!(
            dup.duplicate_of.as_deref(),
            Some(r.join("b/copy2.bin").as_path())
        );
        let protected = find(&a, "copy3.bin").unwrap();
        assert_eq!(protected.verdict, Verdict::Keep);
    }

    #[test]
    fn keeper_selection_with_many_files_picks_newest() {
        // Regression shape for the quadratic keeper sort: many filler
        // files first, then a scrambled-mtime duplicate group.
        // Pre-fix this took 31.7s in release at 800 copies / 120k
        // fillers (linear mtime scan per comparison); with the HashMap
        // index it is bounded by hashing the copies alone.
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let mut files: Vec<AnalyzerFile> = (0..60_000)
            .map(|i| AnalyzerFile {
                path: r.join(format!("filler/f{i}.bin")),
                size: 5,
                allocated: 5,
                mtime: Some(SystemTime::now()),
            })
            .collect();
        let now = SystemTime::now();
        for i in 0..120u64 {
            let p = r.join(format!("dup/copy{i}.bin"));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(1_000_001).unwrap();
            drop(f);
            let rank = i.wrapping_mul(2654435761) % 120;
            files.push(AnalyzerFile {
                path: p,
                size: 1_000_001,
                allocated: 1_000_001,
                mtime: Some(now - Duration::from_secs(rank * 3600)),
            });
        }
        let t = std::time::Instant::now();
        let a = analyze_files(&files, &opts(0), &|_| Vec::new());
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "keeper selection regressed to quadratic behavior: {:?}",
            t.elapsed()
        );
        let deletes: Vec<&Candidate> = a
            .candidates
            .iter()
            .filter(|c| c.verdict == Verdict::Delete)
            .collect();
        assert_eq!(deletes.len(), 119, "all but the keeper copy are redundant");
        let keeper = deletes[0].duplicate_of.clone().expect("keeper recorded");
        assert!(
            deletes
                .iter()
                .all(|c| c.duplicate_of.as_ref() == Some(&keeper)),
            "every redundant copy must point at the same keeper"
        );
    }

    #[test]
    fn totals_add_up() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let files = vec![
            file(&r.join("__pycache__/a.pyc"), b"1234567890", 1),
            file(&r.join("old/b.mp4"), b"1234567890", 800),
        ];
        let a = analyze_files(&files, &opts(0), &|_| Vec::new());
        assert_eq!(a.delete_bytes, 10);
        assert_eq!(a.archive_bytes, 10);
    }
}
