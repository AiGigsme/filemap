# FileMap — visual disk & file manager (Rust)

A standalone Rust/egui app (sibling of the Forge editor in the parent
directory; it does not modify Forge) that scans a hard drive or folder and
**maps everything by size**: a squarified treemap where each rectangle's
area is proportional to file size, colored by type, including hidden
files. Click any block to inspect the file's *actual* settings —
permissions (`rwxrwxrwx` + octal, owner/group/other), uid:gid, hidden
state (dotfile and macOS `chflags` flag), symlink target, apparent and
on-disk size, and modified/created timestamps — and manage it:

- **Open** (default app), **Reveal** in Finder
- **Edit text** in the built-in editor (UTF-8 up to 5 MiB, atomic save
  preserving permissions, ⌘S); binary/oversized files say so and use Open
- **Rename** inline (F2), **Duplicate**, **Copy to… / Move to…** folder
- **Create** new file / new folder in the current directory
- **Chmod**: nine r/w/x checkboxes (owner/group/other), setuid/setgid/
  sticky bits preserved; applied immediately
- **Hidden flag** toggle (`chflags hidden/nohidden` on macOS)
- **Move to Trash** (undoable — `~/.Trash` on macOS/Linux, Recycle Bin on
  Windows) or **Delete permanently** (extra confirmation checkbox) — both
  behind a confirmation dialog; deleting `/` is refused. On Windows the
  Unix chmod/hidden-flag editor is replaced by an explanation (ACLs live
  in Explorer Properties → Security). `Delete` key opens Trash confirmation.

## Install

Prebuilt assets are attached to each [GitHub Release](https://github.com/AiGigsme/filemap/releases)
(tag-driven workflow: DMG + Linux tarball + Windows zip + checksums):

- **macOS:** open `FileMap-macOS.dmg`, drag `FileMap.app` to Applications.
  Ad-hoc signed (not yet notarized) — first launch: right-click → Open.
- **Linux:** `sudo apt install ./filemap_<ver>_linux-x86_64.deb`, or extract
  `filemap-linux-x86_64.tar.gz` and run `./filemap` (needs GTK/Wayland or
  X11 runtime libs). Desktop entry + icon included in both.
- **Windows:** run `FileMap-Windows-Setup.exe` (installer), or extract
  `filemap-windows-x86_64.zip` and run `filemap.exe` portably
  (unsigned — SmartScreen: More info → Run anyway).
- **From source:** `cargo build --release` (Rust ≥1.85), binary in
  `target/release/`.

## Views

- **🗺 Treemap** — nested rectangles, area ∝ size. Hover shows path,
  size/% of root, permissions, modified time. Click selects; double-click
  a folder drills in, double-click a file opens it. Hidden files dimmed.
- **📁 Folders** — classic folder browser: only the current folder's
  contents, subfolders with recursive total sizes and file/folder counts,
  sortable, double-click to descend, ☑ bulk select + same bulk actions,
  single-click loads the Inspector (with verdict badge).
- **📃 Files** — full table (name, size, % of root, type, modified,
  permissions, owner, hidden) sortable by name/size/modified/permissions,
  with text filter and ☑ multi-select bulk actions (Trash / Archive+Trash /
  Delete permanently, all confirmed, children-before-parents). Renders the
  first 3000 matches; refine to see more.
- **⬆ Largest** — biggest files in the current folder with proportional
  bars; click a colored bar to jump to Files filtered by that format
  (where bulk-select delete lives).
- **🧩 Types** — size by extension; click an extension row/bar to filter
  map/lists by that format, or a color-code chip to filter by category
  (Image/Video/Audio/Code/Doc/Archive/…); click again to clear.
- **🧹 CleanUp** (Analyzer) — cleanup advice with evidence: **Safe to delete**
  (caches, identical duplicates by size+content-hash, installers for apps
  already in `/Applications`, stale logs), **Safe to archive** (large
  untouched files — zips to `~/FileMapArchive`, original to Trash),
  **Caution** (inspect first, no one-click action), and **Kept/protected**
  (system paths, files inside `.app` bundles, toolchain/Python-package
  dirs, and anything currently open per `lsof`). Every row shows its
  reasons and category; filter chips at the top browse by type
  (Caches / Duplicates / Installers / Old & unused / Build output / …)
  with per-type counts and reclaimable sizes. Trash/Archive actions
  always confirm first. Headless:
  `./target/release/filemap --analyze ~/Downloads 10`.

- **🤖 Ollama + AI** — two halves:
  - *Manager:* lists models from the local Ollama server (size, age,
    digest), bulk-select by age/size (“Select old candidates”), and removes
    them **through `DELETE /api/delete`** after a confirmation that lists
    every model — the server deletes only unshared blobs, so shared
    `sha256-*` layers survive until their last model goes. FileMap never
    touches `~/.ollama/models/blobs/` files directly.
  - *Ask Ollama:* chat with any installed model (default: a `qwen3-coder`
    if present) with optional context (scan stats, Analyzer verdicts,
    model inventory). System prompt is advisory-only: no commands are run
    from its output, and it is instructed never to suggest hand-deleting
    blobs. Headless: `./target/release/filemap --ollama-list` and
    `./target/release/filemap --ollama-ask "…question" [model]`.
    Server address defaults to `$OLLAMA_HOST` or `http://127.0.0.1:11434`;
    if it can't connect, run `ollama serve`.

Click affordances: buttons do things, plain text never does; the cursor
turns into a hand over clickable blocks/rows; inapplicable buttons (e.g.
Up at the scan root) are greyed out with a hover explanation; the
Inspector's **← Back to list** returns to the Files table for the
selected file's folder, **✕ Clear selection** just deselects, and the
toolbar **← Back** retraces folder drilling.

Toolbar: scan path + Browse, one-click volume buttons (`/`, `$HOME`,
`/Volumes/*`), Show-hidden toggle, apparent vs on-disk (blocks) size,
breadcrumb navigation, min-size/type filters (Settings), live progress
and cancel. Scan warnings (e.g. permission-denied) are listed, not fatal.

## Run

```bash
cargo run --release -- /          # scan whole disk at startup (can take a while)
cargo run --release -- ~/Downloads
cargo run                         # welcome screen, pick a drive
./target/release/filemap --self-test-scan ~/Downloads 3   # headless summary
./target/release/filemap --help
```

Settings (show hidden, include hidden/symlink-following at scan time,
size metric, max depth, minimum displayed size) persist automatically to
`~/.filemap/settings.json`.

## Safety / behavior notes

- Scanning never follows symlinks unless enabled in Settings (loop-guarded
  by ancestor canonical paths); unreadable entries are recorded and skipped.
- Directory sizes are the sum of children; zero-size files appear in
  Files/Largest but have no area in the treemap.
- After rename/copy/move/create/delete, the in-memory tree is updated
  (no full re-scan needed); `⟳ Re-scan` refreshes from disk.
- Trash moves use rename with cross-volume copy+remove fallback.

## Publishing on macOS (first-use checklist)

`./scripts/package-macos.sh` builds `dist/FileMap.app` + `dist/FileMap.dmg`
(ad-hoc signed by default). What decides whether a stranger's first launch
succeeds:

1. **Gatekeeper** — an ad-hoc/no identity build opens only after
   right-click → Open / “Open Anyway”, which reads as *rejected*. Silent
   first launch requires a paid Apple Developer ID: install a
   “Developer ID Application” certificate, then re-run with
   `CODESIGN_IDENTITY=… NOTARIZE=1 APPLE_ID=… TEAM_ID=… APP_PASSWORD=…`
   (hardened-runtime signing + `notarytool` + staple, handled by the script).
   The Mac this was built on has no signing identity (`security
   find-identity` → 0), so its builds are ad-hoc only.
2. **Not the Mac App Store** — sandboxing is incompatible with scanning
   arbitrary paths and shelling out to `lsof`/`zip`/`chflags`. Distribute
   directly (DMG/zip), never via the App Store.
3. **Full Disk Access (TCC)** — a first whole-home scan hits protected
   folders; FileMap counts them (not just the first 200 shown) and the
   ⚠ errors window now walks the user through granting access + re-scan.
4. **No Rust required** for end users — the `.app` is self-contained.
   (Local-only networking: the sole outbound call is to Ollama on
   loopback when the user opens that tab; no analytics/other telemetry.)

Also included: a generated treemap-tile app icon (`scripts/make-icon.py`
→ `assets/AppIcon.icns`, bundled by the packaging script), partial
results when a scan is cancelled or hits the entry limit (Settings →
max entries, default 1M, protects memory on pathological trees), an
update checker (Settings → update check URL expects JSON
`{version,url,notes}`; downloads/installs stay manual clicks), and
cross-platform CI (`.github/workflows/filemap.yml`: macOS/Linux/Windows
build + tests + headless smoke — all three green on GitHub Actions;
the Linux job is why eframe enables `x11`/`wayland` features there).

Remaining gaps (honest list): notarization needs your paid Developer ID
(see above); whole-home first scans can still take tens of seconds on
cold caches (progress + Cancel shown, partial tree kept); Linux/Windows
binaries are CI-built and GUI-startup-smoked headlessly, but only macOS
has been hand-run interactively; updates are check-and-open-download-page,
not silent auto-install (by design).

## Test

```bash
cargo test   # 30 tests: treemap areas, perms, formatting, scan (hidden/symlink/
             # sizes, >200 error counting, partial-on-cancel/entry-limit),
             # file ops in temp dirs, analyzer verdicts, Ollama HTTP/tag/chat-model
             # picking, update JSON/version compare
```
