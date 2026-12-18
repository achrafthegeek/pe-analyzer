# ROADMAP: pe-analyzer

A static PE analyzer in Rust with a desktop GUI. It aims for **PE-bear**'s header and hex navigation, **pestudio**'s triage indicators, and **PortEx Analyzer**'s anomaly detection and file visualization.

> Rule zero: this tool only **reads** bytes. It never loads, maps or executes a sample.

## Target feature set

| Feature | Inspired by | Phase |
|---|---|---|
| DOS / Rich / File / Optional headers, data directories | all three | 1 |
| Sections, RVA⇄offset, imports, exports | all three | 1 |
| Panic-free parsing of malformed and hostile files | PortEx | 1 |
| Desktop GUI: tree navigation, tables, hex view with click-to-highlight | PE-bear | 2 |
| Hashes, imphash, entropy, strings, overlay | pestudio / PortEx | 3 |
| Anomaly detection (structural oddities) | PortEx | 3 |
| Indicators: suspicious APIs, W+X sections, missing mitigations, ATT&CK tags | pestudio | 3 |
| Resources, Rich header, TLS callbacks, debug/PDB, .NET flag, Authenticode presence | all three | 4 |
| Entropy/structure image of the file layout | PortEx | 4 |
| Packer signature scan (PEiD-style) | PortEx / PEiD | 4 |
| JSON / Markdown report export, CLI | — | 4 |
| CI, fuzzing, releases, README with GIF | portfolio | 5 |

Out of scope for now: editing or rebuilding PEs (PE-bear can), and network lookups such as VirusTotal. If you add those later, make them opt-in and send hashes only, never the file.

---

## Architecture

```
pe-analyzer/
├── Cargo.toml                 # [workspace] only
├── crates/
│   ├── core/   (pe-core)      # bytes -> PeFile. No I/O, no printing, no UI, never panics
│   ├── cli/    (pe-cli)       # clap front-end, text + JSON output
│   └── gui/    (pe-gui)       # eframe/egui desktop app
└── crates/core/tests/fixtures # small benign PEs you build yourself
```

Design decisions you should be able to defend in an interview:

1. **The core gets `&[u8]` and returns an owned `PeFile`.** You can parse zero-copy (`PeFile<'a>` borrowing the buffer), but then the GUI has to store the buffer and a struct that borrows it in the same app struct. That self-referential problem is exactly what you don't want to fight while learning egui. Owned structs with `String`/`Vec` cost a few allocations and are simpler everywhere. Mention that you considered the trade-off.
2. **Two levels of failure:**
   - `Result<PeFile, PeError>` is a hard error, only when there is no usable PE: no MZ, no PE signature, `e_lfanew` out of range.
   - `PeFile.anomalies: Vec<Anomaly>` holds everything else. A corrupt import table is a *finding*, not a reason to throw away the headers. This is how PortEx behaves, and it is what an analyst wants.
3. **Your own parser; `lief` only in tests.** Hand parsing is what makes the project worth showing. `lief` (already in your lockfile) becomes a `[dev-dependency]` that your tests compare against.
4. **Every displayed value keeps its file offset and size**, so any view can link to the hex view. Model that early (step 1.3); it is the core of the PE-bear experience.

Crates you'll use: `thiserror`, `clap` (derive), `serde` + `serde_json`, `md-5`, `sha2`, `eframe` / `egui` / `egui_extras` 0.38, `rfd`, later `iced-x86`. Dev only: `lief`, `proptest`, `cargo-fuzz`.

---

## Phase 0 — Reset the repo (one evening)

Your current state: commit `bee6338` put `lief` into `main.rs` (now a stub), and your hand parser is in `src/parse.rs`. `crates/{core,cli,gui}` exist but are empty.

- [ ] Create the crates: `cargo init --lib --name pe-core crates/core`, `cargo init --name pe-cli crates/cli`, `cargo init --name pe-gui crates/gui`. Don't name the package `core`: it clashes with the `core` crate.
- [ ] Turn the root `Cargo.toml` into a virtual manifest:
  ```toml
  [workspace]
  resolver = "3"
  members = ["crates/core", "crates/cli", "crates/gui"]

  [workspace.package]
  edition = "2024"
  license = "MIT OR Apache-2.0"

  [workspace.dependencies]
  pe-core = { path = "crates/core" }
  thiserror = "2"
  serde = { version = "1", features = ["derive"] }
  ```
  Member crates then write `thiserror.workspace = true`, so versions live in one place.
- [ ] Move `src/parse.rs` into `crates/core/src/`, delete the root `src/`, and move `lief` to `pe-core`'s `[dev-dependencies]`.
- [ ] Add `rustfmt.toml` (can be empty) and run `cargo clippy --workspace` once to see the baseline.

**Done when:** `cargo build --workspace` and `cargo test --workspace` pass. Commit: `restructure into workspace`.

---

## Phase 1 — A parser that can't be crashed (`pe-core`)

Rust focus: error types, slices, checked arithmetic, iterators, modules, unit tests.

### 1.1 A bounds-checked reader

Your current `read_u16/u32/u64` is a good start. Two problems remain: callers do `e_lfanew + 24` in `u32` (which panics on overflow in debug builds), and `.unwrap_or_default()` turns "out of bounds" into `0`. Replace them with a small cursor type:

```rust
// crates/core/src/reader.rs
#[derive(Clone, Copy)]
pub struct Reader<'a> { data: &'a [u8] }

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self { Self { data } }
    pub fn len(&self) -> usize { self.data.len() }

    pub fn bytes(&self, off: usize, len: usize) -> Result<&'a [u8], PeError> {
        let end = off.checked_add(len).ok_or(PeError::OutOfBounds { off, len })?;
        self.data.get(off..end).ok_or(PeError::OutOfBounds { off, len })
    }
    pub fn u16(&self, off: usize) -> Result<u16, PeError> {
        Ok(u16::from_le_bytes(self.bytes(off, 2)?.try_into().unwrap())) // len is exactly 2
    }
    // u8, u32, u64 the same way.

    /// NUL-terminated ASCII string, at most `max` bytes (DLL names, function names).
    pub fn cstr(&self, off: usize, max: usize) -> Result<String, PeError> {
        let tail = self.data.get(off..).ok_or(PeError::OutOfBounds { off, len: 1 })?;
        let s = &tail[..tail.len().min(max)];
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        Ok(String::from_utf8_lossy(&s[..end]).into_owned())
    }
}
```

The `.unwrap()` here is fine because it can't fail. Leave a comment saying so, and add `#![deny(clippy::unwrap_used)]` with a local `#[allow]` on these lines to make the rule explicit.

```rust
// crates/core/src/error.rs
#[derive(Debug, thiserror::Error)]
pub enum PeError {
    #[error("read of {len} bytes at {off:#x} is out of bounds")]
    OutOfBounds { off: usize, len: usize },
    #[error("no MZ signature")]
    NoMz,
    #[error("e_lfanew {0:#x} points outside the file")]
    BadLfanew(u32),
    #[error("no PE\\0\\0 signature at {0:#x}")]
    NoPeSig(usize),
    #[error("unknown optional header magic {0:#x}")]
    BadMagic(u16),
}
```

Rule from here on: **convert to `usize` at the boundary and do arithmetic with `checked_add` or through `Reader`.**

**Done when:** unit tests for an empty slice, a 1-byte file, `e_lfanew = 0xFFFF_FFFF` and a file cut off mid-header all return `Err` without panicking.

### 1.2 Headers as structs

Replace the `get_*` free functions (each one re-reads `e_lfanew`) with one struct per header, each with `fn parse(r: Reader, off: usize) -> Result<Self, PeError>`:

```rust
pub struct DosHeader   { pub e_magic: u16, pub e_lfanew: u32 }
pub struct FileHeader  { pub machine: u16, pub number_of_sections: u16, pub time_date_stamp: u32,
                         pub pointer_to_symbol_table: u32, pub number_of_symbols: u32,
                         pub size_of_optional_header: u16, pub characteristics: u16 }
pub enum   PeKind      { Pe32, Pe32Plus }
pub struct OptionalHeader {
    pub kind: PeKind, pub address_of_entry_point: u32, pub image_base: u64, // u64 for both kinds
    pub section_alignment: u32, pub file_alignment: u32, pub size_of_image: u32,
    pub size_of_headers: u32, pub checksum: u32, pub subsystem: u16, pub dll_characteristics: u16,
    pub number_of_rva_and_sizes: u32, pub data_directories: Vec<DataDirectory>,
}
pub struct DataDirectory { pub rva: u32, pub size: u32 }
```

Existing bugs to fix on the way:
- `get_optional_header` returns `e_lfanew + 18`, which is `Characteristics`. The optional header starts at `e_lfanew + 24`. Your `get_optional_header_size` only works because `18 + 2 = 20` happens to be correct.
- `PeHeader.machine` stores the optional header *magic*. Machine is `FileHeader.machine`.
- `TimeDateStamp == 0` is valid: reproducible builds, and many Delphi/Go binaries. It isn't an error. Display reproducible-build hashes as "not a date".

PE32 / PE32+ differences are confined to a few offsets: `ImageBase` (28 as u32 / 24 as u64), the stack/heap sizes (u32 / u64), and the start of the data directories (96 / 112). Write one `parse` with `match kind` for those fields, not two copies.

Edge cases a malware analyst will hit, which the parser must survive and later report as anomalies:
- `NumberOfRvaAndSizes` > 16: the loader caps it at 16, so do the same. < 16: the missing directories are absent, not zero.
- `SizeOfOptionalHeader` not matching the magic's size: the section table still starts at `e_lfanew + 24 + SizeOfOptionalHeader`, so trust that value for the section table.
- `e_lfanew` pointing *into* the DOS header (tiny/hand-crafted PEs): allowed.
- `NumberOfSections == 0`, or more than 96: legal-ish versus suspicious.

Unit test against your sample (values from its hex dump):

| Field | Expected |
|---|---|
| `e_lfanew` | `0x40` |
| `machine` / `number_of_sections` | `0x14c` / `3` |
| `time_date_stamp` | `0x46758DE6` (2007-06-17 19:39:18 UTC) |
| `kind` / `address_of_entry_point` / `image_base` | `Pe32` / `0x8130` / `0x400000` |
| `subsystem` | `2` (Windows GUI) |
| import directory | RVA `0x8000`, size `0x130` |
| first section name | `.MPRESS1` (section table at `0x138`) |

The sample is gitignored, so mark that test `#[ignore]` and run it with `cargo test -- --ignored`. CI uses the fixtures from 1.6.

### 1.3 Fields with offsets (needed by the GUI from day one)

Each header can describe itself as rows that the CLI prints and the GUI turns into a table linked to the hex view:

```rust
pub struct Field {
    pub name: &'static str,
    pub offset: usize,   // absolute file offset
    pub size: usize,
    pub value: u64,
    pub note: String,    // "IMAGE_FILE_MACHINE_I386", "2007-06-17 19:39:18", flag names...
}
pub trait Describe { fn fields(&self) -> Vec<Field>; }
```

For this, the header structs need to remember their own base offset (add `pub offset: usize`). Write flag decoders as small functions that return `Vec<&'static str>` for `Characteristics`, `DllCharacteristics` and section characteristics, and put them in `note`. The `bitflags` crate is fine; hand-written is also fine and teaches more.

### 1.4 Sections and address conversion

```rust
pub struct Section {
    pub offset: usize,            // of the 40-byte header
    pub name: String,             // 8 bytes, trim NULs, from_utf8_lossy
    pub name_raw: [u8; 8],        // keep the raw bytes: names can be junk on purpose
    pub virtual_size: u32, pub virtual_address: u32,
    pub size_of_raw_data: u32, pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}
```

(Your current `u64` + `swap_bytes` + `to_be_bytes` round trip just becomes `r.bytes(off, 8)?`.)

RVA⇄offset, including the Windows loader rules that hand-crafted samples abuse:

```rust
impl PeFile {
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.optional.size_of_headers { return Some(rva as usize); }
        self.sections.iter().find_map(|s| {
            let delta = rva.checked_sub(s.virtual_address)?;
            let raw_start = s.pointer_to_raw_data & !0x1ff;           // loader rounds down to 512
            // VirtualSize 0 means "use SizeOfRawData"; bytes past VirtualSize aren't mapped.
            let vsize = if s.virtual_size == 0 { s.size_of_raw_data } else { s.virtual_size };
            let raw_len = s.size_of_raw_data.min(vsize);
            (delta < raw_len).then(|| raw_start as usize + delta as usize)
        })
    }
    pub fn offset_to_rva(&self, off: usize) -> Option<u32> { /* the inverse; used by the hex view */ }
}
```

An RVA that falls inside a section's virtual size but past its raw data (BSS, or an MPRESS/UPX section with raw size 0) returns `None`: those bytes are zero-filled at runtime and aren't in the file. Show "not in file" in the UI instead of an error.

**Done when:** sections for the sample and both fixtures match `x86_64-w64-mingw32-objdump -h`.

### 1.5 Imports, exports, and the walking pattern

**Imports** (dir 1): 20-byte descriptors (`OriginalFirstThunk`@0, `Name`@12, `FirstThunk`@16) ending in an all-zero descriptor. Thunks are 4 or 8 bytes. If the ordinal flag (`0x8000_0000` or `0x8000_0000_0000_0000`) is set, take the low 16 bits; otherwise the thunk is the RVA of a hint (u16) followed by a name.

```rust
pub struct ImportedDll { pub name: String, pub functions: Vec<ImportedFn>, pub descriptor_offset: usize }
pub enum ImportedFn { ByName { hint: u16, name: String, thunk_rva: u32 }, ByOrdinal { ordinal: u16, thunk_rva: u32 } }
```

Practical points:
- Use `OriginalFirstThunk`, and fall back to `FirstThunk` when it's 0 (old Borland linkers). Report the fallback as an anomaly.
- **Cap every loop** (e.g. 4,096 DLLs, 65,536 thunks per DLL, 256-byte names). Packers and fuzzers will hand you circular or endless tables.
- Parse each descriptor separately. If one fails, push an `Anomaly` and continue, so one bad DLL doesn't hide the rest.
- Write it as an iterator (`struct ThunkIter<'a> { r: Reader<'a>, off: usize, kind: PeKind, remaining: usize }` implementing `Iterator<Item = Result<u64, PeError>>`). Writing your own `Iterator` impl is a good Rust exercise; `collect::<Result<Vec<_>, _>>()` and `filter_map` will follow naturally.

**Exports** (dir 0): `Name`@12, `Base`@16, `NumberOfFunctions`@20, `NumberOfNames`@24, then the function/name/ordinal table RVAs @28/32/36. Build `Vec<Export { ordinal, rva, name: Option<String>, forwarder: Option<String> }>`. An export whose RVA lies *inside* the export directory range is a forwarder string (`NTDLL.RtlAllocateHeap`). Functions without names are exported by ordinal only, so iterate over functions, not names.

**Delay imports** (dir 13) reuse almost all of the import code. Do them now while it is fresh.

### 1.6 Fixtures, the oracle, and the CLI

- [ ] `crates/core/tests/fixtures/src/` holds a few tiny C files: a hello world, a DLL with named + ordinal-only + forwarded exports (use a `.def` file), and a program with a TLS callback. Build them with the MinGW compilers you already have (`i686-w64-mingw32-gcc`, `x86_64-w64-mingw32-gcc`) and commit the source **and** the `.exe`/`.dll` (a few KB each), so CI doesn't need MinGW.
- [ ] Integration test `tests/oracle.rs`: for every fixture, compare entry point, image base, section names/VA/raw sizes, DLL names and function names with `lief::pe::Binary::parse(path)`.
- [ ] Integration test `tests/truncation.rs`: `for n in 0..=data.len() { let _ = PeFile::parse(&data[..n]); }`. It must never panic. This one loop finds most of your bounds bugs.
- [ ] `pe-cli` with `clap` derive: `pe-cli info <file>`, `pe-cli sections <file>`, `pe-cli imports <file>`, `--json` (add `#[derive(Serialize)]` to the core structs behind a `serde` cargo feature).

**Milestone `v0.1.0`:** a panic-free parser, tests against lief, a usable CLI. This alone is a credible project, so tag it.

---

## Phase 2 — The GUI (`pe-gui`)

Rust focus: application state, enums as state machines, closures, borrowing in callbacks.

> **egui 0.38 changed its API**, and most blog posts and LLM answers show the old one. The current shape is `impl eframe::App { fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) }`, with panels made by `egui::Panel::left/right/top/bottom(id).show(ui, …)`. If a tutorial says `update(ctx)` or `SidePanel::left`, it's out of date. Use docs.rs for 0.38.

### 2.1 Skeleton and state

```rust
struct Doc {                       // one opened file
    path: PathBuf,
    data: Vec<u8>,
    pe: PeFile,
    view: View,                    // enum: Overview, DosHeader, FileHeader, Optional, DataDirs,
                                   //       Sections, Imports, Exports, Resources, Strings, Indicators...
    selection: Option<Range<usize>>,  // bytes highlighted in the hex view
    filter: String,                // search box for imports/strings
}

#[derive(Default)]
struct App { docs: Vec<Doc>, active: usize, error: Option<String> }

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ui);
        egui::Panel::top("menu").show(ui, |ui| self.menu_bar(ui));
        egui::Panel::left("tree").resizable(true).show(ui, |ui| self.tree(ui));
        egui::Panel::bottom("hex").resizable(true).default_size(260.0).show(ui, |ui| self.hex(ui));
        egui::CentralPanel::default().show(ui, |ui| self.main_view(ui));
    }
}
```

- `main` uses `eframe::run_native("pe-analyzer", NativeOptions::default(), Box::new(|_cc| Ok(Box::new(App::default()))))`.
- Opening files: `rfd::FileDialog::new().add_filter("PE", &["exe", "dll", "sys", "ocx", "scr", "cpl"]).pick_file()`. Drag and drop: `ui.input(|i| i.raw.dropped_files.clone())`, where each handle has `.path()` and `.bytes()`.
- **Parse once, when the file is opened, and store it.** `ui()` runs on every repaint, so it must only *read* state.
- Borrow-checker tip: inside `ui` you'll often want `&mut self.docs[self.active]` while also calling `self.something()`. Split functions so they take `&mut Doc` (or the specific fields) instead of `&mut self`. That is the standard way out of it in egui code.
- Multiple documents (`Vec<Doc>` with tabs) are what PE-bear does. Start with one, but keep the `Vec`.

### 2.2 Tables

Use `egui_extras::TableBuilder` with `Column::auto()` / `Column::remainder()`, and call `body.rows(row_height, n, |mut row| { let i = row.index(); ... })`. `rows` only draws visible rows, which matters for a binary with 3,000 imports or 50,000 strings. Show every header with the same widget, a table of `Field`s: name | offset | size | value (hex) | meaning. That is where step 1.3 pays off.

### 2.3 Hex view linked to everything

- Build it on `egui::ScrollArea::vertical().show_rows(ui, row_h, total_rows, |ui, range| …)`, with 16 bytes per row: offset | hex | ASCII, in monospace. Only the visible range is drawn, so a 200 MB file stays smooth.
- Clicking a `Field`, a section row, an import or a string sets `doc.selection = Some(off..off + size)`. The hex view highlights those bytes and scrolls to them.
- Go the other way too: clicking a byte in the hex view shows its offset, RVA, VA and owning section (`offset_to_rva`) in a status bar.
- Add a "Go to" box that accepts an offset, `rva:0x8130` or `va:0x408130`.

This two-way link is PE-bear's best feature. Record it as a GIF for the README.

**Milestone `v0.2.0`:** headers, sections, imports and exports in a GUI, linked to the hex view.

---

## Phase 3 — Triage and detection (pestudio + PortEx)

Rust focus: traits for rules, `HashMap`/`HashSet`, `include_str!` for embedded data, separating pure logic from UI.

Put everything in `pe-core::analysis::*`, as pure functions of `(&PeFile, &[u8])` with unit tests. The GUI only displays the results.

### 3.1 Hashes and fingerprints
- MD5, SHA-1, SHA-256 of the whole file, and MD5 per section (`md-5`, `sha1`, `sha2`).
- **Imphash**: lowercase `dll.func` with the `.dll`/`.ocx`/`.sys` extension removed, ordinal-only imports turned into names via the same lookup table `pefile` uses for ws2_32/wsock32/oleaut32, joined with commas, then MD5. Check it against `python -c "import pefile; print(pefile.PE('x').get_imphash())"`. Getting it to match exactly is a good debugging exercise.
- **Rich header hash** (MD5 of the decoded entries) is optional, for clustering.

### 3.2 Entropy, overlay, strings
- Shannon entropy per section and per 256-byte window. Keep the windows for the visualization in 4.3.
- Overlay = `file_len - max(pointer_to_raw_data + size_of_raw_data)` over all sections. The Authenticode certificate also sits there (dir 4 holds a **file offset**, not an RVA), so subtract it before calling the overlay suspicious.
- Strings: ASCII and UTF-16LE, minimum length configurable (default 5), each tagged with its file offset and section. Add a search box and a "flagged only" toggle.

### 3.3 Anomalies (PortEx's speciality)
```rust
pub enum Severity { Info, Low, Medium, High }
pub struct Anomaly { pub id: &'static str, pub severity: Severity, pub message: String, pub offset: Option<usize> }
```
The parser already pushes structural anomalies. Add checks such as:
- `e_lfanew` inside the DOS header, or unusually far into the file
- `SizeOfOptionalHeader` that doesn't match the magic, or `NumberOfRvaAndSizes` ≠ 16
- Sections overlapping on disk or in memory, unaligned raw pointers, a raw size much bigger than the virtual size
- Entry point outside every section, in the last section, in a writable section, or 0 in an EXE
- `CheckSum` not matching the recomputed checksum (only interesting for drivers, so say that)
- Imports through `FirstThunk` only, an empty or tiny import table, a missing Rich header, Rich header fields that don't match the linker version
- Section names that aren't valid ASCII, or that are duplicated

### 3.4 Indicators (pestudio's speciality)
Make rules data plus a trait, so adding one is a single-file change:

```rust
pub trait Rule { fn check(&self, ctx: &AnalysisCtx) -> Vec<Finding>; }
pub struct Finding { pub rule: &'static str, pub severity: Severity, pub title: String,
                     pub evidence: String, pub attack: Option<&'static str> } // e.g. "T1055"
```

- **Suspicious API list** in `data/apis.toml`, embedded with `include_str!` and parsed once (`std::sync::LazyLock`). Group APIs: injection (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`), anti-debug (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`), keylogging, crypto, networking, persistence. Flag a *combination* higher than a single API.
- Dynamic resolution: a tiny import table plus `LoadLibraryA/W` + `GetProcAddress`.
- Mitigations: missing ASLR (`0x40`), DEP (`0x100`) or CFG (`0x4000`); no high-entropy VA on x64.
- Sections that are both writable and executable; high entropy (> 7.2) in an executable section.
- Flagged strings: URLs, IPs, registry run keys, `cmd.exe /c`, PowerShell flags, base64-looking blobs.

Word findings as evidence ("common in packed samples"), never verdicts. You know legitimate software triggers half of these.

**Milestone `v0.3.0`:** an Overview tab with hashes, entropy bars, top findings and anomalies. Opening your MPRESS sample should immediately show the packer, high entropy and a small import table.

---

## Phase 4 — Depth (pick in this order, finish each one)

1. **TLS callbacks** (dir 9): list the callback VAs. Anti-debug code runs before the entry point, so flag any callback.
2. **Rich header**: find `Rich`, take the XOR key after it, walk back to `DanS`, decode the `(prodid, build, count)` entries and map prodids to tool names. Decoding it by hand teaches a lot and is something analysts actually use.
3. **Resources** (dir 2): a recursive directory tree → `egui::CollapsingHeader`. Guard depth (≤ 8) and keep a `HashSet` of visited offsets, because resource loops are a known parser-killer. Decode `RT_VERSION` (company, original filename) and `RT_MANIFEST` (requested privileges), and show `RT_ICON` / `RT_GROUP_ICON` as an image (`egui::ColorImage`). Embedded PEs inside resources (an `MZ` in an `RCDATA`) become a High finding.
4. **Debug directory** (dir 6): the CodeView `RSDS` record, giving the PDB path and GUID. PDB paths leak usernames and project names.
5. **Structure image** (PortEx-style): a vertical bar of the file coloured by region (headers / each section / overlay) next to an entropy heat strip. Draw it with `ui.painter().rect_filled`, and make clicking it jump the hex view.
6. **Packer signatures**: load a PEiD `userdb.txt`, convert the patterns (`?? ` wildcards) into a matcher, and scan at the entry point. Credit the database source in the README.
7. **.NET** (dir 14): at least detect the CLR header and show runtime version and flags. Full metadata parsing is a project of its own.
8. **Authenticode**: report presence, size and offset; parsing the PKCS#7 signer is optional (`cms`/`x509-cert` crates).
9. **Disassembly at the entry point** with `iced-x86`: 50 instructions, in a table. Very visual for little code.
10. **Report export**: `pe-cli report <file> --format md|json`, plus the same from a GUI menu.

---

## Phase 5 — Make it portfolio-grade

- [ ] **CI** (`.github/workflows/ci.yml`): on ubuntu and windows, run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. Cache with `Swatinem/rust-cache`. Note that `lief` downloads a prebuilt library at build time, so dev-dependency builds need network access in CI.
- [ ] **Fuzzing**: `cargo install cargo-fuzz`, then `cargo +nightly fuzz init` in `crates/core` with a target that calls `PeFile::parse(data)` and walks every view (imports, resources, strings). Seed the corpus with your fixtures. Each crash becomes a regression test in `tests/regressions/`. Put "fuzzed with cargo-fuzz" in the README; for a parser of hostile input that line carries weight.
- [ ] **Property tests** with `proptest`: `offset_to_rva(rva_to_offset(x)) == Some(x)` for RVAs in the fixtures' sections (it can legitimately fail for overlapping sections, which is itself an anomaly).
- [ ] **Benchmarks** (optional): `criterion` on parsing a large DLL such as a copy of `shell32.dll` (don't commit Microsoft binaries).
- [ ] **Releases**: a tag-triggered workflow that builds `pe-gui` and `pe-cli` for `x86_64-pc-windows-msvc` and `x86_64-unknown-linux-gnu` and attaches them to a GitHub Release. Analysts mostly run Windows, so the `.exe` matters.
- [ ] **README**: one-line pitch → GIF (hex linking) → screenshots (overview, imports, findings) → features → install → architecture diagram → testing strategy (lief oracle, truncation, fuzzing) → limitations → roadmap link.
- [ ] **Docs**: `//!` crate docs and `///` on public items; `cargo doc --open` should look good. Add `#![warn(missing_docs)]` in `pe-core`.
- [ ] **Hygiene**: LICENSE (MIT/Apache-2.0), small focused commits, GitHub topics (`rust`, `malware-analysis`, `reverse-engineering`, `pe-file`, `egui`), and no samples in history. If one was ever committed, rewrite history before going public.

**Milestone `v1.0.0`.**

---

## Interview checklist
You should be able to explain each of these in two minutes:
- Why `pe-core` can't panic, and how you proved it (checked arithmetic, `Reader`, truncation test, fuzzing).
- Owned versus zero-copy parsing, and why you chose owned for a GUI.
- Hard errors versus anomalies, and why that matters for malware.
- RVA⇄offset, including the 512-byte raw pointer rounding and raw-size-0 sections.
- Immediate-mode GUI: why `ui()` reads state but never computes it.
- How a new detection rule gets added (one file, one test).

## Reference material
- Microsoft *PE Format* specification (learn.microsoft.com, "PE Format")
- corkami's PE posters and test corpus (Ange Albertini): the best set of weird-but-valid PEs to test against
- Source code to learn from: PE-bear (`hasherezade/pe-bear`), PortEx (`struppigel/PortEx`, the anomaly list), `pefile` (Python, imphash reference), `goblin` (Rust)
- docs.rs: `eframe`, `egui`, `egui_extras` **0.38**
