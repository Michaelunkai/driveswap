<div align="center">

# 💾 DriveSwap

### Back up a whole drive to `C:` → format & repair it → reinstall Ventoy → restore everything exactly → free the space.
**One command. Resumable at every step. Written in Rust.**

![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6?logo=windows)
![language](https://img.shields.io/badge/rust-1.70%2B-orange?logo=rust)
![license](https://img.shields.io/badge/license-MIT-green)

</div>

---

## Why

A drive acts up — Windows says *"You need to format the disk"*, `chkdsk` crashes, the volume won't mount — but it holds
a terabyte of data. DriveSwap automates the only reliable cure: **evacuate → reformat → put everything back**, as fast as the
hardware allows, without losing a single healthy file.

## What it does

| Step | What happens |
|------|--------------|
| **1 · Backup** | Copies every file and folder to `C:\DriveSwap\<L>\data` with 16 parallel threads and 16 MB buffers (biggest files first). Files and folders that are **corrupted / unreadable are skipped** and listed in `skipped.txt`. If Windows cannot even mount the volume, the built-in **raw exFAT reader** reads it straight from the disk. The backup is verified before anything else happens. |
| **2 · Format** | Re-creates the file system with the **same type, label and cluster size** (10 s abort window unless `--yes`). Refuses to run unless step 1 is verified. |
| **2b · Ventoy** | If the drive was a [Ventoy](https://www.ventoy.net) drive (label `Ventoy` / `VTOYEFI` partition) or you pass `--ventoy`, the latest official Ventoy is downloaded once and installed (`/U` update, falling back to a fresh `/I` install). A Ventoy failure never blocks the restore. |
| **3 · Restore** | Copies everything back with the original **timestamps and attributes** (hidden / read-only / system), recreating empty folders too, then verifies size + time of every file (`--verify` adds a full BLAKE3 content check). Files that a running program changes or deletes after the restore wrote them are listed in `<L>:\driveswap_changed_after_restore.txt` on the drive, not reported as restore errors. |
| **4 · Cleanup** | The backup is kept inside one growable container file (`C:\DriveSwap\<L>\data.vhdx`, mounted on the `data` folder), so cleanup is detach + delete one file: about a second at any size, with live progress. Plain-folder fallback if the container cannot be made. Refuses unless the restore was verified. |

### Force-start at any stage
Put a number **1-5** before (or after) the drive letters and DriveSwap jumps straight to that stage:

| # | Stage |
|---|-------|
| 1 | Backup the drive to `C:\DriveSwap\<L>\data` |
| 2 | Format & fix the drive (refuses if the backup is incomplete) |
| 3 | Install Ventoy |
| 4 | Restore everything to the drive |
| 5 | Delete the backup from `C:` and free the space (as fast as possible, parallel) |

```powershell
driveswap.exe 5 e        # delete the backup of E: right now
driveswap.exe 4 e f      # restore E:, then F:
driveswap.exe 3 e        # reinstall Ventoy, restore, delete backup
```
Safety: stages 2-4 need the saved backup plan; stage 1 is refused once the drive was already formatted (it would scan an empty drive).

### Resumable by design
Progress is checkpointed in `C:\DriveSwap\<L>\state.json`. **Run it again at any time — it skips every step that is already done** and continues with the next one (a half-finished copy resumes where it stopped; files already copied are not re-copied).

## Install

1. Download **`DriveSwap-Setup-1.2.0.exe`** from the [latest release](https://github.com/Michaelunkai/driveswap/releases/latest) and run it (it asks for Administrator rights).
2. Open any terminal and type `driveswap e f` (the installer adds DriveSwap to your `PATH`), or use the *DriveSwap* Start-menu shortcut.
3. Prefer no installer? Download the portable **`driveswap.exe`** from the same release and run it anywhere.

Uninstall from *Settings → Apps* (it also removes the `PATH` entry).

## Usage

```powershell
driveswap.exe            # asks for the drive letter(s) (default E)
driveswap.exe E          # do everything for drive E:
driveswap.exe E F G      # several drives: E completely, then F immediately, then G
driveswap.exe E --yes    # no 10-second pause before formatting
driveswap.exe E --verify # byte-level BLAKE3 verification after restore
driveswap.exe E --raw    # force the raw exFAT reader (unmountable drive)
driveswap.exe E --status # show saved progress
driveswap.exe E --stop-after backup   # run only up to a step (backup|format|restore)
```

It asks for Administrator rights itself (UAC prompt) — raw disk access and formatting need them.
It will **never** touch the system drive.

## Speed

NVMe → NVMe I/O is the limit: ~1.5 GB/s measured with the parallel copier, so roughly **11 minutes per TB, each way**.
A 1.5 TB drive: ≈ 20 min backup + ≈ 20 min restore + ~1 min format/Ventoy + ~1–2 s cleanup.
Re-running after the backup is done skips straight to the format.

## Safety rules baked in

- Source drive is **read-only** during backup (the raw reader opens the disk read-only).
- Never formats unless the backup is complete **and** verified.
- Never deletes the backup unless the restore is complete **and** verified.
- Copies go to `*.dswp` temp files and are renamed on success, so an interrupted run never leaves a half-written file that looks complete.
- Skipped items are written to `C:\DriveSwap\skipped_<L>.txt` so you know exactly what was corrupted.
- All file I/O uses literal (`\\?\`) paths, so files named `nul`, `con`, `aux.txt`, names ending in a dot or space, and paths longer than 260 characters are backed up and restored like any other file.
- **Junctions and symbolic links** are recorded and re-created exactly after the restore (they are never created inside the backup folder).
- Re-running before the format **refreshes** the backup: anything new or changed on the drive since then is copied again (a file counts as "already copied" only if size *and* time match). Once a format has started the drive is never scanned again.
- If `driveswap.exe` itself sits on the drive being processed, it continues from a copy in `C:\DriveSwap\bin`.

## Limits (honest)

- exFAT stores times on a **2-second grid**, so a timestamp can come back up to 2 s later than the original. File *content* is byte-identical.
- Raw rescue mode supports **exFAT** volumes. NTFS / FAT32 drives must be mountable.
- Creation / access times are not preserved, only last-write time and attributes.
- Alternate data streams (e.g. `Zone.Identifier`) are carried over with each file. NTFS extras that are not: permissions (ACLs), hard-link sharing (each name becomes its own copy), compression/sparse flags.
- The Ventoy step needs internet the first time (downloads the official release from GitHub) and a drive layout Ventoy accepts.
- Make sure `C:` has free space for the data you want to keep (checked up front).

## Build

```powershell
cargo build --release          # produces target\release\driveswap.exe  (GNU or MSVC toolchain)
```

Dependencies: `serde`, `serde_json`, `walkdir`, `blake3`. Everything else is `std` + a few Win32 calls.

## How the raw reader works

When Windows refuses to mount a volume (e.g. corrupt exFAT *up-case table* — the original reason this tool exists), DriveSwap parses the exFAT boot sector, FAT and directory entry sets itself, validates every entry-set checksum, drops entries that fail, and streams file data directly from the disk. Damaged directories are reported and skipped instead of aborting the run.

## License
MIT
