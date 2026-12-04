//! Native volume / disk queries (kernel32 + IOCTLs only).
//! Nothing here goes through PowerShell or the Storage WMI provider (Get-Volume, Get-Partition,
//! Get-Disk, Format-Volume): on a PC where that provider is damaged they all fail with
//! "Invalid property", which used to break format, the Ventoy check and the drive info.
//! These calls are also instant, where every PowerShell start costs about a second.
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;

#[link(name = "kernel32")]
extern "system" {
    fn GetVolumeInformationW(root: *const u16, name: *mut u16, name_len: u32, serial: *mut u32, maxc: *mut u32, flags: *mut u32, fs: *mut u16, fs_len: u32) -> i32;
    fn GetDiskFreeSpaceW(root: *const u16, spc: *mut u32, bps: *mut u32, free: *mut u32, total: *mut u32) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut u8, disp: u32, flags: u32, tmpl: *mut u8) -> isize;
    fn DeviceIoControl(h: isize, code: u32, inp: *const u8, in_len: u32, out: *mut u8, out_len: u32, ret: *mut u32, ov: *mut u8) -> i32;
    fn CloseHandle(h: isize) -> i32;
}

const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x2D_1080;
const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x7_0048;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x7_0050;
const PART_ENTRY: usize = 144; // sizeof(PARTITION_INFORMATION_EX) on x64

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn from_w(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct VolInfo {
    pub fs: String,
    pub label: String,
    pub cluster: u64,
}

/// Filesystem name, label and cluster size of a MOUNTED volume (None = not mounted / unreadable).
pub fn vol_info(l: char) -> Option<VolInfo> {
    let root = w(&format!("{l}:\\"));
    let mut name = [0u16; 261];
    let mut fs = [0u16; 261];
    let (mut ser, mut maxc, mut flags) = (0u32, 0u32, 0u32);
    let (mut spc, mut bps, mut fr, mut tot) = (0u32, 0u32, 0u32, 0u32);
    unsafe {
        if GetVolumeInformationW(root.as_ptr(), name.as_mut_ptr(), 261, &mut ser, &mut maxc, &mut flags, fs.as_mut_ptr(), 261) == 0 {
            return None;
        }
        let cl = if GetDiskFreeSpaceW(root.as_ptr(), &mut spc, &mut bps, &mut fr, &mut tot) != 0 { spc as u64 * bps as u64 } else { 0 };
        Some(VolInfo { fs: from_w(&fs), label: from_w(&name), cluster: cl })
    }
}

fn ioctl(path: &str, code: u32, out: &mut [u8]) -> Option<u32> {
    unsafe {
        let h = CreateFileW(w(path).as_ptr(), 0, 3, std::ptr::null_mut(), 3, 0, std::ptr::null_mut());
        if h == -1 {
            return None;
        }
        let mut ret = 0u32;
        let ok = DeviceIoControl(h, code, std::ptr::null(), 0, out.as_mut_ptr(), out.len() as u32, &mut ret, std::ptr::null_mut());
        CloseHandle(h);
        if ok == 0 {
            None
        } else {
            Some(ret)
        }
    }
}

/// (disk number, partition start offset) of the volume <l>:. Works mounted or not, as long as it has the letter.
pub fn disk_of(l: char) -> Option<(u32, u64)> {
    let dev = format!("\\\\.\\{l}:");
    let mut sdn = [0u8; 12];
    ioctl(&dev, IOCTL_STORAGE_GET_DEVICE_NUMBER, &mut sdn)?;
    let disk = u32_at(&sdn, 4);
    let mut pi = [0u8; PART_ENTRY];
    ioctl(&dev, IOCTL_DISK_GET_PARTITION_INFO_EX, &mut pi)?;
    Some((disk, u64_at(&pi, 8)))
}

#[derive(Debug, Clone, Default)]
pub struct Layout {
    pub gpt: bool,
    /// (start offset, length) of every real partition, in table order
    pub parts: Vec<(u64, u64)>,
}

pub fn layout(disk: u32) -> Option<Layout> {
    let mut b = vec![0u8; 48 + PART_ENTRY * 128];
    ioctl(&format!("\\\\.\\PhysicalDrive{disk}"), IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &mut b)?;
    let style = u32_at(&b, 0);
    let n = (u32_at(&b, 4) as usize).min(128);
    let mut parts = vec![];
    for i in 0..n {
        let e = 48 + i * PART_ENTRY;
        let (off, len) = (u64_at(&b, e + 8), u64_at(&b, e + 16));
        if len > 0 {
            parts.push((off, len));
        }
    }
    Some(Layout { gpt: style == 1, parts })
}

/// Does disk <disk> carry Ventoy's own small EFI partition (VTOYEFI)? Read straight from the
/// partition's boot sector, so it is found even with no drive letter and no mounted volume.
pub fn has_vtoyefi(disk: u32) -> bool {
    let Some(lay) = layout(disk) else { return false };
    let Ok(mut f) = OpenOptions::new().read(true).share_mode(3).open(format!("\\\\.\\PhysicalDrive{disk}")) else { return false };
    lay.parts.iter().filter(|p| p.1 <= 64 << 20).any(|&(off, _)| {
        let mut bs = vec![0u8; 4096];
        f.seek(SeekFrom::Start(off)).is_ok() && f.read_exact(&mut bs).is_ok() && bs[..512].windows(7).any(|x| x == b"VTOYEFI")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_drive_is_read_natively() {
        let v = vol_info('C').expect("C: info");
        assert!(!v.fs.is_empty() && v.cluster >= 512, "{v:?}");
        let (d, off) = disk_of('C').expect("C: disk");
        let lay = layout(d);
        // layout needs admin; when present the C: partition must be in it
        if let Some(l) = lay {
            assert!(l.parts.iter().any(|p| p.0 == off), "{l:?} off={off}");
        }
    }
}
