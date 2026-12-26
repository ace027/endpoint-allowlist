//! Tells the drives that people plug in from the ones that are built in.

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr::null_mut,
};

use anyhow::{Context, Result, ensure};
use proto::wire::Drive;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, GENERIC_READ},
    Storage::{
        FileSystem::{
            BusType1394, BusTypeFileBackedVirtual, BusTypeUsb, BusTypeVirtual,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
        },
        Vhd::{
            GET_STORAGE_DEPENDENCY_FLAG_HOST_VOLUMES, GetStorageDependencyInformation,
            STORAGE_DEPENDENCY_INFO, STORAGE_DEPENDENCY_INFO_VERSION_2,
        },
    },
    System::{
        IO::DeviceIoControl,
        Ioctl::{
            IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
            STORAGE_PROPERTY_QUERY, StorageDeviceProperty, VOLUME_DISK_EXTENTS,
        },
    },
};

use super::driver::global;

/// How far to follow a disk image that lies on a drive that is one itself.
const MAX_DEPTH: usize = 5;

/// What the drive with this kernel name is, or `None` if it is built in.
pub fn look_at(name: &str) -> Result<Option<Drive>> {
    look(&global(Path::new(name)).to_string_lossy(), MAX_DEPTH)
}

fn look(path: &str, depth: usize) -> Result<Option<Drive>> {
    let volume = open(path, 0)?;
    let disks = match describe(&volume) {
        Ok(disk) => vec![disk],
        // A volume that spans several disks answers for none of them.
        Err(error) => disks_under(&volume)
            .context(error)?
            .into_iter()
            .map(|number| describe(&open(&format!(r"\\.\PhysicalDrive{number}"), 0)?))
            .collect::<Result<Vec<_>>>()?,
    };
    if let Some(disk) = disks.iter().find(|disk| disk.is_plugged_in()) {
        return Ok(Some(disk.drive.clone()));
    }
    if depth > 0 && disks.iter().any(Disk::is_image) {
        // An image on a stick goes in and out with the stick.
        for host in hosts(path)? {
            // One on a share counts as built in.
            if let Some(volume) = host.strip_suffix('\\')
                && volume.starts_with(r"\\?\Volume{")
                && let Some(drive) = look(volume, depth - 1)?
            {
                return Ok(Some(drive));
            }
        }
    }
    Ok(None)
}

fn open(path: &str, access: u32) -> Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("opening {path}"))
}

struct Disk {
    drive: Drive,
    bus: i32,
    removable: bool,
}

impl Disk {
    fn is_image(&self) -> bool {
        self.bus == BusTypeVirtual || self.bus == BusTypeFileBackedVirtual
    }

    /// A USB hard disk does not call itself removable, and a card reader need not
    /// be on USB.
    fn is_plugged_in(&self) -> bool {
        self.bus == BusTypeUsb || self.bus == BusType1394 || self.removable && !self.is_image()
    }
}

/// Runs a request that fills a buffer, which is aligned for any structure.
fn control<const N: usize>(file: &File, code: u32, input: &[u32]) -> Result<([u64; N], usize)> {
    let mut found = [0u64; N];
    let mut length = 0;
    // SAFETY: a live handle, and buffers as long as stated.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input.as_ptr().cast::<c_void>(),
            size_of_val(input) as u32,
            found.as_mut_ptr().cast(),
            size_of_val(&found) as u32,
            &mut length,
            null_mut(),
        )
    };
    ensure!(done != 0, "{}", std::io::Error::last_os_error());
    Ok((found, length as usize))
}

fn describe(device: &File) -> Result<Disk> {
    const { assert!(size_of::<STORAGE_PROPERTY_QUERY>() == 12) };
    let query = [
        StorageDeviceProperty as u32,
        PropertyStandardQuery as u32,
        0,
    ];
    let (found, length) = control::<512>(device, IOCTL_STORAGE_QUERY_PROPERTY, &query)
        .context("asking a drive what it is")?;
    let least = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties);
    ensure!(length >= least, "a drive describes itself too briefly");
    // SAFETY: the buffer is aligned and longer than the fixed part. Any other
    // number than 0 or 1 in a flag would be Windows breaking its own rules, so
    // the flag is read as a byte.
    let (bytes, bus, texts) = unsafe {
        let at = found.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>();
        let texts = [
            (*at).VendorIdOffset,
            (*at).ProductIdOffset,
            (*at).SerialNumberOffset,
        ];
        let bytes = std::slice::from_raw_parts(found.as_ptr().cast::<u8>(), length);
        (bytes, (*at).BusType, texts)
    };
    let removable = bytes[std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia)] != 0;
    let [vendor, product, serial] = texts.map(|start| {
        let start = start as usize;
        let text = bytes.get(start..).filter(|_| start >= least);
        let text = text.and_then(|text| text.split(|byte| *byte == 0).next());
        let text = String::from_utf8_lossy(text.unwrap_or_default());
        text.replace(|c: char| c.is_control(), "").trim().to_owned()
    });
    Ok(Disk {
        drive: Drive {
            name: format!("{vendor} {product}").trim().into(),
            serial,
        },
        bus,
        removable,
    })
}

/// The numbers of the disks that a volume lies on.
fn disks_under(volume: &File) -> Result<Vec<u32>> {
    let (found, _) = control::<128>(volume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[])
        .context("asking a volume for its disks")?;
    // SAFETY: Windows filled this in, or it would have failed. The buffer is
    // aligned, and the entries lie inside it.
    unsafe {
        let extents = found.as_ptr().cast::<VOLUME_DISK_EXTENTS>();
        let first = (&raw const (*extents).Extents)
            .cast::<windows_sys::Win32::System::Ioctl::DISK_EXTENT>();
        let count = (*extents).NumberOfDiskExtents as usize;
        Ok((0..count).map(|at| (*first.add(at)).DiskNumber).collect())
    }
}

/// The volumes that hold the image behind a virtual disk.
fn hosts(path: &str) -> Result<Vec<String>> {
    let volume = open(path, GENERIC_READ)?;
    let mut buffer = vec![0u64; 512];
    loop {
        let mut used = 0;
        let size = size_of_val(&buffer[..]) as u32;
        // SAFETY: the buffer is aligned and as long as stated, and the names in
        // it end in zero and live as long as it does.
        unsafe {
            let found = buffer.as_mut_ptr().cast::<STORAGE_DEPENDENCY_INFO>();
            (*found).Version = STORAGE_DEPENDENCY_INFO_VERSION_2;
            let status = GetStorageDependencyInformation(
                volume.as_raw_handle(),
                GET_STORAGE_DEPENDENCY_FLAG_HOST_VOLUMES,
                size,
                found,
                &mut used,
            );
            if status == ERROR_INSUFFICIENT_BUFFER && used > size {
                buffer = vec![0; (used as usize).div_ceil(8)];
                continue;
            }
            ensure!(
                status == 0,
                "asking for the image behind a disk: {}",
                std::io::Error::from_raw_os_error(status as i32)
            );
            let first = (&raw const (*found).Anonymous.Version2Entries)
                .cast::<windows_sys::Win32::Storage::Vhd::STORAGE_DEPENDENCY_INFO_TYPE_2>();
            let names = (0..(*found).NumberEntries as usize)
                .map(|at| (*first.add(at)).HostVolumeName)
                .filter(|name| !name.is_null())
                .map(|name| {
                    let length = (0..).take_while(|at| *name.add(*at) != 0).count();
                    String::from_utf16_lossy(std::slice::from_raw_parts(name, length))
                });
            return Ok(names.collect());
        }
    }
}

#[cfg(test)]
mod images {
    use super::*;

    fn part(script: &str) {
        let list = std::env::temp_dir().join("part.txt");
        std::fs::write(&list, script).unwrap();
        let output = std::process::Command::new("diskpart.exe").arg("/s").arg(&list).output();
        println!("{}", String::from_utf8_lossy(&output.unwrap().stdout));
    }

    fn make(file: &str, size: u32, letter: char) {
        part(&format!(
            "create vdisk file={file} maximum={size}\r\nattach vdisk\r\ncreate partition primary\r\nformat fs=ntfs quick\r\nassign letter={letter}\r\n"
        ));
    }

    #[test]
    #[ignore]
    fn images() {
        make(r"C:\outer.vhd", 100, 'V');
        make(r"V:\inner.vhd", 20, 'W');
        std::process::Command::new("mountvol.exe").status().unwrap();
        for letter in ['C', 'V', 'W'] {
            for path in [format!(r"\\.\{letter}:"), format!(r"{letter}:\")] {
                println!("== {path}");
                let disk = open(&path, 0).and_then(|volume| describe(&volume));
                match disk {
                    Ok(disk) => println!("bus {} removable {} {:?}", disk.bus, disk.removable, disk.drive.name),
                    Err(error) => println!("{error:#}"),
                }
                for access in [0, GENERIC_READ] {
                    for flags in [1u32, 2, 3, 8, 9] {
                        raw(&path, access, flags);
                    }
                }
                println!("hosts {:?}", hosts(&path));
            }
        }
    }

    fn raw(path: &str, access: u32, flags: u32) {
        let Ok(volume) = open(path, access) else { return println!("cannot open") };
        let mut buffer = vec![0u64; 4096];
        let mut used = 0;
        unsafe {
            let found = buffer.as_mut_ptr().cast::<STORAGE_DEPENDENCY_INFO>();
            (*found).Version = STORAGE_DEPENDENCY_INFO_VERSION_2;
            let status = GetStorageDependencyInformation(volume.as_raw_handle(), flags, 32768, found, &mut used);
            println!("access {access:x} flags {flags}: status {status} used {used} entries {}", (*found).NumberEntries);
            if status != 0 { return; }
            let first = (&raw const (*found).Anonymous.Version2Entries)
                .cast::<windows_sys::Win32::Storage::Vhd::STORAGE_DEPENDENCY_INFO_TYPE_2>();
            for at in 0..(*found).NumberEntries as usize {
                let entry = &*first.add(at);
                let text = |name: *const u16| {
                    if name.is_null() { return "null".to_owned(); }
                    let length = (0..).take_while(|at| *name.add(*at) != 0).count();
                    String::from_utf16_lossy(std::slice::from_raw_parts(name, length))
                };
                println!("  {} dev {} host {} dep {} rel {}", entry.AncestorLevel, text(entry.DependencyDeviceName), text(entry.HostVolumeName), text(entry.DependentVolumeName), text(entry.DependentVolumeRelativePath));
            }
        }
    }
}
