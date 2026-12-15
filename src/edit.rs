use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::Command;
use std::ptr;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, GetVolumeNameForVolumeMountPointW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_YESNO, MessageBoxW,
};
use windows_sys::w;

use crate::windows;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(clap::Args)]
pub(crate) struct SaveArgs {
    destination: PathBuf,
    scratch: PathBuf,
    original_revision: String,
    edited_revision: String,
}

pub(crate) fn edit(file: &Path, editor: Option<&OsStr>, uac: bool) -> io::Result<i32> {
    if windows::is_elevated()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "run edit from a non-elevated terminal; use --uac to authorize only the save",
        ));
    }
    let program = if let Some(name) = editor {
        windows::executable(name)?
    } else if let Some(name) = ["SUDO_EDITOR", "VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|key| env::var_os(key).filter(|name| !name.is_empty()))
    {
        windows::executable(&name)?
    } else {
        windows::system_directory()?.join("notepad.exe")
    };
    let destination = std::path::absolute(file)?;
    let original = Document::open(&destination, false)?;
    let original_revision = original.revision()?;
    let mut temp = tempfile::Builder::new()
        .prefix("rsudo-")
        .rand_bytes(16)
        .suffix(".txt")
        .tempfile()?;
    temp.write_all(&original.text)?;
    drop(original);
    // Persist before starting the editor: cancellation, a failed save or an
    // interrupted rsudo must not delete the user's only copy of the changes.
    let scratch = temp.into_temp_path().keep()?;
    let result = (|| {
        let status = Command::new(program).arg(&scratch).status()?;
        if !status.success() {
            return Ok(status.code().unwrap_or(1));
        }
        finish(&destination, &scratch, &original_revision, uac)
    })();
    if matches!(result, Ok(0)) {
        fs::remove_file(&scratch)?;
    } else {
        eprintln!("rsudo: edited copy retained at {}", scratch.display());
    }
    result
}

fn finish(destination: &Path, scratch: &Path, original: &str, uac: bool) -> io::Result<i32> {
    // Take a snapshot *after* the editor exits (some editors save by rename).
    // Keep it locked across UAC and bind the helper to exactly these bytes.
    let edited = Document::open(scratch, false)?;
    let digest = format!("{:x}", Sha256::digest(&edited.text));
    if original.ends_with(&digest) {
        return Ok(0);
    }
    match Document::open(destination, true) {
        Ok(mut target) => {
            target.install(original, &edited.text)?;
            Ok(0)
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied && uac => {
            let args = [
                OsString::from("save-edit"),
                destination.into(),
                scratch.into(),
                original.into(),
                edited.revision_with_digest(&digest)?.into(),
            ];
            windows::request_elevation(&env::current_exe()?, &args, true)
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Err(io::Error::new(
            error.kind(),
            format!(
                "cannot write {} without permission; use --uac",
                destination.display()
            ),
        )),
        Err(error) => Err(error),
    }
}

pub(crate) fn save(args: SaveArgs) -> io::Result<i32> {
    // This command can also be invoked directly. Its arguments are not proof
    // of consent. Never launch an editor or accept an answer from stdin here.
    if !windows::is_elevated()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "save-edit requires elevation",
        ));
    }
    let name = args
        .scratch
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|s| s.strip_prefix("rsudo-"))
        .and_then(|s| s.strip_suffix(".txt"));
    if !name.is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_alphanumeric())) {
        return Err(io::Error::other("invalid edit copy name"));
    }
    let edited = Document::open(&args.scratch, false)?;
    if edited.revision()? != args.edited_revision {
        return Err(io::Error::other(
            "edit copy changed while requesting approval",
        ));
    }
    let mut target = Document::open(&args.destination, true)?;
    let message = format!(
        "Replace the contents of this file as administrator?\n\n{}\n\nFrom: {}\nSize: {} bytes\n\nApprove only if you just edited this file and trust the changes.",
        display_name(&target.file)?,
        display_name(&edited.file)?,
        edited.text.len()
    );
    let message: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: both strings are NUL-terminated and live until the dialog closes.
    let answer = unsafe {
        MessageBoxW(
            ptr::null_mut(),
            message.as_ptr(),
            w!("rsudo — Confirm elevated save"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
    if answer == 0 {
        return Err(io::Error::last_os_error());
    }
    if answer != IDYES {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "save cancelled",
        ));
    }
    target.install(&args.original_revision, &edited.text)?;
    Ok(0)
}

// Display the actual open file, not an arbitrary command-line string. Reject
// ambiguous paths rather than truncate or allow line/direction overrides.
fn display_name(file: &File) -> io::Result<String> {
    let mut path = [0; 265];
    // SAFETY: the handle is live; the buffer length is in UTF-16 code units.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            0,
        )
    } as usize;
    if n == 0 {
        return Err(io::Error::last_os_error());
    }
    let name = path.get(..n).and_then(|s| String::from_utf16(s).ok())
        .filter(|s| !s.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')))
        .ok_or_else(|| io::Error::other("cannot safely display this path for approval"))?;
    Ok(name)
}

struct Document {
    file: File,
    // Do not allow any ancestor to be renamed or replaced while using the file.
    _parents: Vec<File>,
    text: Vec<u8>,
}

impl Document {
    fn open(path: &Path, writable: bool) -> io::Result<Self> {
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(invalid_path());
        };
        let Prefix::Disk(drive) = prefix.kind() else {
            return Err(invalid_path());
        };
        if parts.next() != Some(Component::RootDir) || path.file_name().is_none() {
            return Err(invalid_path());
        }
        // Resolve the local drive once. Neither UNC/device paths nor redirected
        // network drives are valid sources for privileged file operations.
        let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
        let mut volume = [0; 50];
        // SAFETY: root is terminated; volume is writable for the supplied size.
        if unsafe {
            GetVolumeNameForVolumeMountPointW(
                root.as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let len = volume.iter().position(|&c| c == 0).unwrap();
        let mut physical = PathBuf::from(OsString::from_wide(&volume[..len]));
        let mut parents = Vec::new();
        while let Some(part) = parts.next() {
            let Component::Normal(name) = part else {
                return Err(invalid_path());
            };
            if name.as_encoded_bytes().contains(&b':') {
                return Err(invalid_path()); // alternate data stream
            }
            physical.push(name);
            if parts.as_path().as_os_str().is_empty() {
                break;
            }
            let dir = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&physical)?;
            let meta = dir.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(invalid_path());
            }
            parents.push(dir);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(writable)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(physical)?;
        let info = file_info(&file)?;
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if size > MAX_BYTES {
            return Err(io::Error::other("edit supports files up to 16 MiB"));
        }
        let mut text = Vec::with_capacity(size as usize);
        file.read_to_end(&mut text)?;
        if !is_text(&text) {
            return Err(io::Error::other("expected UTF-8 or BOM-marked UTF-16 text"));
        }
        Ok(Self {
            file,
            _parents: parents,
            text,
        })
    }

    fn revision(&self) -> io::Result<String> {
        self.revision_with_digest(&format!("{:x}", Sha256::digest(&self.text)))
    }

    fn revision_with_digest(&self, digest: &str) -> io::Result<String> {
        let info = file_info(&self.file)?;
        Ok(format!(
            "{:08x}{:08x}{:08x}{:08x}{:08x}:{digest}",
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime
        ))
    }

    fn install(&mut self, expected: &str, text: &[u8]) -> io::Result<()> {
        if self.revision()? != expected {
            return Err(io::Error::other(
                "destination changed since editing began; refusing to overwrite",
            ));
        }
        // Write through the checked handle, never replace the object (which
        // would change its owner/ACL). Don't truncate before a successful write.
        if let Err(error) = write_contents(&mut self.file, text) {
            if let Err(restore) = write_contents(&mut self.file, &self.text) {
                return Err(io::Error::other(format!(
                    "save failed: {error}; could not restore original: {restore}"
                )));
            }
            return Err(error);
        }
        Ok(())
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected an existing local file without links, reparse points or streams",
    )
}

fn file_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and the output structure is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid_path());
    }
    Ok(info)
}

fn is_text(bytes: &[u8]) -> bool {
    let decode = match bytes {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => return !bytes.contains(&0) && str::from_utf8(bytes).is_ok(),
    };
    let (units, remainder) = bytes[2..].as_chunks::<2>();
    remainder.is_empty()
        && char::decode_utf16(units.iter().copied().map(decode)).all(|c| c.is_ok_and(|c| c != '\0'))
}

fn write_contents(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.rewind()?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_in_place_and_truncates_only_after_editing() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("original file.txt");
        let scratch = dir.path().join("scratch.txt");
        fs::write(&dest, "old contents")?;
        let revision = Document::open(&dest, false)?.revision()?;
        fs::write(&scratch, "new")?;
        finish(&dest, &scratch, &revision, false)?;
        assert_eq!(fs::read(&dest)?, b"new");
        Ok(())
    }

    #[test]
    fn concurrent_edit_is_not_overwritten() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("original.txt");
        let scratch = dir.path().join("scratch.txt");
        fs::write(&dest, "original")?;
        let revision = Document::open(&dest, false)?.revision()?;
        fs::write(&scratch, "my changes")?;
        fs::write(&dest, "someone else's changes")?;
        assert!(finish(&dest, &scratch, &revision, false).is_err());
        assert_eq!(fs::read_to_string(dest)?, "someone else's changes");
        assert_eq!(fs::read_to_string(scratch)?, "my changes");
        Ok(())
    }

    #[test]
    fn refuses_linked_files_and_binary_edits() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("original.txt");
        let scratch = dir.path().join("scratch.txt");
        fs::write(&dest, "original")?;
        let revision = Document::open(&dest, false)?.revision()?;
        fs::write(&scratch, b"not\0text")?;
        assert!(finish(&dest, &scratch, &revision, false).is_err());
        fs::write(&scratch, "edited")?;
        fs::hard_link(&dest, dir.path().join("alias"))?;
        assert!(finish(&dest, &scratch, &revision, false).is_err());
        assert_eq!(fs::read_to_string(dest)?, "original");
        Ok(())
    }
}
