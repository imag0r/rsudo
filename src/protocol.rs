use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::mem::size_of_val;
use std::path::PathBuf;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::pipe::VerifiedBroker;

pub(crate) const VERSION: u16 = 2;
pub(crate) const MAX_FRAME: usize = 1024 * 1024;
pub(crate) const MAX_PASSWORD_UNITS: usize = 1024;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Request {
    pub version: u16,
    pub action: Action,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ready {
    pub version: u16,
}

// Only one request is decoded at a time. Keep its run payload inline rather
// than allocating an extra box for every command.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Action {
    Run(RunRequest),
    Validate,
    Invalidate,
    Status,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Channel {
    pub name: String,
    pub proof: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RunRequest {
    // The service overwrites client_pid from the connected control pipe.
    pub client_pid: u32,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub stdin: Option<Channel>,
    pub stdout: Option<Channel>,
    pub stderr: Option<Channel>,
    pub new_console: bool,
    pub background: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum Response {
    NeedPassword {
        user: String,
    },
    Authorized {
        user: String,
        expires_in: u64,
    },
    Started {
        process_id: u32,
    },
    Exited {
        code: i32,
    },
    Invalidated,
    Status {
        user: String,
        authorized: bool,
        expires_in: u64,
    },
    Error {
        kind: ErrorKind,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    PermissionDenied,
    InvalidInput,
    NotFound,
    Other,
}

impl ErrorKind {
    pub(crate) fn io(self) -> io::ErrorKind {
        match self {
            Self::PermissionDenied => io::ErrorKind::PermissionDenied,
            Self::InvalidInput => io::ErrorKind::InvalidInput,
            Self::NotFound => io::ErrorKind::NotFound,
            Self::Other => io::ErrorKind::Other,
        }
    }
}

pub(crate) fn write_frame(mut writer: impl Write, value: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "broker message is too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_le_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

pub(crate) fn read_frame<T: DeserializeOwned>(mut reader: impl Read) -> io::Result<T> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    if size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker message is too large",
        ));
    }
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

impl VerifiedBroker {
    /// No request (including an empty password frame) is sent to an unverified
    /// peer. A Ready frame is version negotiation, not evidence of identity.
    pub(crate) fn send_request(
        &mut self,
        request: &Request,
        password: &Zeroizing<Vec<u16>>,
    ) -> io::Result<()> {
        let password = PasswordFrame::new(password)?;
        if request.version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported request version",
            ));
        }
        self.check_live()?;
        write_frame(&mut *self, request)?;
        let ready: Ready = read_frame(&mut *self)?;
        if ready.version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported broker version",
            ));
        }
        self.check_live()?;
        password.write_to(self)
    }

    pub(crate) fn read_response(&mut self) -> io::Result<Response> {
        read_frame(self)
    }
}

// Keep the raw encoder private. Its only non-test caller has a VerifiedBroker.
struct PasswordFrame<'a>(&'a [u16]);

impl<'a> PasswordFrame<'a> {
    fn new(units: &'a Zeroizing<Vec<u16>>) -> io::Result<Self> {
        if units.len() > MAX_PASSWORD_UNITS || units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid password length or embedded NUL",
            ));
        }
        Ok(Self(units))
    }

    fn write_to(&self, mut writer: impl Write) -> io::Result<()> {
        writer.write_all(&(self.0.len() as u32).to_le_bytes())?;
        // SAFETY: Windows is little-endian. Read initialized u16s as bytes,
        // directly from the caller's zeroizing storage, for this write only.
        let bytes = unsafe {
            std::slice::from_raw_parts(self.0.as_ptr().cast::<u8>(), size_of_val(self.0))
        };
        writer.write_all(bytes)?;
        writer.flush()
    }
}

pub(crate) fn read_password(mut reader: impl Read) -> io::Result<Zeroizing<Vec<u16>>> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    if size > MAX_PASSWORD_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "password is too long",
        ));
    }
    let mut password = Zeroizing::new(vec![0u16; size + 1]);
    // SAFETY: all bit patterns are valid u16s. Read directly into the bounded
    // zeroizing allocation (even a partial/error read is wiped); leave the last
    // unit as the local terminator. Windows uses UTF-16LE natively.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(password.as_mut_ptr().cast::<u8>(), size * size_of::<u16>())
    };
    reader.read_exact(bytes)?;
    if password[..size].contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "embedded NUL in password",
        ));
    }
    Ok(password)
}

pub(crate) fn empty_password() -> Zeroizing<Vec<u16>> {
    Zeroizing::new(Vec::new())
}

pub(crate) fn password_from_string(value: String) -> Zeroizing<Vec<u16>> {
    let value = Zeroizing::new(value);
    // UTF-8 byte count bounds UTF-16 code units. No reallocation leaves a
    // password-bearing old allocation behind while encoding.
    let mut units = Zeroizing::new(Vec::with_capacity(value.len()));
    units.extend(value.encode_utf16());
    units
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_reject_oversize_messages() {
        let expected = Response::Started { process_id: 42 };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &expected).unwrap();
        assert_eq!(read_frame::<Response>(&bytes[..]).unwrap(), expected);
        assert!(read_frame::<Response>(&[0xff, 0xff, 0xff, 0x7f][..]).is_err());
    }

    #[test]
    fn invalid_passwords_are_rejected_in_both_directions() {
        for units in [vec![65, 0, 66], vec![1; MAX_PASSWORD_UNITS + 1]] {
            let units = Zeroizing::new(units);
            assert_eq!(
                PasswordFrame::new(&units).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
            let mut frame = Zeroizing::new((units.len() as u32).to_le_bytes().to_vec());
            for unit in units.iter() {
                frame.extend_from_slice(&unit.to_le_bytes());
            }
            assert_eq!(
                read_password(&frame[..]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            read_password(&[1, 0, 0, 0, 65][..]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn passwords_round_trip_as_utf16_and_are_terminated_only_in_memory() {
        let expected = password_from_string("pass 雪".to_owned());
        let mut bytes = Zeroizing::new(Vec::new());
        PasswordFrame::new(&expected)
            .unwrap()
            .write_to(&mut *bytes)
            .unwrap();
        let actual = read_password(&bytes[..]).unwrap();
        assert_eq!(&actual[..actual.len() - 1], &expected[..]);
        assert_eq!(actual.last(), Some(&0));
    }
}
