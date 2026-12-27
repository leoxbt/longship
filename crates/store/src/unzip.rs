//! Reading a zip nobody vouches for: just enough of the format for `restore` (D187).
//!
//! [`Unzip::open`] reads the list of contents, and only the one the file's last 22 bytes point
//! at, after checking that it is short. The `zip` crate, which writes backups, is not used for
//! this: when the last list is no good it goes on looking for another one further back in the
//! file, of any length. Names are given as they are, for the caller to judge; nothing here makes
//! a path of one. [`Unzip::unpack`] stops at the size it is given and at the one declared.
//!
//! Stored and deflated entries are read, without a password. Of what the format has beside that,
//! a comment on the file, more than one disk and the 64-bit records are refused.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};

use flate2::bufread::DeflateDecoder;

use crate::restore::RestoreError;

/// The most entries in a file, and the most bytes in its list of them. A backup has two entries;
/// a folder packed again on a Mac about ten, whose names can be 255 bytes a part.
const MAX_ENTRIES: u16 = 32;
const MAX_LIST_BYTES: u64 = 16 * 1024;

/// The end record, one record of the list, and the header before an entry's data: their sizes
/// without names (APPNOTE 4.3.16, 4.3.12 and 4.3.7).
const END: usize = 22;
const LISTED: usize = 46;
const HEADER: usize = 30;

type Result<T> = std::result::Result<T, RestoreError>;

/// An open zip file whose list has been read.
pub(crate) struct Unzip {
    file: File,
    pub(crate) entries: Vec<Entry>,
    /// Where the list starts, and so where every entry's data has ended.
    list_at: u64,
}

/// What the list says of one entry. Nothing of it is proven until the entry is unpacked.
pub(crate) struct Entry {
    pub(crate) name: Vec<u8>,
    pub(crate) size: u64,
    flags: u16,
    method: u16,
    crc: u32,
    packed: u64,
    header_at: u64,
}

impl Entry {
    /// Stored or deflated, and not encrypted (bits 0, 6 and 13).
    pub(crate) fn is_readable(&self) -> bool {
        matches!(self.method, 0 | 8) && self.flags & (1 | 1 << 6 | 1 << 13) == 0
    }
}

impl Unzip {
    /// Read the list of `file`, which is `len` bytes long.
    pub(crate) fn open(mut file: File, len: u64) -> Result<Self> {
        let at = len.checked_sub(END as u64).ok_or(RestoreError::NotABackup)?;
        let end: [u8; END] = read_at(&mut file, at)?;
        let (count, list_bytes, list_at) = (short(&end, 10), long(&end, 12), long(&end, 16));
        let one_disk = end[4..8] == [0; 4] && short(&end, 8) == count;
        if end[..4] != *b"PK\x05\x06" || !one_disk || short(&end, 20) != 0 || list_at + list_bytes != at {
            return Err(RestoreError::NotABackup);
        }
        if count > MAX_ENTRIES || list_bytes > MAX_LIST_BYTES {
            return Err(RestoreError::TooLarge);
        }

        let mut list = vec![0; list_bytes as usize];
        file.seek(SeekFrom::Start(list_at)).map_err(RestoreError::Read)?;
        file.read_exact(&mut list).map_err(read_error)?;
        let mut rest = &list[..];
        let mut entries = Vec::new();
        for _ in 0..count {
            let record = take(&mut rest, LISTED)?;
            if record[..4] != *b"PK\x01\x02" {
                return Err(RestoreError::NotABackup);
            }
            let name = take(&mut rest, short(record, 28).into())?.to_vec();
            take(&mut rest, usize::from(short(record, 30)) + usize::from(short(record, 32)))?; // extra field, comment
            entries.push(Entry {
                name,
                flags: short(record, 8),
                method: short(record, 10),
                crc: long(record, 16) as u32,
                packed: long(record, 20),
                size: long(record, 24),
                header_at: long(record, 42),
            });
        }
        if !rest.is_empty() {
            return Err(RestoreError::NotABackup);
        }
        Ok(Self { file, entries, list_at })
    }

    /// Unpack one entry and hand the bytes to `write`: never more than `max`, and at the end
    /// exactly as many as declared, with the declared checksum. Gives the size.
    pub(crate) fn unpack(&mut self, index: usize, max: u64, mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<u64> {
        let entry = &self.entries[index];
        if !entry.is_readable() {
            return Err(RestoreError::PackedOtherwise);
        }
        let header: [u8; HEADER] = read_at(&mut self.file, entry.header_at)?;
        let data_at = entry.header_at + (HEADER as u64) + u64::from(short(&header, 26)) + u64::from(short(&header, 28));
        if header[..4] != *b"PK\x03\x04" || data_at + entry.packed > self.list_at {
            return Err(RestoreError::NotABackup);
        }
        self.file.seek(SeekFrom::Start(data_at)).map_err(RestoreError::Read)?;
        let packed = std::io::BufReader::new((&mut self.file).take(entry.packed));
        let mut data: Box<dyn Read + '_> = if entry.method == 8 { Box::new(DeflateDecoder::new(packed)) } else { Box::new(packed) };

        let mut crc = flate2::Crc::new();
        let mut chunk = vec![0u8; 256 * 1024];
        let mut size = 0u64;
        loop {
            let n = match data.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(read_error(e)),
            };
            size += n as u64;
            if size > max {
                return Err(RestoreError::TooLarge);
            }
            if size > entry.size {
                return Err(RestoreError::NotABackup);
            }
            crc.update(&chunk[..n]);
            write(&chunk[..n])?;
        }
        if size != entry.size || crc.sum() != entry.crc {
            return Err(RestoreError::NotABackup);
        }
        Ok(size)
    }
}

fn short(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]).into()
}

/// The next `n` bytes of the list.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if n > rest.len() {
        return Err(RestoreError::NotABackup);
    }
    let (taken, left) = rest.split_at(n);
    *rest = left;
    Ok(taken)
}

fn read_at<const N: usize>(file: &mut File, at: u64) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    file.seek(SeekFrom::Start(at)).map_err(RestoreError::Read)?;
    file.read_exact(&mut bytes).map_err(read_error)?;
    Ok(bytes)
}

/// A read that failed because of what the file holds, or because of the disk.
fn read_error(e: std::io::Error) -> RestoreError {
    match e.kind() {
        ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::UnexpectedEof | ErrorKind::Other => RestoreError::NotABackup,
        _ => RestoreError::Read(e),
    }
}
