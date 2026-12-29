use crate::archive::{ArchiveEntry, FileEntry};
use crate::error::{DinopkgError, Result};
use crate::manifest::{PackageManifest, validate_relative_pkg_path};

pub(crate) const ENTRY_FLAG_EXEC: u8 = 1 << 0;
pub(crate) const ENTRY_FLAG_SYMLINK: u8 = 1 << 1;

pub(crate) fn ensure_dir_tree(path: &std::path::Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    let mut cur = std::path::PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            std::path::Component::RootDir | std::path::Component::CurDir
        ) {
            continue;
        }
        if cur.is_dir() {
            continue;
        }
        match std::fs::create_dir(&cur) {
            Ok(()) => {}
            Err(_) if cur.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Validates that a symlink at `link_path` pointing to `target` does not escape the package root.
pub fn validate_symlink_target(link_path: &str, target: &str) -> Result<()> {
    validate_relative_pkg_path(link_path)?;
    if target.is_empty()
        || target.contains('\0')
        || target.contains('\\')
        || target.starts_with('/')
    {
        return Err(DinopkgError::SymlinkEscape {
            path: link_path.to_owned(),
            target: target.to_owned(),
        });
    }
    if target.as_bytes().get(1) == Some(&b':') && target.as_bytes()[0].is_ascii_alphabetic() {
        return Err(DinopkgError::SymlinkEscape {
            path: link_path.to_owned(),
            target: target.to_owned(),
        });
    }

    let parent_depth = link_path.rsplit_once('/').map_or(0usize, |(parent, _)| {
        parent.split('/').filter(|s| !s.is_empty()).count()
    });
    let mut depth = parent_depth;
    for comp in target.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if depth == 0 {
                return Err(DinopkgError::SymlinkEscape {
                    path: link_path.to_owned(),
                    target: target.to_owned(),
                });
            }
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Computes the deterministic root-tree BLAKE3 digest over the manifest digest and sorted entries.
pub fn compute_root_tree_blake3(manifest_blake3: &[u8; 32], entries: &[ArchiveEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"DINOPKG-TREE-V1\0");
    hasher.update(manifest_blake3);
    hasher.update(&(entries.len() as u64).to_le_bytes());

    for entry in entries {
        let m = &entry.meta;
        let path_bytes = m.path.as_bytes();
        hasher.update(&(path_bytes.len() as u32).to_le_bytes());
        hasher.update(path_bytes);
        hasher.update(&m.mode.to_le_bytes());
        let flags = (u8::from(m.is_exec) * ENTRY_FLAG_EXEC)
            | (u8::from(m.is_symlink) * ENTRY_FLAG_SYMLINK);
        hasher.update(&[flags]);
        hasher.update(&m.size.to_le_bytes());
        hasher.update(&m.blake3);
        let target_bytes = m.symlink_target.as_deref().unwrap_or("").as_bytes();
        hasher.update(&(target_bytes.len() as u32).to_le_bytes());
        hasher.update(target_bytes);
    }

    *hasher.finalize().as_bytes()
}

pub(crate) fn encode_canonical_payload(
    manifest_bytes: &[u8],
    entries: &[ArchiveEntry],
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let m_len = u32::try_from(manifest_bytes.len())
        .map_err(|_| DinopkgError::ArchiveFormat("manifest exceeds 4 GiB".to_owned()))?;
    buf.extend_from_slice(&m_len.to_le_bytes());
    buf.extend_from_slice(manifest_bytes);

    let count = u32::try_from(entries.len())
        .map_err(|_| DinopkgError::ArchiveFormat("too many archive entries".to_owned()))?;
    buf.extend_from_slice(&count.to_le_bytes());

    for entry in entries {
        let m = &entry.meta;
        let path_bytes = m.path.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).map_err(|_| {
            DinopkgError::ArchiveFormat(format!("path '{}' exceeds u16 length", m.path))
        })?;
        buf.extend_from_slice(&path_len.to_le_bytes());
        buf.extend_from_slice(path_bytes);
        buf.extend_from_slice(&m.mode.to_le_bytes());
        let flags = (u8::from(m.is_exec) * ENTRY_FLAG_EXEC)
            | (u8::from(m.is_symlink) * ENTRY_FLAG_SYMLINK);
        buf.push(flags);
        buf.extend_from_slice(&m.size.to_le_bytes());
        buf.extend_from_slice(&m.blake3);

        let target_bytes = m.symlink_target.as_deref().unwrap_or("").as_bytes();
        let target_len = u16::try_from(target_bytes.len()).map_err(|_| {
            DinopkgError::ArchiveFormat(format!("symlink target on '{}' too long", m.path))
        })?;
        buf.extend_from_slice(&target_len.to_le_bytes());
        buf.extend_from_slice(target_bytes);

        let data_len = entry.data.len() as u64;
        buf.extend_from_slice(&data_len.to_le_bytes());
        buf.extend_from_slice(&entry.data);
    }

    Ok(buf)
}

pub(crate) fn decode_canonical_payload(
    payload: &[u8],
) -> Result<(PackageManifest, Vec<ArchiveEntry>)> {
    let mut cur = Cursor::new(payload);
    let m_len = cur.read_u32()? as usize;
    let m_bytes = cur.read_slice(m_len)?;
    let manifest: PackageManifest = serde_json::from_slice(m_bytes)?;
    manifest.validate()?;

    let count = cur.read_u32()? as usize;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let path_len = cur.read_u16()? as usize;
        let path_bytes = cur.read_slice(path_len)?;
        let path = core::str::from_utf8(path_bytes)
            .map_err(|_| DinopkgError::ArchiveFormat("non-UTF8 entry path".to_owned()))?
            .to_owned();
        validate_relative_pkg_path(&path)?;

        let mode = cur.read_u32()?;
        let flags = cur.read_u8()?;
        let is_exec = (flags & ENTRY_FLAG_EXEC) != 0;
        let is_symlink = (flags & ENTRY_FLAG_SYMLINK) != 0;
        let size = cur.read_u64()?;
        let blake3: [u8; 32] = cur.read_slice(32)?.try_into().unwrap();

        let target_len = cur.read_u16()? as usize;
        let symlink_target = if target_len > 0 || is_symlink {
            let target_bytes = cur.read_slice(target_len)?;
            let target = core::str::from_utf8(target_bytes)
                .map_err(|_| DinopkgError::ArchiveFormat("non-UTF8 symlink target".to_owned()))?
                .to_owned();
            Some(target)
        } else {
            None
        };

        let data_len = cur.read_u64()?;
        let data_len_usize = usize::try_from(data_len).map_err(|_| {
            DinopkgError::ArchiveFormat("entry data length exceeds address space".to_owned())
        })?;
        let data = cur.read_slice(data_len_usize)?.to_vec();

        entries.push(ArchiveEntry {
            meta: FileEntry {
                path,
                mode,
                blake3,
                size,
                is_exec,
                is_symlink,
                symlink_target,
            },
            data,
        });
    }

    if !cur.is_eof() {
        return Err(DinopkgError::ArchiveFormat(
            "trailing unparsed bytes in .dpk payload".to_owned(),
        ));
    }

    Ok((manifest, entries))
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DinopkgError::ArchiveFormat("cursor overflow".to_owned()))?;
        if end > self.data.len() {
            return Err(DinopkgError::ArchiveFormat(
                "unexpected EOF in .dpk payload".to_owned(),
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_slice(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_slice(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_slice(8)?.try_into().unwrap()))
    }
}
