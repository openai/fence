//! Anchor an existing directory entry without changing permissions or hiding a subtree.
use super::{Identity, TrustedExecutable, TrustedExecutableSet, fixed_command, read_bounded};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

type Directory = (u64, u64, u32, u32, u32);

pub(in crate::local_control) struct Guard {
    path: String,
    parent: File,
    original: File,
    expected: Directory,
    original_mount: u64,
    owned: Option<(File, u64)>,
}

impl Guard {
    pub(super) fn install(
        tools: &TrustedExecutableSet,
        path: &Path,
        expected: &Identity,
    ) -> Result<Self, ()> {
        let path = path.to_str().ok_or(())?;
        let child = path.strip_prefix("/opt/").ok_or(())?;
        if matches!(child, "" | "." | "..")
            || !child
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
            || expected.file.is_some()
            || expected.uid == 0
        {
            return Err(());
        }
        let original = pin(path)?;
        let mut guard = Self {
            path: path.to_owned(),
            parent: pin("/opt")?,
            original_mount: mount_id(&original)?,
            original,
            expected: (
                expected.device,
                expected.inode,
                expected.uid,
                expected.gid,
                expected.mode,
            ),
            owned: None,
        };
        guard.visible(false)?;
        // Neither operand is resolved through the shared directory by the helper.
        let anchor = format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            guard.original.as_raw_fd()
        );
        let outcome = fixed_command(
            tools,
            TrustedExecutable::Mount,
            &["--no-canonicalize", "--bind", "--", &anchor, &anchor],
        );
        guard.owned = Some(guard.visible(true)?);
        if !outcome.is_ok_and(|out| out.status.success() && out.stderr.is_empty())
            || !guard.verify()
        {
            // A failed helper can leave a completed bind. Roll back only a proven mount.
            let _ = guard.rollback(tools);
            return Err(());
        }
        Ok(guard)
    }

    fn visible(&self, mounted: bool) -> Result<(File, u64), ()> {
        let host = fs::metadata("/proc/1/ns/mnt").map_err(|_| ())?;
        let current = fs::metadata("/proc/self/ns/mnt").map_err(|_| ())?;
        if (host.dev(), host.ino()) != (current.dev(), current.ino()) {
            return Err(());
        }
        let parent = pin("/opt")?;
        let visible = pin(&self.path)?;
        let host = pin(format!("/proc/1/root{}", self.path))?;
        let id = mount_id(&visible)?;
        let parent_key = directory(&parent)?;
        if (parent_key.2, parent_key.3) != (0, 0)
            || parent_key != directory(&self.parent)?
            || mount_id(&parent)? != self.original_mount
            || mount_id(&self.parent)? != self.original_mount
            || mount_id(&self.original)? != self.original_mount
            || mount_id(&host)? != id
            || (id != self.original_mount) != mounted
        {
            return Err(());
        }
        for file in [&self.original, &visible, &host] {
            if directory(file)? != self.expected {
                return Err(());
            }
        }
        let info = read_bounded(Path::new("/proc/self/mountinfo"), 1024 * 1024).map_err(|_| ())?;
        check_mounts(
            std::str::from_utf8(&info).map_err(|_| ())?,
            &self.path,
            self.original_mount,
            id,
        )?;
        Ok((visible, id))
    }

    pub(in crate::local_control) fn verify(&self) -> bool {
        self.owned.as_ref().is_some_and(|(held, id)| {
            mount_id(held) == Ok(*id)
                && directory(held) == Ok(self.expected)
                && self.visible(true).is_ok_and(|(_, current)| current == *id)
        })
    }

    pub(in crate::local_control) fn rollback(
        &mut self,
        tools: &TrustedExecutableSet,
    ) -> Result<(), ()> {
        if !self.verify() {
            return Err(());
        }
        // A normal unmount requires releasing the visible pin. Never detach or force it.
        self.owned.take();
        let _ = fixed_command(
            tools,
            TrustedExecutable::Umount,
            &["--no-canonicalize", "--internal-only", "--", &self.path],
        );
        self.visible(false).map(|_| ())
    }
}

fn pin(path: impl AsRef<Path>) -> Result<File, ()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())
}

fn directory(file: &File) -> Result<Directory, ()> {
    let m = file.metadata().map_err(|_| ())?;
    if !m.is_dir() || m.nlink() == 0 || m.ino() == 0 {
        return Err(());
    }
    Ok((m.dev(), m.ino(), m.uid(), m.gid(), m.mode()))
}

fn mount_id(file: &File) -> Result<u64, ()> {
    let path = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let data = read_bounded(Path::new(&path), 8192).map_err(|_| ())?;
    let mut ids = std::str::from_utf8(&data)
        .map_err(|_| ())?
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:\t"));
    let id = ids.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
    (id != 0 && ids.next().is_none()).then_some(id).ok_or(())
}

fn check_mounts(info: &str, path: &str, original: u64, visible: u64) -> Result<(), ()> {
    let mut parent = None;
    let mut bind = None;
    for line in info.lines() {
        let (prefix, source) = line.split_once(" - ").ok_or(())?;
        if source.split_ascii_whitespace().count() < 3 {
            return Err(());
        }
        let mut fields = prefix.split_ascii_whitespace();
        let id = fields.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        let above = fields.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        let device = fields.next().ok_or(())?;
        let root = fields.next().ok_or(())?;
        let target = fields.next().ok_or(())?;
        let flags = fields.next().ok_or(())?;
        if id == 0
            || above == 0
            || !root.starts_with('/')
            || !target.starts_with('/')
            || (visible != original && above == visible)
            || target
                .strip_prefix(path)
                .is_some_and(|tail| tail.starts_with('/'))
        {
            return Err(());
        }
        if id == original {
            let relative = Path::new(path).strip_prefix(target).map_err(|_| ())?;
            if parent
                .replace((device, Path::new(root).join(relative), flags))
                .is_some()
            {
                return Err(());
            }
        }
        if (target == path || (id == visible && visible != original))
            && (visible == original
                || id != visible
                || above != original
                || target != path
                || bind
                    .replace((device, Path::new(root).to_owned(), flags))
                    .is_some())
        {
            return Err(());
        }
    }
    if parent.is_none() || (visible != original && bind != parent) {
        return Err(());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_one_exact_bind_without_nested_mounts_or_changed_permissions() {
        let parent = "7 1 8:1 / / rw,nodev - ext4 example rw\n";
        let bind = "8 7 8:1 /opt/example /opt/example rw,nodev - ext4 example rw\n";
        let verify = |info: &str, id| check_mounts(info, "/opt/example", 7, id);
        let mounted = format!("{parent}{bind}");
        assert!(verify(parent, 7).is_ok());
        assert!(verify(&mounted, 8).is_ok());
        assert!(verify(&mounted, 7).is_err());
        assert!(verify(parent, 8).is_err());
        assert!(verify(bind, 8).is_err());
        let sibling = "9 7 8:1 /other /opt/example-other rw - ext4 example rw\n";
        assert!(verify(&format!("{mounted}{sibling}"), 8).is_ok());
        let nested = "9 8 8:1 /other /opt/example/sub rw - ext4 example rw\n";
        assert!(verify(&format!("{parent}{nested}"), 7).is_err());
        assert!(verify(&format!("{mounted}{nested}"), 8).is_err());
        for extra in [
            parent,
            bind,
            "broken",
            "9 7 8:1 /other /opt/example-other rw",
            &sibling.replace("9 7", "8 7"),
            &sibling.replace("9 7", "9 8"),
        ] {
            assert!(verify(&format!("{mounted}{extra}"), 8).is_err());
        }
        for (old, new) in [
            ("8 7", "8 6"),
            ("8 7", "9 7"),
            ("8:1", "8:2"),
            ("rw,nodev", "rw"),
            ("/opt/example /", "/other /"),
            (" /opt/example rw", " /other rw"),
        ] {
            assert!(verify(&format!("{parent}{}", bind.replace(old, new)), 8).is_err());
        }
    }
}
