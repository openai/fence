//! Keep the original startup objects protected through old directory references.
use super::{Guard, Identity, Key, Scope, TrustedExecutableSet, mount_id, startup_tree};
use crate::nft_backend::run_process_bounded;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

const IMMUTABLE: u32 = 0x10;
const LIMIT: u64 = 256 * 1024 * 1024;

// Linux x86-64 FS_IOC_GETFLAGS and FS_IOC_SETFLAGS. Only a pinned,
// verified interpreter can reopen our descriptors. No path is an input.
const FLAGS: &str = r#"
alarm 2;
my $parent=getppid();
exit 1 unless $parent>1;
my $op=shift;
exit 1 unless $op eq 'read' || $op eq 'protect' || $op eq 'restore';
my @work;
while (<STDIN>) {
    exit 2 unless /\A([0-9]+) ([0-9]+)\n\z/ && @work<256;
    my ($fd,$base)=($1,$2);
    exit 3 unless $base<=4294967295 && !($base & 16);
    open(my $f,'<',"/proc/$parent/fd/$fd") or exit 4;
    my $buf=pack("Q",0);
    ioctl($f,0x80086601,$buf) or exit 5;
    my $old=unpack("L",$buf);
    if ($op eq 'read') {
        print pack("L",$old);
        next;
    }
    exit 6 unless $old==($op eq 'protect' ? $base : ($base|16));
    push @work,[$f,$old,$base];
}
exit 7 unless eof(STDIN);
exit 0 if $op eq 'read';
my $changed=0;
sub finish { print pack("LC",$changed,shift); exit 0 }
for (@work) {
    my ($f,$old,$base)=@$_;
    my $buf=pack("Q",0);
    ioctl($f,0x80086601,$buf) && unpack("L",$buf)==$old or finish(0);
    my $want=$op eq 'protect' ? ($base|16) : $base;
    my $new=pack("Q",$want);
    ioctl($f,0x40086602,$new) or finish(0);
    $changed++;
    ioctl($f,0x80086601,$buf) && unpack("L",$buf)==$want or finish(0);
}
finish(1);
"#;

struct Pin {
    file: File,
    original: Identity,
    flags: u32,
}

pub(super) struct Protection {
    pins: Vec<Pin>,
    changed: Option<usize>,
    outputs: BTreeMap<Key, Output>,
}

// A partial operation can be undone only for its confirmed prefix. No
// conclusion about a malformed or missing reply is safe.
fn confirmation(reply: &[u8], total: usize) -> Option<(usize, bool)> {
    let [a, b, c, d, ok] = *reply else {
        return None;
    };
    let changed = u32::from_le_bytes([a, b, c, d]) as usize;
    (changed <= total && (ok == 0 || (ok == 1 && changed == total))).then_some((changed, ok == 1))
}

// A separate program may still be writing its own log. Keep a digest
// of its bytes, never the contents. Bound the total read across all logs.
const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
struct Output {
    file: File,
    digest: [u8; 32],
}

fn output_digest(
    file: &File,
    id: &Identity,
    prior: Option<(u64, [u8; 32])>,
    left: &mut u64,
) -> Result<[u8; 32], ()> {
    let size = id.file.ok_or(())?.2;
    *left = left.checked_sub(size).ok_or(())?;
    let matches = || {
        file.metadata().is_ok_and(|m| {
            m.is_file()
                && m.nlink() == 1
                && (m.dev(), m.ino()) == key(id)
                && (m.uid(), m.gid(), m.mode()) == (id.uid, id.gid, id.mode)
                && Some((m.ctime(), m.ctime_nsec(), m.len())) == id.file
        })
    };
    if !matches() {
        return Err(());
    }
    let mut bytes = vec![0; size as usize];
    file.read_exact_at(&mut bytes, 0).map_err(|_| ())?;
    if !matches() {
        return Err(());
    }
    if let Some((n, digest)) = prior
        && (n >= size || <[u8; 32]>::from(Sha256::digest(&bytes[..n as usize])) != digest)
    {
        return Err(());
    }
    Ok(Sha256::digest(&bytes).into())
}

enum Transition {
    Ordinary,
    Sealing,
}

impl Protection {
    pub(super) fn sealed(&self, id: &Identity) -> bool {
        self.pins.iter().any(|p| key(&p.original) == key(id))
    }

    pub(super) fn check_growth(
        &mut self,
        old: &super::StartupTree,
        new: &super::StartupTree,
    ) -> bool {
        self.check_tree(old, new, Transition::Ordinary)
    }

    fn check_tree(
        &mut self,
        old: &super::StartupTree,
        new: &super::StartupTree,
        transition: Transition,
    ) -> bool {
        if old.len() != new.len() {
            return false;
        }
        let mut left = OUTPUT_LIMIT;
        let mut updates = Vec::new();
        for (path, id) in new {
            let Some(prev) = old.get(path) else {
                return false;
            };
            // Only setting the verified flags may change a sealed object's
            // ctime. An independent log must always prove its previous bytes.
            if prev == id
                || (matches!(transition, Transition::Sealing)
                    && self.sealed(prev)
                    && unchanged(prev, id))
            {
                continue;
            }
            let Some(log) = self.outputs.get(&key(prev)) else {
                return false;
            };
            let Some((_, _, size)) = prev.file else {
                return false;
            };
            if key(prev) != key(id) || (prev.uid, prev.gid, prev.mode) != (id.uid, id.gid, id.mode)
            {
                return false;
            }
            let Ok(digest) = output_digest(&log.file, id, Some((size, log.digest)), &mut left)
            else {
                return false;
            };
            updates.push((key(id), digest));
        }
        for (key, digest) in updates {
            let Some(output) = self.outputs.get_mut(&key) else {
                return false;
            };
            output.digest = digest;
        }
        true
    }

    fn command(
        &self,
        tools: &TrustedExecutableSet,
        mode: &str,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, ()> {
        if self.pins.is_empty()
            || self.pins.len() > super::MAX_ENTRIES
            || !cfg!(target_arch = "x86_64")
        {
            return Err(());
        }
        let mut input = String::new();
        let mut batch: Vec<_> = self.pins.iter().collect();
        if mode == "restore" {
            batch.truncate(self.changed.ok_or(())?);
            batch.reverse();
        }
        for pin in batch {
            use std::fmt::Write;
            writeln!(input, "{} {}", pin.file.as_raw_fd(), pin.flags).map_err(|_| ())?;
        }
        let timeout = Duration::from_secs(2);
        let duration = match deadline {
            Some(end) => timeout.min(end.checked_duration_since(Instant::now()).ok_or(())?),
            None => timeout,
        };
        run_process_bounded(
            tools.hosted_file_command().map_err(|_| ())?,
            &["-e", FLAGS, "--", mode],
            input.as_bytes(),
            duration,
            4096,
        )
        .map_err(|_| ())
    }

    fn flags(
        &self,
        tools: &TrustedExecutableSet,
        deadline: Option<Instant>,
    ) -> Result<Vec<u32>, ()> {
        let bytes = self.command(tools, "read", deadline)?;
        if bytes.len() != self.pins.len() * 4 {
            return Err(());
        }
        Ok(bytes
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect())
    }

    fn verify(
        &self,
        tools: &TrustedExecutableSet,
        deadline: Option<Instant>,
        locked: bool,
    ) -> Result<(), ()> {
        let expected = self
            .pins
            .iter()
            .map(|pin| pin.flags | if locked { IMMUTABLE } else { 0 });
        self.flags(tools, deadline)?
            .into_iter()
            .eq(expected)
            .then_some(())
            .ok_or(())
    }

    pub(super) fn restore(&self, tools: &TrustedExecutableSet) -> Result<(), ()> {
        let count = self.changed.ok_or(())?;
        if count != 0
            && confirmation(&self.command(tools, "restore", None)?, count) != Some((count, true))
        {
            return Err(());
        }
        self.verify(tools, None, false)
    }

    fn digest(&self) -> Result<[u8; 32], ()> {
        let mut left = LIMIT;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        for pin in &self.pins {
            if pin.original.mode & libc::S_IFMT != libc::S_IFREG {
                continue;
            }
            let mut size = pin.original.file.ok_or(())?.2;
            left = left.checked_sub(size).ok_or(())?;
            hash.update(size.to_le_bytes());
            let mut source =
                File::open(format!("/proc/self/fd/{}", pin.file.as_raw_fd())).map_err(|_| ())?;
            while size > 0 {
                let n = buffer.len().min(size as usize);
                source.read_exact(&mut buffer[..n]).map_err(|_| ())?;
                hash.update(&buffer[..n]);
                size -= n as u64;
            }
        }
        Ok(hash.finalize().into())
    }
}

fn key(id: &Identity) -> Key {
    (id.device, id.inode)
}

fn unchanged(a: &Identity, b: &Identity) -> bool {
    key(a) == key(b)
        && (a.mode, a.uid, a.gid, a.file.map(|x| x.2))
            == (b.mode, b.uid, b.gid, b.file.map(|x| x.2))
}

impl Guard {
    pub(in crate::local_control::hosted_pair) fn protect(
        &mut self,
        tools: &TrustedExecutableSet,
        scope: &Scope,
    ) -> Result<(), ()> {
        if self.protection.is_some() || !self.verify() {
            return Err(());
        }
        let mut pins = Protection {
            pins: Vec::new(),
            changed: None,
            outputs: BTreeMap::new(),
        };
        let mut left = OUTPUT_LIMIT;
        for (path, id) in &self.startup {
            let rel = path.strip_prefix(&self.path).map_err(|_| ())?;
            let file = if rel.as_os_str().is_empty() {
                self.original.try_clone().map_err(|_| ())?
            } else {
                let base = format!("/proc/self/fd/{}", self.original.as_raw_fd());
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(Path::new(&base).join(rel))
                    .map_err(|_| ())?
            };
            let m = file.metadata().map_err(|_| ())?;
            if (m.dev(), m.ino()) != key(id) || mount_id(&file)? != self.original_mount {
                return Err(());
            }
            if scope.writers.contains_key(&key(id)) {
                if !m.is_file() || scope.required.contains(&key(id)) {
                    return Err(());
                }
                let file =
                    File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| ())?;
                let digest = output_digest(&file, id, None, &mut left)?;
                pins.outputs.insert(key(id), Output { file, digest });
                continue;
            }
            pins.pins.push(Pin {
                file,
                original: id.clone(),
                flags: 0,
            });
        }
        let flags = pins.flags(tools, None)?;
        for (pin, value) in pins.pins.iter_mut().zip(flags) {
            if value & IMMUTABLE != 0 {
                return Err(());
            }
            pin.flags = value;
        }
        let before = pins.digest()?;
        let current = self.mounted_tree()?;
        if !pins.check_growth(&self.startup, &current) {
            return Err(());
        }
        self.startup = current;
        // Retain rollback ownership even if a later operation fails halfway.
        self.protection = Some(pins);
        let pins = self.protection.as_mut().ok_or(())?;
        let result = pins.command(tools, "protect", None)?;
        let (changed, complete) = confirmation(&result, pins.pins.len()).ok_or(())?;
        pins.changed = Some(changed);
        if !complete {
            return Err(());
        }
        pins.verify(tools, None, true)?;
        let current = startup_tree(&self.owned.as_ref().ok_or(())?.file, Path::new(&self.path))?;
        if before != pins.digest()?
            || !pins.check_tree(&self.startup, &current, Transition::Sealing)
        {
            return Err(());
        }
        self.startup = current;
        self.verify().then_some(()).ok_or(())
    }

    pub(in crate::local_control) fn verify_protection(
        &self,
        tools: &TrustedExecutableSet,
        deadline: Option<Instant>,
    ) -> Result<(), ()> {
        self.protection
            .as_ref()
            .ok_or(())?
            .verify(tools, deadline, true)
    }

    pub(in crate::local_control::hosted_pair) fn compare_original(&self, id: &mut Identity) {
        if let Some(pins) = &self.protection
            && self.startup.values().any(|current| current == id)
            && let Some(pin) = pins.pins.iter().find(|pin| key(&pin.original) == key(id))
        {
            id.file = pin.original.file;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_existing_output_can_grow_and_previous_bytes_must_match() {
        use std::io::Write;
        let root = std::env::temp_dir().join(format!("fence-growth-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("sample.log");
        let other = root.join("startup");
        std::fs::write(&path, b"one").unwrap();
        std::fs::write(&other, b"two").unwrap();
        let file = File::open(&path).unwrap();
        let tree = || startup_tree(&File::open(&root).unwrap(), &root).unwrap();
        let original = tree();
        let id = &original[&path];
        assert!(output_digest(&file, id, None, &mut 2).is_err());
        let digest = output_digest(&file, id, None, &mut 3).unwrap();
        let mut pins = Protection {
            pins: vec![Pin {
                file: File::open(&other).unwrap(),
                original: original[&other].clone(),
                flags: 0,
            }],
            outputs: BTreeMap::from([(key(id), Output { file, digest })]),
            changed: None,
        };
        assert!(!pins.sealed(id));
        let append = |bytes: &[u8]| {
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(bytes)
                .unwrap()
        };
        append(b"two");
        let first = tree();
        let mut tampered = first.clone();
        tampered.get_mut(&path).unwrap().mode ^= 1;
        assert!(!pins.check_growth(&original, &tampered));
        tampered = first.clone();
        tampered.remove(&other);
        assert!(!pins.check_growth(&original, &tampered));
        assert!(pins.check_growth(&original, &first)); // before sealing

        // Only the sealed input's ctime may move with the flags. Reject
        // a bad sibling without advancing the log digest.
        append(b"three");
        let mut sealed = tree();
        sealed.get_mut(&other).unwrap().file.as_mut().unwrap().0 += 1;
        assert!(!pins.check_growth(&first, &sealed));
        let mut bad = sealed.clone();
        bad.get_mut(&other).unwrap().mode ^= 1;
        assert!(!pins.check_tree(&first, &bad, Transition::Sealing));
        assert!(pins.check_tree(&first, &sealed, Transition::Sealing));

        append(b"four");
        let mut resident = tree();
        resident.insert(other.clone(), sealed[&other].clone());
        assert!(pins.check_growth(&sealed, &resident));
        std::fs::write(&other, b"twomore").unwrap();
        assert!(!pins.check_growth(&resident, &tree()));
        for bytes in [
            b"one".as_slice(),
            b"onetwothreeFOUR",
            b"onetwothreeFOURmore",
        ] {
            std::fs::write(&path, bytes).unwrap();
            let mut current = tree();
            current.insert(other.clone(), resident[&other].clone());
            assert!(!pins.check_growth(&resident, &current));
            assert!(!pins.check_tree(&resident, &current, Transition::Sealing));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn require_a_precise_rollback_boundary() {
        assert_eq!(confirmation(&[0, 0, 0, 0, 0], 4), Some((0, false)));
        assert_eq!(confirmation(&[2, 0, 0, 0, 0], 4), Some((2, false)));
        assert_eq!(confirmation(&[4, 0, 0, 0, 0], 4), Some((4, false)));
        assert_eq!(confirmation(&[4, 0, 0, 0, 1], 4), Some((4, true)));
        for reply in [
            &[][..],
            &[1, 0, 0, 0, 1],
            &[5, 0, 0, 0, 0],
            &[4, 0, 0, 0, 2],
            &[4, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(confirmation(reply, 4), None);
        }
    }

    #[test]
    fn only_the_change_timestamp_may_move_during_protection() {
        let old = Identity {
            device: 1,
            inode: 2,
            uid: 3,
            gid: 4,
            mode: libc::S_IFREG | 0o755,
            file: Some((5, 6, 7)),
        };
        assert!(unchanged(
            &old,
            &Identity {
                file: Some((7, 9, 7)),
                ..old.clone()
            }
        ));
        for changed in [
            Identity {
                inode: 3,
                ..old.clone()
            },
            Identity {
                device: 2,
                ..old.clone()
            },
            Identity {
                uid: 0,
                ..old.clone()
            },
            Identity {
                gid: 0,
                ..old.clone()
            },
            Identity {
                mode: libc::S_IFREG | 0o777,
                ..old.clone()
            },
            Identity {
                file: Some((5, 6, 8)),
                ..old.clone()
            },
        ] {
            assert!(!unchanged(&old, &changed));
        }
    }

    #[test]
    #[ignore = "requires a disposable GitHub-hosted Ubuntu runner"]
    fn protects_the_original_directory_until_verified_rollback() {
        use std::os::unix::fs::fchown;
        let tools = TrustedExecutableSet::capture_reviewed_hosted().unwrap();
        let (uid, gid) = tools.reviewed_runner().unwrap();
        let path = Path::new("/opt/fence-startup-fixture");
        std::fs::create_dir(path).unwrap();
        let root = File::open(path).unwrap();
        let name = path.join("startup");
        let file = File::create_new(&name).unwrap();
        fchown(&file, Some(uid), Some(gid)).unwrap();
        drop(file);
        fchown(&root, Some(uid), Some(gid)).unwrap();
        let metadata = root.metadata().unwrap();
        let expected = Identity {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid,
            gid,
            mode: metadata.mode(),
            file: None,
        };
        let mut guard = Guard::install(&tools, path, &expected).unwrap();
        // This alias starts on the original mount. It is independent of
        // the visible read-only directory and retained through rollback.
        let held = format!("/proc/self/fd/{}", root.as_raw_fd());
        let alias = Path::new(&held).join("startup");
        assert!(OpenOptions::new().write(true).open(&alias).is_ok());
        guard.protect(&tools, &Scope::default()).unwrap();
        assert!(guard.verify());
        guard.verify_protection(&tools, None).unwrap();
        assert_eq!(
            OpenOptions::new()
                .write(true)
                .open(&alias)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            File::create_new(Path::new(&held).join("extra"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        guard.rollback(&tools).unwrap();
        assert!(OpenOptions::new().write(true).open(alias).is_ok());
        std::fs::remove_file(name).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
}
