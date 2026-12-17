//! Protect the original socket inode and its host pathname through readiness.
use super::socket_probe::ACCESS_TIMEOUT;
use super::{
    LockdownError, TrustedExecutable, TrustedExecutableSet, fixed_command, runner_path_writable,
};
use crate::hosted_runner::{
    ACPI_PATH, SERVICES,
    ubuntu26::{CONTROL_SOCKETS, MANAGER_PATH},
};
use crate::local_control::{
    MAX_UNIX_LISTENERS, SealFailure,
    SealFailure::{Acl, ExtraFile, Layout, Mode, Mount, Namespace, RunnerAccess, VisibleFile},
    SocketFailure, UnixListener, reviewed_acpi_listener,
};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const ORIGINAL: u32 = 0o666;
const SEALED: u32 = 0o600;

#[derive(Default, Debug)]
pub(super) struct SocketSeals {
    sockets: Vec<Seal>,
    manager_extras: Vec<UnlinkedManager>,
}

#[derive(Debug)]
struct UnlinkedManager {
    file: File,
    restricted: bool,
}

struct Seal {
    path: String,
    service_uid: u32,
    original: File,
    parent: File,
    identity: (u64, u64, u32, u32),
    original_mount: u64,
    bind_attempted: bool,
    // Keep the mount ID even when releasing its pin just before a normal unmount.
    owned_mount: Option<(u64, Option<File>)>,
    chmod_attempted: bool,
}

fn failed() -> LockdownError {
    LockdownError::new(
        "unsupported_host_fingerprint",
        "host control socket isolation could not be verified",
    )
    .at_check(super::FingerprintFailure::SocketProof)
}

fn check(value: bool) -> Result<(), LockdownError> {
    value.then_some(()).ok_or_else(failed)
}

fn require(value: bool, reason: SealFailure) -> Result<(), SealFailure> {
    value.then_some(()).ok_or(reason)
}

impl From<SealFailure> for LockdownError {
    fn from(_: SealFailure) -> Self {
        failed()
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Original,
    Restrict,
    Sealed,
}

impl Stage {
    fn report(self, tools: &TrustedExecutableSet, manager: bool) -> impl Fn(&SealFailure) + Copy {
        move |&reason| {
            tools.record_socket_failure(match (self, manager) {
                (Self::Original, true) => SocketFailure::ManagerOriginal(reason),
                (Self::Original, false) => SocketFailure::SocketsOriginal(reason),
                (Self::Restrict, true) => SocketFailure::ManagerRestrict(reason),
                (Self::Restrict, false) => SocketFailure::SocketsRestrict(reason),
                (Self::Sealed, true) => SocketFailure::ManagerSealed(reason),
                (Self::Sealed, false) => SocketFailure::SocketsSealed(reason),
            })
        }
    }
}

impl SocketSeals {
    pub(super) fn capture_control_sockets(
        tools: &TrustedExecutableSet,
        listeners: &[UnixListener],
    ) -> Result<Self, LockdownError> {
        let mut seals = Self::default();
        let report = Stage::Original.report(tools, false);
        for (path, file) in tools.additional.iter().flat_map(|guard| guard.files()) {
            verify_host_namespace().inspect_err(report)?;
            let seal = Seal::capture(path, 0).inspect_err(report)?;
            require(
                same_file(&seal.original, file).inspect_err(report)?,
                VisibleFile,
            )
            .inspect_err(report)?;
            require(
                mount_id(file).inspect_err(report)? == seal.original_mount
                    && mount_id(&pin("/run").inspect_err(report)?).inspect_err(report)?
                        == seal.original_mount,
                Mount,
            )
            .inspect_err(report)?;
            seals.sockets.push(seal);
        }
        let present = acpi_present().inspect_err(report)?;
        require(acpi_matches_inventory(present, listeners), Layout).inspect_err(report)?;
        if present {
            verify_host_namespace().inspect_err(report)?;
            seals
                .sockets
                .push(Seal::capture(ACPI_PATH, 0).inspect_err(report)?);
        }
        if let Some(files) = tools.manager_files.get() {
            let manager = Stage::Original.report(tools, true);
            require(tools.uses_ubuntu26_layout(), Layout).inspect_err(manager)?;
            verify_host_namespace().inspect_err(report)?;
            let visible = Seal::capture(MANAGER_PATH, 0).inspect_err(manager)?;
            seals.manager_extras = visible
                .capture_extras(&files.visible, &files.extras)
                .inspect_err(manager)?;
            seals.sockets.push(visible);
        }
        seals.verify_original(tools)?;
        Ok(seals)
    }

    pub(super) fn verify_original(
        &self,
        tools: &TrustedExecutableSet,
    ) -> Result<(), LockdownError> {
        self.verify_paths(tools, Stage::Original, false)?;
        if self.sockets.is_empty() {
            return Ok(());
        }
        verify_host_namespace().inspect_err(Stage::Original.report(tools, false))?;
        for seal in &self.sockets {
            let report = Stage::Original.report(tools, seal.path == MANAGER_PATH);
            require(!seal.bind_attempted, Mount).inspect_err(report)?;
            seal.verify_unmounted().inspect_err(report)?;
        }
        self.verify_files(tools, Stage::Original)
    }

    pub(super) fn restrict(&mut self, tools: &TrustedExecutableSet) -> Result<(), LockdownError> {
        self.verify_original(tools)?;
        if !tools.uses_ubuntu26_layout() && self.sockets.is_empty() {
            return Ok(());
        }
        let report = Stage::Restrict.report(tools, false);
        verify_host_namespace().inspect_err(report)?;
        // Capture every original before changing even one pathname or mode.
        if tools.uses_ubuntu26_layout() {
            let inventory = tools
                .reviewed_local_control_inventory()
                .map_err(|_| Layout)
                .inspect_err(report)?;
            for entry in CONTROL_SOCKETS
                .iter()
                .filter(|entry| entry.requires_block_seal())
            {
                if entry.path == MANAGER_PATH && !self.manager_extras.is_empty() {
                    continue;
                }
                let report = Stage::Restrict.report(tools, entry.path == MANAGER_PATH);
                let listener = inventory
                    .unix_listeners
                    .iter()
                    .find(|row| row.name_sha256 == entry.name_sha256)
                    .ok_or(Layout)
                    .inspect_err(report)?;
                let service_uid = listener
                    .owners
                    .iter()
                    .map(|owner| owner.uid)
                    .max()
                    .ok_or(Layout)
                    .inspect_err(report)?;
                self.sockets
                    .push(Seal::capture(entry.path, service_uid).inspect_err(report)?);
            }
        }
        self.restrict_captured(tools)?;
        self.verify(tools)?;
        if let Some(guard) = &tools.additional {
            require(guard.mark_restricted(), Layout).inspect_err(report)?;
        }
        Ok(())
    }

    fn restrict_captured(&mut self, tools: &TrustedExecutableSet) -> Result<(), LockdownError> {
        self.verify_files(tools, Stage::Restrict)?;
        for seal in &mut self.sockets {
            seal.bind(tools)?;
        }
        for seal in &mut self.sockets {
            let report = Stage::Restrict.report(tools, seal.path == MANAGER_PATH);
            seal.verify_owned(ORIGINAL).inspect_err(report)?;
            seal.chmod_attempted = true;
            mode(&seal.original, SEALED).inspect_err(report)?;
        }
        for extra in &mut self.manager_extras {
            extra
                .restrict()
                .inspect_err(Stage::Restrict.report(tools, true))?;
        }
        Ok(())
    }

    pub(super) fn verify(&self, tools: &TrustedExecutableSet) -> Result<(), LockdownError> {
        self.verify_paths(tools, Stage::Sealed, tools.uses_ubuntu26_layout())?;
        if self.sockets.is_empty() {
            return Ok(());
        }
        verify_host_namespace().inspect_err(Stage::Sealed.report(tools, false))?;
        for seal in &self.sockets {
            let report = Stage::Sealed.report(tools, seal.path == MANAGER_PATH);
            require(seal.chmod_attempted, Mode).inspect_err(report)?;
            seal.verify_owned(SEALED).inspect_err(report)?;
            if seal.path == ACPI_PATH
                || tools
                    .additional
                    .iter()
                    .flat_map(|guard| guard.files())
                    .any(|(path, _)| path == seal.path)
            {
                runner_path_writable(tools, Path::new(&seal.path).as_os_str(), ACCESS_TIMEOUT)
                    .and_then(|writable| check(!writable))
                    .inspect_err(|_| report(&RunnerAccess))?;
                seal.verify_owned(SEALED).inspect_err(report)?;
            }
        }
        self.verify_files(tools, Stage::Sealed)
    }

    fn verify_files(
        &self,
        tools: &TrustedExecutableSet,
        stage: Stage,
    ) -> Result<(), LockdownError> {
        let expected = match stage {
            Stage::Original | Stage::Restrict => ORIGINAL,
            Stage::Sealed => SEALED,
        };
        let files = self
            .sockets
            .iter()
            .map(|s| &s.original)
            .chain(self.manager_extras.iter().map(|s| &s.file));
        // The combined ACL result cannot identify which backing was rejected.
        verify_acls(tools, files, expected).inspect_err(|_| stage.report(tools, false)(&Acl))?;
        for extra in &self.manager_extras {
            extra
                .verify(expected)
                .inspect_err(stage.report(tools, true))?;
        }
        Ok(())
    }

    fn verify_paths(
        &self,
        tools: &TrustedExecutableSet,
        stage: Stage,
        require_ubuntu26: bool,
    ) -> Result<(), LockdownError> {
        let manager = !self.manager_extras.is_empty();
        require(manager == tools.manager_files.get().is_some(), Layout)
            .inspect_err(stage.report(tools, true))?;
        let report = stage.report(tools, false);
        let mut paths = self.sockets.iter().map(|seal| seal.path.as_str());
        for (path, _) in tools.additional.iter().flat_map(|guard| guard.files()) {
            require(paths.next() == Some(path), Layout).inspect_err(report)?;
        }
        check(paths.eq(expected_paths(
            require_ubuntu26,
            acpi_present().inspect_err(report)?,
            manager,
        )))
        .inspect_err(|_| report(&Layout))
    }

    pub(super) fn rollback(&mut self, tools: &TrustedExecutableSet) -> Result<bool, LockdownError> {
        if self.sockets.is_empty() {
            return Ok(false);
        }
        verify_host_namespace()?;
        let mut changed = false;
        let mut complete = true;
        for extra in self.manager_extras.iter_mut().rev() {
            match extra.rollback(tools) {
                Ok(restored) => changed |= restored,
                Err(_) => complete = false,
            }
        }
        for seal in self.sockets.iter_mut().rev() {
            match seal.rollback(tools) {
                Ok(restored) => changed |= restored,
                Err(_) => complete = false,
            }
        }
        check(complete)?;
        self.sockets.clear();
        self.manager_extras.clear();
        Ok(changed)
    }
}

fn acpi_present() -> Result<bool, SealFailure> {
    match fs::symlink_metadata(ACPI_PATH) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(VisibleFile),
    }
}

fn acpi_matches_inventory(present: bool, listeners: &[UnixListener]) -> bool {
    let mut rows = listeners
        .iter()
        .filter(|row| row.name_sha256 == SERVICES.sockets.acpid);
    match rows.next() {
        None => !present,
        Some(row) => {
            present && rows.next().is_none() && row.runner_reachable && reviewed_acpi_listener(row)
        }
    }
}

fn expected_paths(
    require_ubuntu26: bool,
    acpi_present: bool,
    manager: bool,
) -> impl Iterator<Item = &'static str> {
    acpi_present
        .then_some(ACPI_PATH)
        .into_iter()
        .chain(manager.then_some(MANAGER_PATH))
        .chain(
            CONTROL_SOCKETS
                .iter()
                .filter(move |entry| {
                    require_ubuntu26
                        && entry.requires_block_seal()
                        && !(manager && entry.path == MANAGER_PATH)
                })
                .map(|entry| entry.path),
        )
}

impl UnlinkedManager {
    // An unlinked socket can remain reachable through an alias. Check and
    // chmod the backing file itself without resolving a guessed pathname.
    fn verify(&self, expected: u32) -> Result<(), SealFailure> {
        let meta = self.file.metadata().map_err(|_| ExtraFile)?;
        require(
            self.restricted == (expected == SEALED)
                && meta.file_type().is_socket()
                && meta.nlink() == 0
                && meta.uid() == 0
                && meta.gid() == 0,
            ExtraFile,
        )?;
        require(meta.mode() & 0o7777 == expected, Mode)
    }

    fn restrict(&mut self) -> Result<(), SealFailure> {
        self.verify(ORIGINAL)?;
        mode(&self.file, SEALED)?;
        self.restricted = true;
        self.verify(SEALED)
    }

    fn rollback(&mut self, tools: &TrustedExecutableSet) -> Result<bool, LockdownError> {
        if !self.restricted {
            return Ok(false);
        }
        verify_acls(tools, [&self.file], SEALED)?;
        self.verify(SEALED)?;
        mode(&self.file, ORIGINAL)?;
        self.restricted = false;
        verify_acls(tools, [&self.file], ORIGINAL)?;
        self.verify(ORIGINAL)?;
        Ok(true)
    }
}

impl std::fmt::Debug for Seal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seal")
    }
}

impl Seal {
    fn capture_extras(
        &self,
        visible: &File,
        extras: &[File],
    ) -> Result<Vec<UnlinkedManager>, SealFailure> {
        require((1..MAX_UNIX_LISTENERS).contains(&extras.len()), ExtraFile)?;
        require(same_file(&self.original, visible)?, VisibleFile)?;
        require(mount_id(visible)? == self.original_mount, Mount)?;
        let mut inodes = BTreeSet::from([self.identity.1]);
        extras
            .iter()
            .map(|file| {
                let meta = file.metadata().map_err(|_| ExtraFile)?;
                require(
                    meta.dev() == self.identity.0 && meta.ino() != 0 && inodes.insert(meta.ino()),
                    ExtraFile,
                )?;
                require(mount_id(file)? == self.original_mount, Mount)?;
                let extra = UnlinkedManager {
                    file: file.try_clone().map_err(|_| ExtraFile)?,
                    restricted: false,
                };
                extra.verify(ORIGINAL)?;
                Ok(extra)
            })
            .collect()
    }

    fn capture(path: &str, service_uid: u32) -> Result<Self, SealFailure> {
        safe_parents(path, service_uid)?;
        let parent = pin(Path::new(path).parent().ok_or(VisibleFile)?)?;
        let original = pin(path)?;
        let meta = original.metadata().map_err(|_| VisibleFile)?;
        require(
            meta.file_type().is_socket() && meta.nlink() == 1,
            VisibleFile,
        )?;
        require(meta.mode() & 0o7777 == ORIGINAL, Mode)?;
        require(
            (meta.uid() == 0 || meta.uid() == service_uid)
                && (meta.gid() == 0 || meta.gid() == service_uid),
            VisibleFile,
        )?;
        let original_mount = mount_id(&original)?;
        require(mount_id(&parent)? == original_mount, Mount)?;
        let seal = Self {
            path: path.to_owned(),
            service_uid,
            identity: identity(&meta),
            original,
            parent,
            original_mount,
            bind_attempted: false,
            owned_mount: None,
            chmod_attempted: false,
        };
        seal.verify_unmounted()?;
        Ok(seal)
    }

    fn verify_unmounted(&self) -> Result<(), SealFailure> {
        require(self.visible(ORIGINAL)?.1 == self.original_mount, Mount)
    }

    fn visible(&self, expected_mode: u32) -> Result<(File, u64), SealFailure> {
        safe_parents(&self.path, self.service_uid)?;
        let parent = pin(Path::new(&self.path).parent().ok_or(VisibleFile)?)?;
        let current = pin(&self.path)?;
        let host = pin(format!("/proc/1/root{}", self.path))?;
        let id = mount_id(&current)?;
        require(same_file(&self.parent, &parent)?, VisibleFile)?;
        require(
            mount_id(&parent)? == self.original_mount && mount_id(&host)? == id,
            Mount,
        )?;
        for file in [&self.original, &current, &host] {
            let meta = file.metadata().map_err(|_| VisibleFile)?;
            require(
                identity(&meta) == self.identity
                    && meta.file_type().is_socket()
                    && meta.nlink() == 1,
                VisibleFile,
            )?;
            require(meta.mode() & 0o7777 == expected_mode, Mode)?;
        }
        Ok((current, id))
    }

    fn bind(&mut self, tools: &TrustedExecutableSet) -> Result<(), LockdownError> {
        let report = Stage::Restrict.report(tools, self.path == MANAGER_PATH);
        self.verify_unmounted().inspect_err(report)?;
        let anchor = descriptor_path(&self.original);
        self.bind_attempted = true;
        let result = fixed_command(
            tools,
            TrustedExecutable::Mount,
            &["--no-canonicalize", "--bind", "--", &anchor, &anchor],
        );
        // A killed or timed-out mount helper may already have completed the bind.
        let (current, id) = self.visible(ORIGINAL).inspect_err(report)?;
        if id != self.original_mount
            && mounted_here(&self.path, id, self.original_mount).inspect_err(report)?
        {
            self.owned_mount = Some((id, Some(current)));
        }
        let output = result.inspect_err(|_| report(&Mount))?;
        check(output.status.success() && output.stderr.is_empty() && self.owned_mount.is_some())
            .inspect_err(|_| report(&Mount))
    }

    fn verify_owned(&self, expected_mode: u32) -> Result<(), SealFailure> {
        let (id, held) = self.owned_mount.as_ref().ok_or(Mount)?;
        let (_, visible) = self.visible(expected_mode)?;
        require(
            visible == *id
                && *id != self.original_mount
                && held
                    .as_ref()
                    .is_some_and(|file| mount_id(file).ok() == Some(*id))
                && mounted_here(&self.path, *id, self.original_mount)?,
            Mount,
        )
    }

    fn rollback(&mut self, tools: &TrustedExecutableSet) -> Result<bool, LockdownError> {
        if !self.bind_attempted {
            return Ok(false);
        }
        let current_mode = self.original.metadata().map_err(|_| failed())?.mode() & 0o7777;
        check(current_mode == ORIGINAL || self.chmod_attempted && current_mode == SEALED)?;
        verify_acls(tools, [&self.original], current_mode)?;
        let changed = self.owned_mount.is_some() || self.chmod_attempted;
        let (current, visible) = self.visible(current_mode)?;
        if visible != self.original_mount {
            let (owned_id, held) = self.owned_mount.as_mut().ok_or_else(failed)?;
            check(*owned_id == visible && mounted_here(&self.path, visible, self.original_mount)?)?;
            // An open FD on this mount would make normal unmount return EBUSY.
            drop(current);
            held.take();
            let result = fixed_command(
                tools,
                TrustedExecutable::Umount,
                &["--no-canonicalize", "--internal-only", "--", &self.path],
            );
            let (after, id) = self.visible(current_mode)?;
            if id == visible {
                self.owned_mount = Some((id, Some(after)));
            }
            check(id == self.original_mount)?;
            // The namespace and pinned original prove completion even after an ambiguous helper exit.
            drop(result);
            self.owned_mount = None;
        } else {
            // An owned mount that vanished before our unmount is unexplained drift.
            check(self.owned_mount.is_none())?;
        }
        if current_mode == SEALED {
            mode(&self.original, ORIGINAL)?;
        }
        check(self.visible(ORIGINAL)?.1 == self.original_mount)?;
        verify_acls(tools, [&self.original], ORIGINAL)?;
        self.bind_attempted = false;
        self.chmod_attempted = false;
        Ok(changed)
    }
}

fn mode(file: &File, value: u32) -> Result<(), SealFailure> {
    fs::set_permissions(descriptor_path(file), Permissions::from_mode(value)).map_err(|_| Mode)
}

fn descriptor_path(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

fn identity(meta: &Metadata) -> (u64, u64, u32, u32) {
    (meta.dev(), meta.ino(), meta.uid(), meta.gid())
}

fn same_file(left: &File, right: &File) -> Result<bool, SealFailure> {
    Ok(identity(&left.metadata().map_err(|_| VisibleFile)?)
        == identity(&right.metadata().map_err(|_| VisibleFile)?))
}

fn verify_host_namespace() -> Result<(), SealFailure> {
    let host = fs::metadata("/proc/1/ns/mnt").map_err(|_| Namespace)?;
    let current = fs::metadata("/proc/self/ns/mnt").map_err(|_| Namespace)?;
    require(
        (host.dev(), host.ino()) == (current.dev(), current.ino()),
        Namespace,
    )
}

fn safe_parents(path: &str, service_uid: u32) -> Result<(), SealFailure> {
    let parent = Path::new(path).parent().ok_or(VisibleFile)?;
    for ancestor in parent.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| VisibleFile)?;
        let owner_ok = meta.uid() == 0 || ancestor == parent && meta.uid() == service_uid;
        require(
            meta.is_dir() && owner_ok && meta.mode() & 0o022 == 0,
            VisibleFile,
        )?;
    }
    Ok(())
}

fn pin(path: impl AsRef<Path>) -> Result<File, SealFailure> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| VisibleFile)
}

fn proc_text(path: impl AsRef<Path>, limit: u64) -> Result<String, SealFailure> {
    let mut data = String::new();
    File::open(path)
        .map_err(|_| Mount)?
        .take(limit + 1)
        .read_to_string(&mut data)
        .map_err(|_| Mount)?;
    require(data.len() as u64 <= limit, Mount)?;
    Ok(data)
}

fn mount_id(file: &File) -> Result<u64, SealFailure> {
    let info = proc_text(format!("/proc/self/fdinfo/{}", file.as_raw_fd()), 8192)?;
    let mut ids = info
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:\t"));
    let id = ids
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(Mount)?;
    require(id != 0 && ids.next().is_none(), Mount)?;
    Ok(id)
}

fn mounted_here(path: &str, id: u64, parent_id: u64) -> Result<bool, SealFailure> {
    let info = proc_text("/proc/self/mountinfo", 1024 * 1024)?;
    Ok(matches_mount(&info, path, id, parent_id))
}

fn matches_mount(info: &str, path: &str, id: u64, parent_id: u64) -> bool {
    let mut records = info
        .lines()
        .filter(|line| line.split_ascii_whitespace().nth(4) == Some(path));
    let Some(mut fields) = records.next().map(str::split_ascii_whitespace) else {
        return false;
    };
    fields.next().and_then(|value| value.parse().ok()) == Some(id)
        && fields.next().and_then(|value| value.parse().ok()) == Some(parent_id)
        && records.next().is_none()
}

fn verify_acls<'a>(
    tools: &TrustedExecutableSet,
    files: impl IntoIterator<Item = &'a File>,
    expected: u32,
) -> Result<(), LockdownError> {
    let paths: Vec<_> = files.into_iter().map(descriptor_path).collect();
    let mut args = vec!["--absolute-names", "--omit-header", "--numeric", "--"];
    args.extend(paths.iter().map(String::as_str));
    let output = fixed_command(tools, TrustedExecutable::Getfacl, &args)?;
    check(
        output.status.success()
            && output.stderr.is_empty()
            && exact_acls(&output.stdout, paths.len(), expected),
    )
}

fn exact_acls(data: &[u8], count: usize, expected: u32) -> bool {
    let entries = match expected {
        ORIGINAL => ["user::rw-", "group::rw-", "other::rw-"],
        SEALED => ["user::rw-", "group::---", "other::---"],
        _ => return false,
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    count != 0
        && text
            .lines()
            .filter(|line| !line.is_empty())
            .eq((0..count).flat_map(|_| entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_acpi_requires_filesystem_and_reviewed_inventory_to_agree() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let mut rows = crate::local_control::accepted_local_control_snapshot(&inventory)
            .unwrap()
            .unix_listeners;
        assert!(acpi_matches_inventory(true, &rows));
        assert!(!acpi_matches_inventory(false, &rows));
        let index = rows
            .iter()
            .position(|row| row.name_sha256 == SERVICES.sockets.acpid)
            .unwrap();
        rows.push(rows[index].clone());
        assert!(!acpi_matches_inventory(true, &rows));
        rows.pop();
        rows[index].runner_reachable = false;
        assert!(!acpi_matches_inventory(true, &rows));
        rows[index].runner_reachable = true;
        rows[index].owners.pop();
        assert!(!acpi_matches_inventory(true, &rows));
        rows.remove(index);
        assert!(acpi_matches_inventory(false, &rows));
        assert!(!acpi_matches_inventory(true, &rows));
    }

    #[test]
    fn optional_acpi_cannot_replace_any_required_seal_on_either_layout() {
        for ubuntu26 in [false, true] {
            let required: Vec<_> = expected_paths(ubuntu26, false, false).collect();
            assert_eq!(required.is_empty(), !ubuntu26);
            assert!(!required.contains(&ACPI_PATH));
            let mut all = expected_paths(ubuntu26, true, false);
            assert_eq!(all.next(), Some(ACPI_PATH));
            assert!(all.eq(required));
        }
    }

    #[test]
    fn early_manager_capture_preserves_every_required_seal() {
        for acpi in [false, true] {
            let original: Vec<_> = expected_paths(false, acpi, true).collect();
            assert_eq!(original.last(), Some(&MANAGER_PATH));
            let mut required: Vec<_> = expected_paths(true, acpi, false).collect();
            let mut captured: Vec<_> = expected_paths(true, acpi, true).collect();
            assert!(captured.starts_with(&original));
            required.sort_unstable();
            captured.sort_unstable();
            assert_eq!(captured, required);
        }
    }

    #[test]
    #[ignore = "requires root on a disposable GitHub-hosted Ubuntu runner"]
    fn additional_socket_denies_runner_connections_through_a_second_name() {
        use std::os::unix::net::UnixListener;
        use std::time::Instant;

        // Only connect to this fixture. Never send requests to an observed service.
        const DIR: &str = "/run/fence-extra-socket-fixture";
        const PATH: &str = "/run/fence-extra-socket-fixture/listener";
        const ALIAS: &str = "/run/fence-extra-socket-fixture/alias";
        const PROBE: &str = r#"
import errno, os, pwd, socket, sys
if os.geteuid() == 0 or pwd.getpwuid(os.geteuid()).pw_name != 'runner':
    sys.exit(2)
for path in sys.argv[2:]:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(1)
        if client.connect_ex(path) != (errno.EACCES if sys.argv[1] == 'deny' else 0):
            sys.exit(2)
"#;
        let mut tools = TrustedExecutableSet::capture_reviewed_hosted().unwrap();
        tools.pin_hosted_acl_verifier().unwrap();
        assert!(tools.contains(TrustedExecutable::Getfacl));
        verify_host_namespace().unwrap();
        fs::create_dir(DIR).unwrap();
        fs::set_permissions(DIR, Permissions::from_mode(0o755)).unwrap();
        let _listener = UnixListener::bind(PATH).unwrap();
        mode(&pin(PATH).unwrap(), ORIGINAL).unwrap();
        File::create_new(ALIAS).unwrap();
        let mount = fixed_command(
            &tools,
            TrustedExecutable::Mount,
            &["--bind", "--", PATH, ALIAS],
        )
        .unwrap();
        assert!(mount.status.success() && mount.stderr.is_empty());

        let original = pin(PATH).unwrap();
        let connect = |verdict| {
            for path in [PATH, ALIAS] {
                assert!(same_file(&original, &pin(path).unwrap()).unwrap());
                assert_eq!(
                    runner_path_writable(&tools, Path::new(path).as_os_str(), ACCESS_TIMEOUT)
                        .unwrap(),
                    verdict == "allow"
                );
            }
            let mut command = tools.command(TrustedExecutable::Sudo).unwrap();
            command.args([
                "--non-interactive",
                "--user",
                "runner",
                "--",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                PROBE,
                verdict,
                PATH,
                ALIAS,
            ]);
            assert!(
                crate::lockdown::quiet_test::run(command, Instant::now() + ACCESS_TIMEOUT).unwrap()
            );
        };
        let mut seals = SocketSeals {
            sockets: vec![Seal::capture(PATH, 0).unwrap()],
            manager_extras: vec![],
        };
        seals.verify_files(&tools, Stage::Original).unwrap();
        connect("allow");
        seals.restrict_captured(&tools).unwrap();
        seals.sockets[0].verify_owned(SEALED).unwrap();
        seals.verify_files(&tools, Stage::Sealed).unwrap();
        connect("deny");

        // A permission change through the alias must invalidate the original proof.
        mode(&pin(ALIAS).unwrap(), 0o640).unwrap();
        assert_eq!(seals.sockets[0].verify_owned(SEALED), Err(Mode));
        assert!(seals.sockets[0].rollback(&tools).is_err());
        mode(&original, SEALED).unwrap();
        assert!(seals.rollback(&tools).unwrap());
        connect("allow");
        let unmount = fixed_command(&tools, TrustedExecutable::Umount, &["--", ALIAS]).unwrap();
        assert!(unmount.status.success() && unmount.stderr.is_empty());
        fs::remove_file(ALIAS).unwrap();
        fs::remove_file(PATH).unwrap();
        fs::remove_dir(DIR).unwrap();
    }

    #[test]
    #[ignore = "requires root on a disposable Ubuntu 26.04 hosted runner"]
    fn rebound_manager_protects_aliases_and_rolls_back() {
        use std::os::unix::net::UnixListener;

        const DIR: &str = "/run/fence-manager-evidence-listeners";
        const PATH: &str = "/run/fence-manager-evidence-listeners/socket";
        const ALIAS: &str = "/run/fence-manager-evidence-listeners/alias";
        let tools = TrustedExecutableSet::capture_reviewed_hosted().unwrap();
        assert!(tools.uses_ubuntu26_layout());
        verify_host_namespace().unwrap();
        fs::create_dir(DIR).unwrap();
        fs::set_permissions(DIR, Permissions::from_mode(0o755)).unwrap();
        let bind = || {
            let listener = UnixListener::bind(PATH).unwrap();
            let file = pin(PATH).unwrap();
            mode(&file, ORIGINAL).unwrap();
            (listener, file)
        };
        let (old_listener, old) = bind();
        File::create_new(ALIAS).unwrap();
        let output = fixed_command(
            &tools,
            TrustedExecutable::Mount,
            &["--bind", "--", PATH, ALIAS],
        )
        .unwrap();
        assert!(output.status.success());
        fs::remove_file(PATH).unwrap();
        let (new_listener, new) = bind();
        let visible = Seal::capture(PATH, 0).unwrap();
        assert_eq!(
            visible
                .capture_extras(&old, &[new.try_clone().unwrap()])
                .err(),
            Some(VisibleFile)
        );
        assert_eq!(
            visible.capture_extras(&new, &[pin(ALIAS).unwrap()]).err(),
            Some(Mount)
        );
        assert_eq!(
            visible
                .capture_extras(&new, &[old.try_clone().unwrap(), old.try_clone().unwrap()])
                .err(),
            Some(ExtraFile)
        );
        let acquired = crate::local_control::fixture_manager_files(
            &tools,
            PATH,
            [&old_listener, &new_listener],
        );
        let manager_extras = visible
            .capture_extras(&acquired.visible, &acquired.extras)
            .unwrap();
        let mut seals = SocketSeals {
            sockets: vec![visible],
            manager_extras,
        };
        let verify_access = |writable| {
            assert!(same_file(&old, &pin(ALIAS).unwrap()).unwrap());
            for path in [PATH, ALIAS] {
                assert_eq!(
                    runner_path_writable(&tools, Path::new(path).as_os_str(), ACCESS_TIMEOUT)
                        .unwrap(),
                    writable
                );
            }
        };
        seals.verify_files(&tools, Stage::Original).unwrap();
        verify_access(true);
        seals.restrict_captured(&tools).unwrap();
        seals.sockets[0].verify_owned(SEALED).unwrap();
        seals.verify_files(&tools, Stage::Sealed).unwrap();
        verify_access(false);
        assert!(tools.socket_failure.get().is_none());

        mode(&old, 0o640).unwrap();
        assert_eq!(seals.manager_extras[0].verify(SEALED), Err(Mode));
        assert_eq!(seals.verify_files(&tools, Stage::Sealed), Err(failed()));
        assert_eq!(
            tools.socket_failure.get(),
            Some(&SocketFailure::SocketsSealed(Acl))
        );
        assert!(seals.manager_extras[0].rollback(&tools).is_err());
        assert_eq!(old.metadata().unwrap().mode() & 0o7777, 0o640);
        mode(&old, SEALED).unwrap();
        assert!(seals.rollback(&tools).unwrap());
        verify_access(true);
        let output = fixed_command(
            &tools,
            TrustedExecutable::Umount,
            &["--no-canonicalize", "--internal-only", "--", ALIAS],
        )
        .unwrap();
        assert!(output.status.success());
        fs::remove_file(ALIAS).unwrap();
        fs::remove_file(PATH).unwrap();
        fs::remove_dir(DIR).unwrap();
    }

    #[test]
    fn seals_require_exact_base_acl_for_every_descriptor() {
        let plain = b"user::rw-\ngroup::rw-\nother::rw-\n\n";
        let sealed = b"user::rw-\ngroup::---\nother::---\n\n";
        assert!(exact_acls(&plain.repeat(2), 2, ORIGINAL));
        assert!(exact_acls(sealed, 1, SEALED));
        assert!(!exact_acls(plain, 2, ORIGINAL));
        assert!(!exact_acls(plain, 1, SEALED));
        assert!(!exact_acls(
            b"user::rw-\nuser:1001:rw-\ngroup::---\nmask::---\nother::---\n",
            1,
            SEALED
        ));
        assert!(!exact_acls(&[], 0, SEALED));
    }

    #[test]
    fn only_one_mount_at_the_expected_path_with_its_original_parent_is_owned() {
        let line = "101 37 0:23 /socket /run/socket rw - tmpfs tmpfs rw\n";
        assert!(matches_mount(line, "/run/socket", 101, 37));
        assert!(!matches_mount(line, "/run/other", 101, 37));
        assert!(!matches_mount(line, "/run/socket", 102, 37));
        assert!(!matches_mount(line, "/run/socket", 101, 38));
        assert!(!matches_mount(&line.repeat(2), "/run/socket", 101, 37));
    }
}
