mod ubuntu26;

use crate::hosted_runner::{
    AcceptedLocalControlInventoryV2, AcceptedPermissionAncestorV2, AcceptedTrustedExecutableV2,
    hosted_runner_fingerprint_requirement,
    ubuntu::{UbuntuLayout, UbuntuRelease},
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

const ROOT_UID: u32 = 0;
const ROOT_GID: u32 = 0;
const RUNNER_PRINCIPAL: &str = "runner";
const RESOLVER_PRINCIPAL: &str = "systemd-resolve";
const MIN_RETAINED_EXECUTABLE_FD: i32 = 3;
const STANDARD_DESCRIPTOR_RESERVATION_COUNT: usize = 3;
const PROC_SELF_STAT_PATH: &str = "/proc/self/stat";
const MAX_PROC_SELF_STAT_BYTES: u64 = 4 * 1024;
const MAX_HOST_IDENTITY_FILE_BYTES: u64 = 256 * 1024;
const REVIEWED_HOST_ANCESTORS: [&str; 2] = ["/etc", "/usr"];
const MANAGER_HELPER: &str = "/usr/bin/perl";
// Private provider entry points retain the logical sudo, visudo and test diagnostics.
const UBUNTU26_HELPERS: [(TrustedExecutable, &str); 3] = [
    (TrustedExecutable::ClassicSudo, "4755"),
    (TrustedExecutable::ClassicVisudo, "0755"),
    (TrustedExecutable::GnuTest, "0755"),
];

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustedExecutable {
    #[serde(rename = "sudo")]
    ClassicSudo,
    #[serde(rename = "visudo")]
    ClassicVisudo,
    #[serde(rename = "test")]
    GnuTest,
    Getfacl,
    Docker,
    Id,
    Mount,
    Nft,
    Stat,
    Sudo,
    Systemctl,
    SystemdRun,
    Test,
    True,
    Umount,
    Visudo,
}

impl TrustedExecutable {
    const ALL: [Self; 12] = [
        Self::Docker,
        Self::Id,
        Self::Mount,
        Self::Nft,
        Self::Stat,
        Self::Sudo,
        Self::Systemctl,
        Self::SystemdRun,
        Self::Test,
        Self::True,
        Self::Umount,
        Self::Visudo,
    ];

    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::ClassicSudo => "/usr/bin/sudo.ws",
            Self::ClassicVisudo => "/usr/sbin/visudo.ws",
            Self::GnuTest => "/usr/bin/gnutest",
            Self::Getfacl => "/usr/bin/getfacl",
            Self::Docker => "/usr/bin/docker",
            Self::Id => "/usr/bin/id",
            Self::Mount => "/usr/bin/mount",
            Self::Nft => "/usr/sbin/nft",
            Self::Stat => "/usr/bin/stat",
            Self::Sudo => "/usr/bin/sudo",
            Self::Systemctl => "/usr/bin/systemctl",
            Self::SystemdRun => "/usr/bin/systemd-run",
            Self::Test => "/usr/bin/test",
            Self::True => "/usr/bin/true",
            Self::Umount => "/usr/bin/umount",
            Self::Visudo => "/usr/sbin/visudo",
        }
    }

    fn from_path(path: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|executable| executable.path() == path)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct TrustedExecutableSpec {
    pub(crate) executable: TrustedExecutable,
    pub(crate) canonical_path: &'static str,
    pub(crate) mode: u32,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct TrustedExecutableError {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
}

impl TrustedExecutableError {
    fn unavailable() -> Self {
        Self {
            code: "trusted_executable_unavailable",
            message: "the fixed trusted-executable boundary is unavailable",
        }
    }

    fn drift() -> Self {
        Self {
            code: "trusted_executable_drift",
            message: "a fixed trusted executable changed after capture",
        }
    }
}

fn reserve_standard_descriptors() -> Result<Vec<File>, TrustedExecutableError> {
    let mut reservations = Vec::with_capacity(STANDARD_DESCRIPTOR_RESERVATION_COUNT);
    for _ in 0..STANDARD_DESCRIPTOR_RESERVATION_COUNT {
        reservations.push(
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open("/dev/null")
                .map_err(|_| TrustedExecutableError::unavailable())?,
        );
    }
    Ok(reservations)
}

fn validate_retained_descriptor(fd: i32) -> Result<(), TrustedExecutableError> {
    if fd < MIN_RETAINED_EXECUTABLE_FD {
        Err(TrustedExecutableError::unavailable())
    } else {
        Ok(())
    }
}

fn read_process_stat(path: &Path) -> Result<String, TrustedExecutableError> {
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let mut contents = String::new();
    source
        .take(MAX_PROC_SELF_STAT_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    if contents.len() as u64 > MAX_PROC_SELF_STAT_BYTES {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(contents)
}

fn parse_process_tty_nr(contents: &str) -> Result<i32, TrustedExecutableError> {
    let opening_parenthesis = contents
        .find('(')
        .ok_or_else(TrustedExecutableError::unavailable)?;
    let closing_parenthesis = contents
        .rfind(')')
        .filter(|closing| *closing > opening_parenthesis)
        .ok_or_else(TrustedExecutableError::unavailable)?;
    contents[..opening_parenthesis]
        .trim()
        .parse::<u32>()
        .map_err(|_| TrustedExecutableError::unavailable())?;

    let mut fields = contents[closing_parenthesis + 1..].split_ascii_whitespace();
    let state = fields
        .next()
        .filter(|value| value.len() == 1)
        .ok_or_else(TrustedExecutableError::unavailable)?;
    if !state.as_bytes()[0].is_ascii_alphabetic() {
        return Err(TrustedExecutableError::unavailable());
    }
    for _ in 0..3 {
        fields
            .next()
            .ok_or_else(TrustedExecutableError::unavailable)?
            .parse::<i64>()
            .map_err(|_| TrustedExecutableError::unavailable())?;
    }
    fields
        .next()
        .ok_or_else(TrustedExecutableError::unavailable)?
        .parse::<i32>()
        .map_err(|_| TrustedExecutableError::unavailable())
}

fn require_no_controlling_terminal(contents: &str) -> Result<(), TrustedExecutableError> {
    if parse_process_tty_nr(contents)? == 0 {
        Ok(())
    } else {
        Err(TrustedExecutableError::unavailable())
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct TrustedExecutableIdentity {
    device: u64,
    inode: u64,
}

#[derive(Debug)]
struct PinnedExecutable {
    path: PathBuf,
    expected_uid: u32,
    expected_gid: u32,
    expected_mode: u32,
    identity: TrustedExecutableIdentity,
    file: File,
}

impl PinnedExecutable {
    fn capture(
        path: &Path,
        expected_uid: u32,
        expected_gid: u32,
        expected_mode: u32,
    ) -> Result<Self, TrustedExecutableError> {
        if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
            return Err(TrustedExecutableError::unavailable());
        }
        let before =
            fs::symlink_metadata(path).map_err(|_| TrustedExecutableError::unavailable())?;
        validate_metadata(
            &before,
            expected_uid,
            expected_gid,
            expected_mode,
            TrustedExecutableError::unavailable,
        )?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| TrustedExecutableError::unavailable())?;
        validate_retained_descriptor(file.as_raw_fd())?;
        let metadata = file
            .metadata()
            .map_err(|_| TrustedExecutableError::unavailable())?;
        if before.dev() != metadata.dev() || before.ino() != metadata.ino() {
            return Err(TrustedExecutableError::unavailable());
        }
        validate_metadata(
            &metadata,
            expected_uid,
            expected_gid,
            expected_mode,
            TrustedExecutableError::unavailable,
        )?;
        let captured = Self {
            path: path.to_path_buf(),
            expected_uid,
            expected_gid,
            expected_mode,
            identity: TrustedExecutableIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            file,
        };
        captured
            .verify_path_with(TrustedExecutableError::unavailable)
            .map(|()| captured)
    }

    fn verify_path(&self) -> Result<(), TrustedExecutableError> {
        self.verify_path_with(TrustedExecutableError::drift)
    }

    fn verify_path_with(
        &self,
        error: fn() -> TrustedExecutableError,
    ) -> Result<(), TrustedExecutableError> {
        if fs::canonicalize(&self.path).ok().as_deref() != Some(self.path.as_path()) {
            return Err(error());
        }
        let metadata = fs::symlink_metadata(&self.path).map_err(|_| error())?;
        validate_metadata(
            &metadata,
            self.expected_uid,
            self.expected_gid,
            self.expected_mode,
            error,
        )?;
        if metadata.dev() != self.identity.device || metadata.ino() != self.identity.inode {
            return Err(error());
        }
        Ok(())
    }

    fn descriptor_path(&self) -> OsString {
        OsString::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    fn command(&self, logical_path: &str) -> Result<Command, TrustedExecutableError> {
        self.verify_path()?;
        let mut command = Command::new(self.descriptor_path());
        command.arg0(logical_path);
        Ok(command)
    }
}

fn validate_metadata(
    metadata: &fs::Metadata,
    expected_uid: u32,
    expected_gid: u32,
    expected_mode: u32,
    error: fn() -> TrustedExecutableError,
) -> Result<(), TrustedExecutableError> {
    if !metadata.file_type().is_file()
        || metadata.uid() != expected_uid
        || metadata.gid() != expected_gid
        || metadata.permissions().mode() & 0o7777 != expected_mode
    {
        return Err(error());
    }
    Ok(())
}

// Optional timeout cleanup only. An unsupported helper layout never authorizes a retry.
pub(crate) fn spawn_docker_probe_group_kill(leader: u32) -> Result<Child, TrustedExecutableError> {
    if leader <= 1 || leader > i32::MAX as u32 {
        return Err(TrustedExecutableError::unavailable());
    }
    for path in ["/", "/usr", "/usr/bin"] {
        verify_repaired_ancestor(&open_reviewed_directory(path)?)?;
    }
    let path = "/usr/bin/kill";
    let helper = PinnedExecutable::capture(Path::new(path), ROOT_UID, ROOT_GID, 0o755)?;
    helper
        .command(path)?
        // Signal only the helper's own group, even if the original leader has since exited.
        .process_group(leader as i32)
        .args(["-KILL", "--", "0"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| TrustedExecutableError::unavailable())
}

#[derive(Debug)]
pub(crate) struct TrustedExecutableSet {
    executables: BTreeMap<TrustedExecutable, PinnedExecutable>,
    ubuntu_release: UbuntuRelease,
    ubuntu26: Option<ubuntu26::Layout>,
    manager_helper: OnceLock<PinnedExecutable>,
    pub(crate) additional: Option<crate::local_control::AdditionalSockets>,
    pub(crate) manager_files: OnceLock<crate::local_control::ManagerFiles>,
    pub(crate) hosted_egress: OnceLock<crate::local_control::HostedEgress>,
    // Diagnostic only. The first failure survives rollback and later resident scans.
    pub(crate) socket_failure: OnceLock<crate::local_control::SocketFailure>,
}

impl TrustedExecutableSet {
    pub(crate) fn capture_reviewed_hosted() -> Result<Self, TrustedExecutableError> {
        let ubuntu_release = normalize_reviewed_host_ancestors()?;
        let specs = reviewed_hosted_specs()?;
        let standard_descriptor_reservations = reserve_standard_descriptors()?;
        let ubuntu26 = (ubuntu_release.layout == UbuntuLayout::Ubuntu26)
            .then(ubuntu26::Layout::capture)
            .transpose()?;
        let is_ubuntu26 = ubuntu26.is_some();
        let mut executables = BTreeMap::new();
        for spec in &specs {
            if spec.executable == TrustedExecutable::Docker
                && matches!(
                    fs::symlink_metadata(spec.canonical_path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
            {
                continue;
            }
            let target = if is_ubuntu26 {
                ubuntu26::target(spec.executable)
            } else {
                spec.canonical_path
            };
            if is_ubuntu26
                && fs::canonicalize(spec.canonical_path).ok().as_deref() != Some(Path::new(target))
            {
                return Err(TrustedExecutableError::unavailable());
            }
            let pinned =
                PinnedExecutable::capture(Path::new(target), ROOT_UID, ROOT_GID, spec.mode)?;
            executables.insert(spec.executable, pinned);
        }
        if is_ubuntu26 {
            for (tool, mode) in UBUNTU26_HELPERS {
                let mode = u32::from_str_radix(mode, 8)
                    .map_err(|_| TrustedExecutableError::unavailable())?;
                executables.insert(
                    tool,
                    PinnedExecutable::capture(Path::new(tool.path()), ROOT_UID, ROOT_GID, mode)?,
                );
            }
        }
        // Both layouts need the ACL verifier when the optional ACPI socket exists.
        if is_ubuntu26
            || !matches!(
                fs::symlink_metadata(crate::hosted_runner::ACPI_PATH),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        {
            let tool = TrustedExecutable::Getfacl;
            executables.insert(
                tool,
                PinnedExecutable::capture(Path::new(tool.path()), ROOT_UID, ROOT_GID, 0o755)?,
            );
        }
        drop(standard_descriptor_reservations);
        let set = Self {
            executables,
            ubuntu_release,
            ubuntu26,
            manager_helper: OnceLock::new(),
            additional: None,
            manager_files: OnceLock::new(),
            hosted_egress: OnceLock::new(),
            socket_failure: OnceLock::new(),
        };
        set.verify_all()
            .map_err(|_| TrustedExecutableError::unavailable())?;
        Ok(set)
    }

    pub(crate) fn reviewed_access_layout(
        &self,
    ) -> (
        Vec<AcceptedTrustedExecutableV2>,
        Vec<AcceptedPermissionAncestorV2>,
    ) {
        let accepted = hosted_runner_fingerprint_requirement().accepted;
        let mut paths = accepted.trusted_executables;
        let mut directories = accepted.permission_ancestor_directories;
        if self.ubuntu26.is_some() {
            for path in &mut paths {
                if let Some(tool) = TrustedExecutable::from_path(path.path) {
                    path.path = ubuntu26::target(tool);
                    path.canonical_target = path.path;
                }
            }
            paths.extend(
                UBUNTU26_HELPERS.map(|(tool, mode)| AcceptedTrustedExecutableV2 {
                    path: tool.path(),
                    canonical_target: tool.path(),
                    mode,
                }),
            );
            directories.extend(ubuntu26::EXTRA_DIRECTORIES.iter().map(|&path| {
                AcceptedPermissionAncestorV2 {
                    path,
                    canonical_target: path,
                    mode: "0755",
                    runner_searchable: true,
                }
            }));
        }
        for path in [
            self.contains(TrustedExecutable::Getfacl)
                .then_some(TrustedExecutable::Getfacl.path()),
            self.manager_helper.get().map(|_| MANAGER_HELPER),
        ]
        .into_iter()
        .flatten()
        {
            paths.push(AcceptedTrustedExecutableV2 {
                path,
                canonical_target: path,
                mode: "0755",
            });
        }
        (paths, directories)
    }

    fn verify_layout(&self) -> Result<(), TrustedExecutableError> {
        if self
            .ubuntu26
            .as_ref()
            .is_some_and(|layout| !layout.matches())
        {
            return Err(TrustedExecutableError::drift());
        }
        Ok(())
    }

    pub(crate) fn hosted_egress_active(&self) -> bool {
        self.hosted_egress
            .get()
            .is_some_and(crate::local_control::HostedEgress::active)
    }

    pub(crate) fn reviewed_runner(&self) -> Result<(u32, u32), TrustedExecutableError> {
        reviewed_runner_identity(&self.reviewed_passwd()?)
    }

    pub(crate) fn matches_ubuntu_release(&self, contents: &[u8]) -> bool {
        UbuntuRelease::parse(contents) == Some(self.ubuntu_release)
    }

    pub(crate) fn supports_hosted_egress(&self) -> bool {
        self.ubuntu_release.supports_hosted_egress()
    }

    // A base layout without ACPI does not otherwise require the ACL helper.
    // Keep absence possible when neither service exists. An actual ACL check
    // always requires a retained descriptor and cannot use a later installation.
    pub(crate) fn pin_hosted_acl_verifier(&mut self) -> Result<(), TrustedExecutableError> {
        let tool = TrustedExecutable::Getfacl;
        if !self.contains(tool)
            && !matches!(
                fs::symlink_metadata(tool.path()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        {
            let _reservations = reserve_standard_descriptors()?;
            self.executables.insert(
                tool,
                PinnedExecutable::capture(Path::new(tool.path()), ROOT_UID, ROOT_GID, 0o755)?,
            );
        }
        Ok(())
    }

    pub(crate) fn uses_ubuntu26_layout(&self) -> bool {
        self.ubuntu26.is_some()
    }

    pub(crate) fn contains(&self, executable: TrustedExecutable) -> bool {
        self.executables.contains_key(&executable)
    }

    pub(crate) fn reviewed_resolver_identity(&self) -> Result<(u32, u32), TrustedExecutableError> {
        let passwd = self.reviewed_passwd()?;
        let runner = reviewed_account_identity(&passwd, RUNNER_PRINCIPAL)?;
        let resolver = reviewed_account_identity(&passwd, RESOLVER_PRINCIPAL)?;
        if runner.0 == resolver.0 {
            return Err(TrustedExecutableError::unavailable());
        }
        Ok(resolver)
    }

    pub(crate) fn reviewed_local_control_inventory(
        &self,
    ) -> Result<AcceptedLocalControlInventoryV2, TrustedExecutableError> {
        let mut accepted = hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        if self.ubuntu26.is_some() {
            let passwd = self.reviewed_passwd()?;
            // Account parsing rejects aliases and UID zero, including an alias of the runner.
            reviewed_account_identity(&passwd, RUNNER_PRINCIPAL)?;
            let (network_uid, network_gid) = reviewed_account_identity(&passwd, "systemd-network")?;
            let (resolver_uid, resolver_gid) =
                reviewed_account_identity(&passwd, RESOLVER_PRINCIPAL)?;
            // The reviewed socket owner and group use the service's own numeric identity.
            if network_uid != network_gid || resolver_uid != resolver_gid {
                return Err(TrustedExecutableError::unavailable());
            }
            let (messagebus_uid, _) = reviewed_account_identity(&passwd, "messagebus")?;
            if [network_uid, resolver_uid, messagebus_uid]
                .iter()
                .any(|uid| *uid >= 1000)
            {
                return Err(TrustedExecutableError::unavailable());
            }
            crate::hosted_runner::ubuntu26::extend_inventory(
                &mut accepted,
                network_uid,
                resolver_uid,
                messagebus_uid,
            );
        }
        Ok(accepted)
    }

    fn reviewed_passwd(&self) -> Result<Vec<u8>, TrustedExecutableError> {
        self.verify_all()?;
        let etc = open_reviewed_directory("/etc")?;
        if etc.metadata.uid() != ROOT_UID
            || etc.metadata.gid() != ROOT_GID
            || etc.metadata.permissions().mode() & 0o022 != 0
        {
            return Err(TrustedExecutableError::unavailable());
        }
        read_reviewed_host_file(&etc.descriptor, "passwd").map(|(_, contents)| contents)
    }

    pub(crate) fn verify_all(&self) -> Result<(), TrustedExecutableError> {
        self.verify_layout()?;
        for executable in self.executables.values().chain(self.manager_helper.get()) {
            executable.verify_path()?;
        }
        Ok(())
    }

    pub(crate) fn manager_pin_command(&self) -> Result<Command, TrustedExecutableError> {
        if !self.uses_ubuntu26_layout() {
            return Err(TrustedExecutableError::unavailable());
        }
        self.pinned_perl()
    }

    pub(crate) fn hosted_file_command(&self) -> Result<Command, TrustedExecutableError> {
        if !self.supports_hosted_egress() {
            return Err(TrustedExecutableError::unavailable());
        }
        self.pinned_perl()
    }

    fn pinned_perl(&self) -> Result<Command, TrustedExecutableError> {
        // The Ubuntu layout pins /, /usr and /usr/bin before the optional capture.
        self.verify_layout()?;
        let helper = match self.manager_helper.get() {
            Some(pinned) => pinned,
            None => {
                let pin = PinnedExecutable::capture(
                    Path::new(MANAGER_HELPER),
                    ROOT_UID,
                    ROOT_GID,
                    0o755,
                )?;
                self.manager_helper.get_or_init(|| pin)
            }
        };
        let mut command = helper.command(MANAGER_HELPER)?;
        command.env_clear().current_dir("/").args(["-T", "-f"]);
        Ok(command)
    }

    pub(crate) fn command(
        &self,
        executable: TrustedExecutable,
    ) -> Result<Command, TrustedExecutableError> {
        self.verify_layout()?;
        self.get(executable)?.command(executable.path())
    }

    pub(crate) fn runner_command(
        &self,
        executable: TrustedExecutable,
        arguments: &[&str],
    ) -> Result<Command, TrustedExecutableError> {
        let process_stat = read_process_stat(Path::new(PROC_SELF_STAT_PATH))?;
        self.runner_command_with_process_stat(executable, arguments, &process_stat)
    }

    fn runner_command_with_process_stat(
        &self,
        executable: TrustedExecutable,
        arguments: &[&str],
        process_stat: &str,
    ) -> Result<Command, TrustedExecutableError> {
        require_no_controlling_terminal(process_stat)?;
        self.verify_layout()?;
        // sudo-rs canonicalizes /proc/self/fd to the supervising process before
        // switching credentials. Keep the target descriptor in the child by
        // using the independently pinned classic sudo for this transition.
        let sudo = if self.ubuntu26.is_some() {
            TrustedExecutable::ClassicSudo
        } else {
            TrustedExecutable::Sudo
        };
        // The multicall test binary selects its applet using argv[0]. A target
        // invoked through fd 0 needs the standalone GNU implementation.
        let target = if self.ubuntu26.is_some() && executable == TrustedExecutable::Test {
            TrustedExecutable::GnuTest
        } else {
            executable
        };
        let target = self.get(target)?;
        target.verify_path()?;
        let target_file = target
            .file
            .try_clone()
            .map_err(|_| TrustedExecutableError::drift())?;
        let mut command = self.get(sudo)?.command(TrustedExecutable::Sudo.path())?;
        // The retained descriptors remain close-on-exec. A short-lived clone is
        // deliberately mapped to the child's standard input so sudo can execute
        // the captured target through /proc without inheriting an ambient fd.
        // These fixed non-interactive probes do not consume standard input.
        command.args([
            "--non-interactive",
            "--user",
            RUNNER_PRINCIPAL,
            "--",
            "/proc/self/fd/0",
        ]);
        command.args(arguments);
        command.stdin(Stdio::from(target_file));
        Ok(command)
    }

    fn get(
        &self,
        executable: TrustedExecutable,
    ) -> Result<&PinnedExecutable, TrustedExecutableError> {
        self.executables
            .get(&executable)
            .ok_or_else(TrustedExecutableError::unavailable)
    }

    #[cfg(test)]
    fn capture_for_test(
        path: &Path,
        expected_uid: u32,
        expected_gid: u32,
        expected_mode: u32,
    ) -> Result<PinnedExecutable, TrustedExecutableError> {
        PinnedExecutable::capture(path, expected_uid, expected_gid, expected_mode)
    }
}

#[derive(Debug)]
struct ReviewedHostDirectory {
    path: &'static str,
    descriptor: File,
    metadata: fs::Metadata,
}

fn normalize_reviewed_host_ancestors() -> Result<UbuntuRelease, TrustedExecutableError> {
    if std::env::consts::ARCH != "x86_64"
        || fs::metadata("/proc/self")
            .map_err(|_| TrustedExecutableError::unavailable())?
            .uid()
            != ROOT_UID
    {
        return Err(TrustedExecutableError::unavailable());
    }

    let root = open_reviewed_directory("/")?;
    if root.metadata.uid() != ROOT_UID
        || root.metadata.gid() != ROOT_GID
        || root.metadata.permissions().mode() & 0o7777 != 0o755
    {
        return Err(TrustedExecutableError::unavailable());
    }

    let etc = open_reviewed_directory(REVIEWED_HOST_ANCESTORS[0])?;
    let usr = open_reviewed_directory(REVIEWED_HOST_ANCESTORS[1])?;
    let (passwd_descriptor, passwd) = read_reviewed_host_file(&etc.descriptor, "passwd")?;
    let runner = reviewed_runner_identity(&passwd)?;
    let release = verify_reviewed_host_image(&usr.descriptor)?;

    for ancestor in [&etc, &usr] {
        validate_repairable_ancestor(ancestor, runner)?;
    }

    for ancestor in [&etc, &usr] {
        if ancestor.metadata.uid() != ROOT_UID || ancestor.metadata.gid() != ROOT_GID {
            std::os::unix::fs::fchown(&ancestor.descriptor, Some(ROOT_UID), Some(ROOT_GID))
                .map_err(|_| TrustedExecutableError::unavailable())?;
        }
        verify_repaired_ancestor(ancestor)?;
    }

    let (current_passwd_descriptor, current_passwd) =
        read_reviewed_host_file(&etc.descriptor, "passwd")?;
    let previous = passwd_descriptor
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let current = current_passwd_descriptor
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    if previous.dev() != current.dev()
        || previous.ino() != current.ino()
        || passwd != current_passwd
    {
        return Err(TrustedExecutableError::unavailable());
    }
    if verify_reviewed_host_image(&usr.descriptor)? != release {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(release)
}

fn open_reviewed_directory(
    path: &'static str,
) -> Result<ReviewedHostDirectory, TrustedExecutableError> {
    let descriptor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let metadata = descriptor
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    if !metadata.file_type().is_dir()
        || fs::canonicalize(path).ok().as_deref() != Some(Path::new(path))
    {
        return Err(TrustedExecutableError::unavailable());
    }
    let observed = fs::symlink_metadata(path).map_err(|_| TrustedExecutableError::unavailable())?;
    if !observed.file_type().is_dir()
        || observed.dev() != metadata.dev()
        || observed.ino() != metadata.ino()
    {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(ReviewedHostDirectory {
        path,
        descriptor,
        metadata,
    })
}

fn read_reviewed_host_file(
    parent: &File,
    name: &'static str,
) -> Result<(File, Vec<u8>), TrustedExecutableError> {
    let path = format!("/proc/self/fd/{}/{name}", parent.as_raw_fd());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let metadata = file
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    if !metadata.file_type().is_file()
        || metadata.uid() != ROOT_UID
        || metadata.gid() != ROOT_GID
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.len() > MAX_HOST_IDENTITY_FILE_BYTES
    {
        return Err(TrustedExecutableError::unavailable());
    }
    let mut contents = Vec::new();
    (&file)
        .take(MAX_HOST_IDENTITY_FILE_BYTES + 1)
        .read_to_end(&mut contents)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let current = fs::symlink_metadata(path).map_err(|_| TrustedExecutableError::unavailable())?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) != metadata.len()
        || !current.file_type().is_file()
        || current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
        || current.uid() != metadata.uid()
        || current.gid() != metadata.gid()
        || current.permissions().mode() & 0o7777 != metadata.permissions().mode() & 0o7777
    {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok((file, contents))
}

fn reviewed_runner_identity(contents: &[u8]) -> Result<(u32, u32), TrustedExecutableError> {
    reviewed_account_identity(contents, RUNNER_PRINCIPAL)
}

fn reviewed_account_identity(
    contents: &[u8],
    principal: &str,
) -> Result<(u32, u32), TrustedExecutableError> {
    let contents =
        std::str::from_utf8(contents).map_err(|_| TrustedExecutableError::unavailable())?;
    let mut entries = contents.lines().filter(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name == principal)
    });
    let fields = entries
        .next()
        .ok_or_else(TrustedExecutableError::unavailable)?
        .split(':')
        .collect::<Vec<_>>();
    if entries.next().is_some() || fields.len() != 7 {
        return Err(TrustedExecutableError::unavailable());
    }
    let uid = fields[2]
        .parse::<u32>()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let gid = fields[3]
        .parse::<u32>()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    if uid == ROOT_UID || gid == ROOT_GID {
        return Err(TrustedExecutableError::unavailable());
    }
    let aliases = contents
        .lines()
        .filter(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            fields.len() == 7 && fields[2].parse::<u32>().ok() == Some(uid)
        })
        .count();
    if aliases != 1 {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok((uid, gid))
}

fn verify_reviewed_host_image(usr: &File) -> Result<UbuntuRelease, TrustedExecutableError> {
    let path = format!("/proc/self/fd/{}/lib", usr.as_raw_fd());
    let lib = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let metadata = lib
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let current =
        fs::symlink_metadata("/usr/lib").map_err(|_| TrustedExecutableError::unavailable())?;
    if !metadata.file_type().is_dir()
        || !current.file_type().is_dir()
        || metadata.uid() != ROOT_UID
        || metadata.gid() != ROOT_GID
        || metadata.permissions().mode() & 0o022 != 0
        || fs::canonicalize("/usr/lib").ok().as_deref() != Some(Path::new("/usr/lib"))
        || current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
    {
        return Err(TrustedExecutableError::unavailable());
    }
    let (_, contents) = read_reviewed_host_file(&lib, "os-release")?;
    UbuntuRelease::parse(&contents).ok_or_else(TrustedExecutableError::unavailable)
}

fn validate_repairable_ancestor(
    ancestor: &ReviewedHostDirectory,
    runner: (u32, u32),
) -> Result<(), TrustedExecutableError> {
    if !REVIEWED_HOST_ANCESTORS.contains(&ancestor.path)
        || !repairable_ancestor_owner(
            ancestor.metadata.uid(),
            ancestor.metadata.gid(),
            ancestor.metadata.permissions().mode() & 0o7777,
            runner,
        )
    {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(())
}

fn repairable_ancestor_owner(uid: u32, gid: u32, mode: u32, runner: (u32, u32)) -> bool {
    mode == 0o755 && (matches!((uid, gid), (ROOT_UID, ROOT_GID)) || (uid, gid) == runner)
}

fn verify_repaired_ancestor(
    ancestor: &ReviewedHostDirectory,
) -> Result<(), TrustedExecutableError> {
    let metadata = ancestor
        .descriptor
        .metadata()
        .map_err(|_| TrustedExecutableError::unavailable())?;
    let current =
        fs::symlink_metadata(ancestor.path).map_err(|_| TrustedExecutableError::unavailable())?;
    if !metadata.file_type().is_dir()
        || !current.file_type().is_dir()
        || metadata.uid() != ROOT_UID
        || metadata.gid() != ROOT_GID
        || metadata.permissions().mode() & 0o7777 != 0o755
        || metadata.dev() != ancestor.metadata.dev()
        || metadata.ino() != ancestor.metadata.ino()
        || current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
        || current.uid() != ROOT_UID
        || current.gid() != ROOT_GID
        || current.permissions().mode() & 0o7777 != 0o755
    {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(())
}

fn reviewed_hosted_specs() -> Result<Vec<TrustedExecutableSpec>, TrustedExecutableError> {
    let accepted = hosted_runner_fingerprint_requirement()
        .accepted
        .trusted_executables;
    let specs = accepted
        .iter()
        .map(trusted_spec_from_accepted)
        .collect::<Result<Vec<_>, _>>()?;
    if specs_are_complete(&specs) {
        Ok(specs)
    } else {
        Err(TrustedExecutableError::unavailable())
    }
}

fn trusted_spec_from_accepted(
    accepted: &AcceptedTrustedExecutableV2,
) -> Result<TrustedExecutableSpec, TrustedExecutableError> {
    let executable = TrustedExecutable::from_path(accepted.path)
        .ok_or_else(TrustedExecutableError::unavailable)?;
    let mode =
        u32::from_str_radix(accepted.mode, 8).map_err(|_| TrustedExecutableError::unavailable())?;
    if accepted.canonical_target != accepted.path || format!("{mode:04o}") != accepted.mode {
        return Err(TrustedExecutableError::unavailable());
    }
    Ok(TrustedExecutableSpec {
        executable,
        canonical_path: accepted.canonical_target,
        mode,
    })
}

fn specs_are_complete(specs: &[TrustedExecutableSpec]) -> bool {
    specs.len() == TrustedExecutable::ALL.len()
        && specs.iter().all(|spec| {
            spec.canonical_path == spec.executable.path()
                && spec.mode & !0o7777 == 0
                && spec.mode & 0o111 != 0
        })
        && specs
            .iter()
            .map(|spec| spec.executable)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == TrustedExecutable::ALL.len()
        && TrustedExecutable::ALL
            .iter()
            .all(|executable| specs.iter().any(|spec| spec.executable == *executable))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TEST_EXECUTABLE_MODE: u32 = 0o755;
    static TEST_DIRECTORY_INDEX: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn test_set(ubuntu26: Option<ubuntu26::Layout>) -> TrustedExecutableSet {
        let version = if ubuntu26.is_some() { "26.04" } else { "24.04" };
        let contents = format!("ID=ubuntu\nVERSION_ID={version}\n");
        TrustedExecutableSet {
            executables: BTreeMap::new(),
            ubuntu_release: UbuntuRelease::parse(contents.as_bytes()).unwrap(),
            ubuntu26,
            manager_helper: OnceLock::new(),
            additional: None,
            manager_files: OnceLock::new(),
            hosted_egress: OnceLock::new(),
            socket_failure: OnceLock::new(),
        }
    }

    #[test]
    fn host_release_must_match_even_when_two_versions_share_a_layout() {
        let set = test_set(None);
        assert!(set.matches_ubuntu_release(b"VERSION_ID=\"24.04\"\nID=ubuntu\n"));
        assert!(!set.matches_ubuntu_release(b"ID=ubuntu\nVERSION_ID=28.04\n"));
        assert!(!set.matches_ubuntu_release(b"ID=ubuntu\nVERSION_ID=26.04\n"));
        assert!(!set.matches_ubuntu_release(b"ID=ubuntu\nID=ubuntu\nVERSION_ID=24.04\n"));
    }

    pub(super) fn test_directory() -> PathBuf {
        let index = TEST_DIRECTORY_INDEX.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(format!(
            "target/tmp/trusted-executable-unit-{}-{index}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::canonicalize(root).unwrap()
    }

    fn copy_executable(source: &str, destination: &Path, mode: u32) {
        fs::copy(source, destination).unwrap();
        fs::set_permissions(destination, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn capture_test_executable(path: &Path, mode: u32) -> PinnedExecutable {
        let metadata = fs::metadata(path).unwrap();
        TrustedExecutableSet::capture_for_test(path, metadata.uid(), metadata.gid(), mode).unwrap()
    }

    fn descriptor_is_close_on_exec(file: &File) -> bool {
        let Ok(fdinfo) = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        else {
            return false;
        };
        fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("flags:\t"))
            .and_then(|value| u32::from_str_radix(value, 8).ok())
            .is_some_and(|flags| flags & libc::O_CLOEXEC as u32 != 0)
    }

    #[test]
    fn ancestor_repair_accepts_only_root_or_the_exact_non_root_runner_identity() {
        let runner = (1001, 1002);
        assert!(repairable_ancestor_owner(0, 0, 0o755, runner));
        assert!(repairable_ancestor_owner(1001, 1002, 0o755, runner));
        for (uid, gid, mode) in [
            (1001, 1003, 0o755),
            (1002, 1002, 0o755),
            (0, 1002, 0o755),
            (1001, 0, 0o755),
            (1001, 1002, 0o775),
            (1001, 1002, 0o700),
            (1001, 1002, 0o4755),
        ] {
            assert!(!repairable_ancestor_owner(uid, gid, mode, runner));
        }
        assert!(REVIEWED_HOST_ANCESTORS.contains(&"/etc"));
        assert!(REVIEWED_HOST_ANCESTORS.contains(&"/usr"));
        assert!(!REVIEWED_HOST_ANCESTORS.contains(&"/var"));
    }

    #[test]
    fn ancestor_repair_requires_one_unaliased_non_root_runner_account() {
        let valid =
            b"root:x:0:0:root:/root:/bin/bash\nrunner:x:1001:1002:runner:/home/runner:/bin/bash\n";
        assert_eq!(reviewed_runner_identity(valid).unwrap(), (1001, 1002));
        for invalid in [
            b"root:x:0:0:root:/root:/bin/bash\n".as_slice(),
            b"runner:x:0:1002:runner:/home/runner:/bin/bash\n".as_slice(),
            b"runner:x:1001:0:runner:/home/runner:/bin/bash\n".as_slice(),
            b"runner:x:not-a-uid:1002:runner:/home/runner:/bin/bash\n".as_slice(),
            b"runner:x:1001:1002:runner:/home/runner\n".as_slice(),
            b"runner:x:1001:1002:runner:/home/runner:/bin/bash\nrunner:x:1002:1002:runner:/home/runner:/bin/bash\n"
                .as_slice(),
            b"runner:x:1001:1002:runner:/home/runner:/bin/bash\nother:x:1001:1002:other:/home/other:/bin/bash\n"
                .as_slice(),
        ] {
            assert_eq!(
                reviewed_runner_identity(invalid).unwrap_err().code,
                "trusted_executable_unavailable"
            );
        }
    }

    #[test]
    fn reviewed_service_accounts_use_dynamic_unaliased_non_root_identities() {
        let valid = concat!(
            "root:x:0:0:root:/root:/bin/bash\n",
            "runner:x:1001:1002:runner:/home/runner:/bin/bash\n",
            "systemd-resolve:x:1250:1251:resolver:/:/usr/sbin/nologin\n"
        );
        assert_eq!(
            reviewed_account_identity(valid.as_bytes(), "systemd-resolve").unwrap(),
            (1250, 1251)
        );
        for invalid in [
            "systemd-resolve:x:0:1251:resolver:/:/usr/sbin/nologin\n",
            "systemd-resolve:x:1250:0:resolver:/:/usr/sbin/nologin\n",
            "systemd-resolve:x:1250:1251:resolver:/:/usr/sbin/nologin\nother:x:1250:1252:alias:/:/usr/sbin/nologin\n",
        ] {
            assert!(reviewed_account_identity(invalid.as_bytes(), "systemd-resolve").is_err());
        }
    }

    #[test]
    fn ancestor_repair_requires_a_reviewed_ubuntu_lts_identity() {
        for supported in [
            b"NAME=Ubuntu\nID=ubuntu\nVERSION_ID=\"24.04\"\n".as_slice(),
            b"ID=ubuntu\nVERSION_ID=\"26.04\"\n".as_slice(),
            b"ID=ubuntu\nVERSION_ID=24.04\n".as_slice(),
        ] {
            assert!(UbuntuRelease::parse(supported).is_some());
        }
        for unsupported in [
            b"ID=debian\nVERSION_ID=\"24.04\"\n".as_slice(),
            b"ID=ubuntu\nVERSION_ID=\"25.04\"\n".as_slice(),
            b"ID=ubuntu\nVERSION_ID=\"42.04\"\n".as_slice(),
            b"ID=ubuntu\n".as_slice(),
        ] {
            assert!(UbuntuRelease::parse(unsupported).is_none());
        }
    }

    #[test]
    fn descriptor_executes_captured_object_while_revalidation_detects_replacement() {
        let root = test_directory();
        let executable = root.join("command");
        let replacement = root.join("replacement");
        copy_executable("/usr/bin/true", &executable, TEST_EXECUTABLE_MODE);
        copy_executable("/usr/bin/false", &replacement, TEST_EXECUTABLE_MODE);
        let pinned = capture_test_executable(&executable, TEST_EXECUTABLE_MODE);
        let captured_identity = pinned.identity;

        fs::rename(&replacement, &executable).unwrap();

        assert_eq!(
            pinned.verify_path().unwrap_err().code,
            "trusted_executable_drift"
        );
        assert_ne!(
            fs::metadata(&executable).unwrap().ino(),
            captured_identity.inode
        );
        let mut command = Command::new(pinned.descriptor_path());
        command.arg0(&executable);
        assert!(command.status().unwrap().success());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capture_rejects_symlinks_noncanonical_paths_and_metadata_drift() {
        let root = test_directory();
        let executable = root.join("command");
        let linked = root.join("linked");
        copy_executable("/usr/bin/true", &executable, TEST_EXECUTABLE_MODE);
        std::os::unix::fs::symlink(&executable, &linked).unwrap();
        let metadata = fs::metadata(&executable).unwrap();

        assert_eq!(
            TrustedExecutableSet::capture_for_test(
                &linked,
                metadata.uid(),
                metadata.gid(),
                TEST_EXECUTABLE_MODE,
            )
            .unwrap_err()
            .code,
            "trusted_executable_unavailable"
        );
        let pinned = capture_test_executable(&executable, TEST_EXECUTABLE_MODE);
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            pinned.verify_path().unwrap_err().code,
            "trusted_executable_drift"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capture_requires_exact_owner_group_and_mode() {
        let root = test_directory();
        let executable = root.join("command");
        copy_executable("/usr/bin/true", &executable, TEST_EXECUTABLE_MODE);
        let metadata = fs::metadata(&executable).unwrap();

        for (uid, gid, mode) in [
            (
                metadata.uid().saturating_add(1),
                metadata.gid(),
                TEST_EXECUTABLE_MODE,
            ),
            (
                metadata.uid(),
                metadata.gid().saturating_add(1),
                TEST_EXECUTABLE_MODE,
            ),
            (metadata.uid(), metadata.gid(), 0o700),
        ] {
            assert_eq!(
                TrustedExecutableSet::capture_for_test(&executable, uid, gid, mode)
                    .unwrap_err()
                    .code,
                "trusted_executable_unavailable"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capture_opens_the_retained_descriptor_close_on_exec() {
        let root = test_directory();
        let executable = root.join("command");
        copy_executable("/usr/bin/true", &executable, TEST_EXECUTABLE_MODE);
        let pinned = capture_test_executable(&executable, TEST_EXECUTABLE_MODE);
        assert!(pinned.file.as_raw_fd() >= MIN_RETAINED_EXECUTABLE_FD);
        assert!(descriptor_is_close_on_exec(&pinned.file));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capture_rejects_standard_descriptors_and_reserves_all_three() {
        assert_eq!(
            STANDARD_DESCRIPTOR_RESERVATION_COUNT,
            MIN_RETAINED_EXECUTABLE_FD as usize
        );
        for fd in 0..MIN_RETAINED_EXECUTABLE_FD {
            assert_eq!(
                validate_retained_descriptor(fd).unwrap_err().code,
                "trusted_executable_unavailable"
            );
        }
        validate_retained_descriptor(MIN_RETAINED_EXECUTABLE_FD).unwrap();

        let reservations = reserve_standard_descriptors().unwrap();
        assert_eq!(reservations.len(), STANDARD_DESCRIPTOR_RESERVATION_COUNT);
        assert!(reservations.iter().all(descriptor_is_close_on_exec));
    }

    #[test]
    fn process_stat_tty_parser_accepts_zero_with_tricky_command_names() {
        for contents in [
            "123 (fence) S 1 2 3 0 5 6\n",
            "987 (fence worker ) tricky) R 11 12 13 0 14 15\n",
        ] {
            assert_eq!(parse_process_tty_nr(contents).unwrap(), 0);
            require_no_controlling_terminal(contents).unwrap();
        }
    }

    #[test]
    fn process_stat_tty_gate_rejects_nonzero_and_malformed_values() {
        let attached = "123 (fence) S 1 2 3 34817 5 6\n";
        assert_eq!(parse_process_tty_nr(attached).unwrap(), 34817);
        assert_eq!(
            require_no_controlling_terminal(attached).unwrap_err().code,
            "trusted_executable_unavailable"
        );

        for malformed in [
            "",
            "123 fence S 1 2 3 0",
            "not-a-pid (fence) S 1 2 3 0",
            "123 (fence) SS 1 2 3 0",
            "123 (fence) ? 1 2 3 0",
            "123 (fence) S 1 2 3",
            "123 (fence) S 1 2 invalid 0",
            "123 (fence S 1 2 3 0",
        ] {
            assert_eq!(
                parse_process_tty_nr(malformed).unwrap_err().code,
                "trusted_executable_unavailable"
            );
        }
    }

    #[test]
    fn process_stat_reader_is_bounded() {
        let root = test_directory();
        let oversized = root.join("oversized-stat");
        fs::write(
            &oversized,
            vec![b'x'; MAX_PROC_SELF_STAT_BYTES as usize + 1],
        )
        .unwrap();
        assert_eq!(
            read_process_stat(&oversized).unwrap_err().code,
            "trusted_executable_unavailable"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runner_command_uses_only_pinned_outer_and_target_descriptors() {
        let root = test_directory();
        let sudo = root.join("sudo");
        let target = root.join("target");
        copy_executable("/usr/bin/true", &sudo, TEST_EXECUTABLE_MODE);
        copy_executable("/usr/bin/true", &target, TEST_EXECUTABLE_MODE);
        let mut executables = BTreeMap::new();
        executables.insert(
            TrustedExecutable::Sudo,
            capture_test_executable(&sudo, TEST_EXECUTABLE_MODE),
        );
        executables.insert(
            TrustedExecutable::Test,
            capture_test_executable(&target, TEST_EXECUTABLE_MODE),
        );
        let set = TrustedExecutableSet {
            executables,
            ..test_set(None)
        };

        let command = set
            .runner_command_with_process_stat(
                TrustedExecutable::Test,
                &["!", "-w", "/fixed/path"],
                "123 (fence) S 1 2 3 0 5 6\n",
            )
            .unwrap();
        assert!(
            command
                .get_program()
                .to_string_lossy()
                .starts_with("/proc/self/fd/")
        );
        assert_eq!(
            command
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec![
                "--non-interactive",
                "--user",
                "runner",
                "--",
                "/proc/self/fd/0",
                "!",
                "-w",
                "/fixed/path",
            ]
        );
        assert_eq!(
            set.runner_command_with_process_stat(
                TrustedExecutable::Test,
                &["-x", "/fixed/path"],
                "123 (fence) S 1 2 3 1 5 6\n",
            )
            .unwrap_err()
            .code,
            "trusted_executable_unavailable"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn accepted_host_set_is_fixed_and_complete() {
        assert_eq!(TrustedExecutable::ALL.len(), 12);
        assert!(specs_are_complete(&reviewed_hosted_specs().unwrap()));
        assert_eq!(TrustedExecutable::Docker.path(), "/usr/bin/docker");
        assert_eq!(TrustedExecutable::SystemdRun.path(), "/usr/bin/systemd-run");
        assert_eq!(TrustedExecutable::Test.path(), "/usr/bin/test");
        assert_eq!(TrustedExecutable::Nft.path(), "/usr/sbin/nft");
    }

    #[test]
    fn reviewed_specs_must_be_complete_exact_and_executable() {
        let specs = TrustedExecutable::ALL.map(|executable| TrustedExecutableSpec {
            executable,
            canonical_path: executable.path(),
            mode: TEST_EXECUTABLE_MODE,
        });
        assert!(specs_are_complete(&specs));

        let mut wrong_path = specs;
        wrong_path[0].canonical_path = "/usr/local/bin/docker";
        assert!(!specs_are_complete(&wrong_path));

        let mut non_executable = specs;
        non_executable[0].mode = 0o644;
        assert!(!specs_are_complete(&non_executable));

        let mut invalid_mode = specs;
        invalid_mode[0].mode = 0o10_0755;
        assert!(!specs_are_complete(&invalid_mode));

        let mut duplicate = specs;
        duplicate[1] = duplicate[0];
        assert!(!specs_are_complete(&duplicate));

        assert!(!specs_are_complete(&specs[..specs.len() - 1]));
    }
}
