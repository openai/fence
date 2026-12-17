#!/usr/bin/env python3

# Device and inode values in this module describe one observation only. They
# are not accepted fingerprint values and must not be serialized as host pins.

import copy
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock


MAX_PROCESSES = 2048
MAX_FDS_PER_PROCESS = 2048
MAX_TOTAL_FDS = 32768
MAX_SOCKET_OWNERS = 4
MAX_FILESYSTEM_PROBES = 128
MAX_UNIX_LISTENERS = 40
MAX_TCP_LISTENERS = 40
MAX_CONTAINER_PROCESSES = 16
MAX_INVENTORY_BYTES = 192 * 1024
MAX_PROC_NET_TABLE_BYTES = 1024 * 1024
POST_KILL_REAP_SECONDS = 1
PUBLIC_COUNTER_MAXIMUMS = {
    "malformed_row_count": 3 * MAX_PROC_NET_TABLE_BYTES,
    "unresolved_unix_listener_count": MAX_PROC_NET_TABLE_BYTES,
    "inaccessible_root_filesystem_listener_count": MAX_PROC_NET_TABLE_BYTES,
}
STABILITY_ATTEMPTS = 3
STABILITY_INTERVAL_SECONDS = 0.05

# Linux UAPI (netlink.h, sock_diag.h, inet_diag.h). Match src/local_control.rs.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
TCP_FAMILIES = {"ipv4": 2, "ipv6": 10}
TCP_LISTEN_STATE = 10
TCP_DIAG_SEQUENCE = 1
MAX_TCP_DIAG_DATAGRAM_BYTES = 32 * 1024
MAX_TCP_DIAG_ROWS = 4096
NETLINK_HEADER = struct.Struct("=IHHII")
NLM_F_REQUEST = 1
NLM_F_DUMP = 0x300
NLM_F_MULTI = 2
NLM_F_DUMP_INTR = 16
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLMSG_OVERRUN = 4

UNIX_TABLE_HEADER = (
    b"Num",
    b"RefCount",
    b"Protocol",
    b"Flags",
    b"Type",
    b"St",
    b"Inode",
    b"Path",
)

SCHEMA4_REQUIRED_PATHS = (
    "/usr/bin/docker",
    "/usr/bin/id",
    "/usr/bin/mount",
    "/usr/bin/stat",
    "/usr/bin/sudo",
    "/usr/bin/systemctl",
    "/usr/bin/systemd-run",
    "/usr/bin/test",
    "/usr/bin/true",
    "/usr/bin/umount",
    "/usr/sbin/visudo",
    "/usr/sbin/nft",
)
SCHEMA4_ANCESTOR_DIRECTORIES = (
    "/",
    "/etc",
    "/etc/sudoers.d",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
)
SCHEMA4_FIXED_UNITS = (
    "docker.service",
    "docker.socket",
    "containerd.service",
    "containerd.socket",
)
SCHEMA4_FIXED_SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
)
SCHEMA4_PROBE_RESULTS = {
    "created_and_removed",
    "created_and_root_removed",
    "denied",
    "unavailable",
}
SCHEMA4_REVIEWED_OS_ID = "ubuntu"
MAX_OS_RELEASE_BYTES = 4096
SCHEMA4_REVIEWED_ARCHITECTURE = "x86_64"
SCHEMA4_REVIEWED_RUNNER_PRINCIPAL = "runner"
SCHEMA4_REVIEWED_RUNNER_GROUPS = frozenset(
    {"adm", "users", "docker", "systemd-journal", "runner"}
)
SCHEMA4_REVIEWED_RESOLVER_TARGET = "/run/systemd/resolve/stub-resolv.conf"
SCHEMA4_REVIEWED_RESOLVER_TARGETS = frozenset(
    {
        SCHEMA4_REVIEWED_RESOLVER_TARGET,
        "/run/systemd/resolve/resolv.conf",
        "/etc/resolv.conf",
    }
)
AZURE_PLATFORM_AGENT_UNITS = (
    "walinuxagent.service",
    "waagent.service",
    "azurelinuxagent.service",
    "azure-vm-agent.service",
)
SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS = {
    "sudoers": "/etc/sudoers",
    "90-cloud-init-users": "/etc/sudoers.d/90-cloud-init-users",
    "README": "/etc/sudoers.d/README",
    "runner": "/etc/sudoers.d/runner",
}
SCHEMA4_REVIEWED_UNIT_STATES = {
    "docker.service": {
        "load_state": "loaded",
        "active_state": "active",
        "unit_file_state": "enabled",
    },
    "docker.socket": {
        "load_state": "loaded",
        "active_state": "active",
        "unit_file_state": "enabled",
    },
    "containerd.service": {
        "load_state": "loaded",
        "active_state": "active",
        "unit_file_state": "enabled",
    },
    "containerd.socket": {
        "load_state": "not-found",
        "active_state": "inactive",
        "unit_file_state": "",
    },
}
SCHEMA4_REVIEWED_SOCKET_IDENTITIES = {
    "/var/run/docker.sock": {"owner": "root", "group": "docker"},
    "/run/docker.sock": {"owner": "root", "group": "docker"},
    "/run/containerd/containerd.sock": {"owner": "root", "group": "root"},
}
UNREVIEWED_OS_ID = "unreviewed_os_id"
UNREVIEWED_OS_VERSION_ID = "unreviewed_os_version_id"
UNREVIEWED_ARCHITECTURE = "unreviewed_architecture"
UNREVIEWED_RUNNER_PRINCIPAL = "unreviewed_runner_principal"
UNREVIEWED_METADATA_TARGET = "unreviewed_canonical_target"
UNREVIEWED_RESOLVER_TARGET = "unreviewed_resolver_target"
UNREVIEWED_SUDO_SOURCE_TARGET = "unreviewed_sudo_source_target"
UNREVIEWED_UNIT_STATE = "unreviewed_unit_state"
UNREVIEWED_SOCKET_OWNER = "unreviewed_socket_owner"
UNREVIEWED_SOCKET_GROUP = "unreviewed_socket_group"
UNREVIEWED_NAME_PREFIX = "unreviewed_sha256_"
SCHEMA4_TOP_LEVEL_FIELDS = {
    "schema_version",
    "observation",
    "status",
    "protected_target",
    "host",
    "required_paths",
    "permission_ancestor_directories",
    "resolver",
    "systemd",
    "sudo",
    "container_runtime",
    "local_control_inventory",
    "next_step",
}
MAX_SCHEMA4_OUTPUT_BYTES = 256 * 1024
MAX_SCHEMA4_POLICY_SOURCES = 64
MAX_SCHEMA4_AZURE_PROCESSES = 16
BOUND_REASONS = {
    "processes",
    "fds_per_process",
    "total_fds",
    "socket_owners",
    "filesystem_probes",
    "unix_listeners",
    "tcp_listeners",
    "container_processes",
}
ACQUISITION_UNAVAILABLE_REASONS = {
    "proc",
    "proc_scan",
    "process_identity",
    "process_identity_drift",
    "process_fd_scan",
    "process_fd_readlink",
    "cgroup_identity",
    "unix_table",
    "ipv4_table",
    "ipv6_table",
}
DERIVED_UNAVAILABLE_REASONS = {
    "malformed_rows",
    "unix_reachability",
    "socket_ownership",
}

UNREVIEWED_EXECUTABLE_PATH = "unreviewed_executable_path"
UNREVIEWED_CGROUP = "unreviewed_cgroup"
HOST_RULES = pathlib.Path(__file__).resolve().parents[2] / "src/hosted_runner"
UBUNTU_LAYOUTS = json.loads((HOST_RULES / "ubuntu_releases.json").read_text(encoding="utf-8"))
SERVICE_RULES = json.loads((HOST_RULES / "service_fingerprints.json").read_text(encoding="utf-8"))
COMMON_SERVICES = SERVICE_RULES["common"]
SYSTEMD_EXECUTABLE = COMMON_SERVICES["systemd"]["executable"]
SYSTEMD_CGROUP = COMMON_SERVICES["systemd"]["cgroup"]
REVIEWED_EXECUTABLE_PATHS = frozenset(service["executable"] for service in COMMON_SERVICES.values())

# An activation daemon is only recognized on its own filesystem stream.
SNAPD_EXECUTABLE = SERVICE_RULES["snapd"]["executable"]
SNAPD_SOCKET_NAMES = frozenset(SERVICE_RULES["sockets"]["snapd"])
ACPID_SOCKET_PATH = "/run/acpid.socket"
ACPID_SOCKET_NAME = SERVICE_RULES["sockets"]["acpid"]
ACPID_EXECUTABLE = SERVICE_RULES["acpid"]["executable"]
ACPID_CGROUP = SERVICE_RULES["acpid"]["cgroup"]
UUIDD_SOCKET_NAME = SERVICE_RULES["sockets"]["uuidd"]
UUIDD = (SERVICE_RULES["uuidd"]["executable"], SERVICE_RULES["uuidd"]["cgroup"])
SOCKET_DAEMONS = {
    **dict.fromkeys(SNAPD_SOCKET_NAMES, (SNAPD_EXECUTABLE, SERVICE_RULES["snapd"]["cgroup"])),
    ACPID_SOCKET_NAME: (ACPID_EXECUTABLE, ACPID_CGROUP),
    UUIDD_SOCKET_NAME: UUIDD,
}
UBUNTU26_MANAGER_PATH = b"/run/systemd/io.systemd.Manager"
UBUNTU26_ROOT_SERVICES = {
    SERVICE_RULES[name]["executable"]: SERVICE_RULES[name]["cgroup"] for name in ("logind", "sshd")
}
UBUNTU26_SERVICE_PATHS_BY_DIGEST = {
    hashlib.sha256(b"fence-executable-path-v1\0" + os.fsencode(path)).hexdigest(): path
    for path in UBUNTU26_ROOT_SERVICES
}


def _domain_separated_name(domain, value):
    encoded = os.fsencode(value)
    digest = hashlib.sha256(domain + b"\0" + encoded).hexdigest()
    return f"{UNREVIEWED_NAME_PREFIX}{digest}"


def public_runner_group_name(value):
    if value in SCHEMA4_REVIEWED_RUNNER_GROUPS:
        return value
    return _domain_separated_name(b"fence-runner-group-v1", value)


def public_sudo_source_name(value):
    if value in SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS:
        return value
    return _domain_separated_name(b"fence-sudo-source-v1", value)


def canonical_sudo_sources(sources):
    return sorted(
        sources,
        key=lambda source: (
            0 if source["path_class"] == "main_policy" else 1,
            source["name"],
        ),
    )


def sudo_policy_sha256(name, contents):
    del name
    return hashlib.sha256(contents).hexdigest()


def supported_ubuntu_lts_version(value):
    return isinstance(value, str) and UBUNTU_LAYOUTS.get(value) in ("base", "ubuntu26")


def reviewed_ubuntu_version(contents):
    if len(contents) > MAX_OS_RELEASE_BYTES:
        return None
    try:
        text = contents.decode("utf-8")
    except UnicodeDecodeError:
        return None
    fields = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        key, separator, value = line.partition("=")
        if not separator or key not in ("ID", "VERSION_ID"):
            continue
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if '"' in value or key in fields:
            return None
        fields[key] = value
    version = fields.get("VERSION_ID")
    if fields.get("ID") == SCHEMA4_REVIEWED_OS_ID and supported_ubuntu_lts_version(version):
        return version
    return None


def matches_ubuntu_runner(version, requested_runner):
    return supported_ubuntu_lts_version(version) and requested_runner in (
        None, "ubuntu-latest", f"ubuntu-{version}"
    )


def read_ubuntu_version(requested_runner=None):
    try:
        system = reviewed_ubuntu_version(_bounded_read("/usr/lib/os-release", MAX_OS_RELEASE_BYTES))
        host = reviewed_ubuntu_version(_bounded_read("/etc/os-release", MAX_OS_RELEASE_BYTES))
    except (OSError, ValueError):
        raise SystemExit("could not read the Ubuntu release") from None
    if (
        system != host
        or platform.machine() != SCHEMA4_REVIEWED_ARCHITECTURE
        or not matches_ubuntu_runner(system, requested_runner)
    ):
        raise SystemExit("unsupported or inconsistent Ubuntu runner identity")
    return system


def public_host_identity(value, reviewed, unreviewed):
    return value if value == reviewed else unreviewed


def public_fixed_canonical_target(value, expected_path):
    rendered = str(value)
    reviewed = set(SCHEMA4_REQUIRED_PATHS) | set(SCHEMA4_ANCESTOR_DIRECTORIES)
    if expected_path in reviewed and rendered == expected_path:
        return expected_path
    return UNREVIEWED_METADATA_TARGET


def public_sudo_source_target(value):
    rendered = str(value)
    if rendered in SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS.values():
        return rendered
    return UNREVIEWED_SUDO_SOURCE_TARGET


def public_resolver_target(value):
    rendered = str(value)
    if rendered in SCHEMA4_REVIEWED_RESOLVER_TARGETS:
        return rendered
    return UNREVIEWED_RESOLVER_TARGET


def public_unit_state(unit, field, value):
    reviewed = SCHEMA4_REVIEWED_UNIT_STATES[unit][field]
    return value if value == reviewed else UNREVIEWED_UNIT_STATE


def public_socket_identity(path, field, value):
    reviewed = SCHEMA4_REVIEWED_SOCKET_IDENTITIES[path][field]
    if value == reviewed:
        return value
    return UNREVIEWED_SOCKET_OWNER if field == "owner" else UNREVIEWED_SOCKET_GROUP


def _bounded_read(path, maximum):
    with pathlib.Path(path).open("rb") as source:
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("bounded proc input exceeded")
    return data


def bounded_file_lines(path, maximum_bytes, maximum_lines):
    contents = _bounded_read(path, maximum_bytes).decode("utf-8", errors="strict")
    lines = contents.splitlines()
    return lines[:maximum_lines], len(lines) > maximum_lines


def bounded_directory_entries(path, maximum_entries, include=None):
    entries = []
    with os.scandir(path) as candidates:
        for index, candidate in enumerate(candidates):
            if index >= maximum_entries * 2:
                return sorted(entries), True
            if include is not None and not include(candidate.name):
                continue
            if len(entries) >= maximum_entries:
                return sorted(entries), True
            entries.append(pathlib.Path(candidate.path))
    return sorted(entries), False


def bounded_command_output(args, maximum=4096, timeout=5):
    try:
        process = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            cwd="/",
            env={
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/usr/sbin:/bin:/sbin",
            },
            start_new_session=True,
        )
    except OSError:
        return None
    selector = selectors.DefaultSelector()
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if not selector.select(remaining):
                return None
            chunk = os.read(process.stdout.fileno(), min(65536, maximum + 1 - len(output)))
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > maximum:
                return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        return_code = process.wait(timeout=remaining)
        if return_code not in (0, 1, 3, 4):
            return None
        decoded = output.decode("utf-8", errors="strict")
        return decoded
    except (OSError, UnicodeDecodeError, subprocess.TimeoutExpired):
        return None
    finally:
        selector.close()
        cleanup_failed = False
        try:
            direct_exited = process.poll() is not None
        except OSError:
            direct_exited = False
            cleanup_failed = True
        if not direct_exited:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            cleanup_failed = True
        # Recheck after reaping because a group containing only a zombie may
        # reject signals even though it has no surviving process.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            cleanup_failed = True
        try:
            process.stdout.close()
        except OSError:
            cleanup_failed = True
        if cleanup_failed:
            raise RuntimeError("bounded command cleanup failed")


def bounded_waitpid(pid, timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited_pid, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if waited_pid == pid:
            return status
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    reap_deadline = time.monotonic() + POST_KILL_REAP_SECONDS
    while True:
        try:
            waited_pid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if waited_pid == pid or time.monotonic() >= reap_deadline:
            return None
        time.sleep(0.01)


def _safe_basename(value):
    if re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", value):
        return value
    return "unreportable"


def _reviewed_executable_path(path):
    candidate = pathlib.Path(path)
    if (
        not candidate.is_absolute()
        or ".." in candidate.parts
        or str(candidate) != str(path)
    ):
        return UNREVIEWED_EXECUTABLE_PATH
    rendered = str(candidate)
    if rendered in REVIEWED_EXECUTABLE_PATHS:
        return rendered
    return UNREVIEWED_EXECUTABLE_PATH


def reviewed_cgroup(value):
    if not isinstance(value, str):
        return False
    if value in ("/", SYSTEMD_CGROUP):
        return True
    for prefix in ("/system.slice/", "/azure.slice/"):
        if value.startswith(prefix):
            service = value[len(prefix) :]
            return (
                len(service) <= 128
                and service.endswith(".service")
                and not service.startswith(".")
                and re.fullmatch(r"[A-Za-z0-9._@:+-]+", service) is not None
            )
    return False


def _classified_cgroup(process_root):
    try:
        encoded = _bounded_read(process_root / "cgroup", 4096)
        contents = encoded.decode(
            "utf-8", errors="strict"
        )
    except (FileNotFoundError, OSError, UnicodeDecodeError, ValueError):
        return UNREVIEWED_CGROUP, None, False
    fingerprint = hashlib.sha256(b"fence-cgroup-v1\0" + encoded).hexdigest()
    unified = []
    for line in contents.splitlines():
        try:
            hierarchy, controllers, path = line.split(":", 2)
        except ValueError:
            return UNREVIEWED_CGROUP, fingerprint, False
        if hierarchy == "0" and controllers == "":
            unified.append(path)
    if len(unified) != 1 or not reviewed_cgroup(unified[0]):
        return UNREVIEWED_CGROUP, fingerprint, False
    return unified[0], fingerprint, True


def _process_start_time(process_root):
    contents = _bounded_read(process_root / "stat", 4096).decode(
        "utf-8", errors="strict"
    )
    fields = contents.rsplit(")", 1)
    if len(fields) != 2:
        raise ValueError("process stat is malformed")
    remaining = fields[1].split()
    if len(remaining) <= 19:
        raise ValueError("process stat is incomplete")
    return int(remaining[19])


def _socket_owner_executable(target, pid, live):
    if target not in (SNAPD_EXECUTABLE, ACPID_EXECUTABLE, UUIDD[0]) and not (
        pid == "1" and target == SYSTEMD_EXECUTABLE
    ):
        return None
    path = pathlib.Path(target)
    try:
        for directory in path.parents:
            meta = directory.lstat()
            if (
                not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or meta.st_gid != 0 or meta.st_mode & 0o022
            ):
                return None
        meta = path.lstat()
        if (
            stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o755
            and meta.st_uid == meta.st_gid == 0 and os.path.samestat(meta, live)
        ):
            return target
    except OSError:
        pass
    return None


def _process_observation(process_root):
    process_metadata = process_root.stat()
    executable_link = process_root / "exe"
    executable_metadata = executable_link.stat()
    if not stat.S_ISREG(executable_metadata.st_mode):
        raise ValueError("process executable is not regular")
    executable_target = os.readlink(executable_link)
    executable_path = pathlib.Path(executable_target.removesuffix(" (deleted)"))
    basename = _safe_basename(executable_path.name)
    return {
        "uid": process_metadata.st_uid,
        "start_time_ticks": _process_start_time(process_root),
        "executable_device": executable_metadata.st_dev,
        "executable_inode": executable_metadata.st_ino,
        "executable_basename": basename,
        "canonical_executable": _reviewed_executable_path(executable_path),
        "_socket_owner_executable": _socket_owner_executable(
            executable_target, process_root.name, executable_metadata
        ),
        "_executable_path_fingerprint": hashlib.sha256(
            b"fence-executable-path-v1\0" + os.fsencode(executable_path)
        ).hexdigest(),
    }


def _process_pin(pid, observation):
    return (
        pid,
        observation["start_time_ticks"],
        observation["executable_device"],
        observation["executable_inode"],
    )


def _same_process(first, second):
    return all(
        first[key] == second[key]
        for key in (
            "uid",
            "start_time_ticks",
            "executable_device",
            "executable_inode",
            "executable_basename",
            "canonical_executable",
            "_socket_owner_executable",
            "_executable_path_fingerprint",
        )
    )


def _public_owner(identity):
    return {
        key: identity[key]
        for key in (
            "uid",
            "executable_basename",
            "canonical_executable",
            "unified_cgroup",
        )
    }


def _owner_key(identity):
    public = _public_owner(identity)
    return (
        *(public[key] for key in sorted(public)),
        identity.get("_executable_path_fingerprint"),
        identity.get("_cgroup_fingerprint"),
    )


def _socket_inode(target):
    match = re.fullmatch(r"socket:\[([0-9]{1,20})\]", target)
    if match is None:
        return None
    return int(match.group(1))


def _scan_process_owners(proc_root, relevant_listener_inodes, ubuntu26=False, daemon_inodes=None):
    bounds = set()
    unavailable = set()
    owners = {}
    unresolved_owner_inodes = set()
    unresolved_root_inodes = set()
    containers = []
    processes_seen = 0
    fds_seen = 0
    process_entries = []

    daemon_inodes = daemon_inodes or {}

    def record_vanished_socket_holder(held, uid, reason):
        # A surviving PID 1 descriptor alone cannot prove the listener was idle.
        affected = held.intersection(daemon_inodes)
        if affected:
            unavailable.add(reason)
            unresolved_owner_inodes.update(affected)
            if uid == 0:
                unresolved_root_inodes.update(affected)

    try:
        with os.scandir(proc_root) as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                try:
                    is_directory = entry.is_dir(follow_symlinks=False)
                except OSError:
                    unavailable.add("proc_scan")
                    continue
                if not is_directory:
                    continue
                if len(process_entries) >= MAX_PROCESSES:
                    bounds.add("processes")
                    break
                process_entries.append(entry)
    except OSError:
        return {}, set(), set(), [], set(), {"proc"}, 0, 0
    process_entries.sort(key=lambda entry: int(entry.name))

    for entry in process_entries:
        process_root_path = pathlib.Path(entry.path)
        pid = int(entry.name)
        try:
            before = _process_observation(process_root_path)
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError, ValueError):
            unavailable.add("process_identity")
            continue
        processes_seen += 1
        before_cgroup = _classified_cgroup(process_root_path)
        socket_inodes = set()
        try:
            with os.scandir(process_root_path / "fd") as descriptors:
                process_fds = 0
                for descriptor in descriptors:
                    if process_fds >= MAX_FDS_PER_PROCESS:
                        bounds.add("fds_per_process")
                        break
                    process_fds += 1
                    if fds_seen >= MAX_TOTAL_FDS:
                        bounds.add("total_fds")
                        break
                    fds_seen += 1
                    try:
                        target = os.readlink(descriptor.path)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        unavailable.add("process_fd_readlink")
                        continue
                    inode = _socket_inode(target)
                    if inode is not None and inode in relevant_listener_inodes:
                        socket_inodes.add(inode)
        except FileNotFoundError:
            record_vanished_socket_holder(socket_inodes, before["uid"], "process_fd_scan")
            continue
        except OSError:
            unavailable.add("process_fd_scan")
            continue

        is_root_container = before["uid"] == 0 and before[
            "executable_basename"
        ] in {"containerd", "dockerd"}
        if not socket_inodes and not is_root_container:
            if "total_fds" in bounds:
                break
            continue

        try:
            after = _process_observation(process_root_path)
        except FileNotFoundError:
            record_vanished_socket_holder(socket_inodes, before["uid"], "process_identity_drift")
            continue
        except (OSError, UnicodeDecodeError, ValueError):
            unavailable.add("process_identity_drift")
            unresolved_owner_inodes.update(socket_inodes)
            if before["uid"] == 0:
                unresolved_root_inodes.update(socket_inodes)
            continue
        after_cgroup = _classified_cgroup(process_root_path)
        if not _same_process(before, after):
            unavailable.add("process_identity_drift")
            unresolved_owner_inodes.update(socket_inodes)
            if before["uid"] == 0 or after["uid"] == 0:
                unresolved_root_inodes.update(socket_inodes)
            continue

        cgroup_matches = before_cgroup == after_cgroup
        cgroup_reviewed = before_cgroup[2] and cgroup_matches
        executable = before["canonical_executable"]
        if ubuntu26 and cgroup_reviewed:
            candidate = UBUNTU26_SERVICE_PATHS_BY_DIGEST.get(before["_executable_path_fingerprint"])
            if _ubuntu26_service_owner(before["uid"], before["executable_basename"], candidate, before_cgroup[0]):
                executable = candidate
        executable_reviewed = executable != UNREVIEWED_EXECUTABLE_PATH
        identity_complete = cgroup_reviewed and executable_reviewed
        if is_root_container and not cgroup_matches:
            unavailable.add("cgroup_identity")
        identity = {
            "uid": before["uid"],
            "executable_basename": before["executable_basename"],
            "canonical_executable": executable,
            "unified_cgroup": before_cgroup[0],
            "_executable_path_fingerprint": before[
                "_executable_path_fingerprint"
            ],
            "_cgroup_fingerprint": before_cgroup[1],
        }
        pin = _process_pin(pid, before)
        for inode in socket_inodes:
            socket_identity = identity
            complete = identity_complete
            if inode in daemon_inodes:
                verified = before["_socket_owner_executable"]
                candidate = {**identity, "canonical_executable": verified}
                is_daemon = _socket_daemon_owner(candidate, daemon_inodes[inode])
                is_manager = (
                    before["uid"] == 0 and verified == SYSTEMD_EXECUTABLE
                    and before_cgroup[0] == SYSTEMD_CGROUP
                )
                complete = cgroup_reviewed and (is_manager or is_daemon)
                if complete and is_daemon:
                    socket_identity = candidate
            key = _owner_key(socket_identity)
            owner = owners.setdefault(inode, {}).setdefault(
                key,
                {
                    **_public_owner(socket_identity),
                    "_executable_path_fingerprint": identity[
                        "_executable_path_fingerprint"
                    ],
                    "_cgroup_fingerprint": identity["_cgroup_fingerprint"],
                    "_identity_complete": True,
                    "_process_pins": set(),
                },
            )
            owner["_identity_complete"] &= complete
            owner["_process_pins"].add(pin)
        if is_root_container:
            containers.append(
                {
                    **_public_owner(identity),
                    "_executable_path_fingerprint": identity[
                        "_executable_path_fingerprint"
                    ],
                    "_cgroup_fingerprint": identity["_cgroup_fingerprint"],
                    "_identity_complete": identity_complete,
                    "_process_pin": pin,
                }
            )
        if "total_fds" in bounds:
            break

    container_processes = sorted(
        containers,
        key=lambda item: (
            item["executable_basename"],
            item["canonical_executable"],
            item["unified_cgroup"],
            item.get("_executable_path_fingerprint") or "",
            item.get("_cgroup_fingerprint") or "",
            item["_process_pin"],
        ),
    )
    if len(container_processes) > MAX_CONTAINER_PROCESSES:
        bounds.add("container_processes")
        container_processes = container_processes[:MAX_CONTAINER_PROCESSES]
    return (
        owners,
        unresolved_owner_inodes,
        unresolved_root_inodes,
        container_processes,
        bounds,
        unavailable,
        processes_seen,
        fds_seen,
    )


def _bounded_owners(owners_by_inode, inode, bounds):
    values = [
        {
            **owner,
            "_process_pins": sorted(owner["_process_pins"]),
            "processes": len(owner["_process_pins"]),
        }
        for owner in owners_by_inode.get(inode, {}).values()
    ]
    values = sorted(
        values,
        key=lambda item: (
            item["uid"],
            item["executable_basename"],
            item["canonical_executable"],
            item["unified_cgroup"],
            item.get("_executable_path_fingerprint") or "",
            item.get("_cgroup_fingerprint") or "",
            item["processes"],
        ),
    )
    truncated = len(values) > MAX_SOCKET_OWNERS
    if truncated:
        bounds.add("socket_owners")
        values = values[:MAX_SOCKET_OWNERS]
    return values, truncated


def _reported_unix_listener(row, owners, ownership_complete):
    return {
        "_socket_inode": row["inode"],
        "socket_type": row["socket_type"],
        "name_kind": row["name_kind"],
        "name_sha256": row["name_sha256"],
        "runner_reachable": True,
        "owners": owners,
        "ownership_complete": ownership_complete,
    }


def _excluded_unix_listener(
    row, owners, ownership_complete, access_state, root_control_candidate
):
    return {
        "_socket_inode": row["inode"],
        "socket_type": row["socket_type"],
        "name_kind": row["name_kind"],
        "name_sha256": row["name_sha256"],
        "access_state": access_state,
        "root_control_candidate": root_control_candidate,
        "owners": owners,
        "ownership_complete": ownership_complete,
    }


def _private_owner_stability_key(owner):
    return (
        owner["uid"],
        owner["executable_basename"],
        owner["canonical_executable"],
        owner["unified_cgroup"],
        owner.get("_executable_path_fingerprint") or "",
        owner.get("_cgroup_fingerprint") or "",
        owner["_identity_complete"],
        tuple(owner["_process_pins"]),
        owner["processes"],
    )


def _excluded_unix_sort_key(listener):
    return (
        listener["socket_type"],
        listener["name_kind"],
        listener["name_sha256"],
        listener["access_state"],
        listener["root_control_candidate"],
        listener["ownership_complete"],
        listener["_socket_inode"],
        tuple(_private_owner_stability_key(owner) for owner in listener["owners"]),
    )


def _socket_ownership_complete(
    inode,
    owners,
    owners_truncated,
    unresolved_owner_inodes,
):
    return (
        bool(owners)
        and not owners_truncated
        and inode not in unresolved_owner_inodes
        and all(owner["_identity_complete"] for owner in owners)
    )


def _socket_daemon_owner(owner, daemon):
    executable, cgroup = daemon
    return (
        owner["canonical_executable"] == executable
        and owner["executable_basename"] == os.path.basename(executable)
        and owner["unified_cgroup"] == cgroup
        and (1 <= owner["uid"] < 1000 if daemon == UUIDD else owner["uid"] == 0)
    )


def _unix_owners_reviewed(listener):
    owners = listener["owners"]
    daemon = SOCKET_DAEMONS.get(listener["name_sha256"])
    if daemon is None:
        return bool(owners) and all(_owner_identity_reviewed(owner) for owner in owners)
    managers = [
        owner for owner in owners
        if owner["canonical_executable"] == SYSTEMD_EXECUTABLE
        and owner["executable_basename"] == "systemd" and owner["uid"] == 0
        and owner["unified_cgroup"] == SYSTEMD_CGROUP and owner["processes"] == 1
    ]
    daemons = [owner for owner in owners if _socket_daemon_owner(owner, daemon)]
    return (
        listener["socket_type"] == "stream" and listener["name_kind"] == "filesystem"
        and listener["runner_reachable"] and listener.get("instances", 1) == 1
        and len(managers) == 1 and sum(owner["processes"] for owner in daemons) <= 1
        and (listener["name_sha256"] != ACPID_SOCKET_NAME or len(daemons) == 1)
        and len(owners) == 1 + len(daemons)
    )


def _check_snapd_owner_pins(listeners):
    snap = [listener for listener in listeners if listener["name_sha256"] in SNAPD_SOCKET_NAMES]
    daemon_pins = {
        pin
        for listener in snap
        for owner in listener["owners"] if _socket_daemon_owner(owner, SOCKET_DAEMONS[listener["name_sha256"]])
        for pin in owner["_process_pins"]
    }
    unique = len({listener["name_sha256"] for listener in snap}) == len(snap)
    for listener in snap:
        listener["ownership_complete"] &= (
            unique and len(daemon_pins) <= 1 and _unix_owners_reviewed(listener)
        )


def _unix_name(raw_name):
    if raw_name.startswith(b"@"):
        kind = "abstract"
    elif raw_name:
        kind = "filesystem"
    else:
        kind = "unnamed"
    digest = hashlib.sha256(b"fence-unix-name-v1\0" + raw_name).hexdigest()
    return kind, digest


def parse_unix_table(contents):
    listeners = []
    malformed = 0
    lines = contents.splitlines()
    if not lines or tuple(lines[0].split()) != UNIX_TABLE_HEADER:
        raise ValueError("Unix table header is invalid")
    for line in lines[1:]:
        fields = line.split(maxsplit=7)
        if len(fields) < 7:
            malformed += 1
            continue
        try:
            if (
                re.fullmatch(rb"[0-9A-Fa-f]{1,16}:", fields[0]) is None
                or re.fullmatch(rb"[0-9A-Fa-f]{1,8}", fields[1]) is None
                or re.fullmatch(rb"[0-9A-Fa-f]{1,8}", fields[2]) is None
                or re.fullmatch(rb"[0-9A-Fa-f]{1,8}", fields[3]) is None
                or re.fullmatch(rb"[0-9A-Fa-f]{1,4}", fields[4]) is None
                or re.fullmatch(rb"[0-9A-Fa-f]{1,2}", fields[5]) is None
                or re.fullmatch(rb"[0-9]{1,20}", fields[6]) is None
            ):
                raise ValueError("invalid Unix row prefix")
            flags = int(fields[3], 16)
            socket_type = int(fields[4], 16)
            inode = int(fields[6], 10)
        except ValueError:
            malformed += 1
            continue
        if flags & 0x00010000 == 0 or socket_type not in {1, 5}:
            continue
        raw_name = fields[7] if len(fields) == 8 else b""
        name_kind, name_sha256 = _unix_name(raw_name)
        listeners.append(
            {
                "inode": inode,
                "socket_type": "stream" if socket_type == 1 else "seqpacket",
                "name_kind": name_kind,
                "name_sha256": name_sha256,
                "raw_name": raw_name,
            }
        )
    return listeners, malformed


def _bind_class(address):
    # Match Rust's native IPv6 classification even for IPv4-mapped addresses.
    if address.version == 6 and address.ipv4_mapped is not None:
        return "other_local"
    if address.is_unspecified:
        return "wildcard"
    if address.is_loopback:
        return "loopback"
    return "other_local"


def _tcp_diag_request(family, port_id):
    # nlmsghdr + inet_diag_req_v2. Request only TCP_LISTEN, with no address,
    # port or owner filter. Each socket carries exactly one dump.
    return struct.pack(
        "=IHHIIBB2xI40x8s",
        72, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, TCP_DIAG_SEQUENCE,
        port_id, TCP_FAMILIES[family], socket.IPPROTO_TCP, 1 << TCP_LISTEN_STATE,
        b"\xff" * 8,  # INET_DIAG_NOCOOKIE
    )


def _parse_tcp_diag_datagram(data, family, port_id, rows):
    if not data:
        raise ValueError("empty diagnostic datagram")
    while data:
        if len(data) < NETLINK_HEADER.size:
            raise ValueError("short diagnostic header")
        length, kind, flags, sequence, recipient = NETLINK_HEADER.unpack_from(data)
        aligned = (length + 3) & ~3
        if (length < NETLINK_HEADER.size or aligned > len(data)
                or sequence != TCP_DIAG_SEQUENCE or recipient != port_id):
            raise ValueError("invalid diagnostic header")
        payload, data = data[NETLINK_HEADER.size:length], data[aligned:]
        if kind == NLMSG_ERROR and len(payload) < 20:
            raise ValueError("short diagnostic error")
        if flags & NLM_F_DUMP_INTR or kind in (NLMSG_ERROR, NLMSG_OVERRUN):
            raise OSError("incomplete diagnostic dump")
        if not flags & NLM_F_MULTI:
            raise ValueError("missing multipart flag")
        if kind == NLMSG_DONE:
            if payload != bytes(4) or data:
                raise ValueError("invalid diagnostic completion")
            return True
        if kind != SOCK_DIAG_BY_FAMILY:
            raise OSError("unexpected diagnostic message")
        if len(rows) >= MAX_TCP_DIAG_ROWS:
            raise OverflowError("TCP listener count exceeded")
        # inet_diag_msg, possibly followed by optional attributes.
        if len(payload) < 72 or payload[0] != TCP_FAMILIES[family] or payload[1] != TCP_LISTEN_STATE:
            raise ValueError("invalid TCP listener")
        address = ipaddress.ip_address(payload[8:12] if family == "ipv4" else payload[8:24])
        uid, inode = struct.unpack_from("=II", payload, 64)
        rows.append({
            "family": family,
            "bind_class": _bind_class(address),
            "port": int.from_bytes(payload[4:6], "big"),
            "inode": inode,
            "socket_uid": uid,
        })
    return False


def _read_tcp_listeners(family, deadline):
    if not hasattr(socket, "AF_NETLINK"):
        raise OSError("socket diagnostics unavailable")
    kernel = (0, 0)
    rows = []
    remaining = MAX_PROC_NET_TABLE_BYTES
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as sock:
        sock.bind((0, 0))
        port_id = sock.getsockname()[0]
        request = _tcp_diag_request(family, port_id)
        sock.setblocking(False)
        if sock.sendto(request, kernel) != len(request):
            raise OSError("short diagnostic request")
        while True:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError("TCP listener deadline exceeded")
            sock.settimeout(timeout)
            data, ancillary, flags, sender = sock.recvmsg(MAX_TCP_DIAG_DATAGRAM_BYTES)
            if time.monotonic() >= deadline:
                raise TimeoutError("TCP listener deadline exceeded")
            if sender != kernel or ancillary or flags & socket.MSG_CTRUNC:
                raise ValueError("invalid diagnostic datagram")
            remaining -= len(data)
            if flags & socket.MSG_TRUNC or remaining < 0:
                raise OverflowError("TCP listener dump exceeded byte limit")
            if _parse_tcp_diag_datagram(data, family, port_id, rows):
                return rows


def _filesystem_socket_identity(raw_name):
    if not raw_name.startswith(b"/"):
        return "unavailable"
    try:
        metadata = os.stat(raw_name, follow_symlinks=False)
    except FileNotFoundError:
        return "absent"
    except (OSError, ValueError):
        return "unavailable"
    if not stat.S_ISSOCK(metadata.st_mode):
        return "not_socket"
    return "root" if metadata.st_uid == 0 else "nonroot"


def _filesystem_socket_access(raw_name, identity, runner_access):
    if identity == "absent":
        return "absent_unreachable"
    if identity == "not_socket":
        return "not_socket"
    if identity not in {"root", "nonroot"} or runner_access is None:
        return "unavailable"
    accessible = runner_access(raw_name)
    if accessible is True:
        return "reachable"
    if accessible is False:
        return "unreachable"
    return "unavailable"


def _read_listener_tables(proc_root):
    unavailable = set()
    malformed_rows = 0
    try:
        unix_rows, malformed = parse_unix_table(
            _bounded_read(proc_root / "net/unix", MAX_PROC_NET_TABLE_BYTES)
        )
        malformed_rows += malformed
    except (FileNotFoundError, OSError, ValueError):
        unavailable.add("unix_table")
        unix_rows = []

    tcp_rows = []
    seen_inodes = {row["inode"] for row in unix_rows}
    bounds = set()
    deadline = time.monotonic() + 1
    for family in TCP_FAMILIES:
        try:
            rows = _read_tcp_listeners(family, deadline)
            for row in rows:
                if not row["inode"] or row["inode"] in seen_inodes:
                    raise ValueError("invalid TCP listener identity")
                seen_inodes.add(row["inode"])
            tcp_rows.extend(rows)
        except OverflowError:
            bounds.add("tcp_listeners")
        except (OSError, ValueError) as error:
            malformed_rows += int(isinstance(error, ValueError))
            unavailable.add(f"{family}_table")
    return unix_rows, tcp_rows, malformed_rows, unavailable, bounds


def _collect_snapshot(
    proc_root=pathlib.Path("/proc"), filesystem_socket_access=None, ubuntu26=False
):
    unix_rows, tcp_rows, malformed_rows, table_unavailable, table_bounds = _read_listener_tables(
        proc_root
    )
    relevant_listener_inodes = {
        row["inode"] for row in unix_rows if row["name_kind"] != "unnamed"
    } | {row["inode"] for row in tcp_rows}
    daemon_inodes = {
        row["inode"]: SOCKET_DAEMONS[row["name_sha256"]] for row in unix_rows
        if row["socket_type"] == "stream" and row["name_kind"] == "filesystem"
        and row["name_sha256"] in SOCKET_DAEMONS
    }
    (
        owners,
        unresolved_owner_inodes,
        unresolved_root_inodes,
        container_processes,
        bounds,
        process_unavailable,
        _,
        _,
    ) = _scan_process_owners(proc_root, relevant_listener_inodes, ubuntu26, daemon_inodes)
    bounds.update(table_bounds)
    unavailable = set(table_unavailable) | set(process_unavailable)

    unix_listeners = []
    unreachable_unix = []
    unresolved_unix_private = []
    unresolved_unix = 0
    inaccessible_root_filesystem = 0
    filesystem_candidates = 0
    for row in unix_rows:
        row_owners, owners_truncated = _bounded_owners(
            owners, row["inode"], bounds
        )
        ownership_complete = _socket_ownership_complete(
            row["inode"],
            row_owners,
            owners_truncated,
            unresolved_owner_inodes,
        )
        has_root_owner = any(owner["uid"] == 0 for owner in row_owners)
        if row["name_kind"] == "abstract":
            if row["inode"] in unresolved_root_inodes and not has_root_owner:
                unresolved_unix += 1
                unresolved_unix_private.append(
                    _excluded_unix_listener(
                        row,
                        row_owners,
                        ownership_complete,
                        "abstract_owner_unresolved",
                        True,
                    )
                )
                continue
            if not row_owners:
                unresolved_unix += 1
                unresolved_unix_private.append(
                    _excluded_unix_listener(
                        row,
                        row_owners,
                        ownership_complete,
                        "abstract_owner_unresolved",
                        False,
                    )
                )
                continue
            if not has_root_owner:
                continue
            unix_listeners.append(
                _reported_unix_listener(row, row_owners, ownership_complete)
            )
            continue
        if row["name_kind"] == "unnamed":
            continue

        # Match the native agent's selection before probing as the runner.
        identity = _filesystem_socket_identity(row["raw_name"])
        retained = row["name_sha256"] == ACPID_SOCKET_NAME or (
            ubuntu26 and row["raw_name"] == UBUNTU26_MANAGER_PATH
        )
        possible_root = has_root_owner or row["inode"] in unresolved_root_inodes
        if not retained and not possible_root and identity in {"nonroot", "absent"}:
            continue
        if filesystem_candidates >= MAX_FILESYSTEM_PROBES:
            bounds.add("filesystem_probes")
            continue
        filesystem_candidates += 1

        if retained and identity != "root":
            access_state = "unavailable"
        else:
            access_state = _filesystem_socket_access(row["raw_name"], identity, filesystem_socket_access)
        if access_state == "reachable":
            unix_listeners.append(_reported_unix_listener(row, row_owners, ownership_complete))
            continue
        excluded = _excluded_unix_listener(row, row_owners, ownership_complete, access_state, True)
        if access_state in {"unreachable", "absent_unreachable"}:
            unreachable_unix.append(excluded)
            inaccessible_root_filesystem += 1
        else:
            unresolved_unix += 1
            unresolved_unix_private.append(excluded)
    unreachable_unix.sort(key=_excluded_unix_sort_key)
    unresolved_unix_private.sort(key=_excluded_unix_sort_key)
    _check_snapd_owner_pins(unix_listeners)
    for name in (ACPID_SOCKET_NAME, UUIDD_SOCKET_NAME):
        listeners = [row for row in unix_listeners if row["name_sha256"] == name]
        for row in listeners:
            row["ownership_complete"] &= len(listeners) == 1 and _unix_owners_reviewed(row)
    unix_listeners.sort(
        key=lambda item: (
            item["socket_type"],
            item["name_kind"],
            item["name_sha256"],
            item["_socket_inode"],
        )
    )
    if len(unix_listeners) > MAX_UNIX_LISTENERS:
        bounds.add("unix_listeners")
        unix_listeners = unix_listeners[:MAX_UNIX_LISTENERS]

    tcp_listeners = []
    for row in tcp_rows:
        row_owners, owners_truncated = _bounded_owners(
            owners, row["inode"], bounds
        )
        has_root_owner = any(owner["uid"] == 0 for owner in row_owners)
        root_identity = (
            row["socket_uid"] == 0
            or has_root_owner
            or row["inode"] in unresolved_root_inodes
        )
        if not root_identity:
            continue
        ownership_complete = _socket_ownership_complete(
            row["inode"],
            row_owners,
            owners_truncated,
            unresolved_owner_inodes,
        )
        tcp_listeners.append(
            {
                "_socket_inode": row["inode"],
                "_socket_uid": row["socket_uid"],
                "family": row["family"],
                "bind_class": row["bind_class"],
                "port": row["port"],
                "owners": row_owners,
                "ownership_complete": ownership_complete,
            }
        )
    tcp_listeners.sort(
        key=lambda item: (
            item["family"],
            item["bind_class"],
            item["port"],
            item["_socket_inode"],
        )
    )
    if len(tcp_listeners) > MAX_TCP_LISTENERS:
        bounds.add("tcp_listeners")
        tcp_listeners = tcp_listeners[:MAX_TCP_LISTENERS]

    return {
        "_bounds_exceeded": sorted(bounds),
        "_unavailable_inputs": sorted(unavailable),
        "malformed_row_count": malformed_rows,
        "unresolved_unix_listener_count": unresolved_unix,
        "inaccessible_root_filesystem_listener_count": inaccessible_root_filesystem,
        "_unreachable_unix": unreachable_unix,
        "_unresolved_unix": unresolved_unix_private,
        "root_container_processes": container_processes,
        "unix_listeners": unix_listeners,
        "tcp_listeners": tcp_listeners,
    }


def _public_owner_record(owner):
    return {
        "uid": owner["uid"],
        "executable_basename": owner["executable_basename"],
        "canonical_executable": owner["canonical_executable"],
        "unified_cgroup": owner["unified_cgroup"],
        "processes": owner["processes"],
    }


def _owner_sort_key(owner):
    return (
        owner["uid"],
        owner["executable_basename"],
        owner["canonical_executable"],
        owner["unified_cgroup"],
        owner["processes"],
    )


def _public_owners(owners):
    aggregated = {}
    pins = set()
    for owner in owners:
        for pin in owner["_process_pins"]:
            if pin in pins:
                raise ValueError("listener owner process pin was duplicated")
            pins.add(pin)
        public = _public_owner_record(owner)
        processes = public.pop("processes")
        key = tuple(public[field] for field in sorted(public))
        aggregated.setdefault(key, {**public, "processes": 0})[
            "processes"
        ] += processes
    if sum(owner["processes"] for owner in aggregated.values()) > MAX_PROCESSES:
        raise ValueError("listener owner process count exceeded its bound")
    return sorted(aggregated.values(), key=_owner_sort_key)


def _owners_key(owners):
    return tuple(_owner_sort_key(owner) for owner in owners)


def _unix_listener_sort_key(listener):
    return (
        listener["socket_type"],
        listener["name_kind"],
        listener["name_sha256"],
        listener["runner_reachable"],
        listener["ownership_complete"],
        listener["instances"],
        _owners_key(listener["owners"]),
    )


def _tcp_listener_sort_key(listener):
    return (
        listener["family"],
        listener["bind_class"],
        listener["port"],
        listener["ownership_complete"],
        listener["instances"],
        _owners_key(listener["owners"]),
    )


def _aggregate_containers(processes):
    aggregated = {}
    private_pins = set()
    for process in processes:
        pin = process["_process_pin"]
        if pin in private_pins:
            raise ValueError("container process pin was duplicated")
        private_pins.add(pin)
        public = _public_owner_record({**process, "processes": 1})
        public.pop("processes")
        key = tuple(public[field] for field in sorted(public))
        aggregated.setdefault(key, {**public, "instances": 0})["instances"] += 1
    return sorted(
        aggregated.values(),
        key=lambda item: (
            item["executable_basename"],
            item["canonical_executable"],
            item["unified_cgroup"],
            item["instances"],
        ),
    )


def _aggregate_listeners(listeners, public_fields, sort_key):
    aggregated = {}
    socket_inodes = set()
    for listener in listeners:
        inode = listener["_socket_inode"]
        if inode in socket_inodes:
            raise ValueError("listener socket inode was duplicated")
        socket_inodes.add(inode)
        public = {field: listener[field] for field in public_fields}
        public["owners"] = _public_owners(listener["owners"])
        owner_key = tuple(
            tuple(owner[field] for field in sorted(owner))
            for owner in public["owners"]
        )
        key = (
            *(public[field] for field in public_fields),
            owner_key,
        )
        aggregated.setdefault(key, {**public, "instances": 0})["instances"] += 1
    return sorted(aggregated.values(), key=sort_key)


def _observed_owners_complete(snapshot):
    identities_reviewed = all(
        _owner_identity_reviewed(process)
        for process in snapshot["root_container_processes"]
    ) and all(
        _unix_owners_reviewed(listener) for listener in snapshot["unix_listeners"]
    ) and all(
        _owner_identity_reviewed(owner)
        for listener in snapshot["tcp_listeners"]
        for owner in listener["owners"]
    )
    daemon_names = [
        listener["name_sha256"] for listener in snapshot["unix_listeners"]
        if listener["name_sha256"] in SOCKET_DAEMONS
    ]
    return (
        identities_reviewed
        and len(set(daemon_names)) == len(daemon_names)
        and all(
            listener["ownership_complete"]
            for listener in [
                *snapshot["unix_listeners"],
                *snapshot["tcp_listeners"],
            ]
        )
    )


def _summarize_public_snapshot(snapshot):
    unavailable = set(snapshot["unavailable_inputs"])
    if snapshot["malformed_row_count"]:
        unavailable.add("malformed_rows")
    reachability_failures = {"proc", "unix_table", "malformed_rows"}
    reachability_complete = (
        snapshot["unresolved_unix_listener_count"] == 0
        and unavailable.isdisjoint(reachability_failures)
    )
    if not reachability_complete:
        unavailable.add("unix_reachability")
    ownership_failures = ACQUISITION_UNAVAILABLE_REASONS | {"malformed_rows"}
    ownership_complete = (
        reachability_complete
        and unavailable.isdisjoint(ownership_failures)
        and _observed_owners_complete(snapshot)
    )
    if not ownership_complete:
        unavailable.add("socket_ownership")
    if unavailable:
        scan_status = "unavailable"
    elif snapshot["bounds_exceeded"]:
        scan_status = "bounds_exceeded"
    else:
        scan_status = "within_bounds"
    return {
        **snapshot,
        "scan_status": scan_status,
        "unavailable_inputs": sorted(unavailable),
        "reachability_complete": reachability_complete,
        "ownership_complete": ownership_complete,
    }


def _public_snapshot(snapshot):
    public = {
        "bounds_exceeded": snapshot["_bounds_exceeded"],
        "unavailable_inputs": snapshot["_unavailable_inputs"],
        "malformed_row_count": snapshot["malformed_row_count"],
        "unresolved_unix_listener_count": snapshot[
            "unresolved_unix_listener_count"
        ],
        "inaccessible_root_filesystem_listener_count": snapshot[
            "inaccessible_root_filesystem_listener_count"
        ],
        "root_container_processes": _aggregate_containers(
            snapshot["root_container_processes"]
        ),
        "unix_listeners": _aggregate_listeners(
            snapshot["unix_listeners"],
            (
                "socket_type",
                "name_kind",
                "name_sha256",
                "runner_reachable",
                "ownership_complete",
            ),
            _unix_listener_sort_key,
        ),
        "tcp_listeners": _aggregate_listeners(
            snapshot["tcp_listeners"],
            ("family", "bind_class", "port", "ownership_complete"),
            _tcp_listener_sort_key,
        ),
    }
    return _summarize_public_snapshot(public)


def _security_relevant_private_stability_key(snapshot):
    return {
        field: value
        for field, value in snapshot.items()
        if field
        not in {
            "_unreachable_unix",
            "_unresolved_unix",
            "inaccessible_root_filesystem_listener_count",
        }
    }


HOSTED_PROXY = "/system.slice/egress-outbound-proxy.service"
HOSTED_RESOLVER = "/system.slice/egress-dns-resolver.service"


def can_defer_hosted_ownership(observation, *, additional=False, protected=()):
    """Check a validated observation for a native-only ownership decision.

    The public snapshot cannot prove the socket creator, cookie, executable
    or service pair. Keep it incomplete. Only activation can verify those.
    """
    host = observation["host"]
    inventory = observation["local_control_inventory"]
    snapshot = inventory["snapshot"]
    if (host["os_id"] != SCHEMA4_REVIEWED_OS_ID
            or host["architecture"] != SCHEMA4_REVIEWED_ARCHITECTURE
            or host["runner_principal"] != SCHEMA4_REVIEWED_RUNNER_PRINCIPAL
            or host["os_version_id"] not in ("24.04", "26.04")
            or not inventory["stable"] or inventory["status"] != "unavailable"
            or snapshot["bounds_exceeded"] or not snapshot["reachability_complete"]
            or snapshot["unavailable_inputs"] != ["socket_ownership"]):
        return False
    groups = set()
    ordinary = []
    for row in snapshot["tcp_listeners"]:
        if row["ownership_complete"]:
            ordinary.append(row)
            continue
        if (row["instances"] != 1 or len(row["owners"]) != 1
                or row["bind_class"] != "loopback" or not row["port"]):
            return False
        owner = row["owners"][0]
        expected = HOSTED_RESOLVER if row["port"] == 53 else HOSTED_PROXY
        if (owner["uid"] != 0 or owner["processes"] != 1
                or owner["canonical_executable"] != UNREVIEWED_EXECUTABLE_PATH
                or owner["unified_cgroup"] != expected or expected in groups):
            return False
        groups.add(expected)
    # Only the native agent has full names, owner pins, kernel cookies and
    # the backing file. Preflight can defer a decision, never authorize one.
    unix = []
    pending = set()
    rows = snapshot["unix_listeners"]
    protected_units = {HOSTED_PROXY, HOSTED_RESOLVER}
    protected_services = [*COMMON_SERVICES.values(), *(s for s in SERVICE_RULES.values() if "cgroup" in s)]
    protected_units.update(s["cgroup"] for s in protected_services)
    protected_programs = {os.path.basename(s["executable"]) for s in protected_services}
    for row in rows:
        if row["ownership_complete"]:
            unix.append(row)
            continue
        name = row["name_sha256"]
        if (not additional or name in protected or name in SOCKET_DAEMONS
                or name == _unix_name(UBUNTU26_MANAGER_PATH)[1]
                or len(pending) >= 4 or sum(r["name_sha256"] == name for r in rows) != 1
                or row["instances"] != 1 or row["socket_type"] != "stream"
                or row["name_kind"] != "filesystem" or not row["runner_reachable"]
                or len(row["owners"]) != 1):
            return False
        owner = row["owners"][0]
        group = owner["unified_cgroup"]
        if (owner["uid"] != 0 or owner["processes"] != 1
                or owner["canonical_executable"] != UNREVIEWED_EXECUTABLE_PATH
                or not reviewed_cgroup(group) or not group.startswith("/system.slice/")
                or group.startswith("/system.slice/fence-") or group in protected_units
                or owner["executable_basename"] in protected_programs):
            return False
        pending.add(name)
    return bool(groups or pending) and _observed_owners_complete({
        **snapshot, "tcp_listeners": ordinary, "unix_listeners": unix,
    })


def _tcp_owner_hint(listener):
    # A service association is a lead, never proof of the executable's identity.
    if listener["instances"] != 1 or len(listener["owners"]) != 1:
        return "unknown"
    owner = listener["owners"][0]
    if (owner["processes"] != 1 or owner["canonical_executable"] != UNREVIEWED_EXECUTABLE_PATH
            or owner["unified_cgroup"] == UNREVIEWED_CGROUP):
        return "unknown"
    if owner["uid"] != 0 or listener["bind_class"] != "loopback":
        return "other"
    return {
        HOSTED_PROXY: "hosted_proxy",
        HOSTED_RESOLVER: "hosted_resolver",
    }.get(owner["unified_cgroup"], "other")


def inventory_diagnostic(inventory, ubuntu26=False):
    """Summarize the validated observation without changing the evidence or scanning again."""
    validate_local_control_inventory(inventory, ubuntu26)
    if inventory["status"] == "stable":
        return None
    snapshot = inventory["snapshot"]
    unavailable = snapshot["unavailable_inputs"]
    bounds = snapshot["bounds_exceeded"]
    summary = (
        f"attempts={inventory['attempts']}; unavailable={','.join(unavailable) or 'none'}; "
        f"bounds={','.join(bounds) or 'none'}"
    )
    # An unstable pair or a partial scan cannot reliably attribute a rejection.
    if not inventory["stable"] or bounds or unavailable != ["socket_ownership"]:
        return summary

    details = set()
    hints = set()
    if any(not _owner_identity_reviewed(p) for p in snapshot["root_container_processes"]):
        details.add("container/identity_not_reviewed")
    for kind in ("tcp", "unix"):
        for listener in snapshot[kind + "_listeners"]:
            if listener["ownership_complete"]:
                continue
            scope = kind
            if kind == "tcp":
                hints.add(_tcp_owner_hint(listener))
            elif listener["socket_type"] == "stream" and listener["name_kind"] == "filesystem":
                if listener["name_sha256"] in SNAPD_SOCKET_NAMES:
                    scope = "snap"
                elif listener["name_sha256"] == ACPID_SOCKET_NAME:
                    scope = "acpi"
            owners = listener["owners"]
            if not owners:
                details.add(f"{scope}/no_owner_observed")
                continue
            executable = any(o["canonical_executable"] == UNREVIEWED_EXECUTABLE_PATH for o in owners)
            group = any(o["unified_cgroup"] == UNREVIEWED_CGROUP for o in owners)
            if executable:
                details.add(f"{scope}/executable_unverified")
            if group:
                details.add(f"{scope}/cgroup_unverified")
            if not executable and not group:
                details.add(f"{scope}/ownership_incomplete")
    summary += "; inventory_detail=" + (",".join(sorted(details)) or "unknown")
    if hints:
        # Two distinct rejected listeners can each have an unambiguous service hint.
        if len(hints) > 1 and hints != {"hosted_proxy", "hosted_resolver"}:
            hints = {"unknown"}
        summary += "; tcp_owner_hint=" + ",".join(sorted(hints))
    return summary


def observe_local_control_inventory(
    filesystem_socket_access=None, sample=None, sleeper=time.sleep, ubuntu26=False
):
    if sample is None:
        sample = lambda: _collect_snapshot(
            filesystem_socket_access=filesystem_socket_access, ubuntu26=ubuntu26
        )
    last = None
    for attempt in range(1, STABILITY_ATTEMPTS + 1):
        first = sample()
        sleeper(STABILITY_INTERVAL_SECONDS)
        second = sample()
        last = second
        if _security_relevant_private_stability_key(
            first
        ) == _security_relevant_private_stability_key(second):
            public = _public_snapshot(second)
            # Retry only a failed TCP read within the existing pair budget.
            # An incomplete owner, malformed row or exceeded bound stays fatal.
            if (
                attempt < STABILITY_ATTEMPTS
                and second["_unavailable_inputs"]
                and set(second["_unavailable_inputs"]) <= {"ipv4_table", "ipv6_table"}
                and not public["bounds_exceeded"]
                and public["reachability_complete"]
                and _observed_owners_complete(public)
            ):
                continue
            status = {
                "within_bounds": "stable",
                "bounds_exceeded": "bounds_exceeded",
                "unavailable": "unavailable",
            }[public["scan_status"]]
            return {
                "status": status,
                "stable": True,
                "attempts": attempt,
                "interval_milliseconds": 50,
                "limits": observation_limits(),
                "snapshot": public,
            }
    return {
        "status": "unstable",
        "stable": False,
        "attempts": STABILITY_ATTEMPTS,
        "interval_milliseconds": 50,
        "limits": observation_limits(),
        "snapshot": _public_snapshot(last),
    }


def observation_limits():
    return {
        "processes": MAX_PROCESSES,
        "file_descriptors_per_process": MAX_FDS_PER_PROCESS,
        "total_file_descriptors": MAX_TOTAL_FDS,
        "owners_per_socket": MAX_SOCKET_OWNERS,
        "unix_listeners": MAX_UNIX_LISTENERS,
        "tcp_listeners": MAX_TCP_LISTENERS,
        "container_processes": MAX_CONTAINER_PROCESSES,
    }


def _is_integer(value, minimum=0):
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _is_bool(value):
    return isinstance(value, bool)


def _is_optional_bool(value):
    return value is None or _is_bool(value)


def _reviewed_reported_path(value):
    return value == UNREVIEWED_EXECUTABLE_PATH or value in REVIEWED_EXECUTABLE_PATHS


def _ubuntu26_service_owner(uid, basename, executable, cgroup):
    return (
        uid == 0
        and isinstance(executable, str)
        and executable in UBUNTU26_ROOT_SERVICES
        and basename == os.path.basename(executable)
        and cgroup == UBUNTU26_ROOT_SERVICES[executable]
    )


def _owner_identity_reviewed(owner):
    if owner["canonical_executable"] in UBUNTU26_ROOT_SERVICES:
        return _ubuntu26_service_owner(
            owner["uid"], owner["executable_basename"],
            owner["canonical_executable"], owner["unified_cgroup"],
        )
    return (
        owner["canonical_executable"] in REVIEWED_EXECUTABLE_PATHS
        and reviewed_cgroup(owner["unified_cgroup"])
    )


def _is_unreviewed_name(value):
    return isinstance(value, str) and re.fullmatch(
        rf"{UNREVIEWED_NAME_PREFIX}[0-9a-f]{{64}}", value
    ) is not None


def _validate_schema4_metadata(
    item, expected_path, extra_fields, canonical_targets=None
):
    base_fields = {"path", "present", *extra_fields}
    metadata_fields = {
        "path_type",
        "canonical_target",
        "target_type",
        "owner_class",
        "group_class",
        "mode",
        "device",
        "inode",
        "runner_writable",
    }
    if (
        not isinstance(item, dict)
        or item.get("path") != expected_path
        or not _is_bool(item.get("present"))
        or set(item) != base_fields | (metadata_fields if item["present"] else set())
    ):
        raise ValueError("schema 4 metadata shape is invalid")
    if not item["present"]:
        return
    if canonical_targets is None:
        canonical_targets = {expected_path, UNREVIEWED_METADATA_TARGET}
    metadata_types = {
        "regular",
        "directory",
        "symlink",
        "socket",
        "character_device",
        "block_device",
        "fifo",
        "other",
    }
    canonical = item["canonical_target"]
    if (
        item["path_type"] not in metadata_types
        or item["target_type"] not in metadata_types
        or item["owner_class"] not in {"root", "runner", "other"}
        or item["group_class"]
        not in {"root", "runner_primary", "runner_member", "other"}
        or not isinstance(item["mode"], str)
        or re.fullmatch(r"[0-7]{4}", item["mode"]) is None
        or not _is_integer(item["device"])
        or not _is_integer(item["inode"])
        or not _is_optional_bool(item["runner_writable"])
        or canonical not in canonical_targets
    ):
        raise ValueError("schema 4 metadata value is invalid")


def _validate_schema4_agent(agent):
    if agent == {"status": "unavailable"}:
        return
    required = {
        "name",
        "status",
        "load_state",
        "active_state",
        "sub_state",
        "unit_file_state",
        "configured_user_class",
        "control_group",
        "main_pid",
        "processes_truncated",
        "processes",
        "process_status",
        "process_owner_class",
        "process_start_time_ticks",
        "executable_basename",
        "executable_device",
        "executable_inode",
    }
    if not isinstance(agent, dict) or set(agent) != required:
        raise ValueError("schema 4 Azure platform agent shape is invalid")
    if (
        agent["name"] not in AZURE_PLATFORM_AGENT_UNITS
        or agent["status"] != "observed"
        or agent["load_state"] != "loaded"
        or agent["active_state"] != "active"
        or agent["sub_state"] != "running"
        or not isinstance(agent["unit_file_state"], str)
        or re.fullmatch(r"[a-z][a-z0-9-]{0,63}", agent["unit_file_state"])
        is None
        or agent["configured_user_class"] != "root_or_default"
        or not isinstance(agent["control_group"], str)
        or re.fullmatch(r"/[A-Za-z0-9_.@:/-]{1,255}", agent["control_group"])
        is None
        or not agent["control_group"].endswith("/" + agent["name"])
        or agent["process_status"] != "observed"
        or agent["process_owner_class"] != "root"
        or agent["processes_truncated"] is not False
        or not _is_integer(agent["main_pid"], 1)
        or not _is_integer(agent["process_start_time_ticks"], 1)
        or not isinstance(agent["executable_basename"], str)
        or re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", agent["executable_basename"])
        is None
        or not _is_integer(agent["executable_device"])
        or not _is_integer(agent["executable_inode"])
    ):
        raise ValueError("schema 4 Azure platform agent state is invalid")
    processes = agent["processes"]
    if (
        not isinstance(processes, list)
        or not processes
        or len(processes) > MAX_SCHEMA4_AZURE_PROCESSES
    ):
        raise ValueError("schema 4 Azure platform process set is invalid")
    for process in processes:
        if (
            not isinstance(process, dict)
            or set(process)
            != {
                "pid",
                "owner_class",
                "start_time_ticks",
                "executable_basename",
                "executable_device",
                "executable_inode",
            }
            or process["owner_class"] != "root"
            or not _is_integer(process["pid"], 1)
            or not _is_integer(process["start_time_ticks"], 1)
            or not isinstance(process["executable_basename"], str)
            or re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", process["executable_basename"])
            is None
            or not _is_integer(process["executable_device"])
            or not _is_integer(process["executable_inode"])
        ):
            raise ValueError("schema 4 Azure platform process is invalid")
    if agent["main_pid"] not in {process["pid"] for process in processes}:
        raise ValueError("schema 4 Azure platform MainPID is missing")


def _validate_schema4_host(host):
    if not isinstance(host, dict) or set(host) != {
        "os_id",
        "os_version_id",
        "architecture",
        "runner_principal",
        "runner_groups",
    }:
        raise ValueError("schema 4 host shape is invalid")
    if (
        host["os_id"] not in {SCHEMA4_REVIEWED_OS_ID, UNREVIEWED_OS_ID}
        or not (
            supported_ubuntu_lts_version(host["os_version_id"])
            or host["os_version_id"] == UNREVIEWED_OS_VERSION_ID
        )
        or host["architecture"]
        not in {SCHEMA4_REVIEWED_ARCHITECTURE, UNREVIEWED_ARCHITECTURE}
        or host["runner_principal"]
        not in {SCHEMA4_REVIEWED_RUNNER_PRINCIPAL, UNREVIEWED_RUNNER_PRINCIPAL}
    ):
        raise ValueError("schema 4 host identity is invalid")
    groups = host["runner_groups"]
    if (
        not isinstance(groups, list)
        or len(groups) > 64
        or groups != sorted(set(groups))
        or not all(
            group in SCHEMA4_REVIEWED_RUNNER_GROUPS or _is_unreviewed_name(group)
            for group in groups
        )
    ):
        raise ValueError("schema 4 runner groups are invalid")


def _validate_schema4_units(units):
    if not isinstance(units, list) or [
        unit.get("name") if isinstance(unit, dict) else None for unit in units
    ] != list(SCHEMA4_FIXED_UNITS):
        raise ValueError("schema 4 systemd unit set is invalid")
    for unit in units:
        if set(unit) != {"name", "load_state", "active_state", "unit_file_state"}:
            raise ValueError("schema 4 systemd unit shape is invalid")
        reviewed = SCHEMA4_REVIEWED_UNIT_STATES[unit["name"]]
        if any(
            unit[key] not in {reviewed[key], UNREVIEWED_UNIT_STATE}
            for key in ("load_state", "active_state", "unit_file_state")
        ):
            raise ValueError("schema 4 systemd unit value is invalid")


def _validate_schema4_resolver(resolver):
    if not isinstance(resolver, dict):
        raise ValueError("schema 4 resolver shape is invalid")
    if resolver.get("status") == "unavailable":
        if set(resolver) != {"status"}:
            raise ValueError("schema 4 unavailable resolver shape is invalid")
        return
    if set(resolver) != {
        "status",
        "path",
        "is_symlink",
        "canonical_target",
        "target_type",
        "target_mode",
        "target_uid",
    } or resolver.get("status") != "observed":
        raise ValueError("schema 4 resolver shape is invalid")
    if (
        resolver["path"] != "/etc/resolv.conf"
        or not _is_bool(resolver["is_symlink"])
        or resolver["canonical_target"]
        not in SCHEMA4_REVIEWED_RESOLVER_TARGETS | {UNREVIEWED_RESOLVER_TARGET}
        or resolver["target_type"] not in {"regular", "unexpected_type"}
        or not isinstance(resolver["target_mode"], str)
        or re.fullmatch(r"[0-7]{4}", resolver["target_mode"]) is None
        or not _is_integer(resolver["target_uid"])
    ):
        raise ValueError("schema 4 resolver value is invalid")


def _validate_schema4_sudo_source(source):
    common = {
        "name",
        "canonical_target",
        "target_type",
        "owner_class",
        "group_class",
        "mode",
        "device",
        "inode",
        "runner_writable",
        "path_class",
    }
    if not isinstance(source, dict) or not common.issubset(source):
        raise ValueError("schema 4 sudo source shape is invalid")
    if source["path_class"] not in {"main_policy", "drop_in"} or not (
        source["name"] in SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS
        or _is_unreviewed_name(source["name"])
    ):
        raise ValueError("schema 4 sudo source identity is invalid")
    synthetic = {
        "path": "/etc/sudoers",
        "present": True,
        "path_type": "regular",
        **{key: source[key] for key in common - {"name", "path_class"}},
    }
    _validate_schema4_metadata(
        synthetic,
        "/etc/sudoers",
        set(),
        canonical_targets={
            *SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS.values(),
            UNREVIEWED_SUDO_SOURCE_TARGET,
        },
    )
    if source["path_class"] == "main_policy":
        expected_target = SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS["sudoers"]
        if source["name"] != "sudoers" or source["canonical_target"] != expected_target:
            raise ValueError("schema 4 sudo source target is invalid")
    elif source["name"] in {
        "90-cloud-init-users",
        "README",
        "runner",
    }:
        if (
            source["canonical_target"]
            != SCHEMA4_REVIEWED_SUDO_SOURCE_TARGETS[source["name"]]
        ):
            raise ValueError("schema 4 sudo source target is invalid")
    elif source["canonical_target"] != UNREVIEWED_SUDO_SOURCE_TARGET:
        raise ValueError("schema 4 sudo source target is invalid")
    if source.get("status") == "oversized":
        if set(source) != common | {"status"}:
            raise ValueError("schema 4 oversized sudo source shape is invalid")
        return
    if set(source) != common | {
        "sha256",
        "contains_nopasswd_directive",
        "runner_nopasswd_markers",
    } or not isinstance(source["sha256"], str) or re.fullmatch(
        r"[0-9a-f]{64}", source["sha256"]
    ) is None or not _is_bool(source["contains_nopasswd_directive"]):
        raise ValueError("schema 4 sudo source value is invalid")
    markers = source["runner_nopasswd_markers"]
    if (
        not isinstance(markers, list)
        or markers != sorted(set(markers))
        or not set(markers).issubset({"principal", "group"})
    ):
        raise ValueError("schema 4 sudo source markers are invalid")


def _validate_schema4_sudo(sudo):
    if not isinstance(sudo, dict) or set(sudo) != {
        "noninteractive_root_observation_succeeded",
        "policy_source_hashes",
        "policy_sources_truncated",
        "grant_source_review_required",
    }:
        raise ValueError("schema 4 sudo shape is invalid")
    sources = sudo["policy_source_hashes"]
    if (
        sudo["noninteractive_root_observation_succeeded"] is not True
        or sudo["grant_source_review_required"] is not True
        or not _is_bool(sudo["policy_sources_truncated"])
        or not isinstance(sources, list)
        or len(sources) > MAX_SCHEMA4_POLICY_SOURCES
    ):
        raise ValueError("schema 4 sudo state is invalid")
    for source in sources:
        _validate_schema4_sudo_source(source)
    identities = [(source["path_class"], source["name"]) for source in sources]
    expected = [
        (source["path_class"], source["name"])
        for source in canonical_sudo_sources(sources)
    ]
    if identities != expected or len(identities) != len(set(identities)):
        raise ValueError("schema 4 sudo source set is not canonical")


def _validate_schema4_container_socket(socket, path):
    if not isinstance(socket, dict) or socket.get("path") != path or not _is_bool(
        socket.get("present")
    ):
        raise ValueError("schema 4 container socket identity is invalid")
    if not socket["present"]:
        if set(socket) != {"path", "present"}:
            raise ValueError("schema 4 absent container socket shape is invalid")
        return
    if set(socket) != {"path", "present", "type", "mode", "owner", "group"}:
        raise ValueError("schema 4 container socket shape is invalid")
    if (
        socket["type"] not in {"socket", "unexpected_type"}
        or not isinstance(socket["mode"], str)
        or re.fullmatch(r"[0-7]{4}", socket["mode"]) is None
        or socket["owner"]
        not in {
            SCHEMA4_REVIEWED_SOCKET_IDENTITIES[path]["owner"],
            UNREVIEWED_SOCKET_OWNER,
        }
        or socket["group"]
        not in {
            SCHEMA4_REVIEWED_SOCKET_IDENTITIES[path]["group"],
            UNREVIEWED_SOCKET_GROUP,
        }
    ):
        raise ValueError("schema 4 container socket value is invalid")


def _validate_schema4_container_runtime(runtime):
    if not isinstance(runtime, dict) or set(runtime) != {
        "sockets",
        "docker_running_workload_count",
    }:
        raise ValueError("schema 4 container runtime shape is invalid")
    sockets = runtime["sockets"]
    if not isinstance(sockets, list) or [
        socket.get("path") if isinstance(socket, dict) else None for socket in sockets
    ] != list(SCHEMA4_FIXED_SOCKETS):
        raise ValueError("schema 4 container socket set is invalid")
    for socket, path in zip(sockets, SCHEMA4_FIXED_SOCKETS):
        _validate_schema4_container_socket(socket, path)
    count = runtime["docker_running_workload_count"]
    if count is not None and not _is_integer(count):
        raise ValueError("schema 4 Docker workload count is invalid")


def validate_schema4_observation(observation):
    if not isinstance(observation, dict) or set(observation) != SCHEMA4_TOP_LEVEL_FIELDS:
        raise ValueError("schema 4 observation shape is invalid")
    expected_values = {
        "schema_version": 4,
        "observation": "hosted_runner_fingerprint_candidate",
        "status": "observation_only_no_protection",
        "protected_target": "github_hosted_ubuntu_24_04_x86_64",
        "next_step": "review_closed_host_invariants_before_any_enforcement_change",
    }
    if any(observation[key] != value for key, value in expected_values.items()):
        raise ValueError("schema 4 observation identity is invalid")
    _validate_schema4_host(observation["host"])
    systemd = observation["systemd"]
    if not isinstance(systemd, dict) or set(systemd) != {
        "units",
        "azure_platform_agent",
    }:
        raise ValueError("schema 4 systemd shape is invalid")
    _validate_schema4_units(systemd["units"])
    _validate_schema4_agent(systemd["azure_platform_agent"])
    _validate_schema4_resolver(observation["resolver"])
    _validate_schema4_sudo(observation["sudo"])
    _validate_schema4_container_runtime(observation["container_runtime"])

    required_paths = observation["required_paths"]
    if not isinstance(required_paths, list) or [
        item.get("path") if isinstance(item, dict) else None for item in required_paths
    ] != list(SCHEMA4_REQUIRED_PATHS):
        raise ValueError("schema 4 required path set is invalid")
    for item, path in zip(required_paths, SCHEMA4_REQUIRED_PATHS):
        _validate_schema4_metadata(item, path, {"executable", "runner_executable"})
        if not _is_bool(item["executable"]) or not _is_optional_bool(
            item["runner_executable"]
        ):
            raise ValueError("schema 4 executable state is invalid")
        if not item["present"] and (
            item["executable"] is not False
            or item["runner_executable"] is not False
        ):
            raise ValueError("schema 4 absent executable state is invalid")

    ancestors = observation["permission_ancestor_directories"]
    if not isinstance(ancestors, list) or [
        item.get("path") if isinstance(item, dict) else None for item in ancestors
    ] != list(SCHEMA4_ANCESTOR_DIRECTORIES):
        raise ValueError("schema 4 ancestor path set is invalid")
    for item, path in zip(ancestors, SCHEMA4_ANCESTOR_DIRECTORIES):
        _validate_schema4_metadata(
            item, path, {"runner_searchable", "synthetic_create_delete_probe"}
        )
        if not _is_optional_bool(item["runner_searchable"]) or item[
            "synthetic_create_delete_probe"
        ] not in SCHEMA4_PROBE_RESULTS:
            raise ValueError("schema 4 ancestor permission state is invalid")
        if not item["present"] and (
            item["runner_searchable"] is not False
            or item["synthetic_create_delete_probe"] != "unavailable"
        ):
            raise ValueError("schema 4 absent ancestor state is invalid")

    host = observation["host"]
    validate_local_control_inventory(
        observation["local_control_inventory"],
        ubuntu26=(
            host["os_id"] == SCHEMA4_REVIEWED_OS_ID
            and host["architecture"] == SCHEMA4_REVIEWED_ARCHITECTURE
            and UBUNTU_LAYOUTS.get(host["os_version_id"]) == "ubuntu26"
        ),
    )
    encoded = json.dumps(observation, sort_keys=True, separators=(",", ":")).encode()
    if len(encoded) > MAX_SCHEMA4_OUTPUT_BYTES:
        raise ValueError("schema 4 observation exceeds its output bound")
    return observation


def _validate_owner(owner, ubuntu26=False, daemon=None):
    expected = {
        "uid",
        "executable_basename",
        "canonical_executable",
        "unified_cgroup",
        "processes",
    }
    if (
        not isinstance(owner, dict)
        or set(owner) != expected
        or not _is_integer(owner["uid"])
        or owner["uid"] > 0xFFFFFFFF
    ):
        raise ValueError("local control owner identity is invalid")
    if not isinstance(owner["executable_basename"], str) or not re.fullmatch(
        r"(?:[A-Za-z0-9._+-]{1,128}|unreportable)",
        owner["executable_basename"],
    ):
        raise ValueError("local control owner basename is invalid")
    executable = owner["canonical_executable"]
    if not _reviewed_reported_path(executable) and not (
        ubuntu26 and _ubuntu26_service_owner(
            owner["uid"], owner["executable_basename"], executable, owner["unified_cgroup"]
        )
    ) and not (daemon and _socket_daemon_owner(owner, daemon)):
        raise ValueError("local control owner executable is invalid")
    if owner["unified_cgroup"] != UNREVIEWED_CGROUP and not reviewed_cgroup(
        owner["unified_cgroup"]
    ):
        raise ValueError("local control owner cgroup is invalid")
    if (
        not _is_integer(owner["processes"], 1)
        or owner["processes"] > MAX_PROCESSES
    ):
        raise ValueError("local control owner process state is invalid")


def _validate_owner_list(owners, ubuntu26=False, daemon=None):
    if not isinstance(owners, list) or len(owners) > MAX_SOCKET_OWNERS:
        raise ValueError("local control owner set is invalid")
    for owner in owners:
        _validate_owner(owner, ubuntu26, daemon)
    if sum(owner["processes"] for owner in owners) > MAX_PROCESSES:
        raise ValueError("local control owner process count exceeded its bound")
    if owners != sorted(owners, key=_owner_sort_key):
        raise ValueError("local control owner set is not canonical")
    identities = [
        (
            owner["uid"],
            owner["executable_basename"],
            owner["canonical_executable"],
            owner["unified_cgroup"],
        )
        for owner in owners
    ]
    if len(identities) != len(set(identities)):
        raise ValueError("local control owner identity is duplicated")


def _validate_reason_list(value, allowed, label):
    if (
        not isinstance(value, list)
        or value != sorted(set(value))
        or not set(value).issubset(allowed)
    ):
        raise ValueError(f"local control {label} set is invalid")


def _validate_public_snapshot(snapshot, ubuntu26=False):
    expected_fields = {
        "scan_status",
        "bounds_exceeded",
        "unavailable_inputs",
        "malformed_row_count",
        "unresolved_unix_listener_count",
        "inaccessible_root_filesystem_listener_count",
        "reachability_complete",
        "ownership_complete",
        "root_container_processes",
        "unix_listeners",
        "tcp_listeners",
    }
    if not isinstance(snapshot, dict) or set(snapshot) != expected_fields:
        raise ValueError("local control inventory snapshot shape is invalid")
    for key in (
        "malformed_row_count",
        "unresolved_unix_listener_count",
        "inaccessible_root_filesystem_listener_count",
    ):
        if (
            not _is_integer(snapshot[key])
            or snapshot[key] > PUBLIC_COUNTER_MAXIMUMS[key]
        ):
            raise ValueError("local control inventory counter is invalid")
    _validate_reason_list(snapshot["bounds_exceeded"], BOUND_REASONS, "bound")
    _validate_reason_list(
        snapshot["unavailable_inputs"],
        ACQUISITION_UNAVAILABLE_REASONS | DERIVED_UNAVAILABLE_REASONS,
        "unavailable input",
    )
    if not _is_bool(snapshot["reachability_complete"]) or not _is_bool(
        snapshot["ownership_complete"]
    ):
        raise ValueError("local control inventory completeness state is invalid")

    containers = snapshot["root_container_processes"]
    if not isinstance(containers, list):
        raise ValueError("local control container process set is invalid")
    container_keys = []
    for process in containers:
        if not isinstance(process, dict) or set(process) != {
            "uid",
            "executable_basename",
            "canonical_executable",
            "unified_cgroup",
            "instances",
        }:
            raise ValueError("local control container process shape is invalid")
        _validate_owner(
            {
                "uid": process["uid"],
                "executable_basename": process["executable_basename"],
                "canonical_executable": process["canonical_executable"],
                "unified_cgroup": process["unified_cgroup"],
                "processes": process["instances"],
            }
        )
        if (
            process["uid"] != 0
            or process["executable_basename"] not in {"containerd", "dockerd"}
        ):
            raise ValueError("local control container process name is invalid")
        container_keys.append(
            (
                process["uid"],
                process["executable_basename"],
                process["canonical_executable"],
                process["unified_cgroup"],
            )
        )
    if (
        sum(process["instances"] for process in containers)
        > MAX_CONTAINER_PROCESSES
        or len(container_keys) != len(set(container_keys))
        or containers
        != sorted(
            containers,
            key=lambda item: (
                item["executable_basename"],
                item["canonical_executable"],
                item["unified_cgroup"],
                item["instances"],
            ),
        )
    ):
        raise ValueError("local control container process set is not canonical")

    unix_listeners = snapshot["unix_listeners"]
    tcp_listeners = snapshot["tcp_listeners"]
    if not isinstance(unix_listeners, list) or not isinstance(tcp_listeners, list):
        raise ValueError("local control listener set is invalid")
    unix_keys = []
    for listener in unix_listeners:
        if not isinstance(listener, dict) or set(listener) != {
            "socket_type",
            "name_kind",
            "name_sha256",
            "runner_reachable",
            "owners",
            "ownership_complete",
            "instances",
        }:
            raise ValueError("local control Unix listener shape is invalid")
        if (
            listener["socket_type"] not in {"stream", "seqpacket"}
            or listener["name_kind"] not in {"abstract", "filesystem"}
            or listener["runner_reachable"] is not True
            or not isinstance(listener["name_sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", listener["name_sha256"]) is None
            or not _is_bool(listener["ownership_complete"])
            or not _is_integer(listener["instances"], 1)
        ):
            raise ValueError("local control Unix listener value is invalid")
        daemon = (
            SOCKET_DAEMONS.get(listener["name_sha256"])
            if listener["socket_type"] == "stream" and listener["name_kind"] == "filesystem"
            else None
        )
        _validate_owner_list(listener["owners"], ubuntu26, daemon)
        if listener["ownership_complete"] and not _unix_owners_reviewed(listener):
            raise ValueError("local control Unix listener ownership is invalid")
        unix_keys.append(
            (
                listener["socket_type"],
                listener["name_kind"],
                listener["name_sha256"],
                listener["runner_reachable"],
                listener["ownership_complete"],
                _owners_key(listener["owners"]),
            )
        )
    if (
        sum(listener["instances"] for listener in unix_listeners)
        > MAX_UNIX_LISTENERS
        or len(unix_keys) != len(set(unix_keys))
        or unix_listeners != sorted(unix_listeners, key=_unix_listener_sort_key)
    ):
        raise ValueError("local control Unix listener set is not canonical")

    tcp_keys = []
    for listener in tcp_listeners:
        if not isinstance(listener, dict) or set(listener) != {
            "family",
            "bind_class",
            "port",
            "owners",
            "ownership_complete",
            "instances",
        }:
            raise ValueError("local control TCP listener shape is invalid")
        if (
            listener["family"] not in {"ipv4", "ipv6"}
            or listener["bind_class"]
            not in {"wildcard", "loopback", "other_local"}
            or not _is_integer(listener["port"])
            or listener["port"] > 65535
            or not _is_bool(listener["ownership_complete"])
            or not _is_integer(listener["instances"], 1)
        ):
            raise ValueError("local control TCP listener value is invalid")
        _validate_owner_list(listener["owners"], ubuntu26)
        if listener["ownership_complete"] and (
            not listener["owners"]
            or not all(_owner_identity_reviewed(owner) for owner in listener["owners"])
        ):
            raise ValueError("local control TCP listener ownership is invalid")
        tcp_keys.append(
            (
                listener["family"],
                listener["bind_class"],
                listener["port"],
                listener["ownership_complete"],
                _owners_key(listener["owners"]),
            )
        )
    if (
        sum(listener["instances"] for listener in tcp_listeners)
        > MAX_TCP_LISTENERS
        or len(tcp_keys) != len(set(tcp_keys))
        or tcp_listeners != sorted(tcp_listeners, key=_tcp_listener_sort_key)
    ):
        raise ValueError("local control TCP listener set is not canonical")

    base_unavailable = [
        reason
        for reason in snapshot["unavailable_inputs"]
        if reason not in DERIVED_UNAVAILABLE_REASONS
    ]
    payload = {
        key: value
        for key, value in snapshot.items()
        if key not in {"scan_status", "reachability_complete", "ownership_complete"}
    }
    payload["unavailable_inputs"] = base_unavailable
    if _summarize_public_snapshot(payload) != snapshot:
        raise ValueError("local control inventory summary is inconsistent")


def validate_local_control_inventory(inventory, ubuntu26=False):
    if not isinstance(inventory, dict):
        raise ValueError("local control inventory is missing")
    if set(inventory) != {
        "status",
        "stable",
        "attempts",
        "interval_milliseconds",
        "limits",
        "snapshot",
    }:
        raise ValueError("local control inventory shape is invalid")
    if inventory.get("status") not in {
        "stable",
        "unstable",
        "bounds_exceeded",
        "unavailable",
    }:
        raise ValueError("local control inventory status is invalid")
    if not _is_bool(inventory.get("stable")):
        raise ValueError("local control inventory stability is invalid")
    if not _is_integer(inventory.get("attempts"), 1) or inventory["attempts"] > 3:
        raise ValueError("local control inventory attempts are invalid")
    if inventory.get("interval_milliseconds") != 50:
        raise ValueError("local control inventory interval is invalid")
    if inventory.get("limits") != observation_limits():
        raise ValueError("local control inventory limits are invalid")
    snapshot = inventory.get("snapshot")
    _validate_public_snapshot(snapshot, ubuntu26)
    scan_status = snapshot.get("scan_status")
    expected_status = {
        "within_bounds": "stable",
        "bounds_exceeded": "bounds_exceeded",
        "unavailable": "unavailable",
    }
    if scan_status not in expected_status:
        raise ValueError("local control inventory scan status is invalid")
    if inventory["stable"]:
        if expected_status.get(scan_status) != inventory["status"]:
            raise ValueError("local control inventory status is inconsistent")
    elif inventory["status"] != "unstable" or inventory["attempts"] != 3:
        raise ValueError("local control inventory unstable status is inconsistent")
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    if len(encoded) > MAX_INVENTORY_BYTES:
        raise ValueError("local control inventory exceeds its output bound")
    return inventory


class HostObservationTests(unittest.TestCase):
    def test_every_sudo_source_digest_covers_its_complete_contents(self):
        first = b"# generated by image tooling\nrunner ALL=(ALL) NOPASSWD:ALL\n"
        second = b"# generated later\nrunner ALL=(ALL) NOPASSWD:ALL\n"
        for name in ("runner", "90-cloud-init-users", "custom"):
            with self.subTest(name=name):
                self.assertEqual(sudo_policy_sha256(name, first), hashlib.sha256(first).hexdigest())
                self.assertNotEqual(sudo_policy_sha256(name, first), sudo_policy_sha256(name, second))

    def test_release_identity_agrees_with_fence(self):
        fixtures = pathlib.Path(__file__).resolve().parents[2] / "tests/fixtures/ubuntu-os-release.json"
        for case in json.loads(fixtures.read_text(encoding="utf-8")):
            with self.subTest(contents=case["contents"]):
                self.assertEqual(reviewed_ubuntu_version(case["contents"].encode()), case["version"])

    def test_only_reviewed_lts_versions_select_a_layout(self):
        expected = {f"{year}.04": "base" for year in range(24, 41, 2)}
        expected["26.04"] = "ubuntu26"
        self.assertEqual(UBUNTU_LAYOUTS, expected)
        for version in ("22.04", "25.04", "42.04", "24.10", "024.04", "24.04.1", None):
            with self.subTest(version=version):
                self.assertFalse(supported_ubuntu_lts_version(version))

    def test_observer_requires_matching_release_files_and_runner(self):
        base = b"ID=ubuntu\nVERSION_ID=24.04\n"
        newer = b'VERSION_ID="26.04"\nID=ubuntu\n'

        def read(system, host, label=None, arch="x86_64"):
            with mock.patch.object(platform, "machine", return_value=arch), mock.patch.object(
                os.sys.modules[__name__], "_bounded_read", side_effect=[system, host]
            ) as files:
                result = read_ubuntu_version(label)
                self.assertEqual(files.call_args_list, [
                    mock.call("/usr/lib/os-release", MAX_OS_RELEASE_BYTES),
                    mock.call("/etc/os-release", MAX_OS_RELEASE_BYTES),
                ])
                return result

        for data, version in ((base, "24.04"), (newer, "26.04")):
            for label in (None, "ubuntu-latest", f"ubuntu-{version}"):
                self.assertEqual(read(data, data, label), version)
        for args in (
            (base, newer),
            (base, base.replace(b"24.04", b"28.04")),
            (base, base, "ubuntu-26.04"),
            (newer, newer, "ubuntu-24.04"),
            (base, base, "ubuntu-latest", "aarch64"),
            (b"", b""),
            (base, base + b"ID=ubuntu\n"),
            (base + b"#\xff", base),
            (base, base + b"#" * MAX_OS_RELEASE_BYTES),
            (PermissionError("private"), base),
            (newer, ValueError("private")),
        ):
            with self.subTest(args=args):
                with self.assertRaises(SystemExit) as failure:
                    read(*args)
                self.assertNotIn("private", str(failure.exception))

    @staticmethod
    def _private_owner(
        pin=(10, 100, 1, 2),
        uid=0,
        basename="systemd",
        executable="/usr/lib/systemd/systemd",
        cgroup="/init.scope",
        identity_complete=True,
        executable_path_fingerprint="a" * 64,
        cgroup_fingerprint="b" * 64,
    ):
        return {
            "uid": uid,
            "executable_basename": basename,
            "canonical_executable": executable,
            "unified_cgroup": cgroup,
            "_executable_path_fingerprint": executable_path_fingerprint,
            "_cgroup_fingerprint": cgroup_fingerprint,
            "_identity_complete": identity_complete,
            "_process_pins": [pin],
            "processes": 1,
        }

    @staticmethod
    def _private_snapshot(**updates):
        snapshot = {
            "_bounds_exceeded": [],
            "_unavailable_inputs": [],
            "malformed_row_count": 0,
            "unresolved_unix_listener_count": 0,
            "inaccessible_root_filesystem_listener_count": 0,
            "_unreachable_unix": [],
            "_unresolved_unix": [],
            "root_container_processes": [],
            "unix_listeners": [],
            "tcp_listeners": [],
        }
        snapshot.update(updates)
        return snapshot

    def test_preflight_attributes_only_rejected_owners_without_disclosing_evidence(self):
        def rejected(inode, group):
            return {
                "_socket_inode": inode, "_socket_uid": 0, "family": "ipv4",
                "bind_class": "loopback", "port": 43210 + inode,
                "owners": [self._private_owner(
                    executable=UNREVIEWED_EXECUTABLE_PATH, basename="private-fixture",
                    cgroup=group, identity_complete=False,
                )],
                "ownership_complete": False,
            }

        proxy = rejected(1, "/system.slice/egress-outbound-proxy.service")
        resolver = rejected(2, "/system.slice/egress-dns-resolver.service")
        other = rejected(3, "/system.slice/egress-outbound-proxy-copy.service")
        ambiguous = copy.deepcopy(proxy)
        ambiguous["owners"].append(self._private_owner(pin=(11, 101, 1, 3)))
        unprivileged = copy.deepcopy(proxy)
        unprivileged["owners"][0]["uid"] = 1000
        for rows, hint in (
            ([proxy], "hosted_proxy"), ([resolver], "hosted_resolver"),
            ([proxy, resolver], "hosted_proxy,hosted_resolver"),
            ([other], "other"), ([proxy, other], "unknown"), ([ambiguous], "unknown"),
            ([unprivileged], "other"), ([{**proxy, "bind_class": "wildcard"}], "other"),
        ):
            snapshot = self._private_snapshot(tcp_listeners=rows)
            inventory = observe_local_control_inventory(sample=lambda: snapshot, sleeper=lambda _: None)
            before = copy.deepcopy(inventory)
            self.assertEqual(inventory_diagnostic(inventory),
                "attempts=1; unavailable=socket_ownership; bounds=none; "
                f"inventory_detail=tcp/executable_unverified; tcp_owner_hint={hint}")
            self.assertEqual(inventory, before)
            self.assertEqual(inventory["status"], "unavailable")
            self.assertFalse(inventory["snapshot"]["ownership_complete"])

        snapshot = self._private_snapshot(tcp_listeners=[rejected(1, UNREVIEWED_CGROUP)])
        inventory = observe_local_control_inventory(sample=lambda: snapshot, sleeper=lambda _: None)
        self.assertEqual(inventory_diagnostic(inventory),
            "attempts=1; unavailable=socket_ownership; bounds=none; "
            "inventory_detail=tcp/cgroup_unverified,tcp/executable_unverified; tcp_owner_hint=unknown")

    def test_preflight_separates_missing_owners_from_unstable_or_partial_scans(self):
        snapshot = self._collect_tcp(({}, set(), set(), [], set(), set(), 1, 1))

        def observe():
            return observe_local_control_inventory(sample=lambda: snapshot, sleeper=lambda _: None)

        self.assertEqual(inventory_diagnostic(observe()),
            "attempts=1; unavailable=socket_ownership; bounds=none; "
            "inventory_detail=tcp/no_owner_observed; tcp_owner_hint=unknown")
        snapshot["_unavailable_inputs"] = ["ipv6_table"]
        partial = observe()
        self.assertEqual((partial["status"], partial["attempts"]), ("unavailable", 1))
        snapshot["_unavailable_inputs"] = ["process_identity_drift"]
        self.assertEqual(inventory_diagnostic(observe()),
            "attempts=1; unavailable=process_identity_drift,socket_ownership; bounds=none")
        snapshot["_unavailable_inputs"] = []
        snapshot["_bounds_exceeded"] = ["total_fds"]
        self.assertEqual(inventory_diagnostic(observe()),
            "attempts=1; unavailable=socket_ownership; bounds=total_fds")
        snapshot["_bounds_exceeded"] = []
        empty = self._private_snapshot()
        samples = iter([empty, snapshot] * STABILITY_ATTEMPTS)
        unstable = observe_local_control_inventory(sample=lambda: next(samples), sleeper=lambda _: None)
        self.assertEqual(unstable["status"], "unstable")
        self.assertEqual(inventory_diagnostic(unstable),
            f"attempts={STABILITY_ATTEMPTS}; unavailable=socket_ownership; bounds=none")
        snapshot = empty
        self.assertIsNone(inventory_diagnostic(observe()))
        invalid = observe()
        invalid["snapshot"]["unavailable_inputs"] = ["private\n::error::injected"]
        with self.assertRaises(ValueError):
            inventory_diagnostic(invalid)

    def test_preflight_distinguishes_snap_from_unrelated_unix_and_container_failures(self):
        snapshot = self._private_snapshot(
            unix_listeners=[
                {"_socket_inode": i, "socket_type": "stream", "name_kind": "filesystem",
                 "name_sha256": name, "runner_reachable": True, "owners": [],
                 "ownership_complete": False}
                for i, name in enumerate([*SNAPD_SOCKET_NAMES, ACPID_SOCKET_NAME, "a" * 64], 1)
            ],
            root_container_processes=[{
                "_process_pin": (21, 200, 3, 4), "uid": 0, "executable_basename": "dockerd",
                "canonical_executable": UNREVIEWED_EXECUTABLE_PATH, "unified_cgroup": UNREVIEWED_CGROUP,
            }],
        )
        inventory = observe_local_control_inventory(sample=lambda: snapshot, sleeper=lambda _: None)
        self.assertEqual(inventory_diagnostic(inventory),
            "attempts=1; unavailable=socket_ownership; bounds=none; inventory_detail="
            "acpi/no_owner_observed,container/identity_not_reviewed,snap/no_owner_observed,unix/no_owner_observed")

    def _collect_tcp(self, scan, socket_uid=0):
        row = {"family": "ipv4", "bind_class": "loopback", "port": 8080,
               "socket_uid": socket_uid, "inode": 42}
        helper = os.sys.modules[__name__]
        with mock.patch.object(helper, "_scan_process_owners", return_value=scan), \
             mock.patch.object(helper, "_read_listener_tables", return_value=([], [row], 0, set(), set())):
            return _collect_snapshot(pathlib.Path("/proc"))

    @staticmethod
    def _process_observation_fixture(
        start=100,
        device=1,
        inode=2,
        uid=0,
        basename="systemd",
        executable="/usr/lib/systemd/systemd",
    ):
        return {
            "uid": uid,
            "start_time_ticks": start,
            "executable_device": device,
            "executable_inode": inode,
            "executable_basename": basename,
            "canonical_executable": executable,
            "_socket_owner_executable": None,
            "_executable_path_fingerprint": hashlib.sha256(
                b"fence-executable-path-v1\0" + os.fsencode(executable)
            ).hexdigest(),
        }

    def test_unix_names_and_header_are_bounded(self):
        contents = (
            b"Num RefCount Protocol Flags Type St Inode Path\n"
            b"0: 2 0 00010000 0001 01 42 /run/example.sock\n"
            b"1: 2 0 00010000 0005 01 43 @example\n"
            b"2: 2 0 00000000 0002 01 44 ignored\n"
        )
        rows, malformed = parse_unix_table(contents)
        self.assertEqual(malformed, 0)
        self.assertEqual([row["socket_type"] for row in rows], ["stream", "seqpacket"])
        self.assertEqual([row["name_kind"] for row in rows], ["filesystem", "abstract"])
        self.assertNotIn(b"/run/example.sock", repr(_reported_unix_listener(rows[0], [], False)).encode())
        with self.assertRaises(ValueError):
            parse_unix_table(contents.split(b"\n", 1)[1])
        _, malformed = parse_unix_table(
            contents.splitlines()[0] + b"\n0: incomplete\n"
        )
        self.assertEqual(malformed, 1)
        _, malformed = parse_unix_table(
            contents.splitlines()[0]
            + b"\n3: invalid-refcount 0 00010000 0001 01 45 @ignored\n"
        )
        self.assertEqual(malformed, 1)

    @staticmethod
    def _diag_message(kind, payload, flags=2, sequence=1, port_id=42):
        return struct.pack("=IHHII", 16 + len(payload), kind, flags, sequence, port_id) + payload

    def _diag_listener(self, case, inode, state=10):
        payload = bytearray(72)
        payload[0] = 2 if case["family"] == "ipv4" else 10
        payload[1] = state
        struct.pack_into("!H", payload, 4, 8080)
        address = ipaddress.ip_address(case["address"]).packed
        payload[8:8 + len(address)] = address
        struct.pack_into("=II", payload, 64, case["socket_uid"], inode)
        return self._diag_message(20, payload)

    @staticmethod
    def _diag_socket(*replies):
        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        sock.getsockname.return_value = (42, 0)
        sock.sendto.return_value = 72
        sock.recvmsg.side_effect = [
            (reply, [], 0, (0, 0)) if isinstance(reply, bytes) else reply for reply in replies
        ]
        return sock

    def test_tcp_dumps_exclude_unrelated_connections_before_applying_bounds(self):
        fixtures = pathlib.Path(__file__).resolve().parents[2] / "tests/fixtures/tcp-listeners.json"
        cases = json.loads(fixtures.read_text(encoding="utf-8"))
        done = self._diag_message(3, bytes(4))
        sockets = []
        expected = []
        for family in ("ipv4", "ipv6"):
            messages = []
            for inode, case in enumerate(cases, 1):
                if case["family"] == family:
                    messages.append(self._diag_listener(case, inode))
                    expected.append({
                        "family": family, "bind_class": case["bind_class"], "port": 8080,
                        "socket_uid": case["socket_uid"], "inode": inode,
                    })
            sockets.append(self._diag_socket(b"".join(messages), done))

        # The all-connections tables can exceed the bound even with very few listeners.
        def read_table(path, limit):
            if path.name != "unix":
                raise ValueError("unrelated connections exceeded the table bound")
            return b" ".join(UNIX_TABLE_HEADER) + b"\n"

        with mock.patch.object(os.sys.modules[__name__], "_bounded_read", side_effect=read_table), \
             mock.patch.object(socket, "AF_NETLINK", 16, create=True), \
             mock.patch.object(socket, "socket", side_effect=sockets):
            _, rows, malformed, unavailable, bounds = _read_listener_tables(pathlib.Path("/proc"))
        self.assertEqual((malformed, unavailable, bounds), (0, set(), set()))
        self.assertEqual(rows, expected)
        for sock, af in zip(sockets, (2, 10)):
            request, destination = sock.sendto.call_args.args
            self.assertEqual(destination, (0, 0))
            self.assertEqual(struct.unpack_from("=IHHIIBB2xI", request), (72, 20, 0x301, 1, 42, af, 6, 1 << 10))
            self.assertEqual(request[24:], bytes(40) + b"\xff" * 8)

    def test_tcp_dumps_reject_invalid_or_incomplete_replies_after_a_valid_row(self):
        case = {"family": "ipv4", "address": "127.0.0.1", "socket_uid": 1001}
        listener = self._diag_listener(case, 42)
        done = self._diag_message(3, bytes(4))
        for error, reply in [
            (TimeoutError, TimeoutError()),
            (OSError, self._diag_message(3, bytes(4), flags=2 | 16)),
            (OSError, self._diag_message(2, bytes(20), flags=0)),
            (OSError, self._diag_message(4, b"", flags=0)),
            (ValueError, self._diag_message(3, bytes(4), sequence=2)),
            (ValueError, self._diag_message(3, bytes(4), port_id=7)),
            (ValueError, self._diag_message(3, bytes(4), flags=0)),
            (ValueError, self._diag_message(3, b"\1\0\0\0")),
            (ValueError, self._diag_message(20, bytes(71))),
            (ValueError, self._diag_listener(dict(case, family="ipv6", address="::1"), 43)),
            (ValueError, self._diag_listener(case, 43, state=1)),
            (ValueError, self._diag_listener(case, 43, state=6)),
            (ValueError, done[:-1]),
            (ValueError, done + listener),
            (ValueError, (done, [], 0, (7, 0))),
            (OverflowError, (done, [], socket.MSG_TRUNC, (0, 0))),
        ]:
            sock = self._diag_socket(listener, reply)
            with mock.patch.object(socket, "AF_NETLINK", 16, create=True), \
                 mock.patch.object(socket, "socket", return_value=sock), \
                 self.assertRaises(error):
                _read_tcp_listeners("ipv4", time.monotonic() + 1)

    def test_tcp_dumps_share_a_deadline_and_enforce_independent_family_limits(self):
        helper = os.sys.modules[__name__]
        case = {"family": "ipv4", "address": "127.0.0.1", "socket_uid": 1001}
        listener = self._diag_listener(case, 42)
        done = self._diag_message(3, bytes(4))
        for limit, maximum, reply in [
            ("MAX_TCP_DIAG_ROWS", 1, self._diag_listener(case, 43)),
            ("MAX_PROC_NET_TABLE_BYTES", len(listener), done),
        ]:
            sock = self._diag_socket(listener, reply)
            with mock.patch.object(socket, "AF_NETLINK", 16, create=True), \
                 mock.patch.object(socket, "socket", return_value=sock), \
                 mock.patch.object(helper, limit, maximum), self.assertRaises(OverflowError):
                _read_tcp_listeners("ipv4", time.monotonic() + 1)

        with mock.patch.object(helper, "_bounded_read", return_value=b" ".join(UNIX_TABLE_HEADER)), \
             mock.patch.object(helper, "_read_tcp_listeners", side_effect=[TimeoutError(), OverflowError()]) as read:
            _, rows, malformed, unavailable, bounds = _read_listener_tables(pathlib.Path("/proc"))
        self.assertEqual((rows, malformed, unavailable, bounds), ([], 0, {"ipv4_table"}, {"tcp_listeners"}))
        self.assertEqual([call.args[0] for call in read.call_args_list], ["ipv4", "ipv6"])
        self.assertEqual(read.call_args_list[0].args[1], read.call_args_list[1].args[1])

    def test_tcp_dumps_never_publish_partial_or_ambiguous_inventory(self):
        helper = os.sys.modules[__name__]
        scan = ({}, set(), set(), [], set(), set(), 1, 0)
        for reply, status, attempts in [
            (TimeoutError(), "unavailable", STABILITY_ATTEMPTS),
            (OverflowError(), "bounds_exceeded", 1),
            (ValueError(), "unavailable", 1),
            ([{"inode": 0}], "unavailable", 1),
            ([{"inode": 42}, {"inode": 42}], "unavailable", 1),
        ]:
            with mock.patch.object(helper, "_bounded_read", return_value=b" ".join(UNIX_TABLE_HEADER)), \
                 mock.patch.object(helper, "_read_tcp_listeners", side_effect=[[], reply]), \
                 mock.patch.object(helper, "_scan_process_owners", return_value=scan):
                failed = _collect_snapshot()
            result = observe_local_control_inventory(sample=lambda: failed, sleeper=lambda _: None)
            self.assertEqual((result["status"], result["attempts"]), (status, attempts))
            self.assertEqual(validate_local_control_inventory(result)["snapshot"]["tcp_listeners"], [])

        interrupted = self._private_snapshot(_unavailable_inputs=["ipv4_table"])
        complete = self._private_snapshot()
        samples = iter([interrupted, interrupted, complete, complete])
        result = observe_local_control_inventory(sample=lambda: next(samples), sleeper=lambda _: None)
        self.assertEqual((result["status"], result["attempts"]), ("stable", 2))

    def test_tcp_root_inclusion_and_owner_completeness(self):
        owner = self._private_owner()
        base_scan = ({42: {("root",): owner}}, set(), set(), [], set(), set(), 1, 1)
        public = _public_snapshot(self._collect_tcp(base_scan, socket_uid=1001))
        self.assertEqual(public["scan_status"], "within_bounds")
        self.assertTrue(public["tcp_listeners"][0]["ownership_complete"])

        nonroot_owner = self._private_owner(
            pin=(11, 101, 1, 3),
            uid=101,
            basename="dbus-daemon",
            executable="/usr/bin/dbus-daemon",
            cgroup="/system.slice/dbus.service",
        )
        nonroot_only = (
            {42: {("nonroot",): nonroot_owner}},
            set(),
            set(),
            [],
            set(),
            set(),
            1,
            1,
        )
        self.assertEqual(
            _public_snapshot(self._collect_tcp(nonroot_only, socket_uid=1001))[
                "tcp_listeners"
            ],
            [],
        )

        coholders = (
            {42: {("root",): owner, ("nonroot",): nonroot_owner}},
            set(),
            set(),
            [],
            set(),
            set(),
            2,
            2,
        )
        public = _public_snapshot(self._collect_tcp(coholders))
        self.assertTrue(public["tcp_listeners"][0]["ownership_complete"])
        self.assertEqual(
            [item["uid"] for item in public["tcp_listeners"][0]["owners"]],
            [0, 101],
        )

        unreviewed = self._private_owner(
            pin=(12, 102, 1, 4),
            executable=UNREVIEWED_EXECUTABLE_PATH,
            cgroup=UNREVIEWED_CGROUP,
            identity_complete=False,
        )
        scan = (
            {42: {("root",): owner, ("unreviewed",): unreviewed}},
            set(),
            set(),
            [],
            set(),
            {"cgroup_identity"},
            2,
            2,
        )
        public = _public_snapshot(self._collect_tcp(scan))
        self.assertFalse(public["tcp_listeners"][0]["ownership_complete"])
        self.assertIn("socket_ownership", public["unavailable_inputs"])

        scan = (
            {42: {("root",): owner}},
            {42},
            {42},
            [],
            set(),
            {"process_identity_drift"},
            2,
            2,
        )
        public = _public_snapshot(self._collect_tcp(scan))
        self.assertFalse(public["tcp_listeners"][0]["ownership_complete"])

        root_uid_without_owner = ({}, set(), set(), [], set(), set(), 1, 1)
        public = _public_snapshot(self._collect_tcp(root_uid_without_owner))
        self.assertEqual(len(public["tcp_listeners"]), 1)
        self.assertFalse(public["tcp_listeners"][0]["ownership_complete"])

    def test_process_scan_rechecks_identity_and_exposes_persistent_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            proc_root = pathlib.Path(directory)
            process_root = proc_root / "123"
            descriptors = process_root / "fd"
            descriptors.mkdir(parents=True)
            (process_root / "cgroup").write_text("0::/init.scope\n", encoding="utf-8")
            (descriptors / "3").symlink_to("socket:[42]")
            before = self._process_observation_fixture()
            after = self._process_observation_fixture(start=101)
            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[before, after],
            ):
                result = _scan_process_owners(proc_root, {42})
            self.assertIn("process_identity_drift", result[5])
            self.assertEqual(result[2], {42})

            real_scandir = os.scandir

            def failed_fd_scan(path):
                if pathlib.Path(path).name == "fd":
                    raise PermissionError("denied")
                return real_scandir(path)

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                return_value=before,
            ), mock.patch.object(os, "scandir", side_effect=failed_fd_scan):
                result = _scan_process_owners(proc_root, {42})
            self.assertIn("process_fd_scan", result[5])

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[before, before],
            ), mock.patch.object(os, "readlink", side_effect=PermissionError("denied")):
                result = _scan_process_owners(proc_root, {42})
            self.assertIn("process_fd_readlink", result[5])

            (process_root / "cgroup").write_text(
                "0::/user.slice/unreviewed.service\n", encoding="utf-8"
            )
            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[before, before],
            ):
                result = _scan_process_owners(proc_root, set())
            self.assertNotIn("cgroup_identity", result[5])

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[before, before],
            ):
                result = _scan_process_owners(proc_root, {42})
            self.assertNotIn("cgroup_identity", result[5])
            owner = next(iter(result[0][42].values()))
            self.assertFalse(owner["_identity_complete"])
            self.assertEqual(owner["unified_cgroup"], UNREVIEWED_CGROUP)

            nonroot = self._process_observation_fixture(
                uid=102,
                basename="private-service",
                executable=UNREVIEWED_EXECUTABLE_PATH,
            )
            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[nonroot, nonroot],
            ):
                result = _scan_process_owners(proc_root, {42})
            self.assertNotIn("cgroup_identity", result[5])
            self.assertNotIn("process_identity", result[5])
            public = _public_snapshot(
                self._collect_tcp(result, socket_uid=102)
            )
            self.assertEqual(public["scan_status"], "within_bounds")
            self.assertEqual(public["tcp_listeners"], [])

    def test_root_container_cgroup_drift_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            proc_root = pathlib.Path(directory)
            process_root = proc_root / "123"
            (process_root / "fd").mkdir(parents=True)
            dockerd = self._process_observation_fixture(
                basename="dockerd",
                executable="/usr/bin/dockerd",
            )
            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[dockerd, dockerd],
            ), mock.patch.object(
                os.sys.modules[__name__],
                "_classified_cgroup",
                side_effect=[
                    ("/system.slice/docker.service", "a" * 64, True),
                    ("/init.scope", "b" * 64, True),
                ],
            ):
                result = _scan_process_owners(proc_root, set())

        self.assertIn("cgroup_identity", result[5])
        self.assertFalse(result[3][0]["_identity_complete"])
        public = _public_snapshot(
            self._private_snapshot(
                _unavailable_inputs=sorted(result[5]),
                root_container_processes=result[3],
            )
        )
        self.assertEqual(public["scan_status"], "unavailable")
        self.assertFalse(public["ownership_complete"])

    def test_process_identity_uses_the_proc_executable_object_without_resolving_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            process_root = root / "123"
            process_root.mkdir()
            executable = root / "rootd"
            executable.write_bytes(b"executable")
            (process_root / "exe").symlink_to(executable)
            (process_root / "stat").write_text(
                "123 (rootd) S " + " ".join(str(value) for value in range(1, 20)),
                encoding="utf-8",
            )
            with mock.patch.object(
                pathlib.Path,
                "resolve",
                side_effect=AssertionError("process executable path was re-resolved"),
            ):
                observation = _process_observation(process_root)
            metadata = executable.stat()
            self.assertEqual(observation["start_time_ticks"], 19)
            self.assertEqual(observation["executable_device"], metadata.st_dev)
            self.assertEqual(observation["executable_inode"], metadata.st_ino)
            self.assertEqual(
                observation["canonical_executable"],
                UNREVIEWED_EXECUTABLE_PATH,
            )
            self.assertEqual(
                _reviewed_executable_path(pathlib.Path("/usr/bin/dockerd")),
                "/usr/bin/dockerd",
            )
            self.assertEqual(
                _reviewed_executable_path(
                    pathlib.Path("/usr/bin/arbitrary-host-specific-daemon")
                ),
                UNREVIEWED_EXECUTABLE_PATH,
            )
            self.assertEqual(
                _reviewed_executable_path(
                    pathlib.Path("/usr/bin/") / f"unreportable-{chr(0xDCFF)}"
                ),
                UNREVIEWED_EXECUTABLE_PATH,
            )
            self.assertFalse(
                _reviewed_reported_path("/usr/bin/arbitrary-host-specific-daemon")
            )

    def test_reviewed_service_owner_candidates_are_exact(self):
        self.assertEqual(
            _reviewed_executable_path(pathlib.Path("/usr/sbin/multipathd")),
            "/usr/sbin/multipathd",
        )
        self.assertEqual(
            _reviewed_executable_path(pathlib.Path("/usr/bin/dbus-daemon")),
            "/usr/bin/dbus-daemon",
        )
        with tempfile.TemporaryDirectory() as directory:
            process_root = pathlib.Path(directory)
            for cgroup in (
                "/system.slice/multipathd.service",
                "/system.slice/dbus.service",
                "/system.slice/hosted-platform.service",
                "/azure.slice/platform-agent.service",
            ):
                (process_root / "cgroup").write_text(
                    f"0::{cgroup}\n", encoding="utf-8"
                )
                classified, fingerprint, reviewed = _classified_cgroup(process_root)
                self.assertEqual(classified, cgroup)
                self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
                self.assertTrue(reviewed)

            private_cgroup = "/user.slice/unreviewed.service"
            (process_root / "cgroup").write_text(
                f"0::{private_cgroup}\n", encoding="utf-8"
            )
            classified = _classified_cgroup(process_root)
            self.assertEqual(classified[0], UNREVIEWED_CGROUP)
            self.assertFalse(classified[2])
            self.assertNotIn(private_cgroup, repr(classified))

        for rejected in (
            "/user.slice/hosted-agent.service",
            "/system.slice/../hosted-agent.service",
            "/system.slice/.hidden.service",
            "/system.slice/hosted-agent.scope",
            "/system.slice/hosted/agent.service",
        ):
            with self.subTest(cgroup=rejected):
                self.assertFalse(reviewed_cgroup(rejected))

    def test_process_scan_maps_reviewed_root_and_nonroot_coholders(self):
        with tempfile.TemporaryDirectory() as directory:
            proc_root = pathlib.Path(directory)
            fixtures = (
                (
                    "100",
                    "/system.slice/multipathd.service",
                    self._process_observation_fixture(
                        uid=0,
                        basename="multipathd",
                        executable="/usr/sbin/multipathd",
                    ),
                ),
                (
                    "101",
                    "/system.slice/dbus.service",
                    self._process_observation_fixture(
                        uid=101,
                        basename="dbus-daemon",
                        executable="/usr/bin/dbus-daemon",
                    ),
                ),
            )
            observations = []
            for pid, cgroup, observation in fixtures:
                process_root = proc_root / pid
                (process_root / "fd").mkdir(parents=True)
                (process_root / "fd" / "3").symlink_to("socket:[42]")
                (process_root / "cgroup").write_text(
                    f"0::{cgroup}\n", encoding="utf-8"
                )
                observations.extend((observation, observation))

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=observations,
            ):
                result = _scan_process_owners(proc_root, {42})
            self.assertEqual(result[5], set())
            owners, truncated = _bounded_owners(result[0], 42, set())
            self.assertFalse(truncated)
            self.assertTrue(
                _socket_ownership_complete(42, owners, truncated, result[1])
            )
            self.assertEqual(
                [owner["uid"] for owner in _public_owners(owners)], [0, 101]
            )

    def test_ubuntu26_service_observation_requires_the_exact_service_owner(self):
        with tempfile.TemporaryDirectory() as temp:
            proc_root = pathlib.Path(temp)
            entry = proc_root / "100"
            (entry / "fd").mkdir(parents=True)
            (entry / "fd/3").symlink_to("socket:[42]")
            for service_path, service_unit in UBUNTU26_ROOT_SERVICES.items():
                basename = os.path.basename(service_path)
                for ubuntu26, uid, path, cgroup, expected in (
                    (True, 0, service_path, service_unit, True),
                    (False, 0, service_path, service_unit, False),
                    (True, 101, service_path, service_unit, False),
                    (True, 0, f"/tmp/{basename}", service_unit, False),
                    (True, 0, service_path, "/init.scope", False),
                ):
                    with self.subTest(ubuntu26=ubuntu26, uid=uid, path=path, cgroup=cgroup):
                        (entry / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
                        observation = self._process_observation_fixture(
                            uid=uid, basename=basename, executable=path
                        )
                        observation["canonical_executable"] = UNREVIEWED_EXECUTABLE_PATH
                        with mock.patch.object(
                            os.sys.modules[__name__], "_process_observation", return_value=observation
                        ):
                            result = _scan_process_owners(proc_root, {42}, ubuntu26)
                        owners, truncated = _bounded_owners(result[0], 42, set())
                        self.assertEqual(
                            _socket_ownership_complete(42, owners, truncated, result[1]),
                            expected,
                        )
                        owner, = _public_owners(owners)
                        self.assertEqual(
                            owner["canonical_executable"],
                            service_path if expected else UNREVIEWED_EXECUTABLE_PATH,
                        )
                        _validate_owner(owner, ubuntu26)
                        if expected:
                            with self.assertRaises(ValueError):
                                _validate_owner(owner, False)

    def test_socket_owners_check_the_live_file_and_ancestors(self):
        live = os.stat_result((stat.S_IFREG | 0o755, 15, 22, 1, 0, 0, 0, 0, 0, 0))
        directory = os.stat_result((stat.S_IFDIR | 0o755, 6, 22, 1, 0, 0, 0, 0, 0, 0))
        for path, pid, expected in (
            (SNAPD_EXECUTABLE, "72", SNAPD_EXECUTABLE),
            (ACPID_EXECUTABLE, "72", ACPID_EXECUTABLE),
            ("/usr/sbin/uuidd", "72", "/usr/sbin/uuidd"),
            ("/usr/sbin/uuidd (deleted)", "72", None),
            (SYSTEMD_EXECUTABLE, "1", SYSTEMD_EXECUTABLE),
            (SYSTEMD_EXECUTABLE, "2", None),
            (SNAPD_EXECUTABLE + " (deleted)", "72", None),
            ("/tmp/snapd", "72", None),
        ):
            with self.subTest(path=path, pid=pid), mock.patch.object(
                pathlib.Path, "lstat", autospec=True,
                side_effect=lambda entry: live if str(entry) == path else directory,
            ):
                self.assertEqual(_socket_owner_executable(path, pid, live), expected)
        for field, value, ancestor in (
            (0, stat.S_IFLNK | 0o755, False), (0, stat.S_IFREG | 0o775, False),
            (1, 16, False), (2, 23, False), (4, 1001, False), (5, 1001, False),
            (0, stat.S_IFLNK | 0o755, True), (0, stat.S_IFDIR | 0o775, True),
            (4, 1001, True),
        ):
            damaged = list(directory if ancestor else live)
            damaged[field] = value
            damaged = os.stat_result(damaged)

            def metadata(entry):
                if str(entry) == SNAPD_EXECUTABLE:
                    return live if ancestor else damaged
                if ancestor and entry == pathlib.Path(SNAPD_EXECUTABLE).parent:
                    return damaged
                return directory

            with self.subTest(field=field, value=value, ancestor=ancestor), mock.patch.object(
                pathlib.Path, "lstat", autospec=True, side_effect=metadata,
            ):
                self.assertIsNone(_socket_owner_executable(SNAPD_EXECUTABLE, "72", live))

    def test_snap_activation_requires_the_same_daemon_on_reviewed_listeners(self):
        manager = self._private_owner(pin=(1, 50, 1, 2))
        daemon = self._private_owner(
            pin=(72, 100, 1, 3), basename="snapd", executable=SNAPD_EXECUTABLE,
            cgroup=SERVICE_RULES["snapd"]["cgroup"],
        )
        snap = [
            {"_socket_inode": 50 + offset, "socket_type": "stream", "name_kind": "filesystem",
             "name_sha256": name, "runner_reachable": True, "ownership_complete": True,
             "owners": [copy.deepcopy(daemon), copy.deepcopy(manager)]}
            for offset, name in enumerate(sorted(SNAPD_SOCKET_NAMES))
        ]
        _check_snapd_owner_pins(snap)
        self.assertTrue(all(listener["ownership_complete"] for listener in snap))
        snap[1]["owners"][0]["_process_pins"][0] = (73, 101, 1, 3)
        _check_snapd_owner_pins(snap)
        self.assertFalse(any(listener["ownership_complete"] for listener in snap))
        inventory = observe_local_control_inventory(
            sample=lambda: self._private_snapshot(unix_listeners=snap), sleeper=lambda _: None
        )
        self.assertEqual(inventory["status"], "unavailable")
        self.assertNotIn("_process_pins", json.dumps(validate_local_control_inventory(inventory)))

    def test_acpi_requires_both_reviewed_owners_on_one_listener(self):
        import socket_evidence

        self.assertEqual(_unix_name(os.fsencode(socket_evidence.ACPID_SOCKET_PATH))[1], ACPID_SOCKET_NAME)
        manager = self._private_owner(pin=(1, 50, 1, 2))
        daemon = self._private_owner(
            pin=(72, 100, 1, 3), basename="acpid", executable=ACPID_EXECUTABLE,
            cgroup=ACPID_CGROUP,
        )
        listener = {
            "_socket_inode": 42, "socket_type": "stream", "name_kind": "filesystem",
            "name_sha256": ACPID_SOCKET_NAME, "runner_reachable": True,
            "ownership_complete": True, "owners": [daemon, manager],
        }
        inventory = observe_local_control_inventory(
            sample=lambda: self._private_snapshot(unix_listeners=[listener]),
            sleeper=lambda _: None,
        )
        for ubuntu26 in (False, True):
            snapshot = validate_local_control_inventory(inventory, ubuntu26)["snapshot"]
            self.assertTrue(snapshot["ownership_complete"])
            self.assertNotIn("_process_pins", json.dumps(snapshot))
        for changes in (
            {"owners": [manager]}, {"owners": [daemon]}, {"owners": [daemon, daemon, manager]},
            {"owners": [{**daemon, "unified_cgroup": "/init.scope"}, manager]},
            {"owners": [{**daemon, "uid": 1}, manager]},
            {"owners": [{**daemon, "processes": 2}, manager]},
            {"instances": 2}, {"socket_type": "seqpacket"}, {"name_kind": "abstract"},
            {"name_sha256": next(iter(SNAPD_SOCKET_NAMES))}, {"name_sha256": "0" * 64},
        ):
            self.assertFalse(_unix_owners_reviewed({**listener, **changes}))

    def test_live_uuid_activation_requires_verified_owners_on_both_layouts(self):
        helper = os.sys.modules[__name__]
        name = b"/run/uuidd/request"
        row = {"socket_type": "stream", "name_kind": "filesystem", "name_sha256": _unix_name(name)[1],
               "raw_name": name, "inode": 42}
        manager = self._process_observation_fixture()
        manager["_socket_owner_executable"] = SYSTEMD_EXECUTABLE
        daemon = self._process_observation_fixture(uid=103, basename="uuidd", executable="/usr/sbin/uuidd")
        daemon["canonical_executable"] = _reviewed_executable_path("/usr/sbin/uuidd")

        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(helper, "_read_listener_tables", return_value=([row], [], 0, set(), set())), \
             mock.patch.object(helper, "_filesystem_socket_identity", return_value="root"), \
             mock.patch.object(helper, "_process_observation", side_effect=lambda p: manager if p.name == "1" else daemon):
            root = pathlib.Path(directory)
            for pid, unit in (("1", "/init.scope"), ("72", "/system.slice/uuidd.service")):
                (root / pid / "fd").mkdir(parents=True)
                (root / pid / "fd/3").symlink_to("socket:[42]")
                (root / pid / "cgroup").write_text(f"0::{unit}\n")
            for verified in (None, "/usr/sbin/uuidd"):
                daemon["_socket_owner_executable"] = verified
                for ubuntu26 in (False, True):
                    inventory = observe_local_control_inventory(
                        sample=lambda: _collect_snapshot(root, lambda _: True, ubuntu26), sleeper=lambda _: None,
                    )
                    snapshot = validate_local_control_inventory(inventory, ubuntu26)["snapshot"]
                    self.assertEqual(inventory["status"], "stable" if verified else "unavailable")
                    self.assertEqual(snapshot["ownership_complete"], bool(verified))
                    self.assertNotIn("_process_pins", json.dumps(snapshot))

    def test_uuid_activation_stays_local_to_one_observed_listener(self):
        manager = self._private_owner(pin=(1, 50, 1, 2))
        daemon = self._private_owner(
            pin=(72, 100, 1, 3), uid=103, basename="uuidd", executable="/usr/sbin/uuidd",
            cgroup="/system.slice/uuidd.service",
        )
        listener = {
            "_socket_inode": 42, "socket_type": "stream", "name_kind": "filesystem",
            "name_sha256": _unix_name(b"/run/uuidd/request")[1], "runner_reachable": True,
            "ownership_complete": True, "owners": [manager, daemon],
        }
        for uid in (1, 999):
            self.assertTrue(_unix_owners_reviewed({**listener, "owners": [manager, {**daemon, "uid": uid}]}))
        for changes in (
            {"owners": [daemon]}, {"owners": [manager, daemon, daemon]},
            {"owners": [manager, {**daemon, "processes": 2}]},
            {"owners": [manager, {**daemon, "uid": 0}]},
            {"owners": [manager, {**daemon, "uid": 1000}]},
            {"owners": [manager, {**daemon, "unified_cgroup": "/system.slice/other.service"}]},
            {"owners": [manager, {**daemon, "canonical_executable": "/tmp/uuidd"}]},
            {"instances": 2}, {"socket_type": "seqpacket"}, {"name_kind": "abstract"},
            {"name_sha256": next(iter(SNAPD_SOCKET_NAMES))}, {"name_sha256": "0" * 64},
        ):
            self.assertFalse(_unix_owners_reviewed({**listener, **changes}))
        self.assertFalse(_owner_identity_reviewed(daemon))

    def test_verified_daemon_identity_is_local_to_the_reviewed_inodes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            service = root / "72"
            (service / "fd").mkdir(parents=True)
            (service / "fd/3").symlink_to("socket:[42]")
            (service / "fd/4").symlink_to("socket:[43]")
            for path, unit in set(SOCKET_DAEMONS.values()):
                (service / "cgroup").write_text(f"0::{unit}\n")
                uid = 103 if path == "/usr/sbin/uuidd" else 0
                for verified, observed_uid in ((None, uid), (path, uid), (path, 0 if uid else 103)):
                    seen = self._process_observation_fixture(
                        uid=observed_uid, basename=os.path.basename(path), executable=UNREVIEWED_EXECUTABLE_PATH,
                    )
                    seen["_socket_owner_executable"] = verified
                    with mock.patch.object(os.sys.modules[__name__], "_process_observation", return_value=seen):
                        by_inode, *_ = _scan_process_owners(root, {42, 43}, daemon_inodes={42: (path, unit)})
                    expected = path if verified and uid == observed_uid else UNREVIEWED_EXECUTABLE_PATH
                    for inode, executable in ((42, expected), (43, UNREVIEWED_EXECUTABLE_PATH)):
                        owner, = by_inode[inode].values()
                        self.assertEqual(owner["canonical_executable"], executable)
                        self.assertEqual(owner["_identity_complete"], executable == path)

    def test_public_host_strings_are_reviewed_or_reduced(self):
        self.assertEqual(public_runner_group_name("docker"), "docker")
        private_group = public_runner_group_name("private-project-group")
        self.assertTrue(_is_unreviewed_name(private_group))
        self.assertNotIn("private-project", private_group)

        self.assertEqual(public_sudo_source_name("runner"), "runner")
        private_source = public_sudo_source_name("private-project-policy")
        self.assertTrue(_is_unreviewed_name(private_source))
        self.assertNotIn("private-project", private_source)
        ordered_sources = canonical_sudo_sources(
            [
                {"path_class": "drop_in", "name": private_source},
                {"path_class": "drop_in", "name": "runner"},
                {"path_class": "main_policy", "name": "sudoers"},
            ]
        )
        self.assertEqual(
            [(source["path_class"], source["name"]) for source in ordered_sources],
            [
                ("main_policy", "sudoers"),
                ("drop_in", "runner"),
                ("drop_in", private_source),
            ],
        )

        self.assertEqual(
            public_fixed_canonical_target(
                pathlib.Path("/usr/bin/docker"), "/usr/bin/docker"
            ),
            "/usr/bin/docker",
        )
        self.assertEqual(
            public_fixed_canonical_target(
                pathlib.Path("/usr/bin/private-project-helper"),
                "/usr/bin/docker",
            ),
            UNREVIEWED_METADATA_TARGET,
        )
        self.assertEqual(
            public_resolver_target(pathlib.Path("/run/private-project/resolv.conf")),
            UNREVIEWED_RESOLVER_TARGET,
        )
        self.assertEqual(
            public_sudo_source_target(
                pathlib.Path("/etc/sudoers.d/private-project-policy")
            ),
            UNREVIEWED_SUDO_SOURCE_TARGET,
        )
        self.assertEqual(
            public_unit_state("docker.service", "load_state", "private-state"),
            UNREVIEWED_UNIT_STATE,
        )
        self.assertEqual(
            public_socket_identity(
                "/run/docker.sock", "owner", "private-project-account"
            ),
            UNREVIEWED_SOCKET_OWNER,
        )

    def test_process_disappearance_is_discarded_without_unavailable_state(self):
        with tempfile.TemporaryDirectory() as directory:
            proc_root = pathlib.Path(directory)
            (proc_root / "123" / "fd").mkdir(parents=True)
            (proc_root / "123" / "fd" / "3").symlink_to("socket:[42]")
            before = self._process_observation_fixture()
            real_scandir = os.scandir

            def disappeared(path):
                if pathlib.Path(path).name == "fd":
                    raise FileNotFoundError("gone")
                return real_scandir(path)

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                return_value=before,
            ), mock.patch.object(os, "scandir", side_effect=disappeared):
                result = _scan_process_owners(proc_root, {42})
            self.assertEqual(result[5], set())

            with mock.patch.object(
                os.sys.modules[__name__],
                "_process_observation",
                side_effect=[before, FileNotFoundError("gone")],
            ):
                result = _scan_process_owners(proc_root, {42})
            self.assertEqual(result[5], set())

    def test_vanished_coholder_cannot_turn_a_partial_snap_observation_into_idle(self):
        helper = os.sys.modules[__name__]
        manager = self._process_observation_fixture()
        manager["_socket_owner_executable"] = SYSTEMD_EXECUTABLE
        coholder = self._process_observation_fixture(basename="other", executable=UNREVIEWED_EXECUTABLE_PATH)
        name = b"/run/snapd.socket"
        row = {"socket_type": "stream", "name_kind": "filesystem", "name_sha256": _unix_name(name)[1],
               "raw_name": name, "inode": 42}
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for pid in ("1", "72"):
                (root / pid / "fd").mkdir(parents=True)
                (root / pid / "fd/3").symlink_to("socket:[42]")
                (root / pid / "cgroup").write_text("0::/init.scope\n")
            (root / "72/fd/4").symlink_to("socket:[43]")

            with mock.patch.object(helper, "_read_listener_tables", return_value=([row], [], 0, set(), set())), \
                 mock.patch.object(helper, "_filesystem_socket_identity", return_value="root"):
                with mock.patch.object(helper, "_process_observation",
                                       side_effect=[manager, manager, coholder, FileNotFoundError()]):
                    partial = _collect_snapshot(root, lambda _: True)
                with mock.patch.object(helper, "_process_observation",
                                       side_effect=[manager, manager, FileNotFoundError()]):
                    idle = _collect_snapshot(root, lambda _: True)

            real_scandir = os.scandir

            def disappear_after_descriptors(path):
                if path != root / "72/fd":
                    return real_scandir(path)

                def entries():
                    with real_scandir(path) as descriptors:
                        yield from descriptors
                    raise FileNotFoundError()

                scanner = mock.MagicMock()
                scanner.__enter__.return_value = entries()
                return scanner

            for uid in (0, 1001):
                coholder["uid"] = uid
                with mock.patch.object(os, "scandir", side_effect=disappear_after_descriptors), \
                     mock.patch.object(helper, "_process_observation", side_effect=[manager, manager, coholder]):
                    scan = _scan_process_owners(root, {42, 43}, daemon_inodes={42: (SNAPD_EXECUTABLE, SERVICE_RULES["snapd"]["cgroup"])})
                self.assertEqual(scan[1], {42})
                self.assertEqual(scan[2], {42} if uid == 0 else set())
                self.assertEqual(scan[5], {"process_fd_scan"})

        result = observe_local_control_inventory(sample=lambda: partial, sleeper=lambda _: None)
        snapshot = validate_local_control_inventory(result)["snapshot"]
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(snapshot["unavailable_inputs"], ["process_identity_drift", "socket_ownership"])
        listener, = snapshot["unix_listeners"]
        self.assertEqual([owner["executable_basename"] for owner in listener["owners"]], ["systemd"])
        self.assertFalse(listener["ownership_complete"])
        samples = iter([partial, idle, idle, idle])
        result = observe_local_control_inventory(sample=lambda: next(samples), sleeper=lambda _: None)
        self.assertEqual((result["status"], result["attempts"]), ("stable", 2))
        self.assertTrue(validate_local_control_inventory(result)["snapshot"]["ownership_complete"])

    def test_private_identity_controls_stability_but_is_never_public(self):
        first_owner = self._private_owner(pin=(10, 100, 1, 2))
        stable_owner = self._private_owner(
            pin=(11, 101, 1, 2),
            executable_path_fingerprint="c" * 64,
            cgroup_fingerprint="d" * 64,
        )
        first = self._private_snapshot(
            root_container_processes=[
                {
                    "uid": 0,
                    "executable_basename": "dockerd",
                    "canonical_executable": "/usr/bin/dockerd",
                    "unified_cgroup": "/system.slice/docker.service",
                    "_process_pin": pin,
                }
                for pin in ((18, 198, 3, 4), (19, 199, 3, 4))
            ],
            tcp_listeners=[
                {
                    "_socket_inode": inode,
                    "_socket_uid": 0,
                    "family": "ipv4",
                    "bind_class": "loopback",
                    "port": 8080,
                    "owners": [first_owner],
                    "ownership_complete": True,
                }
                for inode in (40, 41)
            ]
        )
        stable = self._private_snapshot(
            root_container_processes=[
                {
                    "uid": 0,
                    "executable_basename": "dockerd",
                    "canonical_executable": "/usr/bin/dockerd",
                    "unified_cgroup": "/system.slice/docker.service",
                    "_process_pin": (20, 200, 3, 4),
                },
                {
                    "uid": 0,
                    "executable_basename": "dockerd",
                    "canonical_executable": "/usr/bin/dockerd",
                    "unified_cgroup": "/system.slice/docker.service",
                    "_process_pin": (21, 201, 3, 4),
                },
            ],
            tcp_listeners=[
                {
                    "_socket_inode": inode,
                    "_socket_uid": 0,
                    "family": "ipv4",
                    "bind_class": "loopback",
                    "port": 8080,
                    "owners": [stable_owner],
                    "ownership_complete": True,
                }
                for inode in (42, 43)
            ],
        )
        self.assertEqual(_public_snapshot(first), _public_snapshot(stable))
        values = iter([first, stable, stable, stable])
        inventory = observe_local_control_inventory(
            sample=lambda: next(values), sleeper=lambda _: None
        )
        self.assertEqual(inventory["attempts"], 2)
        self.assertEqual(inventory["snapshot"]["tcp_listeners"][0]["instances"], 2)
        self.assertEqual(
            inventory["snapshot"]["root_container_processes"][0]["instances"], 2
        )
        encoded = json.dumps(inventory, sort_keys=True)
        for forbidden in (
            "_socket_inode",
            "_socket_uid",
            "_process_pin",
            "_executable_path_fingerprint",
            "_cgroup_fingerprint",
            "start_time_ticks",
            "executable_device",
            "executable_inode",
            "current_fence_process",
        ):
            self.assertNotIn(forbidden, encoded)
        validate_local_control_inventory(inventory)

    def test_summary_multiplicity_and_raw_fields_fail_closed(self):
        owner = self._private_owner()
        private = self._private_snapshot(
            root_container_processes=[
                {
                    "uid": 0,
                    "executable_basename": "dockerd",
                    "canonical_executable": "/usr/bin/dockerd",
                    "unified_cgroup": "/system.slice/docker.service",
                    "_process_pin": (20, 200, 3, 4),
                }
            ],
            tcp_listeners=[
                {
                    "_socket_inode": 42,
                    "_socket_uid": 0,
                    "family": "ipv4",
                    "bind_class": "loopback",
                    "port": 8080,
                    "owners": [owner],
                    "ownership_complete": True,
                }
            ],
        )
        inventory = observe_local_control_inventory(
            sample=lambda: private, sleeper=lambda _: None
        )
        validate_local_control_inventory(inventory)
        mutations = {
            "derived summary": lambda value: value["snapshot"].__setitem__(
                "ownership_complete", False
            ),
            "private socket identity": lambda value: value["snapshot"].__setitem__(
                "_socket_inode", 42
            ),
            "unknown bound reason": lambda value: value["snapshot"][
                "bounds_exceeded"
            ].append("unknown"),
            "zero multiplicity": lambda value: value["snapshot"][
                "root_container_processes"
            ][0].__setitem__("instances", 0),
            "owner process count above bound": lambda value: value["snapshot"][
                "tcp_listeners"
            ][0]["owners"][0].__setitem__("processes", MAX_PROCESSES + 1),
            "public counter above input bound": lambda value: value[
                "snapshot"
            ].__setitem__(
                "inaccessible_root_filesystem_listener_count",
                MAX_PROC_NET_TABLE_BYTES + 1,
            ),
            "duplicate public identity": lambda value: value["snapshot"][
                "tcp_listeners"
            ].append(dict(value["snapshot"]["tcp_listeners"][0])),
            "unreviewed cgroup": lambda value: value["snapshot"]["tcp_listeners"][
                0
            ]["owners"][0].__setitem__(
                "unified_cgroup", "/user.slice/unreviewed.service"
            ),
            "non-normalized executable": lambda value: value["snapshot"][
                "tcp_listeners"
            ][0]["owners"][0].__setitem__(
                "canonical_executable", "/usr/bin/../../private/rootd"
            ),
            "unreviewed absolute executable": lambda value: value["snapshot"][
                "tcp_listeners"
            ][0]["owners"][0].__setitem__(
                "canonical_executable", "/usr/bin/arbitrary-host-specific-daemon"
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                candidate = json.loads(json.dumps(inventory))
                mutate(candidate)
                with self.assertRaises(ValueError):
                    validate_local_control_inventory(candidate)

    def test_bounded_helpers_cap_output_entries_lines_and_children(self):
        self.assertIsNone(
            bounded_command_output(["/definitely-missing-fence-command"])
        )
        self.assertEqual(
            bounded_command_output(["/usr/bin/printf", "1234"], maximum=4),
            "1234",
        )
        self.assertIsNone(
            bounded_command_output(["/usr/bin/printf", "12345"], maximum=4)
        )
        self.assertIsNone(
            bounded_command_output(
                [os.sys.executable, "-c", "import time; time.sleep(1)"],
                timeout=0.01,
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            descendant_started = root / "descendant-started"
            descendant_survived = root / "descendant-survived"
            fork_descendant = """
import os
import pathlib
import sys
import time

started = pathlib.Path(sys.argv[1])
survived = pathlib.Path(sys.argv[2])
child = os.fork()
if child == 0:
    started.write_text(str(time.monotonic()), encoding="utf-8")
    time.sleep(0.5)
    survived.write_text("survived", encoding="utf-8")
    os._exit(0)
deadline = time.monotonic() + 1
while not started.exists() and time.monotonic() < deadline:
    time.sleep(0.005)
os._exit(0 if started.exists() else 2)
"""
            self.assertIsNone(
                bounded_command_output(
                    [
                        os.sys.executable,
                        "-c",
                        fork_descendant,
                        str(descendant_started),
                        str(descendant_survived),
                    ],
                    timeout=0.5,
                )
            )
            self.assertTrue(descendant_started.is_file())
            descendant_deadline = (
                float(descendant_started.read_text(encoding="utf-8")) + 0.7
            )
            time.sleep(max(0, descendant_deadline - time.monotonic()))
            self.assertFalse(descendant_survived.exists())

            successful_started = root / "successful-descendant-started"
            successful_survived = root / "successful-descendant-survived"
            successful_parent = """
import os
import pathlib
import sys
import time

started = pathlib.Path(sys.argv[1])
survived = pathlib.Path(sys.argv[2])
child = os.fork()
if child == 0:
    os.close(1)
    started.write_text(str(time.monotonic()), encoding="utf-8")
    time.sleep(0.5)
    survived.write_text("survived", encoding="utf-8")
    os._exit(0)
deadline = time.monotonic() + 1
while not started.exists() and time.monotonic() < deadline:
    time.sleep(0.005)
os._exit(0 if started.exists() else 2)
"""
            self.assertEqual(
                bounded_command_output(
                    [
                        os.sys.executable,
                        "-c",
                        successful_parent,
                        str(successful_started),
                        str(successful_survived),
                    ],
                    timeout=1,
                ),
                "",
            )
            self.assertTrue(successful_started.is_file())
            successful_deadline = (
                float(successful_started.read_text(encoding="utf-8")) + 0.7
            )
            time.sleep(max(0, successful_deadline - time.monotonic()))
            self.assertFalse(successful_survived.exists())

            (root / "a").touch()
            (root / "b").mkdir()
            (root / "c").symlink_to(root / "a")
            entries, truncated = bounded_directory_entries(root, 2)
            self.assertEqual(len(entries), 2)
            self.assertTrue(truncated)
            policy_root = root / "sudoers"
            policy_root.mkdir()
            for name in ["backup.bak", "editor~", "first", "second"]:
                (policy_root / name).touch()
            active = lambda name: "." not in name and not name.endswith("~")
            entries, truncated = bounded_directory_entries(policy_root, 2, active)
            self.assertEqual([entry.name for entry in entries], ["first", "second"])
            self.assertFalse(truncated)
            (policy_root / "extra.bak").touch()
            _, truncated = bounded_directory_entries(policy_root, 2, active)
            self.assertTrue(truncated)
            lines = root / "lines"
            lines.write_text("1\n2\n3\n", encoding="utf-8")
            retained, truncated = bounded_file_lines(lines, 32, 2)
            self.assertEqual(retained, ["1", "2"])
            self.assertTrue(truncated)
        pid = os.fork()
        if pid == 0:
            time.sleep(1)
            os._exit(0)
        self.assertIsNone(bounded_waitpid(pid, timeout=0.01))

    def test_bounded_command_cleanup_fails_closed(self):
        def fake_process(wait_result):
            read_descriptor, write_descriptor = os.pipe()
            os.write(write_descriptor, b"x")
            os.close(write_descriptor)
            process = mock.Mock()
            process.pid = 123
            process.stdout = os.fdopen(read_descriptor, "rb")
            if isinstance(wait_result, BaseException):
                process.wait.side_effect = wait_result
            else:
                process.wait.return_value = wait_result
            return process

        process = fake_process(subprocess.TimeoutExpired("fake", 1))
        with mock.patch.object(subprocess, "Popen", return_value=process), mock.patch.object(
            os, "killpg"
        ):
            with self.assertRaisesRegex(RuntimeError, "bounded command cleanup failed"):
                bounded_command_output(["fake"], maximum=0)

        process = fake_process(0)
        with mock.patch.object(subprocess, "Popen", return_value=process), mock.patch.object(
            os, "killpg", side_effect=PermissionError("denied")
        ):
            with self.assertRaisesRegex(RuntimeError, "bounded command cleanup failed"):
                bounded_command_output(["fake"], maximum=0)

    def test_bounded_waitpid_post_kill_reap_stays_bounded(self):
        with mock.patch.object(
            os, "waitpid", return_value=(0, 0)
        ) as waitpid, mock.patch.object(os, "kill") as kill, mock.patch.object(
            time, "monotonic", side_effect=[0, 2, 2, 4]
        ), mock.patch.object(time, "sleep"):
            self.assertIsNone(bounded_waitpid(123, timeout=1))
        self.assertEqual(
            waitpid.call_args_list,
            [mock.call(123, os.WNOHANG), mock.call(123, os.WNOHANG)],
        )
        kill.assert_called_once_with(123, signal.SIGKILL)

    def _filesystem_inventory(self, paths, owners, file, access, *, possible_root=(), ubuntu26=False):
        def metadata(path, *, follow_symlinks):
            self.assertFalse(follow_symlinks)
            if file == "absent":
                raise FileNotFoundError
            if file == "unavailable":
                raise PermissionError
            if file == "symlink":
                return mock.Mock(st_mode=stat.S_IFLNK, st_uid=1001)
            return mock.Mock(st_mode=stat.S_IFSOCK, st_uid={"root": 0, "nonroot": 1001}[file])

        table = b"Num RefCount Protocol Flags Type St Inode Path\n" + b"".join(
            b"0: 2 0 00010000 0001 01 %d %s\n" % (inode, path)
            for inode, path in enumerate(paths, 1)
        )
        rows, malformed = parse_unix_table(table)
        scan = (owners, set(possible_root), set(possible_root), [], set(), set(), 1, len(paths))
        helper = os.sys.modules[__name__]
        with mock.patch.object(helper, "_read_listener_tables", return_value=(rows, [], malformed, set(), set())), \
             mock.patch.object(helper, "_scan_process_owners", return_value=scan), \
             mock.patch.object(os, "stat", side_effect=metadata):
            inventory = observe_local_control_inventory(
                filesystem_socket_access=access, sleeper=lambda _: None, ubuntu26=ubuntu26
            )
        return validate_local_control_inventory(inventory, ubuntu26)

    def test_unrelated_nonroot_sockets_do_not_consume_runner_probes(self):
        unrelated = [f"/run/example-{n}.sock".encode() for n in range(MAX_UNIX_LISTENERS + 1)]
        required = b"/run/required.sock"
        user = self._private_owner(uid=1001, identity_complete=False)
        owners = {i: {"user": user} for i in range(1, len(unrelated) + 1)}
        owners[len(unrelated) + 1] = {"root": self._private_owner()}

        for ubuntu26 in (False, True):
            with self.subTest(ubuntu26=ubuntu26):
                access = mock.Mock(side_effect=lambda path: True if path == required else None)
                inventory = self._filesystem_inventory(
                    [*unrelated, required], owners, "nonroot", access, ubuntu26=ubuntu26
                )
                self.assertEqual(inventory["status"], "stable")
                self.assertEqual(access.call_args_list, [mock.call(required)] * 2)
                self.assertEqual(len(inventory["snapshot"]["unix_listeners"]), 1)

    def test_filesystem_socket_candidates_match_agent(self):
        fixtures = pathlib.Path(__file__).resolve().parents[2] / "tests/fixtures/unix-socket-probes.json"
        for case in json.loads(fixtures.read_text(encoding="utf-8")):
            with self.subTest(**case):
                owner = self._private_owner(uid=0 if case["root_owner"] else 1001)
                access = mock.Mock(return_value=None)
                inventory = self._filesystem_inventory(
                    [b"/run/example.sock"], {1: {"holder": owner}}, case["file"], access,
                    possible_root=(1,) if case["unresolved_root"] else (),
                )
                snapshot = inventory["snapshot"]
                # A missing path needs no runner call. All other candidates must
                # fail closed on unknown metadata or an inconclusive access check.
                absent = case["file"] == "absent"
                failed = case["candidate"] and not absent
                self.assertEqual(inventory["status"], "unavailable" if failed else "stable")
                self.assertEqual(snapshot["reachability_complete"], not failed)
                self.assertEqual(snapshot["ownership_complete"], not failed)
                self.assertEqual(
                    snapshot["inaccessible_root_filesystem_listener_count"], int(case["candidate"] and absent)
                )
                self.assertEqual(access.called, case["candidate"] and case["file"] in {"root", "nonroot"})

    def test_nonroot_symlink_is_not_a_socket(self):
        access = mock.Mock(return_value=True)
        inventory = self._filesystem_inventory(
            [b"/run/example.sock"], {1: {"user": self._private_owner(uid=1001)}}, "symlink", access
        )
        self.assertEqual(inventory["status"], "unavailable")
        access.assert_not_called()

    def test_retained_sockets_require_root_owned_files(self):
        for path in (os.fsencode(ACPID_SOCKET_PATH), b"/run/systemd/io.systemd.Manager"):
            for file in ("absent", "nonroot"):
                access = mock.Mock(return_value=False)
                inventory = self._filesystem_inventory(
                    [path], {1: {"user": self._private_owner(uid=1001)}}, file, access, ubuntu26=True
                )
                self.assertEqual(inventory["status"], "unavailable")
                access.assert_not_called()

    def test_inaccessible_filesystem_candidates_are_bounded_before_probing(self):
        for extra in (0, 1):
            paths = [f"/run/example-{n}.sock".encode() for n in range(MAX_FILESYSTEM_PROBES + extra)]
            owners = {i: {"root": self._private_owner()} for i in range(1, len(paths) + 1)}
            access = mock.Mock(return_value=False)
            inventory = self._filesystem_inventory(paths, owners, "root", access)
            self.assertEqual(inventory["status"], "bounds_exceeded" if extra else "stable")
            self.assertEqual(inventory["snapshot"]["bounds_exceeded"], ["filesystem_probes"] if extra else [])
            self.assertEqual(access.call_count, 2 * MAX_FILESYSTEM_PROBES)

    def test_reachable_listeners_still_have_their_own_bound(self):
        paths = [f"/run/example-{n}.sock".encode() for n in range(MAX_UNIX_LISTENERS + 1)]
        owners = {i: {"root": self._private_owner()} for i in range(1, len(paths) + 1)}
        access = mock.Mock(return_value=True)
        inventory = self._filesystem_inventory(paths, owners, "root", access)
        self.assertEqual(inventory["status"], "bounds_exceeded")
        self.assertEqual(inventory["snapshot"]["bounds_exceeded"], ["unix_listeners"])
        self.assertEqual(access.call_count, 2 * len(paths))

    def test_filesystem_socket_reachability_uses_runner_access(self):
        metadata = mock.Mock(st_mode=stat.S_IFSOCK | 0o660, st_uid=0)
        self.assertEqual(_filesystem_socket_access(b"/run/example.sock", "root", lambda _: False), "unreachable")
        self.assertEqual(_filesystem_socket_access(b"/run/example.sock", "root", None), "unavailable")

        unix = (
            b"Num RefCount Protocol Flags Type St Inode Path\n"
            b"0: 2 0 00010000 0001 01 42 /run/example.sock\n"
        )

        owner = self._private_owner()
        scan = ({42: {("root",): owner}}, set(), set(), [], set(), set(), 1, 1)
        with mock.patch.object(
            os.sys.modules[__name__], "_scan_process_owners", return_value=scan
        ), mock.patch.object(
            os.sys.modules[__name__], "_bounded_read", return_value=unix
        ), mock.patch.object(
            os.sys.modules[__name__], "_read_tcp_listeners", return_value=[]
        ), mock.patch.object(os, "stat", side_effect=FileNotFoundError("gone")):
            absent = _collect_snapshot(pathlib.Path("/proc"))

        self.assertEqual(absent["unresolved_unix_listener_count"], 0)
        self.assertEqual(absent["inaccessible_root_filesystem_listener_count"], 1)
        self.assertEqual(absent["_unreachable_unix"][0]["access_state"], "absent_unreachable")
        self.assertNotIn("/run/example.sock", repr(absent["_unreachable_unix"]))

        with mock.patch.object(
            os.sys.modules[__name__], "_scan_process_owners", return_value=scan
        ), mock.patch.object(
            os.sys.modules[__name__], "_bounded_read", return_value=unix
        ), mock.patch.object(
            os.sys.modules[__name__], "_read_tcp_listeners", return_value=[]
        ), mock.patch.object(os, "stat", return_value=metadata):
            reachable = _collect_snapshot(
                pathlib.Path("/proc"), filesystem_socket_access=lambda _: True
            )
        self.assertNotEqual(absent, reachable)
        self.assertEqual(len(_public_snapshot(reachable)["unix_listeners"]), 1)

    def test_abstract_listener_without_an_owner_is_unresolved(self):
        unix = (
            b"Num RefCount Protocol Flags Type St Inode Path\n"
            b"0: 2 0 00010000 0001 01 42 @example\n"
        )

        empty_scan = ({}, set(), set(), [], set(), set(), 1, 0)
        with mock.patch.object(
            os.sys.modules[__name__], "_scan_process_owners", return_value=empty_scan
        ), mock.patch.object(
            os.sys.modules[__name__], "_bounded_read", return_value=unix
        ), mock.patch.object(
            os.sys.modules[__name__], "_read_tcp_listeners", return_value=[]
        ):
            private = _collect_snapshot(pathlib.Path("/proc"))

        self.assertEqual(private["unresolved_unix_listener_count"], 1)
        public = _public_snapshot(private)
        self.assertEqual(public["scan_status"], "unavailable")
        self.assertFalse(public["reachability_complete"])
        self.assertEqual(public["unix_listeners"], [])

    def test_excluded_unix_churn_remains_private_without_destabilizing_observation(self):
        metadata = mock.Mock(st_mode=stat.S_IFSOCK | 0o660, st_uid=0)

        def collect(inode, pin, reachable=False):
            unix = (
                b"Num RefCount Protocol Flags Type St Inode Path\n"
                + f"0: 2 0 00010000 0001 01 {inode} /run/example.sock\n".encode()
            )

            owner = self._private_owner(pin=pin)
            scan = (
                {inode: {("root",): owner}},
                set(),
                set(),
                [],
                set(),
                set(),
                1,
                1,
            )
            with mock.patch.object(
                os.sys.modules[__name__], "_scan_process_owners", return_value=scan
            ), mock.patch.object(
                os.sys.modules[__name__], "_bounded_read", return_value=unix
            ), mock.patch.object(
                os.sys.modules[__name__], "_read_tcp_listeners", return_value=[]
            ), mock.patch.object(os, "stat", return_value=metadata):
                return _collect_snapshot(
                    pathlib.Path("/proc"), filesystem_socket_access=lambda _: reachable
                )

        first = collect(42, (10, 100, 1, 2))
        changed_inode = collect(43, (10, 100, 1, 2))
        changed_owner = collect(42, (11, 101, 1, 2))
        changed_count = copy.deepcopy(first)
        changed_count["inaccessible_root_filesystem_listener_count"] += 1
        self.assertEqual(_public_snapshot(first), _public_snapshot(changed_inode))
        self.assertEqual(_public_snapshot(first), _public_snapshot(changed_owner))
        self.assertNotEqual(first, changed_inode)
        self.assertNotEqual(first, changed_owner)

        for changed in (changed_inode, changed_owner, changed_count):
            with self.subTest(changed=changed):
                self.assertEqual(
                    _security_relevant_private_stability_key(first),
                    _security_relevant_private_stability_key(changed),
                )
                samples = iter((first, changed))
                inventory = observe_local_control_inventory(
                    sample=lambda: next(samples), sleeper=lambda _: None
                )
                self.assertEqual(inventory["status"], "stable")
                self.assertTrue(inventory["stable"])
                self.assertEqual(inventory["attempts"], 1)
                encoded = json.dumps(inventory, sort_keys=True)
                self.assertNotIn("_socket_inode", encoded)
                self.assertNotIn("_process_pins", encoded)
                validate_local_control_inventory(inventory)

        reachable = collect(42, (10, 100, 1, 2), reachable=True)
        self.assertNotEqual(
            _security_relevant_private_stability_key(first),
            _security_relevant_private_stability_key(reachable),
        )
        samples = iter([first, reachable] * STABILITY_ATTEMPTS)
        inventory = observe_local_control_inventory(
            sample=lambda: next(samples), sleeper=lambda _: None
        )
        self.assertEqual(inventory["status"], "unstable")
        self.assertFalse(inventory["stable"])

    def test_unresolved_listener_details_remain_fail_closed(self):
        first = self._private_snapshot(
            unresolved_unix_listener_count=1,
            _unresolved_unix=[{"_socket_inode": 42}],
        )
        changed = self._private_snapshot(
            unresolved_unix_listener_count=1,
            _unresolved_unix=[{"_socket_inode": 43}],
        )
        self.assertEqual(
            _security_relevant_private_stability_key(first),
            _security_relevant_private_stability_key(changed),
        )
        samples = iter((first, changed))
        inventory = observe_local_control_inventory(
            sample=lambda: next(samples), sleeper=lambda _: None
        )
        self.assertEqual(inventory["status"], "unavailable")
        self.assertFalse(inventory["snapshot"]["reachability_complete"])
        validate_local_control_inventory(inventory)

    def test_security_relevant_private_changes_remain_unstable(self):
        first = self._private_snapshot(
            root_container_processes=[
                {
                    "uid": 0,
                    "executable_basename": "dockerd",
                    "canonical_executable": "/usr/bin/dockerd",
                    "unified_cgroup": "/system.slice/docker.service",
                    "_process_pin": (20, 200, 3, 4),
                }
            ],
            unix_listeners=[
                {
                    "_socket_inode": 42,
                    "socket_type": "stream",
                    "name_kind": "filesystem",
                    "name_sha256": "a" * 64,
                    "runner_reachable": True,
                    "owners": [self._private_owner()],
                    "ownership_complete": True,
                }
            ],
            tcp_listeners=[
                {
                    "_socket_inode": 43,
                    "_socket_uid": 0,
                    "family": "ipv4",
                    "bind_class": "loopback",
                    "port": 8080,
                    "owners": [self._private_owner()],
                    "ownership_complete": True,
                }
            ],
        )
        changes = {
            "reachable Unix inode": lambda value: value["unix_listeners"][0].__setitem__(
                "_socket_inode", 44
            ),
            "reachable Unix owner": lambda value: value["unix_listeners"][0][
                "owners"
            ][0]["_process_pins"].__setitem__(0, (11, 101, 1, 2)),
            "root TCP inode": lambda value: value["tcp_listeners"][0].__setitem__(
                "_socket_inode", 44
            ),
            "root TCP owner": lambda value: value["tcp_listeners"][0]["owners"][
                0
            ].__setitem__("_executable_path_fingerprint", "c" * 64),
            "root container identity": lambda value: value[
                "root_container_processes"
            ][0].__setitem__("_process_pin", (21, 201, 3, 4)),
            "unresolved listener": lambda value: value.__setitem__(
                "unresolved_unix_listener_count", 1
            ),
            "acquisition failure": lambda value: value["_unavailable_inputs"].append(
                "proc"
            ),
            "collection bound": lambda value: value["_bounds_exceeded"].append(
                "unix_listeners"
            ),
            "malformed input": lambda value: value.__setitem__("malformed_row_count", 1),
        }
        for label, mutate in changes.items():
            with self.subTest(change=label):
                changed = copy.deepcopy(first)
                mutate(changed)
                self.assertNotEqual(
                    _security_relevant_private_stability_key(first),
                    _security_relevant_private_stability_key(changed),
                )
                samples = iter([first, changed] * STABILITY_ATTEMPTS)
                inventory = observe_local_control_inventory(
                    sample=lambda: next(samples), sleeper=lambda _: None
                )
                self.assertEqual(inventory["status"], "unstable")
                self.assertFalse(inventory["stable"])
                self.assertEqual(inventory["attempts"], STABILITY_ATTEMPTS)


def main(arguments):
    if arguments == ["--self-test"]:
        program = unittest.main(argv=[__file__], exit=False)
        return 0 if program.result.wasSuccessful() else 1
    raise SystemExit("usage: host_observation.py --self-test")


if __name__ == "__main__":
    raise SystemExit(main(os.sys.argv[1:]))
