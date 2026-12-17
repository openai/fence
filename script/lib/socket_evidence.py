"""Unprivileged hosted acceptance probes for sockets restricted by Fence."""

import errno
import hashlib
import json
import os
import pwd
import socket
import stat
import sys

from host_observation import (
    ACPID_SOCKET_NAME,
    ACPID_SOCKET_PATH,
    MAX_SCHEMA4_OUTPUT_BYTES,
    UBUNTU_LAYOUTS,
    _bounded_read,
    can_defer_hosted_ownership,
    read_ubuntu_version,
    validate_schema4_observation,
)

UBUNTU26_SENTINELS = (
    ("SSH", "/run/ssh-unix-local/socket"),
    ("DNS", "/run/systemd/resolve/io.systemd.Resolve"),
    ("authorization", "/run/polkit/agent-helper.socket"),
)


def observed_acpi(version, mode, report):
    try:
        path = os.path.join(os.environ["RUNNER_TEMP"], "fence-hosted-runner-observation.json")
        observation = json.loads(_bounded_read(path, MAX_SCHEMA4_OUTPUT_BYTES))
        host = validate_schema4_observation(observation)["host"]
        if host["os_version_id"] != version:
            raise SystemExit("Ubuntu release changed since socket observation")
        inventory = observation["local_control_inventory"]
        snapshot = inventory["snapshot"]
        if inventory["status"] != "stable":
            if not can_defer_hosted_ownership(observation, additional=True):
                raise SystemExit("incomplete original socket observation")
            # Rollback compares Unix state outside the guard lifetime. A live
            # Action must have resolved the deferred check in the resident.
            if mode != "rollback":
                if not isinstance(report, dict):
                    raise SystemExit("missing native isolation evidence")
                if any(not row["ownership_complete"] for row in snapshot["tcp_listeners"]) and (
                        report.get("cloud") != "azure" or report.get("hosted_egress_active") is not True):
                    raise SystemExit("native hosted isolation was not verified")
                if any(not row["ownership_complete"] for row in snapshot["unix_listeners"]) and (
                        report.get("additional_unix_sockets") is not True):
                    raise SystemExit("additional socket verification was not confirmed")
        rows = [row for row in snapshot["unix_listeners"] if row["name_sha256"] == ACPID_SOCKET_NAME]
        if len(rows) > 1 or (rows and rows[0]["instances"] != 1):
            raise SystemExit("ambiguous original ACPI observation")
        if rows:
            return True
        try:
            os.lstat(ACPID_SOCKET_PATH)
        except FileNotFoundError:
            return False
        raise SystemExit("unexpected ACPI socket")
    except (KeyError, OSError, TypeError, ValueError):
        raise SystemExit("could not verify original socket observation") from None


def original_socket_identity(path):
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        metadata = os.fstat(fd)
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            (mount_id,) = [int(line.split()[1]) for line in info if line.startswith("mnt_id:")]
        identity = (mount_id, metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_gid, metadata.st_mode)
        return metadata, repr(identity).encode("ascii")
    finally:
        os.close(fd)


def check_sockets(mode, report=None):
    version = read_ubuntu_version()
    layout = UBUNTU_LAYOUTS[version]
    runner_uid = pwd.getpwnam("runner").pw_uid
    if os.geteuid() != runner_uid or runner_uid == 0:
        raise SystemExit("socket checks must run as the workflow user")
    sentinels = UBUNTU26_SENTINELS if layout == "ubuntu26" else ()
    acpi = observed_acpi(version, mode, report)
    if acpi:
        sentinels += (("ACPI", ACPID_SOCKET_PATH),)
    digest = hashlib.sha256()
    for service, path in sentinels:
        try:
            if mode == "rollback":
                metadata, identity = original_socket_identity(path)
                if stat.S_IMODE(metadata.st_mode) != 0o666:
                    raise SystemExit(f"unexpected original {service} socket mode")
                digest.update(identity)
            else:
                metadata = os.lstat(path)
            if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid == runner_uid:
                raise SystemExit(f"unexpected {service} socket identity")
            if service == "ACPI" and (metadata.st_uid != 0 or metadata.st_gid != 0):
                raise SystemExit("unexpected ACPI ownership")
            if mode != "block" and not os.access(path, os.R_OK | os.W_OK, effective_ids=True):
                raise SystemExit(f"workflow access to the {service} socket was lost")
            if mode == "block" or service == "ACPI":
                expected_mode, result = (0o600, errno.EACCES) if mode == "block" else (0o666, 0)
                if stat.S_IMODE(metadata.st_mode) != expected_mode:
                    raise SystemExit(f"unexpected {service} socket permissions")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(1)
                    if client.connect_ex(path) != result:
                        raise SystemExit(f"unexpected workflow access to the {service} socket")
        except (OSError, ValueError):
            raise SystemExit(f"could not inspect the {service} socket") from None
    print("ACPI socket access verified" if acpi else "ACPI socket absent", file=sys.stderr)
    if mode == "rollback":
        print(f"{layout}:{digest.hexdigest()}")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"audit", "block", "rollback"}:
        raise SystemExit("expected audit, block, or rollback")
    check_sockets(sys.argv[1])
