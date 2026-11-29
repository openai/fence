"""Disposable hosted canaries only. Never imported or run by the Fence Action."""

import ctypes
import errno
import fcntl
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
from contextlib import ExitStack, contextmanager

MANAGER = "/run/systemd/io.systemd.Manager"


def manager_failure(output: bytes) -> bool:
    if len(output) > 16384:
        return False
    try:
        first, last = [json.loads(line) for line in output.splitlines()]
        invocation = first["_SYSTEMD_INVOCATION_ID"]
        if not re.fullmatch("[0-9a-f]{32}", invocation) or invocation != last["_SYSTEMD_INVOCATION_ID"]:
            return False
        messages = [row["MESSAGE"] for row in (first, last)]
        drift, failure = map(json.loads, messages)
        # Native JSON is compact. Reject repeated fields and ambiguous records.
        if [json.dumps(doc, separators=(",", ":")) for doc in (drift, failure)] != messages:
            return False
        return (drift == {"fence_local_control_drift": {
            "startup_check": "initial_inventory", "drift_detail": ["inventory_unix_other"],
            "unix_mismatch": [["manager", "instance_count"]],
            "manager_binding": "one_matches", "manager_owner": "reviewed_only",
        }} and type(failure["schema_version"]) is int and failure["schema_version"] == 1
            and failure["command"] == "run" and failure["status"] == "error"
            and failure["error"]["code"] == "local_control_inventory_additive_drift")
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


def matching_failure(unit: str) -> bool:
    if not re.fullmatch(r"fence-fence-[0-9]{1,20}-[0-9]{1,20}\.service", unit):
        return False
    return manager_failure(unit_messages(unit))


def unit_messages(unit: str) -> bytes:
    try:
        # The third record detects duplicates. Read only the root service's output.
        result = subprocess.run([
            "/usr/bin/journalctl", "--system", "--boot", "--quiet", "--no-pager",
            "--lines=3", "--output=json", "--output-fields=MESSAGE,_SYSTEMD_INVOCATION_ID",
            "_SYSTEMD_UNIT=" + unit, "_UID=0", "_TRANSPORT=stdout",
        ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
        return result.stdout if result.returncode == 0 else b""
    except (OSError, subprocess.TimeoutExpired):
        return b""


def _manager_inodes(data):
    lines = data.splitlines()
    if (len(data) > 1024 * 1024 or not data.endswith(b"\n") or
            lines[0].split() != b"Num RefCount Protocol Flags Type St Inode Path".split()):
        raise ValueError
    found = set()
    for line in lines[1:]:
        row = line.split(None, 7)
        if len(row) < 7:
            raise ValueError
        if len(row) == 7 or row[7] != os.fsencode(MANAGER):
            continue
        if not int(row[3], 16) & 0x10000:
            continue
        if row[4:6] != [b"0001", b"01"] or not row[6].isdigit():
            raise ValueError
        inode = int(row[6])
        if inode == 0 or inode in found or len(found) >= 40:
            raise ValueError
        found.add(inode)
    if len(found) < 2:
        raise ValueError
    return found


def _manager_snapshot():
    exe = os.stat("/proc/1/exe")
    if (os.readlink("/proc/1/exe") != "/usr/lib/systemd/systemd" or
            os.stat("/proc/1").st_uid != 0 or
            not os.path.samestat(exe, os.stat("/usr/lib/systemd/systemd"))):
        raise ValueError
    with open("/proc/1/cgroup", "rb") as unit:
        if unit.read(256) != b"0::/init.scope\n":
            raise ValueError
    with open("/proc/net/unix", "rb") as table:
        expected = _manager_inodes(table.read(1024 * 1024 + 1))
    names = {f"socket:[{inode}]": inode for inode in expected}
    selected = {}
    with os.scandir("/proc/1/fd") as entries:
        for i, item in enumerate(entries):
            if i >= 2048:
                raise ValueError
            inode = names.get(os.readlink(item.path))
            if inode is not None:
                fd = int(item.name)
                selected[inode] = min(fd, selected.get(inode, fd))
    if selected.keys() != expected:
        raise ValueError
    return exe.st_dev, exe.st_ino, selected


def _backing_fd(listener):
    if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM or
            listener.getsockname() != MANAGER or
            listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
        raise ValueError
    # Linux SIOCUNIXFILE returns a close-on-exec O_PATH handle to the bound object.
    return fcntl.ioctl(listener, 0x89E0)


def pin_binding(pidfd, number, meta):
    if not stat.S_ISSOCK(meta.st_mode) or socket.getdefaulttimeout() is not None:
        raise ValueError
    borrowed = ctypes.CDLL(None).pidfd_getfd(pidfd, number, 0)
    if borrowed < 0:
        raise ValueError
    try:
        if not os.path.samestat(meta, os.fstat(borrowed)):
            raise ValueError
        listener = socket.socket(fileno=borrowed)
        try:
            return _backing_fd(listener)
        finally:
            listener.detach()
    finally:
        os.close(borrowed)


@contextmanager
def manager_backings():
    before = _manager_snapshot()
    with ExitStack() as handles:
        backings = []
        pidfd = os.pidfd_open(1)
        try:
            for inode, number in before[2].items():
                meta = os.stat(f"/proc/1/fd/{number}")
                if meta.st_ino != inode:
                    raise ValueError
                fd = pin_binding(pidfd, number, meta)
                handles.callback(os.close, fd)
                backings.append(fd)
        finally:
            os.close(pidfd)
        yield backings
        if _manager_snapshot() != before:
            raise ValueError


def writable(fd):
    # AT_EMPTY_PATH | AT_EACCESS. A failed lookup through a private parent
    # directory must never masquerade as denial on the backing object.
    access = ctypes.CDLL(None, use_errno=True).faccessat
    flags = 0x1000 | 0x200
    if access(fd, b"", os.F_OK, flags) != 0:
        raise ValueError
    if access(fd, b"", os.W_OK, flags) == 0:
        return True
    if ctypes.get_errno() == errno.EACCES:
        return False
    raise ValueError


def runner_access(visible, extras):
    user = pwd.getpwnam("runner")
    uid, gid = user.pw_uid, user.pw_gid
    if not uid or not gid or (str(uid), str(gid)) != (os.getenv("SUDO_UID"), os.getenv("SUDO_GID")):
        raise ValueError
    groups = os.getgrouplist("runner", gid)
    child = os.fork()
    if not child:
        try:
            os.setgroups(groups)
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            # Never expose private descriptors to another runner process.
            if ctypes.CDLL(None).prctl(3, 0, 0, 0, 0) not in (0, 2):  # PR_GET_DUMPABLE
                os._exit(1)
            with open("/proc/self/status") as status:
                caps = re.search(r"^CapEff:\s*(\w+)$", status.read(16384), re.MULTILINE)
            if not caps or int(caps[1], 16) or not writable(visible):
                os._exit(1)
            results = [writable(fd) for fd in extras]
            if not writable(visible):
                os._exit(1)
            os._exit(11 if any(results) else 10)
        except BaseException:
            os._exit(1)
    _, status = os.waitpid(child, 0)
    code = os.waitstatus_to_exitcode(status)
    if code not in (10, 11):
        raise ValueError
    return "all_denied" if code == 10 else "any_writable"


def identity(meta):
    if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != 0 or meta.st_ino == 0:
        raise ValueError
    return (meta.st_dev, meta.st_ino, meta.st_nlink, meta.st_gid, meta.st_mode, meta.st_ctime_ns)


def check_backings(fds):
    visible = identity(os.lstat(MANAGER))
    before = [identity(os.fstat(fd)) for fd in fds]
    if (len(fds) < 2 or visible[2] != 1 or before.count(visible) != 1 or
            len({item[:2] for item in before}) != len(before)):
        raise ValueError
    current = fds[before.index(visible)]
    extras = [fd for fd in fds if fd != current]
    access = runner_access(current, extras)
    linked = any(item[2] for item in before if item != visible)
    if visible != identity(os.lstat(MANAGER)) or before != [identity(os.fstat(fd)) for fd in fds]:
        raise ValueError
    return access, "any_linked" if linked else "all_unlinked"


def observe(unit):
    stage = "failure_gate"
    try:
        if not matching_failure(unit):
            raise ValueError
        stage = "backing_handles"
        with manager_backings() as fds:
            stage = "permission_check"
            access, links = check_backings(fds)
            stage = "inventory_recheck"
        return f"manager_extra_access={access}; manager_extra_links={links}; manager_probe=complete"
    except Exception:
        return f"manager_extra_access=unverified; manager_extra_links=unverified; manager_probe={stage}"


if __name__ == "__main__":
    if os.geteuid() or os.getenv("SUDO_USER") != "runner" or len(sys.argv) != 2:
        sys.exit(1)
    print(observe(sys.argv[1]))
