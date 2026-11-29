"""Unit tests and a separate disposable-host fixture for the optional probe."""

import errno
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("manager_extra_access.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class FailureGateTest(unittest.TestCase):
    def test_unique_manager_failure(self):
        def entry(document):
            return json.dumps({
                "_SYSTEMD_INVOCATION_ID": "1" * 32,
                "MESSAGE": json.dumps(document, separators=(",", ":")),
            }).encode() + b"\n"

        drift = entry({"fence_local_control_drift": {
            "startup_check": "initial_inventory", "drift_detail": ["inventory_unix_other"],
            "unix_mismatch": [["manager", "instance_count"]],
            "manager_binding": "one_matches", "manager_owner": "reviewed_only",
        }})
        error = entry({"schema_version": 1, "command": "run", "status": "error",
                       "error": {"code": "local_control_inventory_additive_drift"}})
        valid = drift + error
        self.assertTrue(probe.manager_failure(valid))
        for invalid in (b"", error, error + drift, drift + valid, valid[:40],
                        drift + error.replace(b"1" * 32, b"2" * 32), valid + b" " * 16384):
            self.assertFalse(probe.manager_failure(invalid))
        for field in (b"initial_inventory", b"instance_count", b"one_matches",
                      b"reviewed_only", b"additive_drift"):
            self.assertFalse(probe.manager_failure(valid.replace(field, b"unverified")))
        self.assertFalse(probe.matching_failure("fence-fence-1-2.service*"))


class ManagerInventory(unittest.TestCase):
    def test_exact_distinct_manager_stream_listeners(self):
        header = b"Num RefCount Protocol Flags Type St Inode Path\n"
        row = b"0: 02 00000000 00010000 0001 01 %d " + probe.MANAGER.encode() + b"\n"
        pair = header + row % 1 + row % 2
        unrelated = (row % 3).replace(b"\n", b".other\n")
        connected = (row % 4).replace(b"00010000", b"00000000")
        self.assertEqual(probe._manager_inodes(pair + unrelated + connected), {1, 2})
        for invalid in (
            b"", pair[:-1], pair[len(header):], header + row % 1, pair + row % 1,
            pair + row % 0, pair + (row % 3).replace(b"0001 01", b"0005 01"),
            header + b"".join(row % i for i in range(1, 42)),
        ):
            with self.assertRaises(ValueError):
                probe._manager_inodes(invalid)


class AccessTest(unittest.TestCase):
    def test_only_explicit_write_denial_counts(self):
        with patch.object(probe.ctypes, "CDLL") as libc, patch.object(probe.ctypes, "get_errno") as error:
            access = libc.return_value.faccessat
            access.side_effect = [0, -1]
            error.return_value = errno.EACCES
            self.assertFalse(probe.writable(7))
            for calls, code in [([-1], errno.EACCES), ([0, -1], errno.EBADF), ([0, -1], errno.EPERM)]:
                access.side_effect = calls
                error.return_value = code
                with self.assertRaises(ValueError):
                    probe.writable(7)

    def test_other_failures_skip_and_probe_errors_never_leak(self):
        with patch.object(probe, "manager_backings", side_effect=OSError("private")) as handles:
            self.assertEqual(probe.observe("invalid"), "manager_extra_access=unverified; "
                             "manager_extra_links=unverified; manager_probe=failure_gate")
            handles.assert_not_called()
            with patch.object(probe, "matching_failure", return_value=True):
                self.assertEqual(probe.observe("test"), "manager_extra_access=unverified; "
                                 "manager_extra_links=unverified; manager_probe=backing_handles")

    def test_changed_metadata_or_duplicate_binding_is_unverified(self):
        first, second = (1, 11, 1), (1, 12, 0)
        for evidence in ([first, first, first], [first, first, second, second]):
            with patch.object(probe.os, "lstat"), patch.object(probe.os, "fstat"), \
                    patch.object(probe, "identity", side_effect=evidence), \
                    patch.object(probe, "runner_access", return_value="all_denied"):
                with self.assertRaises(ValueError):
                    probe.check_backings([2, 3])


def hosted():
    # Use the real rejection from test-action-setup-failure to exercise the
    # journal transport without ever inspecting the actual system manager.
    data = probe.unit_messages("fence-action-startup-drift.service")
    if probe.manager_failure(data):
        raise ValueError
    first, last = [json.loads(line) for line in data.splitlines()]
    drift = json.loads(first["MESSAGE"])["fence_local_control_drift"]
    if drift["unix_mismatch"] != [["unknown", "unreviewed_key"]]:
        raise ValueError
    drift.update(startup_check="initial_inventory", unix_mismatch=[["manager", "instance_count"]],
                 manager_binding="one_matches", manager_owner="reviewed_only")
    first["MESSAGE"] = json.dumps({"fence_local_control_drift": drift}, separators=(",", ":"))
    if not probe.manager_failure((json.dumps(first) + "\n" + json.dumps(last)).encode()):
        raise ValueError
    print("Manager diagnostic journal verified", flush=True)

    # Only fixture permissions change. Include a private parent so pathname
    # lookup would falsely report denial even for the writable object.
    with tempfile.TemporaryDirectory(dir="/dev/shm") as directory:
        path = directory + "/socket"
        with patch.object(probe, "MANAGER", path), probe.ExitStack() as stack:
            pidfd = os.pidfd_open(os.getpid())
            stack.callback(os.close, pidfd)
            fds = []
            for mode in (0o600, 0o666, 0o666):
                listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                listener.bind(path)
                listener.listen(1)
                os.chmod(path, mode)
                fd = probe.pin_binding(pidfd, listener.fileno(), os.fstat(listener.fileno()))
                stack.callback(os.close, fd)
                fds.append(fd)
                if len(fds) == 1:
                    os.unlink(path)
                if len(fds) == 2:
                    os.rename(path, directory + "/alias")
            if probe.check_backings([fds[0], fds[2]]) != ("all_denied", "all_unlinked"):
                raise ValueError
            if probe.check_backings(fds) != ("any_writable", "any_linked"):
                raise ValueError
            os.unlink(directory + "/alias")
            if probe.check_backings(fds) != ("any_writable", "all_unlinked"):
                raise ValueError
            os.chmod(path, 0o600)
            with unittest.TestCase().assertRaises(ValueError):
                probe.check_backings(fds)
    print("Manager diagnostic access controls verified")


if __name__ == "__main__":
    if sys.argv[1:] == ["--hosted"]:
        hosted()
    else:
        unittest.main()
