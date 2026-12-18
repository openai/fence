"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { integrationDiagnostics } = require("./integration_diagnostics.cts");
const { LOCAL_CONTROL_SCAN_ATTEMPTS } = require("../../action/lib.cts");

const captured = (stdout: string) => ({ stdout, error: false, status: 0 });
const status = captured("ActiveState=failed\nMainPID=49812\nResult=private_fixture\nOther=private_fixture");
const fatal = (code = "local_control_inventory_unavailable") => JSON.stringify({
  schema_version: 1, command: "run", status: "error", error: { code, message: "private_fixture" },
});
const scan = (fields: object = {}) => JSON.stringify({ fence_local_control: {
  status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [],
  startup_check: "initial_inventory",
  ownership_detail: ["observed_ownership_incomplete", "identity_not_reviewed", "tcp_socket_check_failed", "executable_unverified"],
  tcp_mismatch: ["loopback", "other", "unreviewed_executable"], ...fields,
} });
const summarize = (lines: string[], selected = false) =>
  integrationDiagnostics(status, captured(lines.join("\n")), selected);

test("integration logs retain only reviewed service state, failure and scan labels", () => {
  const result = summarize(["::error::private_fixture", scan({ path: "private_fixture" }), fatal()]);
  assert.deepEqual(result.unit_state, { ActiveState: "failed" });
  assert.deepEqual(result.service_error_codes, ["local_control_inventory_unavailable"]);
  assert.match(result.service_diagnostic, /attempts=1; unavailable=socket_ownership; bounds=none; startup_check=initial_inventory;/);
  assert.match(result.service_diagnostic, /ownership_detail=observed_ownership_incomplete,identity_not_reviewed,tcp_socket_check_failed,executable_unverified; tcp_mismatch=loopback\/other\/unreviewed_executable/);
  assert.doesNotMatch(JSON.stringify(result), /private_fixture|49812|::error/);
});

test("Unix service evidence is retained only with a matching owner failure", () => {
  const fields = {
    ownership_detail: ["observed_ownership_incomplete", "identity_not_reviewed", "unix_socket_check_failed", "executable_unverified"],
    unix_owner: ["other", "unreviewed_executable"], unix_service: ["fixture", "timeout"],
  };
  const result = summarize([scan(fields), fatal()]);
  assert.match(result.service_diagnostic, /unix_owner=other\/unreviewed_executable; unix_service=fixture\/timeout/);
  for (const value of [scan({ ...fields, unix_service: ["fixture", "private_fixture"] }), scan({ unix_service: fields.unix_service })]) {
    assert.doesNotMatch(summarize([value, fatal()]).service_diagnostic, /unix_service|private_fixture/);
  }
});

test("probe and hosted timeout details use the native Action checks", () => {
  const probe = scan({ unavailable_inputs: ["socket_ownership", "unix_reachability"], socket_probe_failure: "probe_timeout" });
  const reason = summarize([probe, fatal()]).service_diagnostic;
  assert.match(reason, /socket_probe_failure=probe_timeout/);
  assert.doesNotMatch(reason, /startup_check|tcp_mismatch/);
  const hosted = scan({ attempts: LOCAL_CONTROL_SCAN_ATTEMPTS, ownership_detail: ["hosted_listener_timeout"],
    hosted_listener_after_timeout: "still_absent" });
  assert.match(summarize([hosted, fatal()]).service_diagnostic,
    /ownership_detail=hosted_listener_timeout; hosted_listener_after_timeout=still_absent/);
});

test("an ambiguous or unrelated scan cannot explain the fatal error", () => {
  for (const lines of [
    [scan(), scan(), fatal()], [fatal(), scan()], [scan(), fatal("local_control_inventory_unstable")],
    [scan().replace('"attempts":1', '"attempts":2,"attempts":1'), fatal()],
    [scan({ path: "x".repeat(4096) }), fatal()], [scan({ startup_check: "private_fixture\n::error::" }), fatal()],
    [scan({ ownership_detail: ["private_fixture"] }), fatal()],
  ]) {
    const result = summarize(lines);
    assert.equal(result.service_error_codes.length, 1);
    assert.doesNotMatch(result.service_diagnostic, /startup_check|ownership_detail|tcp_mismatch|private_fixture/);
  }
});

test("a standalone scan is only a selected-profile worker diagnostic", () => {
  for (const lines of [[], [scan()], [scan(), fatal(), fatal()], [scan(), fatal("private_fixture")], ["{"]]) {
    assert.deepEqual(summarize(lines).service_error_codes, []);
    assert.equal(summarize(lines).service_diagnostic, undefined);
  }
  assert.match(summarize([scan()], true).service_diagnostic, /startup_check=initial_inventory/);
  assert.equal(summarize([scan(), scan()], true).service_diagnostic, undefined);
  assert.equal(summarize([scan(), fatal("private_fixture")], true).service_diagnostic, undefined);
});

test("failed captures never forward partial output", () => {
  for (const failure of [{ error: true }, { status: 1 }]) {
    const result = integrationDiagnostics({ ...status, ...failure }, {
      ...captured([scan(), fatal()].join("\n")), ...failure,
    }, false);
    assert.deepEqual(result, { unit_state: {}, service_error_codes: [], service_diagnostic: undefined });
  }
});
