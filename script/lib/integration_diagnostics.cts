"use strict";

const {
  captureServiceDiagnostics, fenceErrorCodeFromJournal, localControlDiagnosticFromJournal,
  parseServiceProperties, reportedStartupFailure,
} = require("../../action/main.cts");

type Capture = { status: number | null; error: boolean; stdout: string };

function integrationDiagnostics(status: Capture, journal: Capture, selectedProfile: boolean) {
  const unit = !status.error && status.status === 0 ? parseServiceProperties(status.stdout) : {};
  delete unit.MainPID;
  const output = !journal.error && journal.status === 0 ? journal.stdout : "";
  const lines = output.split(/\r?\n/);
  const errors = lines.filter((line) => fenceErrorCodeFromJournal(line));
  const scans = lines.filter((line) => line.includes('"fence_local_control"'));
  // Never join an ambiguous scan to a fatal error. Keep the recognized error itself.
  const scan = scans.length === 1 && canonicalRecord(scans[0], "fence_local_control") ? scans[0] : undefined;
  let failure;
  if (errors.length === 1 && canonicalRecord(errors[0])) {
    const preceding = lines.slice(0, lines.indexOf(errors[0])).filter((line) => canonicalRecord(line));
    const ambiguous = scans.length > 0 && (!scan || !preceding.includes(scan));
    failure = reportedStartupFailure(ambiguous ? errors[0] : [...preceding, errors[0]].join("\n"));
  }
  // The selected-profile test worker emits a native scan without a CLI error envelope.
  const observation = selectedProfile && !errors.length && scan ? localControlDiagnosticFromJournal(scan) : undefined;
  return {
    unit_state: unit,
    service_error_codes: failure ? [failure.code] : [],
    service_diagnostic: failure?.reason ?? observation,
  };
}

function canonicalRecord(line: string, field?: string): boolean {
  if (line.length > 4096) return false;
  try {
    const record = JSON.parse(line);
    return (!field || (Object.keys(record).length === 1 && Object.hasOwn(record, field))) &&
      JSON.stringify(record) === line;
  } catch {
    return false;
  }
}

if (require.main === module) {
  const { status, journal } = captureServiceDiagnostics(process.argv[2]);
  console.log(JSON.stringify(integrationDiagnostics(status, journal, process.argv[3] === "selected-profile")));
}

module.exports = { integrationDiagnostics };
