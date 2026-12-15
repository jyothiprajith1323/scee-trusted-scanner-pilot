export const maxReportBytes = 128 * 1024;
const maxFindings = 256;
const sha = /^[a-f0-9]{40}$/;
const rules = Object.freeze({
  'SCEE-SEC-001': ['high', 'secret', 'Credential pattern'],
  'SCEE-SEC-002': ['medium', 'secret', 'Literal credential assignment'],
  'SCEE-SEC-003': ['low', 'configuration', 'Sensitive configuration present'],
  'SCEE-NPM-001': ['medium', 'lifecycle', 'Network indicator in lifecycle script'],
  'SCEE-NPM-002': ['medium', 'lifecycle', 'Command construction indicator'],
  'SCEE-NPM-003': ['medium', 'lifecycle', 'Process execution indicator'],
  'SCEE-NPM-004': ['medium', 'lifecycle', 'Sensitive environment or filesystem indicator'],
  'SCEE-CI-001': ['high', 'workflow', 'Broad job token permissions'],
  'SCEE-CI-002': ['medium', 'workflow', 'Mutable external action reference'],
  'SCEE-CI-003': ['high', 'workflow', 'Event expression in a shell step'],
  'SCEE-CI-004': ['medium', 'workflow', 'Privileged trigger with declared write access'],
  'SCEE-CI-005': ['medium', 'workflow', 'Secret reference in shell source'],
  'SCEE-DEP-001': ['low', 'dependency', 'Incomplete integrity metadata'],
  'SCEE-DEP-002': ['low', 'dependency', 'Non-registry external source'],
  'SCEE-DEP-003': ['medium', 'dependency', 'Unresolved or unverified dependency declaration'],
  'SCEE-DEP-004': ['medium', 'secret', 'Credential-shaped URL user information'],
});
const coverageFields = ['captured', 'unavailable', 'sensitive', 'parseFailures'];
const coordinate = value => value === null || Number.isInteger(value) && value >= 1 && value <= 1_000_000;
const count = value => Number.isInteger(value) && value >= 0 && value <= 100_000;

function fields(value, names) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

// No arbitrary strings, paths, descriptions, excerpts, source records, or credentials
// cross this boundary. The full finding set is required; unknown rules fail closed.
export function validatePilotReport(bytes, expectedCommit) {
  if (!(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > maxReportBytes) return null;
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const value = JSON.parse(text);
    if (!fields(value, ['version', 'commit', 'coverage', 'findings']) || value.version !== 1 ||
        !sha.test(value.commit || '') || value.commit !== expectedCommit || !fields(value.coverage, coverageFields) ||
        !coverageFields.every(field => count(value.coverage[field])) || !Array.isArray(value.findings) ||
        value.findings.length > maxFindings) return null;
    if (value.findings.some(finding => !fields(finding, ['rule', 'line', 'column']) ||
        typeof finding.rule !== 'string' || !Object.hasOwn(rules, finding.rule) ||
        !coordinate(finding.line) || !coordinate(finding.column) ||
        (finding.line === null && finding.column !== null))) return null;
    // Persist only the canonical encoding; duplicate keys could otherwise hide raw
    // strings overwritten by JSON.parse while still surviving in the stored bytes.
    if (JSON.stringify(value) !== text) return null;
    return value;
  } catch { return null; }
}

export function projectPilotReport(report, commit) {
  const coverage = report?.static_coverage;
  if (report?.schema_version !== 1 || report.mode !== 'live' || report.vulnerabilities?.online_requested !== false ||
      coverage?.findings_omitted !== 0 || coverage.repository_changed !== false ||
      !Array.isArray(report.findings) || report.findings.length > maxFindings) return null;
  const bytes = new TextEncoder().encode(JSON.stringify({ version: 1, commit, coverage: {
    captured: coverage.captured_files, unavailable: coverage.unavailable_files,
    sensitive: coverage.unread_sensitive_files, parseFailures: coverage.parser_failures,
  }, findings: report.findings.map(finding => ({ rule: finding.rule?.id,
    line: finding.pointer?.line ?? null, column: finding.pointer?.column ?? null })) }));
  return validatePilotReport(bytes, commit) ? bytes : null;
}

export function describePilotReport(value) {
  return { ...value, findings: value.findings.map(finding => {
    const [severity, category, title] = rules[finding.rule];
    return { ...finding, severity, category, title };
  }) };
}
