/**
 * Validate VulnBoard's security-findings export against the vendored v0.1
 * schemas (see test/schemas/security-findings/README.md) plus the cross-record
 * invariants that JSON Schema cannot express. Mirrors scripts/validate.py from
 * the upstream security-findings repository.
 */
import fs from 'fs';
import path from 'path';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';

const SCHEMA_DIR = path.join(__dirname, '../schemas/security-findings');

function loadSchema(name: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, name), 'utf8')) as Record<string, unknown>;
}

const findingSchema = loadSchema('finding.schema.json');
const evidenceSchema = loadSchema('evidence.schema.json');
const bundleSchema = loadSchema('bundle.schema.json');

const ajv = new Ajv2020({ allErrors: true, strict: false });
addFormats(ajv);
ajv.addSchema(findingSchema);
ajv.addSchema(evidenceSchema);
ajv.addSchema(bundleSchema);

const validateBundleSchema = ajv.getSchema(bundleSchema.$id as string);
const validateFindingSchema = ajv.getSchema(findingSchema.$id as string);
const validateEvidenceSchema = ajv.getSchema(evidenceSchema.$id as string);

if (!validateBundleSchema || !validateFindingSchema || !validateEvidenceSchema) {
  throw new Error('Could not compile vendored security-findings schemas');
}

function formatAjvErrors(errors: { instancePath?: string; message?: string }[] | null | undefined): string[] {
  return (errors ?? []).map((error) => `${error.instancePath || '$'}: ${error.message ?? 'invalid'}`);
}

const STATUS_KEYS = ['open', 'triaged', 'in_progress', 'resolved', 'accepted', 'false_positive'] as const;
const SEVERITY_KEYS = ['info', 'low', 'medium', 'high', 'critical'] as const;

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function validateFinding(document: unknown): string[] {
  const result = validateFindingSchema(document);
  return result ? [] : formatAjvErrors(validateFindingSchema.errors);
}

export function validateEvidence(document: unknown): string[] {
  const result = validateEvidenceSchema(document);
  return result ? [] : formatAjvErrors(validateEvidenceSchema.errors);
}

/** Cross-record checks: unique IDs, evidence references, finding_id links and summary counters. */
export function checkBundleInvariants(bundle: unknown): string[] {
  const errors: string[] = [];
  if (!isObject(bundle)) return ['$: expected a JSON object'];
  const findings = Array.isArray(bundle.findings) ? bundle.findings : [];
  const evidence = Array.isArray(bundle.evidence) ? bundle.evidence : [];

  const findingIds = findings.map((finding) => (isObject(finding) && typeof finding.id === 'string' ? finding.id : ''));
  const evidenceIds = evidence.map((record) => (isObject(record) && typeof record.id === 'string' ? record.id : ''));
  const duplicateFindings = [...new Set(findingIds.filter((id, index) => id && findingIds.indexOf(id) !== index))];
  for (const id of duplicateFindings) errors.push(`findings: duplicate id ${JSON.stringify(id)}`);
  const duplicateEvidence = [...new Set(evidenceIds.filter((id, index) => id && evidenceIds.indexOf(id) !== index))];
  for (const id of duplicateEvidence) errors.push(`evidence: duplicate id ${JSON.stringify(id)}`);

  const knownFindings = new Set(findingIds);
  const knownEvidence = new Set(evidenceIds);
  const referencedBy = new Map<string, string[]>();
  for (const id of evidenceIds) referencedBy.set(id, []);

  for (const finding of findings) {
    if (!isObject(finding)) continue;
    const findingId = typeof finding.id === 'string' ? finding.id : '(missing id)';
    const refs = Array.isArray(finding.evidence) ? finding.evidence : [];
    for (const ref of refs) {
      if (typeof ref !== 'string') continue;
      if (!knownEvidence.has(ref)) {
        errors.push(`finding ${JSON.stringify(findingId)}: evidence ${JSON.stringify(ref)} is not in the bundle`);
      } else {
        referencedBy.get(ref)!.push(findingId);
      }
    }
  }

  for (const record of evidence) {
    if (!isObject(record)) continue;
    const evidenceId = typeof record.id === 'string' ? record.id : '(missing id)';
    const finders = referencedBy.get(evidenceId) ?? [];
    if (finders.length === 0) errors.push(`evidence ${JSON.stringify(evidenceId)}: not referenced by any finding`);
    const findingId = record.finding_id;
    if (typeof findingId === 'string') {
      if (!knownFindings.has(findingId)) {
        errors.push(`evidence ${JSON.stringify(evidenceId)}: finding_id ${JSON.stringify(findingId)} is not in the bundle`);
      } else if (!finders.includes(findingId)) {
        errors.push(`evidence ${JSON.stringify(evidenceId)}: finding_id ${JSON.stringify(findingId)} does not reference this evidence`);
      } else if (finders.length > 1) {
        errors.push(`evidence ${JSON.stringify(evidenceId)}: finding_id is set but ${finders.length} findings reference it`);
      }
    }
  }

  if (isObject(bundle.summary)) {
    const summary = bundle.summary;
    const actualStatus: Record<string, number> = Object.fromEntries(STATUS_KEYS.map((key) => [key, 0]));
    const actualSeverity: Record<string, number> = Object.fromEntries(SEVERITY_KEYS.map((key) => [key, 0]));
    for (const finding of findings) {
      if (!isObject(finding)) continue;
      if (typeof finding.status === 'string' && finding.status in actualStatus) actualStatus[finding.status] += 1;
      if (typeof finding.severity === 'string' && finding.severity in actualSeverity) actualSeverity[finding.severity] += 1;
    }
    if (summary.total !== findings.length) {
      errors.push(`summary.total is ${String(summary.total)} but the bundle has ${findings.length} findings`);
    }
    for (const [bucketName, actual, keys] of [
      ['by_status', actualStatus, STATUS_KEYS],
      ['by_severity', actualSeverity, SEVERITY_KEYS],
    ] as const) {
      const bucket = summary[bucketName];
      if (!isObject(bucket)) continue;
      for (const key of keys) {
        if (bucket[key] !== actual[key]) {
          errors.push(`summary.${bucketName}.${key} is ${String(bucket[key])} but ${actual[key]} findings have that value`);
        }
      }
    }
  }

  return errors;
}

export function validateSecurityFindingsBundle(bundle: unknown): string[] {
  const errors: string[] = [];
  if (!validateBundleSchema(bundle)) errors.push(...formatAjvErrors(validateBundleSchema.errors));
  errors.push(...checkBundleInvariants(bundle));
  return errors;
}
