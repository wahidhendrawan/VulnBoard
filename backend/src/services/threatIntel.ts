/**
 * Convert public threat-intelligence feeds into the normalized snapshot that
 * POST /api/findings/enrich accepts:
 *
 *  - FIRST EPSS CSV (`cve,epss,percentile,date`; comment lines starting with
 *    `#` are ignored and columns may be reordered).
 *  - CISA Known Exploited Vulnerabilities JSON (`vulnerabilities[]` with
 *    `cveID`, `dueDate` and `knownRansomwareCampaignUse`), or a bare array of
 *    the same objects.
 *
 * Nothing is fetched over the network here; the snapshot converter CLI passes
 * feed files, and the refresh job (src/services/threatIntelRefresh.ts) fetches
 * them separately so enrichment also works in air-gapped deployments.
 */

export interface ThreatIntelEpssEntry {
  cve: string;
  score: number;
  percentile: number;
  /** ISO date string from a feed, or a Date produced by the HTTP request schema. */
  updatedAt?: string | Date;
}

export interface ThreatIntelKevEntry {
  cve: string;
  dueDate?: string | Date | null;
  ransomware?: boolean;
}

export interface ThreatIntelSnapshot {
  epss: ThreatIntelEpssEntry[];
  kev: ThreatIntelKevEntry[];
}

export interface ThreatIntelFeedCounts {
  /** Number of data rows in the EPSS feed (before any CVE filter). */
  epss: number;
  /** Number of entries in the KEV feed (before any CVE filter). */
  kev: number;
}

export interface ScopedThreatIntelSnapshot {
  snapshot: ThreatIntelSnapshot;
  feedCounts: ThreatIntelFeedCounts;
}

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;
const ISO_DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_WITH_OFFSET = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/;
const EPSS_SCORE_DATE_PATTERN = /score_date:([^\s,]+)/i;

export class ThreatIntelFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ThreatIntelFormatError';
  }
}

function normalizeCve(raw: unknown, where: string): string {
  const value = String(raw ?? '').trim();
  if (!CVE_PATTERN.test(value)) {
    throw new ThreatIntelFormatError(`${where}: invalid CVE id ${JSON.stringify(raw)}`);
  }
  return value.toUpperCase();
}

function normalizeDate(raw: unknown, where: string): string | undefined {
  const value = String(raw ?? '').trim();
  if (!value) return undefined;
  if (!ISO_DATE_ONLY.test(value) && !ISO_DATETIME_WITH_OFFSET.test(value)) {
    throw new ThreatIntelFormatError(`${where}: invalid date ${JSON.stringify(raw)} (expected YYYY-MM-DD or RFC 3339 with offset)`);
  }
  if (Number.isNaN(Date.parse(value))) {
    throw new ThreatIntelFormatError(`${where}: invalid date ${JSON.stringify(raw)}`);
  }
  return value;
}

function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quoted) {
      if (char === '"') {
        if (line[index + 1] === '"') {
          current += '"';
          index += 1;
        } else {
          quoted = false;
        }
      } else {
        current += char;
      }
    } else if (char === '"') {
      quoted = true;
    } else if (char === ',') {
      fields.push(current);
      current = '';
    } else {
      current += char;
    }
  }
  fields.push(current);
  return fields.map((field) => field.trim());
}

/**
 * FIRST EPSS publishes the score date in a comment header
 * (`#model_version:...,score_date:2026-12-24T12:00:20Z`) and the current file
 * has no `date` column. Use that timestamp as the fallback `updatedAt`; a
 * malformed comment is ignored rather than failing the whole refresh.
 */
function extractEpssScoreDate(csv: string): string | undefined {
  for (const line of csv.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('#')) continue;
    const match = EPSS_SCORE_DATE_PATTERN.exec(trimmed);
    if (!match) continue;
    try {
      return normalizeDate(match[1], 'EPSS score_date');
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function parseEpssCsv(csv: string, cveFilter?: ReadonlySet<string>): { entries: ThreatIntelEpssEntry[]; rowCount: number } {
  const rows = csv
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  if (rows.length === 0) return { entries: [], rowCount: 0 };

  const header = parseCsvLine(rows[0]).map((field) => field.toLowerCase());
  const dataRows = rows.slice(1);
  const fallbackDate = extractEpssScoreDate(csv);

  const cveIndex = header.indexOf('cve');
  const scoreIndex = header.includes('epss') ? header.indexOf('epss') : header.indexOf('score');
  const percentileIndex = header.indexOf('percentile');
  const dateIndex = header.indexOf('date');
  if (cveIndex === -1 || scoreIndex === -1 || percentileIndex === -1) {
    throw new ThreatIntelFormatError('EPSS CSV must contain cve, epss (or score) and percentile columns');
  }

  const entries = new Map<string, ThreatIntelEpssEntry>();
  dataRows.forEach((row, rowIndex) => {
    const where = `EPSS row ${rowIndex + 1}`;
    const fields = parseCsvLine(row);
    if (fields.length <= Math.max(cveIndex, scoreIndex, percentileIndex)) {
      throw new ThreatIntelFormatError(`${where}: expected at least ${Math.max(cveIndex, scoreIndex, percentileIndex) + 1} columns`);
    }
    const cve = normalizeCve(fields[cveIndex], where);
    const score = Number(fields[scoreIndex]);
    const percentile = Number(fields[percentileIndex]);
    if (!Number.isFinite(score) || score < 0 || score > 1) {
      throw new ThreatIntelFormatError(`${where}: EPSS score must be between 0 and 1`);
    }
    if (!Number.isFinite(percentile) || percentile < 0 || percentile > 1) {
      throw new ThreatIntelFormatError(`${where}: EPSS percentile must be between 0 and 1`);
    }
    const entry: ThreatIntelEpssEntry = { cve, score, percentile };
    if (dateIndex !== -1 && fields[dateIndex]) {
      const updatedAt = normalizeDate(fields[dateIndex], where);
      if (updatedAt) entry.updatedAt = updatedAt;
    } else if (fallbackDate) {
      entry.updatedAt = fallbackDate;
    }
    if (!cveFilter || cveFilter.has(cve)) entries.set(cve, entry);
  });
  return {
    entries: [...entries.values()].sort((left, right) => left.cve.localeCompare(right.cve)),
    rowCount: dataRows.length,
  };
}

function parseKevJson(json: string, cveFilter?: ReadonlySet<string>): { entries: ThreatIntelKevEntry[]; entryCount: number } {
  let document: unknown;
  try {
    document = JSON.parse(json);
  } catch (error) {
    throw new ThreatIntelFormatError(`KEV input is not valid JSON: ${(error as Error).message}`);
  }
  const rawList = Array.isArray(document)
    ? document
    : (document && typeof document === 'object' && Array.isArray((document as { vulnerabilities?: unknown }).vulnerabilities))
      ? (document as { vulnerabilities: unknown[] }).vulnerabilities
      : null;
  if (!rawList) {
    throw new ThreatIntelFormatError('KEV JSON must be an array or an object with a "vulnerabilities" array');
  }

  const entries = new Map<string, ThreatIntelKevEntry>();
  rawList.forEach((item, index) => {
    const where = `KEV entry ${index + 1}`;
    if (!item || typeof item !== 'object') {
      throw new ThreatIntelFormatError(`${where}: expected an object`);
    }
    const record = item as Record<string, unknown>;
    const cve = normalizeCve(record.cveID ?? record.cve, where);
    const entry: ThreatIntelKevEntry = { cve };
    const rawDueDate = record.dueDate;
    if (rawDueDate !== undefined && rawDueDate !== null && String(rawDueDate).trim() !== '') {
      const dueDate = normalizeDate(rawDueDate, where);
      if (dueDate) entry.dueDate = dueDate;
    }
    const ransomwareFlag = record.knownRansomwareCampaignUse ?? record.ransomware;
    if (typeof ransomwareFlag === 'boolean') {
      entry.ransomware = ransomwareFlag;
    } else if (typeof ransomwareFlag === 'string') {
      entry.ransomware = ransomwareFlag.trim().toLowerCase() === 'known';
    }
    if (!cveFilter || cveFilter.has(cve)) entries.set(cve, entry);
  });
  return {
    entries: [...entries.values()].sort((left, right) => left.cve.localeCompare(right.cve)),
    entryCount: rawList.length,
  };
}

/** Build a normalized snapshot from raw EPSS CSV and/or CISA KEV JSON text. */
export function buildThreatIntelSnapshot(input: { epssCsv?: string; kevJson?: string }): ThreatIntelSnapshot {
  const epss = input.epssCsv !== undefined ? parseEpssCsv(input.epssCsv).entries : [];
  const kev = input.kevJson !== undefined ? parseKevJson(input.kevJson).entries : [];
  if (epss.length === 0 && kev.length === 0) {
    throw new ThreatIntelFormatError('No EPSS or KEV entries found in the supplied feed(s)');
  }
  return { epss, kev };
}

/**
 * Build a snapshot that keeps only entries for the CVEs in `cveFilter`.
 *
 * Every feed row is still validated, but only relevant entries are retained so
 * a refresh can process the full EPSS catalog (400k+ rows) without holding it
 * in memory. `feedCounts` reports the raw feed sizes: callers use it to tell
 * "none of our CVEs appear in the feed" apart from an empty or broken feed,
 * which must not be allowed to clear existing KEV flags.
 */
export function buildScopedThreatIntelSnapshot(input: {
  epssCsv?: string;
  kevJson?: string;
  cveFilter: ReadonlySet<string>;
}): ScopedThreatIntelSnapshot {
  const epssParsed = input.epssCsv !== undefined
    ? parseEpssCsv(input.epssCsv, input.cveFilter)
    : { entries: [], rowCount: 0 };
  const kevParsed = input.kevJson !== undefined
    ? parseKevJson(input.kevJson, input.cveFilter)
    : { entries: [], entryCount: 0 };
  if (epssParsed.rowCount === 0 && kevParsed.entryCount === 0) {
    throw new ThreatIntelFormatError('No EPSS or KEV entries found in the supplied feed(s)');
  }
  return {
    snapshot: { epss: epssParsed.entries, kev: kevParsed.entries },
    feedCounts: { epss: epssParsed.rowCount, kev: kevParsed.entryCount },
  };
}
