#!/usr/bin/env node
/**
 * Build the normalized EPSS/KEV snapshot consumed by POST /api/findings/enrich.
 *
 * Usage:
 *   npx ts-node src/scripts/buildThreatIntel.ts --epss epss.csv --kev kev.json > snapshot.json
 *   node dist/scripts/buildThreatIntel.js --epss epss.csv --kev kev.json -o snapshot.json
 *
 * Download the feeds first; this script intentionally performs no network I/O.
 */
import fs from 'fs';
import path from 'path';
import { buildThreatIntelSnapshot, ThreatIntelFormatError } from '../services/threatIntel';

interface CliOptions {
  epss?: string;
  kev?: string;
  output?: string;
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const next = (): string => {
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) throw new Error(`Missing value for ${argument}`);
      index += 1;
      return value;
    };
    if (argument === '--epss') options.epss = next();
    else if (argument === '--kev') options.kev = next();
    else if (argument === '--output' || argument === '-o') options.output = next();
    else if (argument === '--help' || argument === '-h') {
      console.log('Usage: buildThreatIntel --epss <epss.csv> [--kev <kev.json>] [--output <snapshot.json>]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${argument}`);
    }
  }
  return options;
}

function readFeed(filePath: string, label: string): string {
  const resolved = path.resolve(filePath);
  try {
    return fs.readFileSync(resolved, 'utf8');
  } catch (error) {
    throw new Error(`Cannot read ${label} feed ${resolved}: ${(error as Error).message}`);
  }
}

function main(): void {
  const options = parseArgs(process.argv.slice(2));
  if (!options.epss && !options.kev) {
    throw new Error('Provide at least one of --epss <epss.csv> or --kev <kev.json>');
  }
  const snapshot = buildThreatIntelSnapshot({
    epssCsv: options.epss ? readFeed(options.epss, 'EPSS') : undefined,
    kevJson: options.kev ? readFeed(options.kev, 'KEV') : undefined,
  });
  const serialized = `${JSON.stringify(snapshot, null, 2)}\n`;
  if (options.output) {
    fs.writeFileSync(path.resolve(options.output), serialized, 'utf8');
    console.error(`Wrote ${snapshot.epss.length} EPSS and ${snapshot.kev.length} KEV entries to ${path.resolve(options.output)}`);
  } else {
    process.stdout.write(serialized);
  }
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    if (error instanceof ThreatIntelFormatError) {
      console.error(`Invalid threat-intel feed: ${error.message}`);
    } else {
      console.error((error as Error).message);
    }
    process.exit(1);
  }
}
