/**
 * Static bearer-token authentication for the automation endpoints
 * (`/api/automation/*`).
 *
 * The token is read from `VULNBOARD_SERVICE_TOKEN`; it is deliberately
 * separate from user JWTs so an automation credential can only trigger the
 * refresh/sync jobs and cannot read findings, engagements or reports. When the
 * variable is unset, too short or a placeholder, automation is disabled and
 * the endpoints answer HTTP 503. Token values are never logged or echoed.
 */
import { timingSafeEqual } from 'crypto';
import type { NextFunction, Request, Response } from 'express';

export const SERVICE_TOKEN_MIN_LENGTH = 32;
const PLACEHOLDER_SERVICE_TOKEN = /change-?me/i;

type ServiceEnv = Record<string, string | undefined>;

/** The configured token, or undefined when automation is not safely configured. */
export function readServiceToken(env: ServiceEnv = process.env): string | undefined {
  const token = env.VULNBOARD_SERVICE_TOKEN?.trim();
  if (!token || token.length < SERVICE_TOKEN_MIN_LENGTH || PLACEHOLDER_SERVICE_TOKEN.test(token)) return undefined;
  return token;
}

export function requireServiceToken(req: Request, res: Response, next: NextFunction): void {
  const expected = readServiceToken();
  if (!expected) {
    res.status(503).json({
      message: `Automation is not configured. Set VULNBOARD_SERVICE_TOKEN to a random value of at least ${SERVICE_TOKEN_MIN_LENGTH} characters.`,
    });
    return;
  }
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) {
    res.status(401).json({ message: 'Unauthorized' });
    return;
  }
  const provided = Buffer.from(header.slice(7), 'utf8');
  const expectedBuffer = Buffer.from(expected, 'utf8');
  // Compare in constant time; unequal lengths are rejected before timingSafeEqual.
  if (provided.length !== expectedBuffer.length || !timingSafeEqual(provided, expectedBuffer)) {
    res.status(401).json({ message: 'Unauthorized' });
    return;
  }
  next();
}
