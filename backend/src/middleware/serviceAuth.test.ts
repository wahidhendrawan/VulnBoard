import type { NextFunction, Request, Response } from 'express';
import { readServiceToken, requireServiceToken, SERVICE_TOKEN_MIN_LENGTH } from './serviceAuth';

const TOKEN = 'service-token-for-tests-0123456789abcdef';
const originalToken = process.env.VULNBOARD_SERVICE_TOKEN;

interface FakeResponse {
  statusCode: number;
  body: unknown;
  status(code: number): FakeResponse;
  json(payload: unknown): FakeResponse;
}

function callMiddleware(authorization: string | undefined, token?: string) {
  if (token === undefined) delete process.env.VULNBOARD_SERVICE_TOKEN;
  else process.env.VULNBOARD_SERVICE_TOKEN = token;
  const res: FakeResponse = {
    statusCode: 0,
    body: undefined,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    },
  };
  const next = jest.fn();
  requireServiceToken(
    { headers: authorization === undefined ? {} : { authorization } } as Request,
    res as unknown as Response,
    next as unknown as NextFunction,
  );
  return { res, next };
}

afterEach(() => {
  if (originalToken === undefined) delete process.env.VULNBOARD_SERVICE_TOKEN;
  else process.env.VULNBOARD_SERVICE_TOKEN = originalToken;
});

describe('service token authentication', () => {
  it('treats unset, short and placeholder tokens as not configured', () => {
    expect(readServiceToken({})).toBeUndefined();
    expect(readServiceToken({ VULNBOARD_SERVICE_TOKEN: '   ' })).toBeUndefined();
    expect(readServiceToken({ VULNBOARD_SERVICE_TOKEN: 'a'.repeat(SERVICE_TOKEN_MIN_LENGTH - 1) })).toBeUndefined();
    expect(readServiceToken({ VULNBOARD_SERVICE_TOKEN: `change-me-${'a'.repeat(40)}` })).toBeUndefined();
    expect(readServiceToken({ VULNBOARD_SERVICE_TOKEN: TOKEN })).toBe(TOKEN);
  });

  it('answers 503 when automation is not configured', () => {
    const { res, next } = callMiddleware(`Bearer ${TOKEN}`, undefined);
    expect(res.statusCode).toBe(503);
    expect(res.body).toMatchObject({ message: expect.stringContaining('VULNBOARD_SERVICE_TOKEN') });
    expect(next).not.toHaveBeenCalled();

    const short = callMiddleware(`Bearer ${TOKEN}`, 'too-short');
    expect(short.res.statusCode).toBe(503);
    expect(short.next).not.toHaveBeenCalled();
  });

  it('rejects a missing, malformed or wrong bearer token with 401', () => {
    for (const header of [undefined, '', 'Basic abc', 'Bearer ', 'Bearer wrong-token', `Bearer ${'x'.repeat(TOKEN.length)}`]) {
      const { res, next } = callMiddleware(header, TOKEN);
      expect(res.statusCode).toBe(401);
      expect(res.body).toEqual({ message: 'Unauthorized' });
      expect(next).not.toHaveBeenCalled();
    }
    const { res } = callMiddleware('Bearer wrong-token', TOKEN);
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
  });

  it('accepts the configured bearer token and never echoes it', () => {
    const { res, next } = callMiddleware(`Bearer ${TOKEN}`, TOKEN);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res.statusCode).toBe(0);
    expect(res.body).toBeUndefined();
    expect(String(res.body ?? '')).not.toContain(TOKEN);
  });
});
