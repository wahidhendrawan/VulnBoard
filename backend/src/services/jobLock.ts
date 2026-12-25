/**
 * Tiny in-process lock for scheduled/automation jobs.
 *
 * It stops the same process from running two refreshes (or two ticket syncs)
 * at once, for example when the scheduler ticks while an automation request is
 * still in flight. It is not a distributed lock: multiple replicas can still
 * run the same job concurrently, which is safe because both jobs are
 * idempotent but may duplicate provider calls/activities.
 */
const active = new Map<string, symbol>();

/** Acquire `name`, returning a release callback, or null when already held. */
export function tryAcquireJobLock(name: string): (() => void) | null {
  if (active.has(name)) return null;
  const token = Symbol(name);
  active.set(name, token);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    if (active.get(name) === token) active.delete(name);
  };
}

export function isJobRunning(name: string): boolean {
  return active.has(name);
}

/** Test helper: clear all locks so a failed test cannot leak state. */
export function resetJobLocks(): void {
  active.clear();
}
