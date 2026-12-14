// The counts are in memory. Use a shared store before you run more than one instance.
const attempts = new Map<string, { count: number; resetAt: number }>();

export function allow(key: string, limit = 5, windowMs = 15 * 60_000) {
  const now = Date.now();
  const entry = attempts.get(key);
  if (!entry || entry.resetAt <= now) {
    if (attempts.size > 10_000) attempts.clear();
    attempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  entry.count += 1;
  return entry.count <= limit;
}

export const reset = (key: string) => attempts.delete(key);
