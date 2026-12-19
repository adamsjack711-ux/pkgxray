// Global provider request count. Reserve before every paid request so callers
// cannot evade the limit by using different IP addresses or Worker instances.
export const DEFAULT_DAILY_REQUEST_LIMIT = 100;

export function dailyRequestLimit(env) {
  const raw = env.JEV_DAILY_REQUEST_LIMIT;
  if (raw === undefined) return DEFAULT_DAILY_REQUEST_LIMIT;
  if (typeof raw !== 'string' || !/^[1-9][0-9]{0,5}$/.test(raw)) return null;
  const limit = Number(raw);
  return limit <= 100000 ? limit : null;
}

export async function reserveJevRequest(env, day = new Date().toISOString().slice(0, 10)) {
  const limit = dailyRequestLimit(env);
  if (!limit || !env.JEV_USAGE || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  try {
    const row = await env.JEV_USAGE.prepare(`INSERT INTO jev_request_budget (day, reserved)
      VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET reserved = reserved + 1
      WHERE reserved < ? RETURNING reserved`).bind(day, limit).first();
    return Number.isSafeInteger(row?.reserved) && row.reserved > 0 && row.reserved <= limit;
  } catch {
    // Missing migration, D1 outage, or malformed data must never start a paid call.
    return false;
  }
}
