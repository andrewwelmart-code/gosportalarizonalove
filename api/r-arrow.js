const API_BASE_URL = 'https://r-arrow.ru/api/v1';
const NICK_PATTERN = /^[A-Z][a-zA-Z]+_[A-Z][a-zA-Z]+$/;
const SERVER_ID = '30';

function send(res, status, payload) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  return res.status(status).json(payload);
}

function findMatchingRecord(value, normalizedNick, depth = 0) {
  if (depth > 5 || value === null || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const match = findMatchingRecord(item, normalizedNick, depth + 1);
      if (match) return match;
    }
    return null;
  }

  const nickname = [value.nickname, value.nick, value.player_nickname]
    .find(item => typeof item === 'string' && item.trim());
  if (nickname && nickname.trim().toLowerCase() === normalizedNick) return value;

  for (const item of Object.values(value)) {
    const match = findMatchingRecord(item, normalizedNick, depth + 1);
    if (match) return match;
  }
  return null;
}

function hasPositiveAccessCheck(value, depth = 0) {
  if (depth > 5 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(item => hasPositiveAccessCheck(item, depth + 1));
  if (value.allowed === true || value.has_access === true || value.is_allowed === true) return true;
  return Object.values(value).some(item => hasPositiveAccessCheck(item, depth + 1));
}

function detectedRole(record, fallback) {
  for (const field of ['rank_name', 'role_name', 'position', 'role', 'rank']) {
    const value = record && record[field];
    const role = value && typeof value === 'object'
      ? value.name || value.title
      : value;
    if (typeof role === 'string' && role.trim()) return role.trim().slice(0, 80);
  }
  return fallback;
}

async function fetchJson(endpoint, params, token, signal) {
  const query = new URLSearchParams({ server_id: SERVER_ID, ...params });
  const response = await fetch(API_BASE_URL + endpoint + '?' + query.toString(), {
    method: 'GET',
    headers: {
      Authorization: 'Bearer ' + token,
      Accept: 'application/json'
    },
    signal
  });
  if (!response.ok) {
    console.error('[r-arrow lookup] Upstream returned HTTP ' + response.status + ' for ' + endpoint);
    throw new Error('r-arrow lookup upstream failed');
  }
  try {
    return await response.json();
  } catch {
    console.error('[r-arrow lookup] Upstream returned invalid JSON for ' + endpoint);
    throw new Error('r-arrow lookup returned invalid JSON');
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return send(res, 405, { error: 'Method not allowed' });
  }

  const url = new URL(req.url || '/', 'https://localhost');
  if (url.searchParams.get('action') !== 'lookup') {
    return send(res, 400, { error: 'Unsupported action' });
  }
  const nick = String(url.searchParams.get('nick') || '').trim();
  if (nick.length > 32 || !NICK_PATTERN.test(nick)) {
    return send(res, 400, { error: 'nick must use the Nick_Name format' });
  }

  const token = String(process.env.R_ARROW_TOKEN || '').trim();
  if (!token) {
    console.error('[r-arrow lookup] R_ARROW_TOKEN is not configured.');
    return send(res, 503, { error: 'r-arrow lookup is not configured' });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const [judges, leaders, access] = await Promise.all([
      fetchJson('/judges', { search: nick }, token, controller.signal),
      fetchJson('/leaders/social', { search: nick }, token, controller.signal),
      fetchJson('/access/check', { nick }, token, controller.signal)
    ]);
    const normalizedNick = nick.toLowerCase();
    const judge = findMatchingRecord(judges, normalizedNick);
    const leader = findMatchingRecord(leaders, normalizedNick);
    const accessRecord = findMatchingRecord(access, normalizedNick);
    const found = Boolean(judge || leader || accessRecord || hasPositiveAccessCheck(access));
    if (!found) return send(res, 200, { found: false });

    const record = judge || leader || accessRecord;
    return send(res, 200, {
      found: true,
      nickname: String((record && (record.nickname || record.nick || record.player_nickname)) || nick).slice(0, 32),
      detectedRole: judge ? 'Судья' : detectedRole(record, 'Участник r-arrow')
    });
  } catch (error) {
    if (error && error.name === 'AbortError') {
      return send(res, 504, { error: 'r-arrow lookup timed out' });
    }
    console.error('[r-arrow lookup] Request failed:', error && error.message);
    return send(res, 502, { error: 'Could not complete r-arrow lookup' });
  } finally {
    clearTimeout(timeout);
  }
};
