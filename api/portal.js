const crypto = require('node:crypto');

const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 64;
const PASSWORD_HASH_ITERATIONS = 150000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 часа
const NICK_PATTERN = /^[A-Z][a-zA-Z]+_[A-Z][a-zA-Z]+$/;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SERVER_CONFIG_KEY = 'serverConfig';
const R_ARROW_CONFIG_FIELDS = ['rArrowToken', 'rArrowServerId'];
const R_ARROW_DEFAULT_SERVER_ID = '30';
const ROLES = [
  'Куратор ГОС', 'ГС ГОС', 'ЗГС ГОС', 'След. ГОС',
  'ГС ЦА', 'ЗГС ЦА', 'ПС ЦА', 'След. ЦА',
  'Губернатор', 'Вице-губернатор', 'Судья',
  'Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp'
];
const REGISTRATION_ROLES = ROLES;
const FULL_ACCESS_ROLES = new Set([
  'Куратор ГОС', 'ГС ГОС', 'ЗГС ГОС', 'След. ГОС',
  'ГС ЦА', 'ЗГС ЦА', 'ПС ЦА', 'След. ЦА'
]);
const INSP_ROLES = new Set([
  'Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp',
  'Сотрудник отдела Insp'
]);
const CHECK_REPORT_ROLES = new Set([...FULL_ACCESS_ROLES, ...INSP_ROLES]);
const PERMISSION_KEYS = [
  'can_write', 'can_edit_lists', 'can_add_delete',
  'can_manage_reports', 'can_approve_access', 'can_manage_roles'
];
const ROLE_ROSTER_SECTIONS = ['judges', 'insp', 'admins'];
const OBJECT_KEYS = new Set(['rolePermissions', 'userPermissions']);
const ARRAY_KEYS = new Set([
  'accessRequests', 'helpRequests', 'passwordResetCodes', 'lawsuits', 'checks',
  'checkReports', 'orgQuestions', 'orgQuestionCategories', 'lawsuitCategories',
  'judges', 'insp', 'admins', 'chatTickets', 'strikeTasks', 'revokedUsers', 'logs'
]);
const CLOUD_KEYS = new Set([
  ...ARRAY_KEYS, 'announcements', 'nextIds', ...OBJECT_KEYS
]);
const PRIVILEGED_KEYS = new Set([
  'accessRequests', 'passwordResetCodes', 'admins', 'judges', 'insp', 'revokedUsers',
  'rolePermissions', 'userPermissions'
]);
const SECRET_FIELDS = new Set([
  'password', 'passwordhash', 'passwordsalt', 'recoverycode', 'recovery_code',
  'codehash', 'salt', 'password_hash', 'password_salt', 'code_hash'
]);
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FIREBASE_DATABASE_SCOPE =
  'https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/firebase.database';
const rateLimits = new Map();
const MAX_BODY_BYTES = 2 * 1024 * 1024;
let cachedFirebaseToken = null;
let firebaseTokenRequest = null;

function send(res, status, payload) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  return res.status(status).json(payload);
}

function fail(status, error) {
  const failure = new Error(error);
  failure.status = status;
  return failure;
}

function base64UrlEncode(value) {
  return Buffer.from(value).toString('base64')
    .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(base64 + '='.repeat((4 - base64.length % 4) % 4), 'base64');
}

function getSessionSecret() {
  const secret = String(process.env.SESSION_SECRET || '').trim();
  if (secret) {
    if (Buffer.byteLength(secret, 'utf8') < 32) {
      throw fail(503, 'Server authentication is not configured.');
    }
    return secret;
  }
  const fallbackSource = String(process.env.FIREBASE_SERVICE_ACCOUNT || '').trim();
  if (!fallbackSource) throw fail(503, 'Server authentication is not configured.');
  return crypto.createHmac('sha256', fallbackSource)
    .update('gos-portal:session-secret:v1')
    .digest('hex');
}

function sessionSignature(payload) {
  return crypto.createHmac('sha256', getSessionSecret()).update(payload, 'utf8').digest();
}

// Серверная конфигурация (хранится в Firebase node "serverConfig", никогда не отдаётся клиенту в sync)
// Хранит: rArrowToken, rArrowServerId и другие секретные настройки портала
function getServerConfig(data) {
  if (!data || typeof data !== 'object') return {};
  return data[SERVER_CONFIG_KEY] || {};
}

async function saveServerConfigToFirebase(newConfig) {
  const allowed = {};
  for (const key of R_ARROW_CONFIG_FIELDS) {
    if (newConfig[key] !== undefined && newConfig[key] !== null) {
      allowed[key] = String(newConfig[key]);
    }
  }
  if (Object.keys(allowed).length === 0) return false;
  try {
    const current = await fetchServerConfigFromFirebase();
    await writePortalKey(SERVER_CONFIG_KEY, { ...current, ...allowed });
    return true;
  } catch (e) {
    console.error('[Portal API] Failed to save server config:', e);
    return false;
  }
}

async function fetchServerConfigFromFirebase() {
  try {
    const data = await readPortalData();
    return getServerConfig(data);
  } catch {
    return {};
  }
}

function issueToken(claims) {
  const payload = base64UrlEncode(JSON.stringify({
    ...claims,
    exp: Date.now() + SESSION_TTL_MS
  }));
  return payload + '.' + base64UrlEncode(sessionSignature(payload));
}

function verifyToken(token) {
  if (typeof token !== 'string' || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  try {
    const expected = sessionSignature(parts[0]);
    const supplied = base64UrlDecode(parts[1]);
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return null;
    const claims = JSON.parse(base64UrlDecode(parts[0]).toString('utf8'));
    if (!claims || typeof claims !== 'object' ||
        !['user', 'pending', 'founder'].includes(claims.type) || !Number.isFinite(claims.exp) ||
        claims.exp <= Date.now() || claims.exp > Date.now() + 24 * 60 * 60 * 1000 + 60000 || typeof claims.nick !== 'string') return null;
    // Reject tokens with iat in the future (beyond 60s grace)
    if (claims.iat && claims.iat > Date.now() + 60000) return null;
    if (claims.type === 'founder') {
      if (!['Founder', 'Samuel_Sung'].includes(claims.nick) || claims.role !== 'Куратор ГОС') {
        return null;
      }
      return { ...claims, founder: true, full: true };
    }
    return claims;
  } catch {
    return null;
  }
}

function getFirebaseBaseUrl() {
  const raw = String(process.env.FIREBASE_DB_URL || '').trim();
  if (!raw) throw fail(503, 'Firebase server configuration is missing.');

  let url;
  try {
    url = new URL(raw);
  } catch {
    throw fail(503, 'Firebase server configuration is invalid.');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw fail(503, 'Firebase server configuration is invalid.');
  }
  let path = url.pathname.replace(/\/+$/, '');
  if (path.endsWith('.json')) throw fail(503, 'Firebase server configuration is invalid.');
  if (path.endsWith('/portalData')) path = path.slice(0, -'/portalData'.length);
  url.pathname = path;
  return url;
}

function getFirebaseServiceAccount() {
  const raw = String(process.env.FIREBASE_SERVICE_ACCOUNT || '');
  if (!raw) throw fail(503, 'Firebase server configuration is missing.');
  let account;
  try {
    account = JSON.parse(raw);
  } catch {
    throw fail(503, 'Firebase service account configuration is invalid.');
  }
  if (!isPlainObject(account) || account.type !== 'service_account' ||
      typeof account.client_email !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(account.client_email) ||
      typeof account.private_key !== 'string' || !account.private_key.includes('PRIVATE KEY')) {
    throw fail(503, 'Firebase service account configuration is invalid.');
  }
  try {
    return {
      email: account.client_email,
      privateKey: crypto.createPrivateKey(account.private_key)
    };
  } catch {
    throw fail(503, 'Firebase service account configuration is invalid.');
  }
}

function createServiceAccountAssertion(account) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify({
    iss: account.email,
    scope: FIREBASE_DATABASE_SCOPE,
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  }));
  const unsigned = header + '.' + payload;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(unsigned), account.privateKey);
  return unsigned + '.' + base64UrlEncode(signature);
}

async function requestFirebaseAccessToken() {
  const account = getFirebaseServiceAccount();
  const assertion = createServiceAccountAssertion(account);
  let response;
  try {
    response = await fetch(GOOGLE_TOKEN_URL, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion
      }),
      cache: 'no-store',
      signal: AbortSignal.timeout(10000)
    });
  } catch (error) {
    if (error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
      throw fail(504, 'Firebase authentication timed out.');
    }
    console.error('[Portal API] Firebase authentication request failed:', error && error.message);
    throw fail(502, 'Firebase authentication is unavailable.');
  }
  if (!response.ok) {
    console.error('[Portal API] OAuth token endpoint returned HTTP ' + response.status + '.');
    throw fail(502, 'Firebase authentication is unavailable.');
  }
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw fail(502, 'OAuth token endpoint returned invalid data.');
  }
  const expiresIn = Number(payload && payload.expires_in);
  if (!payload || typeof payload.access_token !== 'string' || !payload.access_token ||
      !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw fail(502, 'OAuth token endpoint returned invalid data.');
  }
  const expiresAt = Date.now() + Math.max(0, expiresIn - 60) * 1000;
  cachedFirebaseToken = expiresAt > Date.now()
    ? { value: payload.access_token, expiresAt }
    : null;
  return payload.access_token;
}

async function getFirebaseAccessToken() {
  if (cachedFirebaseToken && cachedFirebaseToken.expiresAt > Date.now() + 30000) {
    return cachedFirebaseToken.value;
  }
  if (firebaseTokenRequest) return firebaseTokenRequest;
  const request = requestFirebaseAccessToken();
  firebaseTokenRequest = request;
  try {
    return await request;
  } finally {
    if (firebaseTokenRequest === request) firebaseTokenRequest = null;
  }
}

function firebaseUrl(path) {
  const base = getFirebaseBaseUrl();
  const relativePath = path === '.json' ? 'portalData.json' : 'portalData/' + path.replace(/^\/+/, '');
  const url = new URL(base);
  url.pathname = base.pathname.replace(/\/+$/, '') + '/' + relativePath;
  return url;
}

async function firebaseRequest(path, options = {}) {
  const accessToken = await getFirebaseAccessToken();
  let response;
  try {
    response = await fetch(firebaseUrl(path), {
      ...options,
      headers: {
        Accept: 'application/json',
        Authorization: 'Bearer ' + accessToken,
        ...(options.headers || {})
      },
      cache: 'no-store',
      signal: AbortSignal.timeout(10000)
    });
  } catch (error) {
    if (error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
      throw fail(504, 'Firebase request timed out.');
    }
    console.error('[Portal API] Firebase request failed:', error && error.message);
    const failure = fail(502, 'Firebase is unavailable.');
    const causeCode = error && error.cause && error.cause.code;
    failure.code = 'FIREBASE_FETCH_FAILED' +
      (typeof causeCode === 'string' && /^[A-Z0-9_]{1,40}$/.test(causeCode) ? '_' + causeCode : '');
    throw failure;
  }
  if (!response.ok) {
    console.error('[Portal API] Firebase returned HTTP ' + response.status + '.');
    const failure = fail(502, 'Firebase is unavailable.');
    failure.code = 'FIREBASE_HTTP_' + response.status;
    throw failure;
  }
  try {
    return await response.json();
  } catch {
    throw fail(502, 'Firebase returned invalid data.');
  }
}

// Firebase Realtime Database запрещает символы . $ # [ ] / в ключах объектов.
// Названия должностей могут содержать точку («След. ГОС»), поэтому ключи rolePermissions
// кодируются только на этапе записи в Firebase и декодируются при чтении/синхронизации.
function encodeRolePermissionStorageKey(role) {
  return String(role)
    .replace(/%/g, '%25')
    .replace(/[.$#\[\]\/\u0000-\u001f\u007f]/g, ch =>
      '%' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
}

function decodeRolePermissionStorageKey(key) {
  return String(key).replace(/%([0-9A-Fa-f]{2})/g, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16)));
}

function encodeRolePermissionsForStorage(value) {
  if (!isPlainObject(value)) return value;
  const encoded = {};
  for (const [role, flags] of Object.entries(value)) {
    if (!ROLES.includes(role)) continue;
    encoded[encodeRolePermissionStorageKey(role)] = flags;
  }
  return encoded;
}

function decodeRolePermissionsFromStorage(value) {
  if (!isPlainObject(value)) return value;
  const decoded = {};
  for (const [key, flags] of Object.entries(value)) {
    const role = decodeRolePermissionStorageKey(key);
    if (ROLES.includes(role)) decoded[role] = flags;
  }
  return decoded;
}

async function readPortalData() {
  const value = await firebaseRequest('.json');
  if (value === null) return {};
  if (!isPlainObject(value)) throw fail(502, 'Portal data has an invalid format.');
  if (value.rolePermissions !== undefined) {
    value.rolePermissions = decodeRolePermissionsFromStorage(value.rolePermissions);
  }
  return value;
}

async function writePortalKey(key, value) {
  const storedValue = key === 'rolePermissions'
    ? encodeRolePermissionsForStorage(value)
    : value;
  await firebaseRequest(encodeURIComponent(key) + '.json', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(storedValue)
  });
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asArray(value) {
  if (Array.isArray(value)) return value.filter(item => item !== null && item !== undefined);
  if (!isPlainObject(value)) return [];
  return Object.entries(value)
    .filter(([, item]) => item !== null && item !== undefined)
    .map(([id, item]) => isPlainObject(item) && item.id === undefined ? { ...item, id } : item);
}

function sanitize(value) {
  if (Array.isArray(value)) return value.map(sanitize);
  if (!isPlainObject(value)) return value;
  const result = {};
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELDS.has(String(key || '').trim().toLowerCase())) continue;
    result[key] = sanitize(item);
  }
  return result;
}

function publicData(data, keys) {
  const result = {};
  for (const key of keys) {
    if (key === 'passwordResetCodes') {
      result[key] = [];
      continue;
    }
    result[key] = sanitize(data[key] === undefined ? null : data[key]);
  }
  return result;
}

function normalizeNick(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function findAccount(data, nick) {
  const normalized = String(nick || '').trim().toLowerCase();
  return asArray(data.accessRequests)
    .filter(item => item && typeof item.nick === 'string' &&
      item.nick.trim().toLowerCase() === normalized)
    .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0] || null;
}

function isRevoked(data, nick) {
  const normalized = String(nick || '').trim().toLowerCase();
  return asArray(data.revokedUsers).some(item => {
    const value = typeof item === 'string' ? item : item && item.nick;
    return typeof value === 'string' && value.trim().toLowerCase() === normalized;
  });
}

function getPasswordRecord(record) {
  if (!record || typeof record !== 'object') return null;
  const rawSalt = record.passwordSalt ?? record.password_salt ?? '';
  const rawHash = record.passwordHash ?? record.password_hash ?? '';
  let salt = typeof rawSalt === 'string' ? rawSalt.trim() : '';
  let hash = typeof rawHash === 'string' ? rawHash.trim() : '';
  hash = hash.replace(/^sha256[:$]/i, '');
  return { salt, hash };
}

function isValidPasswordRecord(record) {
  const credential = getPasswordRecord(record);
  if (!credential) return false;
  const { salt, hash } = credential;
  if (!/^[0-9a-f]+$/i.test(hash)) return false;
  if (hash.length !== 64 && hash.length !== 128) return false;
  // Старый неподсоленный sha256-хэш (32 байта).
  if (!salt) return hash.length === 64;
  if (!/^[0-9a-f]+$/i.test(salt)) return false;
  // pbkdf2: 16-байтная соль (32 hex); scrypt: 32-байтная соль (64 hex).
  return salt.length === 32 || salt.length === 64;
}

function timingSafeBuffersEqual(expected, actual) {
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function timingSafeStringEqual(left, right) {
  const expected = Buffer.from(String(left ?? ''), 'utf8');
  const actual = Buffer.from(String(right ?? ''), 'utf8');
  return timingSafeBuffersEqual(expected, actual);
}

async function hashPassword(password) {
  // Генерируем случайную 32-байтную соль (64 hex-символа).
  const salt = crypto.randomBytes(32).toString('hex');
  // scrypt: N=16384, r=8, p=1, длина ключа 64 байта.
  const derivedKey = crypto.scryptSync(String(password), salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P
  });
  return { salt, hash: derivedKey.toString('hex') };
}

async function verifyPassword(password, record) {
  const credential = getPasswordRecord(record);
  if (!credential) return false;
  const { salt, hash } = credential;
  if (!/^[0-9a-f]+$/i.test(hash) || (hash.length !== 64 && hash.length !== 128)) return false;

  const value = Buffer.from(String(password ?? ''), 'utf8');
  const expected = Buffer.from(hash, 'hex');

  // Старый неподсоленный sha256.
  if (!salt) {
    if (expected.length !== 32) return false;
    const actual = crypto.createHash('sha256').update(value).digest();
    return timingSafeBuffersEqual(expected, actual);
  }

  if (!/^[0-9a-f]+$/i.test(salt) || (salt.length !== 32 && salt.length !== 64)) return false;

  // Новый scrypt (hashPassword использует hex-строку соли как UTF-8).
  if (salt.length === 64 || expected.length === SCRYPT_KEYLEN) {
    try {
      const actual = crypto.scryptSync(value, salt, expected.length, {
        N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P
      });
      if (timingSafeBuffersEqual(expected, actual)) return true;
    } catch {}
    // Совместимость с вариантом scrypt, где соль заранее декодирована из hex.
    try {
      const actual = crypto.scryptSync(value, Buffer.from(salt, 'hex'), expected.length, {
        N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P
      });
      if (timingSafeBuffersEqual(expected, actual)) return true;
    } catch {}
  }

  // Старый pbkdf2-hmac-sha256: соль 16 байт, ключ 32 байта, 150000 итераций.
  if (salt.length === 32 && expected.length === 32) {
    try {
      const actual = crypto.pbkdf2Sync(
        value,
        Buffer.from(salt, 'hex'),
        PASSWORD_HASH_ITERATIONS,
        32,
        'sha256'
      );
      if (timingSafeBuffersEqual(expected, actual)) return true;
    } catch {}
  }

  // Старый sha256 с солью (на случай, если запись сохранилась в одном из таких вариантов).
  if (expected.length === 32) {
    const saltText = Buffer.from(salt, 'utf8');
    const saltBytes = Buffer.from(salt, 'hex');
    const candidates = [
      Buffer.concat([value, saltText]),
      Buffer.concat([saltText, value]),
      Buffer.concat([value, saltBytes]),
      Buffer.concat([saltBytes, value])
    ];
    for (const candidate of candidates) {
      const actual = crypto.createHash('sha256').update(candidate).digest();
      if (timingSafeBuffersEqual(expected, actual)) return true;
    }
    const plain = crypto.createHash('sha256').update(value).digest();
    if (timingSafeBuffersEqual(expected, plain)) return true;
  }

  return false;
}

function extractBearerToken(req) {
  const header = req.headers && (req.headers.authorization || req.headers.Authorization);
  const match = typeof header === 'string' && /^Bearer ([A-Za-z0-9._-]+)$/.exec(header);
  return match ? match[1] : '';
}

function findCurrentAccount(data, claims) {
  if (claims.type === 'pending') {
    const request = findAccount(data, claims.nick);
    return request && String(request.id) === String(claims.requestId) ? request : null;
  }
  const account = findAccount(data, claims.nick);
  if (!account || account.status !== 'approved' || account.role !== claims.role ||
      isRevoked(data, account.nick)) return null;
  return account;
}

function authenticateRequest(req) {
  const claims = verifyToken(extractBearerToken(req));
  if (!claims || !ROLES.includes(claims.role)) throw fail(401, 'Authentication required.');
  return claims;
}

function authorizeClaims(claims, data) {
  if (claims.type === 'founder' && claims.full === true) {
    return {
      claims,
      account: { nick: claims.nick, role: claims.role, founder: true, full: true }
    };
  }
  const account = findCurrentAccount(data, claims);
  if (!account) throw fail(401, 'Session is no longer valid.');
  if (claims.type === 'pending' && !['pending', 'approved', 'rejected'].includes(account.status)) {
    throw fail(401, 'Session is no longer valid.');
  }
  return { claims, account };
}

async function authorize(req, data) {
  return authorizeClaims(authenticateRequest(req), data);
}

function requestBody(req) {
  let body = req.body;
  if (typeof body === 'string') {
    if (Buffer.byteLength(body, 'utf8') > MAX_BODY_BYTES) throw fail(413, 'Request body is too large.');
    try { body = JSON.parse(body); } catch { throw fail(400, 'Invalid JSON body.'); }
  } else if (body !== undefined && Buffer.byteLength(JSON.stringify(body), 'utf8') > MAX_BODY_BYTES) {
    throw fail(413, 'Request body is too large.');
  }
  if (!isPlainObject(body)) throw fail(400, 'Invalid request body.');
  return body;
}

function rateLimit(req, key, maximum, windowMs) {
  const now = Date.now();
  const forwarded = req.headers && (req.headers['x-forwarded-for'] || req.headers['X-Forwarded-For']);
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : 'unknown';
  const rateKey = key + ':' + ip;
  const record = rateLimits.get(rateKey);
  if (!record || record.resetAt <= now) {
    rateLimits.set(rateKey, { count: 1, resetAt: now + windowMs });
    return;
  }
  record.count++;
  if (record.count > maximum) throw fail(429, 'Too many requests. Try again later.');
}

function tokenUser(nick, role, founder = false, profile = {}) {
  const session = {
    type: founder ? 'founder' : 'user',
    nick,
    role,
    ...(founder ? { founder: true, isFounder: true, full: true } : {})
  };
  const token = issueToken(session);
  return {
    token,
    user: founder
      ? { nick, role, isFounder: true, status: 'approved' }
      : {
        id: profile.id,
        nick,
        role,
        status: 'approved',
        vk: profile.vk || '',
        discord: profile.discord || ''
      }
  };
}

function pendingUser(request) {
  const token = issueToken({
    type: 'pending',
    nick: request.nick,
    role: request.role,
    requestId: request.id
  });
  const payload = JSON.parse(base64UrlDecode(token.split('.')[0]).toString('utf8'));
  return {
    token,
    pending: true,
    user: { nick: request.nick, role: request.role, exp: payload.exp },
    request: sanitize(request)
  };
}

function stripHtml(value) {
  if (typeof value !== 'string') return value;
  return value
    .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<[\/]?[a-zA-Z][1-2][^>]*>/gi, '')
    .replace(/on\w+\s*=/gi, '')
    .replace(/javascript:/gi, '')
    .replace(/onerror\s*=/gi, '')
    .replace(/onload\s*=/gi, '')
    .replace(/data:text\/html/gi, '')
    .replace(/<iframe[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .trim();
}

function validateContact(value, maximum) {
  if (typeof value !== 'string') return '';
  return stripHtml(value).trim().slice(0, maximum);
}

function validateAccessRequests(value, current) {
  const incoming = asArray(value);
  if (incoming.length > 500) throw fail(400, 'Too many access requests.');
  const existing = asArray(current);
  const used = new Set();
  return incoming.map(request => {
    if (!isPlainObject(request)) throw fail(400, 'Invalid access request.');
    const nick = normalizeNick(request.nick);
    if (!NICK_PATTERN.test(nick) || !ROLES.includes(request.role) ||
        !['pending', 'approved', 'rejected'].includes(request.status)) {
      throw fail(400, 'Invalid access request.');
    }
    const old = existing.find(item => item && request.id !== undefined && request.id !== null &&
        String(item.id) === String(request.id)) ||
      existing.find(item => item && typeof item.nick === 'string' &&
        item.nick.trim().toLowerCase() === nick.toLowerCase()) || null;
    const incomingValid = isValidPasswordRecord(request);
    const oldValid = old && isValidPasswordRecord(old);
    const credential = incomingValid
      ? getPasswordRecord(request)
      : oldValid ? getPasswordRecord(old) : null;
    const id = request.id === undefined || request.id === null ? Date.now() : request.id;
    if (used.has(String(id))) throw fail(400, 'Duplicate access request id.');
    used.add(String(id));
    const normalized = {
      ...request,
      id,
      nick,
      vk: validateContact(request.vk || request.vk_url, 300),
      vk_url: validateContact(request.vk_url || request.vk, 300),
      discord: validateContact(request.discord || request.discord_id, 100),
      discord_id: validateContact(request.discord_id || request.discord, 100),
      time: Number.isFinite(Number(request.time)) ? Number(request.time) : Date.now()
    };
    delete normalized.passwordSalt;
    delete normalized.passwordHash;
    delete normalized.password_salt;
    delete normalized.password_hash;
    if (credential && credential.salt && credential.hash) {
      normalized.passwordSalt = credential.salt;
      normalized.passwordHash = credential.hash;
    } else if (credential && credential.hash) {
      // Неподсоленный старый sha256.
      normalized.passwordHash = credential.hash;
    }
    return normalized;
  });
}

function validateResetCodes(value) {
  const codes = asArray(value);
  if (codes.length > 500) throw fail(400, 'Too many password reset records.');
  return codes.map(record => {
    if (!record || !NICK_PATTERN.test(normalizeNick(record.nick)) ||
        !isValidPasswordRecord({ passwordSalt: record.salt, passwordHash: record.codeHash }) ||
        !Number.isFinite(Number(record.expiresAt))) {
      throw fail(400, 'Invalid password reset record.');
    }
    return { ...record, nick: normalizeNick(record.nick) };
  });
}

function mergeResetCodes(value, current) {
  const submitted = validateResetCodes(value);
  const nickSet = new Set(submitted.map(item => item.nick && item.nick.toLowerCase() || ''));
  const now = Date.now();
  return validateResetCodes([
    ...asArray(current).filter(item =>
      Number(item.expiresAt) > now && !nickSet.has(String(item.nick || '').toLowerCase())),
    ...submitted
  ]);
}

function allowPrivilegedWrite(key, claims) {
  if (PRIVILEGED_KEYS.has(key) && !FULL_ACCESS_ROLES.has(claims.role)) {
    throw fail(403, 'Full access is required to save this section.');
  }
}

function defaultPermissionsForRole(role) {
  const full = FULL_ACCESS_ROLES.has(role);
  return {
    can_write: ROLES.includes(role),
    can_edit_lists: full,
    can_add_delete: full,
    can_manage_reports: full || CHECK_REPORT_ROLES.has(role),
    can_approve_access: full,
    can_manage_roles: full
  };
}

function normalizeNickKey(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function permissionFlags(value) {
  const result = {};
  if (!isPlainObject(value)) return result;
  for (const key of PERMISSION_KEYS) {
    if (typeof value[key] === 'boolean') result[key] = value[key];
  }
  return result;
}

// Серверная копия клиентской hasPermission: FULL_ACCESS/Основатель/Samuel_Sung — всегда true,
// затем индивидуальные права пользователя, затем права его роли.
function hasPermission(user, permKey, data) {
  if (!user || !PERMISSION_KEYS.includes(permKey)) return false;
  const nickKey = normalizeNickKey(user.nick);
  const role = typeof user.role === 'string' ? user.role : '';
  if (user.founder === true || user.isFounder === true || nickKey === 'samuel_sung' ||
      FULL_ACCESS_ROLES.has(role)) return true;
  const userPermissions = isPlainObject(data && data.userPermissions) ? data.userPermissions : {};
  const personal = isPlainObject(userPermissions[nickKey]) ? userPermissions[nickKey] : null;
  if (personal && typeof personal[permKey] === 'boolean') return personal[permKey];
  const rolePermissions = isPlainObject(data && data.rolePermissions) ? data.rolePermissions : {};
  const roleEntry = isPlainObject(rolePermissions[role]) ? rolePermissions[role] : null;
  if (roleEntry && typeof roleEntry[permKey] === 'boolean') return roleEntry[permKey];
  return Boolean(defaultPermissionsForRole(role)[permKey]);
}

function permissionActor(claims, account) {
  return {
    nick: (account && account.nick) || (claims && claims.nick) || '',
    role: (account && account.role) || (claims && claims.role) || '',
    founder: Boolean(claims && (claims.type === 'founder' || claims.founder === true || claims.isFounder === true)),
    isFounder: Boolean(claims && claims.isFounder === true)
  };
}

function validateRolePermissions(value) {
  if (!isPlainObject(value)) throw fail(400, 'rolePermissions must be an object.');
  const clean = {};
  for (const [role, flags] of Object.entries(value)) {
    if (!ROLES.includes(role)) continue;
    if (!isPlainObject(flags)) throw fail(400, 'Invalid role permissions.');
    const normalized = permissionFlags(flags);
    if (Object.keys(normalized).length) clean[role] = normalized;
  }
  return clean;
}

function validateUserPermissions(value) {
  if (!isPlainObject(value)) throw fail(400, 'userPermissions must be an object.');
  const clean = {};
  for (const [rawNick, flags] of Object.entries(value)) {
    const key = normalizeNickKey(rawNick);
    if (!/^[a-z0-9_]{2,64}$/.test(key) || ['__proto__', 'constructor', 'prototype'].includes(key)) continue;
    if (!isPlainObject(flags)) throw fail(400, 'Invalid user permissions.');
    const normalized = permissionFlags(flags);
    if (Object.keys(normalized).length) clean[key] = normalized;
  }
  return clean;
}

function listItemIdentity(item, index) {
  if (item && item.id !== undefined && item.id !== null) return 'id:' + String(item.id);
  if (item && typeof item.nick === 'string' && item.nick.trim()) {
    return 'nick:' + item.nick.trim().toLowerCase();
  }
  return 'idx:' + index;
}

function listIdentitySet(list) {
  return new Set(asArray(list).map((item, index) => listItemIdentity(item, index)));
}

function sameIdentitySet(left, right) {
  if (left.size !== right.size) return false;
  for (const value of left) if (!right.has(value)) return false;
  return true;
}

function hasAnyWritePermission(actor, data) {
  return PERMISSION_KEYS.some(key => hasPermission(actor, key, data));
}

function validateNextIds(value, current) {
  if (!isPlainObject(value)) throw fail(400, 'nextIds must be an object.');
  const previous = isPlainObject(current) ? current : {};
  const clean = {};
  for (const [key, raw] of Object.entries(value)) {
    if (!/^[A-Za-z0-9_]{1,40}$/.test(key)) continue;
    const number = Number(raw);
    if (!Number.isFinite(number) || number < 0) continue;
    const oldNumber = Number(previous[key]);
    const next = Math.floor(number);
    clean[key] = Number.isFinite(oldNumber) && oldNumber >= 0
      ? Math.max(next, Math.ceil(oldNumber))
      : next;
  }
  return clean;
}

function isAppendOnlyOwnLogs(current, value, actor) {
  const previous = asArray(current);
  const incoming = asArray(value);
  if (incoming.length < previous.length) return false;
  const counts = new Map();
  for (const entry of incoming) {
    const key = JSON.stringify(entry);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  for (const entry of previous) {
    const key = JSON.stringify(entry);
    const count = counts.get(key) || 0;
    if (!count) return false;
    if (count === 1) counts.delete(key);
    else counts.set(key, count - 1);
  }
  const actorKey = normalizeNickKey(actor.nick);
  for (const key of counts.keys()) {
    const entry = JSON.parse(key);
    if (!entry || normalizeNickKey(entry.nick) !== actorKey) return false;
  }
  return true;
}

// Проверка сохранения accessRequests без права can_approve_access:
// нельзя одобрять/отклонять заявки, но можно править контакты/роли (can_edit_lists)
// и добавлять/удалять записи (can_add_delete), например при работе со списками.
function assertAccessRequestsSaveAllowed(data, nextValue, actor, canApprove) {
  if (canApprove) return;
  const oldList = asArray(data.accessRequests);
  const newList = asArray(nextValue);
  const oldById = new Map(oldList.map(item => [String(item && item.id), item]));
  const newById = new Map(newList.map(item => [String(item && item.id), item]));
  const canEdit = hasPermission(actor, 'can_edit_lists', data);
  const canAddDelete = hasPermission(actor, 'can_add_delete', data);
  // Любая смена статуса существующей заявки — это одобрение/отклонение.
  for (const item of newList) {
    const old = oldById.get(String(item && item.id));
    if (old && old.status !== item.status) {
      throw fail(403, 'Access approval permission is required to change request status.');
    }
  }
  const added = newList.filter(item => !oldById.has(String(item && item.id)));
  const removed = oldList.filter(item => !newById.has(String(item && item.id)));
  for (const item of added) {
    if (!item || item.status !== 'approved' || !canAddDelete) {
      throw fail(403, 'Access approval permission is required to add this request.');
    }
  }
  if (removed.length && !canAddDelete) {
    throw fail(403, 'Add/delete permission is required to remove access requests.');
  }
  const updated = newList.some(item => {
    const old = oldById.get(String(item && item.id));
    return old && !sameJson(old, item);
  });
  if (updated && !canEdit) {
    throw fail(403, 'Edit lists permission is required to update existing access requests.');
  }
}

function roleRosterSection(role) {
  if (role === 'Судья') return 'judges';
  if (INSP_ROLES.has(role)) return 'insp';
  if (FULL_ACCESS_ROLES.has(role)) return 'admins';
  return null;
}

function rosterSectionFallbackRole(section) {
  if (section === 'judges') return 'Судья';
  if (section === 'insp') return 'Сотрудник отдела Insp';
  if (section === 'admins') return 'След. ГОС';
  return '';
}

function rosterContact(value, maximum) {
  return typeof value === 'string' ? stripHtml(value).trim().slice(0, maximum) : '';
}

function rosterCounter(value) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(3, Math.max(0, Math.floor(number))) : 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

// Приводит accessRequests, judges, insp и admins к единому состоянию:
// - участники списков должностей без одобренной заявки получают запись в accessRequests;
// - одобренные пользователи с валидной ролью всегда присутствуют в своём списке должностей
//   и отсутствуют в остальных (дубликаты по нику объединяются);
// - контакты из списка должностей переносятся в заявку, если там они не заполнены;
// - заблокированные пользователи удаляются из одобренных заявок и списков должностей.
// Изменения сохраняются в Firebase только для реально изменившихся разделов.
async function reconcileRoleLists(data) {
  if (!isPlainObject(data)) return data;
  const originalRequests = asArray(data.accessRequests);
  const originalRosters = {};
  for (const section of ROLE_ROSTER_SECTIONS) {
    originalRosters[section] = asArray(data[section]);
  }

  const requests = originalRequests
    .filter(item => !(item && item.status === 'approved' && typeof item.nick === 'string' &&
      isRevoked(data, item.nick)))
    .map(item => (isPlainObject(item) ? { ...item } : item));
  const rosters = {};
  for (const section of ROLE_ROSTER_SECTIONS) {
    rosters[section] = originalRosters[section]
      .filter(person => !(person && typeof person.nick === 'string' && isRevoked(data, person.nick)))
      .map(person => (isPlainObject(person) ? { ...person } : person));
  }

  let generatedId = Date.now();
  for (const item of requests) {
    const id = Number(item && item.id);
    if (Number.isFinite(id) && id >= generatedId) generatedId = id + 1;
  }
  for (const section of ROLE_ROSTER_SECTIONS) {
    for (const person of rosters[section]) {
      const id = Number(person && person.id);
      if (Number.isFinite(id) && id >= generatedId) generatedId = id + 1;
    }
  }

  const approvedByNick = new Map();
  const approvedRequests = requests
    .filter(item => item && item.status === 'approved' &&
      typeof item.nick === 'string' && item.nick.trim() && !isRevoked(data, item.nick))
    .sort((a, b) => (Number(a.time) || 0) - (Number(b.time) || 0));
  for (const account of approvedRequests) {
    approvedByNick.set(account.nick.trim().toLowerCase(), account);
  }

  let requestsChanged = false;
  for (const section of ROLE_ROSTER_SECTIONS) {
    for (const person of rosters[section]) {
      if (!person || typeof person.nick !== 'string' || !person.nick.trim()) continue;
      const nick = person.nick.trim();
      if (isRevoked(data, nick)) continue;
      const key = nick.toLowerCase();
      const rosterVk = rosterContact(person.vk, 300);
      const rosterDiscord = rosterContact(person.discord, 100);
      const rosterRole = ROLES.includes(person.role) ? person.role : rosterSectionFallbackRole(section);
      if (!rosterRole) continue;
      const account = approvedByNick.get(key);
      if (account) {
        let enriched = false;
        const vk = rosterContact(account.vk_url || account.vk, 300);
        const discord = rosterContact(account.discord_id || account.discord, 100);
        if (!vk && rosterVk) {
          account.vk = rosterVk;
          account.vk_url = rosterVk;
          enriched = true;
        }
        if (!discord && rosterDiscord) {
          account.discord = rosterDiscord;
          account.discord_id = rosterDiscord;
          enriched = true;
        }
        if (enriched) requestsChanged = true;
        continue;
      }
      const existing = requests
        .filter(item => item && typeof item.nick === 'string' &&
          item.nick.trim().toLowerCase() === key)
        .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0];
      if (existing) {
        existing.nick = nick;
        existing.status = 'approved';
        existing.role = rosterRole;
        if (rosterVk) {
          existing.vk = rosterVk;
          existing.vk_url = rosterVk;
        }
        if (rosterDiscord) {
          existing.discord = rosterDiscord;
          existing.discord_id = rosterDiscord;
        }
        approvedByNick.set(key, existing);
        requestsChanged = true;
      } else {
        const created = {
          id: generatedId++,
          nick,
          role: rosterRole,
          vk: rosterVk,
          vk_url: rosterVk,
          discord: rosterDiscord,
          discord_id: rosterDiscord,
          status: 'approved',
          time: Number(person.time) || Date.now()
        };
        requests.push(created);
        approvedByNick.set(key, created);
        requestsChanged = true;
      }
    }
  }

  const previousByNick = new Map();
  for (const section of ROLE_ROSTER_SECTIONS) {
    for (const person of rosters[section]) {
      if (!person || typeof person.nick !== 'string') continue;
      const key = person.nick.trim().toLowerCase();
      if (!key) continue;
      const existing = previousByNick.get(key);
      if (!existing || (!existing.vk && !existing.discord && (person.vk || person.discord))) {
        previousByNick.set(key, person);
      }
    }
  }
  const rebuilt = { judges: [], insp: [], admins: [] };
  const usedIds = { judges: new Set(), insp: new Set(), admins: new Set() };
  for (const account of approvedByNick.values()) {
    const section = roleRosterSection(account.role);
    if (!section) continue;
    const key = account.nick.trim().toLowerCase();
    const previousInSection = rosters[section].find(person =>
      person && typeof person.nick === 'string' && person.nick.trim().toLowerCase() === key);
    const previous = previousInSection || previousByNick.get(key) || null;
    const vk = rosterContact(account.vk_url || account.vk, 100) ||
      rosterContact(previous && previous.vk, 100);
    const discord = rosterContact(account.discord_id || account.discord, 100) ||
      rosterContact(previous && previous.discord, 100);
    const previousId = previousInSection && previousInSection.id !== undefined
      ? previousInSection.id
      : (previous && previous.id !== undefined ? previous.id : null);
    let id = previousId;
    if (id === null || id === undefined || usedIds[section].has(String(id))) {
      id = generatedId++;
    }
    usedIds[section].add(String(id));
    rebuilt[section].push({
      ...(previous || {}),
      id,
      nick: account.nick.trim(),
      role: account.role,
      vk,
      discord,
      strikes: rosterCounter(previous && previous.strikes),
      warnings: rosterCounter(previous && previous.warnings)
    });
  }
  for (const section of ROLE_ROSTER_SECTIONS) {
    rebuilt[section].sort((a, b) => {
      const left = String(a && a.nick || '').trim().toLowerCase();
      const right = String(b && b.nick || '').trim().toLowerCase();
      return left < right ? -1 : left > right ? 1 : 0;
    });
  }

  const updates = [];
  if (requestsChanged || !sameJson(originalRequests, requests)) {
    updates.push(['accessRequests', requests]);
  }
  for (const section of ROLE_ROSTER_SECTIONS) {
    if (!sameJson(originalRosters[section], rebuilt[section])) {
      updates.push([section, rebuilt[section]]);
    }
  }
  for (const [key, value] of updates) {
    data[key] = value;
    try {
      await writePortalKey(key, value);
    } catch (error) {
      console.error('[Portal API] Failed to persist role list ' + key + ':', error && error.message);
    }
  }
  return data;
}

function loginRateKey(req, nick) {
  const forwarded = req.headers && (req.headers['x-forwarded-for'] || req.headers['X-Forwarded-For']);
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : 'unknown';
  return 'login:' + ip + ':' + String(nick || '').trim().toLowerCase();
}

function assertLoginRateLimit(req, nick) {
  const key = loginRateKey(req, nick);
  const record = rateLimits.get(key);
  if (record && record.resetAt > Date.now() && record.count >= 5) {
    throw fail(429, 'Превышено максимальное число попыток входа (5 за 10 мин). Попробуйте через ' +
      Math.ceil((record.resetAt - Date.now()) / 60000) + ' минут.');
  }
  return key;
}

function recordLoginRateFailure(key) {
  const now = Date.now();
  const record = rateLimits.get(key);
  if (!record || record.resetAt <= now) {
    rateLimits.set(key, { count: 1, resetAt: now + 10 * 60 * 1000 });
  } else {
    record.count++;
  }
}

async function handleLogin(req, body) {
  const nick = normalizeNick(body.nick);
  const password = typeof body.password === 'string' ? body.password.trim() : '';
  const rateKey = assertLoginRateLimit(req, nick);

  if (nick.toLowerCase() === 'samuel_sung') {
    const founderPassword = String(process.env.FOUNDER_PASSWORD || '').trim();
    if (founderPassword && timingSafeStringEqual(password, founderPassword)) {
      rateLimits.delete(rateKey);
      return tokenUser('Samuel_Sung', 'Куратор ГОС', true);
    }
    const data = await readPortalData();
    const founderAccount = findAccount(data, 'Samuel_Sung');
    if (founderAccount && isValidPasswordRecord(founderAccount) &&
        await verifyPassword(password, founderAccount)) {
      rateLimits.delete(rateKey);
      return tokenUser('Samuel_Sung', 'Куратор ГОС', true);
    }
    recordLoginRateFailure(rateKey);
    throw fail(401, 'Неверный пароль');
  }

  const data = await readPortalData();
  const account = findAccount(data, nick);
  if (!account) throw fail(401, 'Аккаунт с таким ником не найден');
  if (account.status === 'pending') {
    throw fail(403, 'Ваша заявка ещё ожидает одобрения следящими');
  }
  if (account.status === 'rejected' || isRevoked(data, account.nick)) {
    throw fail(403, 'Доступ к порталу отклонён или отозван');
  }
  if (!await verifyPassword(password, account)) {
    recordLoginRateFailure(rateKey);
    throw fail(401, 'Неверный пароль');
  }
  if (account.status !== 'approved' || !ROLES.includes(account.role)) {
    throw fail(403, 'Доступ к порталу отклонён или отозван');
  }
  rateLimits.delete(rateKey);
  return tokenUser(account.nick, account.role, false, {
    id: account.id,
    vk: account.vk_url || account.vk || '',
    discord: account.discord_id || account.discord || ''
  });
}

async function handleRegister(req, body) {
  rateLimit(req, 'register', 8, 60 * 60 * 1000);
  const nick = normalizeNick(body.nick);
  const password = typeof body.password === 'string' ? body.password : '';
  const role = typeof body.role === 'string' ? body.role : '';
  if (!NICK_PATTERN.test(nick)) throw fail(400, 'Enter a valid nickname.');
  if (password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
    throw fail(400, 'Password must contain 8 to 64 characters.');
  }
  if (!REGISTRATION_ROLES.includes(role)) throw fail(400, 'Choose a valid registration role.');
  const vk = validateContact(body.vk, 300);
  const discord = validateContact(body.discord, 100);
  if (!vk && !discord) throw fail(400, 'Provide a VK or Discord contact.');

  const data = await readPortalData();
  if (isRevoked(data, nick)) throw fail(403, 'This account is blocked. Contact portal staff.');
  const requests = asArray(data.accessRequests);
  if (requests.length >= 500) throw fail(429, 'The access request limit has been reached.');
  if (requests.some(item => item && typeof item.nick === 'string' &&
      item.nick.toLowerCase() === nick.toLowerCase() && item.status !== 'rejected')) {
    throw fail(409, 'An access request for this nickname already exists.');
  }

  // Хэширование пароля: теперь scrypt с миграцией старого pbkdf2 формата при входе
  const credential = await hashPassword(password);
  const id = Math.max(Date.now(), ...requests.map(item => Number(item && item.id) || 0)) + 1;
  const request = {
    id,
    nick,
    role,
    vk,
    vk_url: vk,
    discord,
    discord_id: discord,
    passwordSalt: credential.salt,
    passwordHash: credential.hash,
    status: 'pending',
    time: Date.now()
  };
  requests.push(request);
  await writePortalKey('accessRequests', requests);
  return pendingUser(request);
}

async function handleSync(req) {
  const claims = authenticateRequest(req);
  const data = await readPortalData();

  if (claims.type === 'pending') {
    const request = findCurrentAccount(data, claims);
    if (!request) throw fail(401, 'Session is no longer valid.');
    if (request.status === 'approved' && isRevoked(data, request.nick)) {
      throw fail(401, 'Session is no longer valid.');
    }
    if (request.status === 'approved' && ROLES.includes(request.role)) {
      await reconcileRoleLists(data);
      const active = tokenUser(request.nick, request.role, false, {
        id: request.id,
        vk: request.vk_url || request.vk || '',
        discord: request.discord_id || request.discord || ''
      });
      return {
        ok: true,
        ...active,
        pending: false,
        data: publicData(data, CLOUD_KEYS)
      };
    }
    return {
      ok: true,
      pending: true,
      status: request.status,
      data: { accessRequests: [sanitize(request)] }
    };
  }

  if (claims.type === 'founder' || claims.founder === true || claims.isFounder === true) {
    await reconcileRoleLists(data);
    return {
      ok: true,
      user: { nick: 'Samuel_Sung', role: 'Куратор ГОС', isFounder: true, status: 'approved' },
      data: publicData(data, CLOUD_KEYS)
    };
  }

  const account = findAccount(data, claims.nick);
  if (!account || account.status !== 'approved' || isRevoked(data, account.nick) ||
      !ROLES.includes(account.role)) {
    throw fail(401, 'Session is no longer valid.');
  }
  await reconcileRoleLists(data);
  return {
    ok: true,
    user: { nick: account.nick, role: account.role, status: 'approved' },
    data: publicData(data, CLOUD_KEYS)
  };
}

async function handleSave(req, body) {
  const key = typeof body.key === 'string' ? body.key : '';
  // Клиент передаёт value как JSON-значение (массив, объект или строку).
  // Строковое значение допустимо для announcements, поэтому не приводим объекты к пустой строке.
  let value = body.value === undefined || body.value === null ? '' : body.value;
  if (!CLOUD_KEYS.has(key)) throw fail(400, 'Unknown portal section.');
  if (key !== 'announcements' && typeof value === 'string' &&
      value.trim() && (value.startsWith('[') || value.startsWith('{'))) {
    try {
      const parsed = JSON.parse(value);
      if (parsed !== null && typeof parsed === 'object') value = parsed;
    } catch {}
  }
  const data = await readPortalData();
  const { claims, account } = await authorize(req, data);
  if (claims.type === 'pending' || (claims.type !== 'founder' && account.status !== 'approved')) {
    throw fail(403, 'Approved account is required.');
  }
  // Жесткая серверная проверка RBAC по гранулярным правам (rolePermissions/userPermissions).
  const actor = permissionActor(claims, account);
  const canManageRoles = hasPermission(actor, 'can_manage_roles', data);
  if (key === 'rolePermissions') {
    if (!canManageRoles) throw fail(403, 'Permission can_manage_roles is required.');
    value = validateRolePermissions(value);
  } else if (key === 'userPermissions') {
    if (!canManageRoles) throw fail(403, 'Permission can_manage_roles is required.');
    value = validateUserPermissions(value);
  } else if (key === 'accessRequests') {
    // Сервер автоматически подставляет сохранённые passwordHash/passwordSalt
    // для существующих записей, чтобы модераторы не знали пароли игроков
    value = validateAccessRequests(value, data.accessRequests);
    assertAccessRequestsSaveAllowed(
      data, value, actor, hasPermission(actor, 'can_approve_access', data)
    );
  } else if (key === 'passwordResetCodes') {
    if (!canManageRoles) throw fail(403, 'Permission can_manage_roles is required.');
    value = mergeResetCodes(value, data.passwordResetCodes);
  } else if (ROLE_ROSTER_SECTIONS.includes(key)) {
    const canEdit = hasPermission(actor, 'can_edit_lists', data);
    const canAddDelete = hasPermission(actor, 'can_add_delete', data);
    if (!canEdit && !canAddDelete) {
      throw fail(403, 'Permission can_edit_lists or can_add_delete is required.');
    }
    const oldList = asArray(data[key]);
    const newList = asArray(value);
    const changedStructure = !sameIdentitySet(listIdentitySet(oldList), listIdentitySet(newList));
    if (changedStructure ? !canAddDelete : !canEdit) {
      throw fail(403, changedStructure
        ? 'Permission can_add_delete is required to add or remove list entries.'
        : 'Permission can_edit_lists is required to edit existing list entries.');
    }
    // Даже при добавлении/удалении записей изменение уже существующих строк
    // требует отдельного права can_edit_lists.
    if (changedStructure && !canEdit) {
      const oldById = new Map(oldList.map(item => [listItemIdentity(item, -1), item]));
      const editedExisting = newList.some(item => {
        const identity = listItemIdentity(item, -1);
        return oldById.has(identity) && !sameJson(oldById.get(identity), item);
      });
      if (editedExisting) {
        throw fail(403, 'Permission can_edit_lists is required to edit existing list entries.');
      }
    }
    value = newList;
  } else if (key === 'checkReports') {
    if (!hasPermission(actor, 'can_manage_reports', data)) {
      throw fail(403, 'Permission can_manage_reports is required.');
    }
    value = asArray(value);
  } else if (key === 'chatTickets') {
    if (!hasPermission(actor, 'can_write', data)) {
      throw fail(403, 'Permission can_write is required.');
    }
    value = asArray(value);
  } else if (key === 'strikeTasks') {
    if (!hasPermission(actor, 'can_write', data) && !hasPermission(actor, 'can_manage_reports', data)) {
      throw fail(403, 'Permission can_write or can_manage_reports is required.');
    }
    value = asArray(value);
  } else if (key === 'revokedUsers') {
    const canAddDelete = hasPermission(actor, 'can_add_delete', data);
    if (!canAddDelete) {
      // can_approve_access позволяет только снять блокировку при одобрении заявки,
      // но не добавлять новых заблокированных пользователей.
      const previous = asArray(data.revokedUsers);
      const incoming = asArray(value);
      const previousKeys = new Set(previous.map(item => JSON.stringify(item)));
      const onlyRemovals = hasPermission(actor, 'can_approve_access', data) &&
        incoming.length <= previous.length &&
        incoming.every(item => previousKeys.has(JSON.stringify(item)));
      if (!onlyRemovals) throw fail(403, 'Permission can_add_delete is required.');
    }
    value = asArray(value);
  } else if (key === 'logs') {
    if (!canManageRoles && !isAppendOnlyOwnLogs(data.logs, value, actor)) {
      throw fail(403, 'Permission can_manage_roles is required to modify action logs.');
    }
    value = asArray(value);
  } else if (key === 'nextIds') {
    if (!hasAnyWritePermission(actor, data)) {
      throw fail(403, 'No portal write permissions.');
    }
    value = validateNextIds(value, data.nextIds);
  } else if (key === 'announcements') {
    if (!hasPermission(actor, 'can_write', data)) {
      throw fail(403, 'Permission can_write is required.');
    }
    if (typeof value !== 'string') throw fail(400, 'Announcement must be text.');
  } else if (ARRAY_KEYS.has(key)) {
    // Справочники, график, вопросы и обращения модерации — через can_manage_roles/full access.
    if (!canManageRoles) throw fail(403, 'Permission can_manage_roles is required.');
    value = asArray(value);
  } else {
    if (!canManageRoles) throw fail(403, 'Permission can_manage_roles is required.');
  }
  await writePortalKey(key, value);
  return { ok: true };
}

async function handleProfile(req, body) {
  const data = await readPortalData();
  const { claims, account } = await authorize(req, data);
  if (claims.type !== 'user' || account.status !== 'approved') {
    throw fail(403, 'An approved account is required.');
  }
  const vk = validateContact(body.vk, 300);
  const discord = validateContact(body.discord, 100);
  let passwordFields = false;
  if (body.currentPassword || body.newPassword) {
    const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
    if (newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
      throw fail(400, 'New password must contain 8 to 64 characters.');
    }
    if (!await verifyPassword(currentPassword, account)) throw fail(401, 'Current password is incorrect.');
    const credential = await hashPassword(newPassword);
    account.passwordSalt = credential.salt;
    account.passwordHash = credential.hash;
    passwordFields = true;
  }
  account.vk = vk;
  account.vk_url = vk;
  account.discord = discord;
  account.discord_id = discord;
  const requests = asArray(data.accessRequests).map(item =>
    item && String(item.id) === String(account.id) ? account : item);
  await writePortalKey('accessRequests', requests);

  const section = account.role === 'Судья' ? 'judges'
    : FULL_ACCESS_ROLES.has(account.role) ? 'admins'
      : ['Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp',
        'Сотрудник отдела Insp'].includes(account.role) ? 'insp' : null;
  if (section) {
    const currentRoster = asArray(data[section]);
    const previous = currentRoster.find(person =>
      person && typeof person.nick === 'string' &&
      person.nick.trim().toLowerCase() === account.nick.trim().toLowerCase());
    const roster = currentRoster.filter(person =>
      !person || typeof person.nick !== 'string' ||
      person.nick.trim().toLowerCase() !== account.nick.trim().toLowerCase());
    roster.push({
      ...(previous || {}),
      id: previous && previous.id !== undefined ? previous.id : Date.now(),
      nick: account.nick,
      role: account.role,
      vk,
      discord
    });
    await writePortalKey(section, roster);
  }
  return { ok: true, account: sanitize(account), passwordChanged: passwordFields };
}

async function handleResetPassword(req, body) {
  rateLimit(req, 'reset-password', 10, 15 * 60 * 1000);
  const nick = normalizeNick(body.nick);
  const code = typeof body.code === 'string' ? body.code.trim().toUpperCase() : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
  if (!NICK_PATTERN.test(nick) || !/^GOS-\d{6}$/.test(code) ||
      newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
    throw fail(400, 'Invalid reset request.');
  }
  const data = await readPortalData();
  const resetCodes = asArray(data.passwordResetCodes);
  // Ищем код по значению кода (codeHash + salt), а не по нику
  let record = null;
  for (const r of resetCodes) {
    if (r && typeof r.codeHash === 'string' && typeof r.salt === 'string') {
      if (verifyPassword(code, {
        passwordSalt: r.salt,
        passwordHash: r.codeHash
      })) {
        record = r;
        break;
      }
    }
  }
  // Если код не найден по хэшу — старый поиск по нику (на случай если code не соответствует)
  if (!record) {
    record = resetCodes.find(item => item && typeof item.nick === 'string' &&
      item.nick.trim().toLowerCase() === nick.toLowerCase());
  }
  if (!record) throw fail(401, 'The code is invalid or expired.');
  
  // Проверяем срок действия
  if (Number(record.expiresAt) <= Date.now()) {
    throw fail(401, 'The code is invalid or expired.');
  }
  
  // Определяем никея для привязки кода
  let targetNick = record.targetNick || '';
  // Если targetNick не пустой — сверяем с переданным ником
  if (targetNick && targetNick.trim().toLowerCase() !== nick.toLowerCase()) {
    throw fail(401, 'The code is invalid or expired.');
  }
  // Если targetNick пустой — приемем любой nick, найденный в accessRequests
  let account = null;
  if (targetNick) {
    // Ищем по заданному targetNick
    account = findAccount(data, targetNick);
  }
  if (!account) {
    // Ищем в accessRequests по нику (case-insensitive) для случая targetNick=''
    account = asArray(data.accessRequests).find(item =>
      item && typeof item.nick === 'string' &&
      item.nick.trim().toLowerCase() === nick.toLowerCase());
  }
  if (!account || account.status !== 'approved' || isRevoked(data, nick)) {
    throw fail(401, 'No active approved account was found.');
  }
  
  const oldSalt = account.passwordSalt;
  const oldHash = account.passwordHash;
  const credential = await hashPassword(newPassword);
  account.passwordSalt = credential.salt;
  account.passwordHash = credential.hash;
  const requests = asArray(data.accessRequests).map(item =>
    item && String(item.id) === String(account.id) ? account : item);
  await writePortalKey('accessRequests', requests);
  try {
    // Помечаем код как использованный — удаляем из списка
    await writePortalKey('passwordResetCodes', resetCodes.filter(item => item !== record));
  } catch (error) {
    account.passwordSalt = oldSalt;
    account.passwordHash = oldHash;
    try { await writePortalKey('accessRequests', requests); }
    catch { console.error('[Portal API] Failed to roll back password after reset-code write failure.'); }
    throw error;
  }
  return {
    ...tokenUser(account.nick, account.role, false, {
      id: account.id,
      vk: account.vk_url || account.vk || '',
      discord: account.discord_id || account.discord || ''
    }),
    pending: false
  };
}

async function handleGenerateResetCode(req, body) {
  const data = await readPortalData();
  const { claims, account } = await authorize(req, data);
  if (claims.type === 'pending' || (claims.type !== 'founder' && account.status !== 'approved')) {
    throw fail(403, 'Approved account is required.');
  }
  if (!FULL_ACCESS_ROLES.has(claims.role)) throw fail(403, 'Full access is required.');

  // Функция нормализации типа запроса
  const normalizedType = (itemType) => itemType && String(itemType).trim().toLowerCase().includes('password_reset');

  // Нормализация ника
  const nick = normalizeNick(body.nick);

  // Если ник передан — ищем заявку по нику (case-insensitive) или по discorg из тикета
  let request = null;
  if (nick) {
    request = asArray(data.helpRequests).find(item =>
      item && item.type !== null && normalizedType(item.type) &&
      (item.nick && item.nick.trim().toLowerCase() === nick.toLowerCase() ||
       item.discord && item.discord.trim().toLowerCase() === String(body.discord || '').trim().toLowerCase()));
  }

  // Если ник НЕ передан, ищем по requestId или по discorg из тела запроса
  if (!request) {
    // Ищем по requestId
    request = asArray(data.helpRequests).find(item =>
      item && String(item.id) === String(body.requestId) && normalizedType(item.type));
  }
  // Если нашли по requestId — ищем пользователя в accessRequests по нику или Discord
  if (request && !nick) {
    // Ищем пользователя по нику из тикета или по Discord (case-insensitive)
    const requestNick = request.nick ? request.nick.trim() : '';
    const requestDiscord = request.discord ? request.discord.trim() : '';
    
    // Ищем в accessRequests по нику (case-insensitive) или по Discord
    const foundUser = asArray(data.accessRequests).find(item =>
      (item.nick && item.nick.trim().toLowerCase() === requestNick.toLowerCase()) ||
      (item.discord && item.discord.trim().toLowerCase() === requestDiscord.toLowerCase()));
    
    if (foundUser) {
      // Пользователь найден — используем его ник и сохраняем target данные
      request = { ...request, nick: foundUser.nick };
    }
    // Если пользователь не найден — оставляем request как есть (без ника),
    // код сгенерируется с привязкой к requestId и discord
  }
  const discord = validateContact(request.discord, 100);
  if (!discord) throw fail(400, 'The reset request has no Discord contact.');
  // Для FULL_ACCESS роли генерация кода возможна даже без найденного аккаунта
  // (ошибка "No active approved account was found." убрана — код сгенерируется с targetNick='')
  const random = crypto.randomInt(0, 1000000);
  const code = 'GOS-' + String(random).padStart(6, '0');
  const credential = await hashPassword(code);
  const resetCodes = asArray(data.passwordResetCodes).filter(item =>
    item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() !== request.nick.trim().toLowerCase() &&
    Number(item.expiresAt) > Date.now());
  resetCodes.push({
    id: Date.now(),
    requestId: request.id,
    nick: request.nick,
    targetNick: request.nick || '',
    targetDiscord: request.discord,
    salt: credential.salt,
    codeHash: credential.hash,
    createdAt: Date.now(),
    expiresAt: Date.now() + 30 * 60 * 1000
  });
  await writePortalKey('passwordResetCodes', resetCodes);
  return { code, discord, targetNick: request.nick || '', targetDiscord: request.discord };
}

async function handlePublicRequest(req, body, type) {
  rateLimit(req, type, type === 'help' ? 10 : 5, 60 * 60 * 1000);
  const nick = normalizeNick(body.nick);
  if (!NICK_PATTERN.test(nick)) throw fail(400, 'Enter a valid nickname.');
  const data = await readPortalData();
  const requests = asArray(data.helpRequests);
  if (requests.length >= 500) throw fail(429, 'The request limit has been reached.');
  const now = Date.now();
  const id = Math.max(now, ...requests.map(item => Number(item && item.id) || 0)) + 1;
  const request = type === 'help'
    ? {
      id, nick, message: validateContact(body.message, 1000),
      status: 'open', time: now, reply: ''
    }
    : {
      id, type: 'password_reset',
      discord: validateContact(body.discord, 100),
      message: 'Запрос восстановления пароля через Discord.',
      status: 'open', time: now, reply: ''
    };
  if (type === 'help' && !request.message.trim()) throw fail(400, 'Describe the issue.');
  if (type === 'password_reset' && !request.discord) throw fail(400, 'Provide a Discord contact.');
  requests.push(request);
  await writePortalKey('helpRequests', requests);
  return { ok: true };
}

const R_ARROW_API_BASE = 'https://r-arrow.ru/api/v1';
const R_ARROW_NICK_FIELDS = ['nickname', 'nick', 'nick_name', 'player_nickname', 'playerNickname', 'game_nick'];
const R_ARROW_ADMIN_ROLES = [
  ['Куратор ГОС', /(^|[^а-яa-zё])куратор([^а-яa-zё]|$)/i],
  ['ГС ГОС', /(^|[^а-яa-zё])гс\s*[-.:]?\s*гос([^а-яa-zё]|$)/i],
  ['ЗГС ГОС', /(^|[^а-яa-zё])згс\s*[-.:]?\s*гос([^а-яa-zё]|$)/i],
  ['След. ГОС', /(^|[^а-яa-zё])след(?:\.|ящий|ящая|ящие)?\s*[-.:]?\s*гос([^а-яa-zё]|$)/i],
  ['ГС ЦА', /(^|[^а-яa-zё])гс\s*[-.:]?\s*ца([^а-яa-zё]|$)/i],
  ['ЗГС ЦА', /(^|[^а-яa-zё])згс\s*[-.:]?\s*ца([^а-яa-zё]|$)/i],
  ['ПС ЦА', /(^|[^а-яa-zё])пс\s*[-.:]?\s*ца([^а-яa-zё]|$)/i],
  ['След. ЦА', /(^|[^а-яa-zё])след(?:\.|ящий|ящая|ящие)?\s*[-.:]?\s*ца([^а-яa-zё]|$)/i]
];

function rArrowNormalizeText(value) {
  return String(value || '').toLowerCase().replace(/ё/g, 'е').replace(/\s+/g, ' ').trim();
}

function rArrowRecordTexts(value, depth = 0, out = []) {
  if (depth > 3 || value === null || value === undefined) return out;
  if (typeof value === 'string' || typeof value === 'number') {
    const text = String(value).trim();
    if (text) out.push(text);
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) rArrowRecordTexts(item, depth + 1, out);
    return out;
  }
  if (typeof value === 'object') {
    for (const item of Object.values(value)) rArrowRecordTexts(item, depth + 1, out);
  }
  return out;
}

function rArrowRecordNick(record) {
  if (!record || typeof record !== 'object') return '';
  for (const field of R_ARROW_NICK_FIELDS) {
    const value = record[field];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

function isInactiveRArrowRecord(record) {
  if (!record || typeof record !== 'object') return false;
  return record.active === false || record.is_active === false ||
    record.disabled === true || record.is_disabled === true ||
    record.archived === true || record.is_archived === true ||
    record.fired === true || record.is_fired === true;
}

function findMatchingRArrowRecord(value, normalizedNick, depth = 0) {
  if (depth > 6 || value === null || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const match = findMatchingRArrowRecord(item, normalizedNick, depth + 1);
      if (match) return match;
    }
    return null;
  }
  const nickname = rArrowRecordNick(value);
  if (nickname && nickname.toLowerCase() === normalizedNick) return value;
  for (const item of Object.values(value)) {
    if (item && typeof item === 'object') {
      const match = findMatchingRArrowRecord(item, normalizedNick, depth + 1);
      if (match) return match;
    }
  }
  return null;
}

function rArrowAdminRoleFromRecord(record, fallback) {
  const texts = rArrowRecordTexts(record).map(rArrowNormalizeText);
  const joined = ' ' + texts.join(' | ') + ' ';
  for (const [role, pattern] of R_ARROW_ADMIN_ROLES) {
    if (pattern.test(joined)) return role;
  }
  return fallback;
}

function extractRArrowLeaderRank(record, texts) {
  const roleFields = ['rank_name', 'rank_title', 'position', 'role', 'post', 'title', 'rank'];
  for (const field of roleFields) {
    const value = record[field];
    const text = typeof value === 'string'
      ? value
      : value && typeof value === 'object'
        ? [value.name, value.title, value.label].filter(item => typeof item === 'string').join(' ')
        : '';
    const match = text.match(/[A-Za-zА-Яа-яЁё]{2,}\s*[-–]?\s*(9|10)(?![0-9])/);
    if (match) return Number(match[1]);
  }
  const numeric = [];
  for (const field of ['rank', 'rank_level', 'level', 'lvl', 'rank_number', 'rank_num']) {
    const value = record[field];
    if (typeof value === 'number' && Number.isFinite(value)) numeric.push(value);
    else if (typeof value === 'string' && /^\d{1,2}$/.test(value.trim())) numeric.push(Number(value.trim()));
    else if (value && typeof value === 'object') {
      for (const nested of [value.level, value.number, value.rank, value.id]) {
        if (typeof nested === 'number' && Number.isFinite(nested)) numeric.push(nested);
        else if (typeof nested === 'string' && /^\d{1,2}$/.test(nested.trim())) numeric.push(Number(nested.trim()));
      }
    }
  }
  if (numeric.includes(10)) return 10;
  if (numeric.includes(9)) return 9;
  for (const text of texts) {
    const match = text.match(/[A-Za-zА-Яа-яЁё]{2,}\s*[-–]?\s*(9|10)(?![0-9])/);
    if (match) return Number(match[1]);
  }
  return 0;
}

function mapRArrowLeaderRole(record) {
  if (!record || typeof record !== 'object') return '';
  const rawTexts = rArrowRecordTexts(record);
  const texts = rawTexts.map(rArrowNormalizeText);
  const joined = ' | ' + texts.join(' | ') + ' | ';
  const isInsp = /(^|[^а-яa-z])(insp|инсп)([^а-яa-z]|$)/i.test(joined);
  const isGov = /(^|[^а-яa-z])(gov|гов|губерн|правительств)([^а-яa-z]|$)/i.test(joined);

  if (/вице[-\s]?губернатор/.test(joined)) return 'Вице-губернатор';
  if (/(^|\|\s*)(зам\.?|заместитель)[^|]{0,25}(главы\s*)?insp\s*(\||$)/.test(joined)) return 'Зам. Главы Insp';
  if (/(^|\|\s*)глава\s*insp\s*(\||$)/.test(joined)) return 'Глава Insp';
  if (/(^|[^а-я])губернатор([^а-я]|$)/.test(joined) && !/вице/.test(joined)) return 'Губернатор';

  const rank = extractRArrowLeaderRank(record, rawTexts);
  const deputyFlag = record.is_deputy === true || record.deputy === true ||
    /(^|[^а-яa-z])(зам|заместитель|deputy|vice|вице)([^а-яa-z]|$)/i.test(joined);
  const leaderFlag = record.is_leader === true || record.leader === true ||
    /(^|[^а-яa-z])(лидер|leader|глава|head)([^а-яa-z]|$)/i.test(joined);

  if (rank === 9 || deputyFlag) return isInsp ? 'Зам. Главы Insp' : 'Вице-губернатор';
  if (rank === 10 || leaderFlag) return isInsp ? 'Глава Insp' : 'Губернатор';
  if (isInsp) return 'Глава Insp';
  if (isGov) return 'Губернатор';
  return '';
}

function mapRArrowGenericRole(record) {
  if (!record || typeof record !== 'object') return '';
  const joined = ' | ' + rArrowRecordTexts(record).map(rArrowNormalizeText).join(' | ') + ' | ';
  if (/(^|[^а-яa-z])(судья|судьи|judge)([^а-яa-z]|$)/i.test(joined) ||
      record.is_judge === true || record.judge === true) return 'Судья';
  const adminRole = rArrowAdminRoleFromRecord(record, '');
  if (adminRole) return adminRole;
  if (/(^|[^а-яa-z])(админ|следящ|куратор)([^а-яa-z]|$)/i.test(joined) ||
      record.is_admin === true || record.admin === true) return 'След. ГОС';
  const leaderRole = mapRArrowLeaderRole(record);
  if (leaderRole) return leaderRole;
  return '';
}

function rArrowSocialContact(record, fields) {
  for (const source of [record, record && record.social, record && record.socials, record && record.contacts]) {
    if (!source || typeof source !== 'object') continue;
    for (const field of fields) {
      const value = source[field];
      if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 300);
      if (typeof value === 'number' && Number.isFinite(value)) return String(value);
    }
  }
  return '';
}

async function fetchRArrowJson(pathname, params, token) {
  const url = R_ARROW_API_BASE + pathname + '?' + new URLSearchParams(params).toString();
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: { Authorization: 'Bearer ' + token, Accept: 'application/json' },
      cache: 'no-store',
      signal: AbortSignal.timeout(9000)
    });
    if (!response.ok) return null;
    const contentType = String(response.headers.get('content-type') || '').toLowerCase();
    if (contentType && !contentType.includes('json')) return null;
    return await response.json();
  } catch (error) {
    console.error('[r-arrow lookup] Upstream request failed for ' + pathname + ':', error && error.message);
    return null;
  }
}

async function handleRArrowLookup(req, body) {
  // R-arrow lookup - publicly accessible with rate limiting (15 requests/10min per IP)
  const forwarded = req.headers && (req.headers['x-forwarded-for'] || req.headers['X-Forwarded-For']);
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : 'unknown';
  const rateKey = 'rarrow:' + ip;
  const rateRecord = rateLimits.get(rateKey);
  const now = Date.now();
  if (!rateRecord || rateRecord.resetAt <= now) {
    rateLimits.set(rateKey, { count: 1, resetAt: now + 10 * 60 * 1000 }); // 10 min window
  } else {
    rateRecord.count++;
    if (rateRecord.count > 15) {
      throw fail(429, 'Превышено максимальное число запросов к r-arrow (15 за 10 мин).');
    }
  }

  let nick = String(body?.nick || req.query?.nick || '').trim();
  if (!nick) {
    try { nick = String(new URL(req.url || '/', 'https://localhost').searchParams.get('nick') || '').trim(); } catch {}
  }
  const normalizedNick = nick.toLowerCase();
  if (!nick || nick.length > 32) return { ok: true, found: false };

  // Determine token and server_id: env var → serverConfig (Firebase) → defaults
  let serverConfig = {};
  try {
    serverConfig = await fetchServerConfigFromFirebase();
  } catch {
    serverConfig = {};
  }
  const token = String(process.env.R_ARROW_TOKEN || serverConfig.rArrowToken || '').trim();
  const serverId = String(process.env.R_ARROW_SERVER_ID || serverConfig.rArrowServerId || R_ARROW_DEFAULT_SERVER_ID).trim() || R_ARROW_DEFAULT_SERVER_ID;
  if (!token) {
    console.error('[r-arrow lookup] API token is not configured (R_ARROW_TOKEN or serverConfig.rArrowToken).');
    return { ok: true, found: false };
  }

  const searchParams = { server_id: serverId, search: nick };
  const listParams = { server_id: serverId };
  const endpoints = [
    { key: 'adminsSocial', path: '/admins/social', params: searchParams },
    { key: 'admins', path: '/admins', params: listParams },
    { key: 'judges', path: '/judges', params: searchParams },
    { key: 'leadersSocial', path: '/leaders/social', params: searchParams },
    { key: 'leaders', path: '/leaders', params: searchParams },
    { key: 'deputiesSocial', path: '/deputies/social', params: searchParams },
    { key: 'deputies', path: '/deputies', params: searchParams },
    { key: 'users', path: '/users', params: searchParams }
  ];
  const settled = await Promise.allSettled(endpoints.map(endpoint =>
    fetchRArrowJson(endpoint.path, endpoint.params, token)));
  const matches = {};
  settled.forEach((result, index) => {
    if (result.status !== 'fulfilled' || !result.value) return;
    const record = findMatchingRArrowRecord(result.value, normalizedNick);
    if (record && !isInactiveRArrowRecord(record)) matches[endpoints[index].key] = record;
  });

  const pick = (...keys) => {
    for (const key of keys) {
      if (matches[key]) return matches[key];
    }
    return null;
  };
  const adminRecord = pick('adminsSocial', 'admins');
  const judgeRecord = pick('judges');
  const leaderRecord = pick('leadersSocial', 'leaders', 'deputiesSocial', 'deputies');
  const userRecord = pick('users');

  let record = null;
  let role = '';
  if (adminRecord) {
    record = adminRecord;
    role = rArrowAdminRoleFromRecord(adminRecord, 'След. ГОС');
  } else if (judgeRecord) {
    record = judgeRecord;
    role = 'Судья';
  } else if (leaderRecord) {
    record = leaderRecord;
    role = mapRArrowLeaderRole(leaderRecord) || mapRArrowGenericRole(leaderRecord);
  } else if (userRecord) {
    record = userRecord;
    role = mapRArrowGenericRole(userRecord);
  }
  if (!record) return { ok: true, found: false };

  const relatedRecords = [record, ...Object.values(matches).filter(item => item !== record)];
  const vk = relatedRecords.map(item => rArrowSocialContact(item, ['vk_url', 'vk', 'vk_link', 'vk_href', 'vkontakte'])).find(Boolean) || '';
  const discord = relatedRecords.map(item => rArrowSocialContact(item, ['discord_id', 'discord', 'discord_username', 'discord_tag'])).find(Boolean) || '';
  const nickname = (rArrowRecordNick(record) || nick).slice(0, 32);

  return {
    ok: true,
    found: true,
    nickname,
    detectedRole: role || '',
    vk_url: vk,
    discord_id: discord
  };
}

async function handleSaveServerConfig(req, body) {
  // Только для полноценных ролей (Founder, Куратор ГОС и выше)
  const claims = authenticateRequest(req);
  if (!claims || !FULL_ACCESS_ROLES.has(claims.role)) throw fail(403, 'Full access is required.');
  const config = {};
  if (body.rArrowToken !== undefined) config.rArrowToken = String(body.rArrowToken).trim();
  if (body.rArrowServerId !== undefined) {
    config.rArrowServerId = String(body.rArrowServerId).trim() || R_ARROW_DEFAULT_SERVER_ID;
  }
  if (Object.keys(config).length === 0) throw fail(400, 'No config fields provided.');
  const saved = await saveServerConfigToFirebase(config);
  if (!saved) throw fail(500, 'Failed to save server config to Firebase.');
  const stored = await fetchServerConfigFromFirebase();
  return {
    ok: true,
    config: {
      rArrowServerId: String(stored.rArrowServerId || R_ARROW_DEFAULT_SERVER_ID),
      hasToken: Boolean(String(stored.rArrowToken || '').trim())
    }
  };
}

module.exports = async function handler(req, res) {
  // Wrap entire handler in try/catch with proper error reporting
  try {
    if (req.method === 'OPTIONS') {
      res.setHeader('Allow', 'GET, POST, OPTIONS');
      return send(res, 204, {});
    }
    // Allow GET for sync and the public rArrowLookup endpoint.
    if (req.method !== 'POST' && req.method !== 'GET') {
      res.setHeader('Allow', 'POST, GET, OPTIONS');
      return send(res, 405, { error: 'Method not allowed.' });
    }

    // For GET requests, extract params from URL directly; for POST, parse body
    let action, body, nick;
    if (req.method === 'GET') {
      const url = new URL(req.url || '/', 'https://localhost');
      action = url.searchParams.get('action');
      nick = url.searchParams.get('nick') || '';
      body = {};
    } else {
      action = new URL(req.url || '/', 'https://localhost').searchParams.get('action');
      body = action === 'sync' && (req.body === undefined || req.body === null || req.body === '')
        ? {}
        : requestBody(req);
      nick = body?.nick || '';
    }

    if (action === 'login') {
      const login = await handleLogin(req, body);
      if (typeof login.token !== 'string' || !isPlainObject(login.user) ||
          typeof login.user.nick !== 'string' || typeof login.user.role !== 'string') {
        throw fail(500, 'Login response is invalid.');
      }
      result = { ok: true, token: login.token, user: login.user };
    } else if (action === 'register') result = await handleRegister(req, body);
    else if (action === 'sync') result = await handleSync(req);
    else if (action === 'save') result = await handleSave(req, body);
    else if (action === 'profile') result = await handleProfile(req, body);
    else if (action === 'reset-password') result = await handleResetPassword(req, body);
    else if (action === 'generate-reset-code') result = await handleGenerateResetCode(req, body);
    else if (action === 'help' || action === 'request-reset') {
      result = await handlePublicRequest(req, body, action);
    } else if (action === 'rArrowLookup') {
      result = await handleRArrowLookup(req, body);
    } else if (action === 'saveServerConfig') {
      result = await handleSaveServerConfig(req, body);
    } else {
      throw fail(400, 'Unsupported action.');
    }
    return send(res, 200, result);
  } catch (error) {
    const status = Number.isInteger(error && error.status) ? error.status : 500;
    console.error('[portal] Request error:', error);
    const payload = { ok: false, error: status === 500 ? error.message || 'Portal service failed.' : (error.message || 'Unknown error') };
    if (typeof error.code === 'string') payload.code = error.code;
    return send(res, status, payload);
  }
};
