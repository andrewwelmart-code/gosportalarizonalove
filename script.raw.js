/* ============================================================================
   ГОС ПОРТАЛ — Arizona RP | script.js
   ============================================================================
   ХРАНЕНИЕ ДАННЫХ
   - Данные портала передаются только через защищённый серверный API.
   - localStorage служит кэшем, авторитетное состояние берётся из Firebase.
   - localStorage также используется для сессии и защиты от перебора паролей.
   ============================================================================ */

// Защита от встраивания портала в чужие iframe (кликджекинг).
// Если страницу открыли во фрейме — пытаемся «вырваться» наверх, иначе скрываем содержимое.
if (window.top !== window.self) {
  try { window.top.location = window.self.location; }
  catch { document.documentElement.style.display = 'none'; }
  throw new Error('Встраивание портала во фрейм запрещено');
}

/* =======================  КОНФИГУРАЦИЯ ДАННЫХ  ======================= */
const DB_CONFIG = {
  // Префикс ключей localStorage: кэш данных, сессия и защита от перебора
  storagePrefix: 'gosPortal_'
};

const NICK_PATTERN = /^[A-Z][a-zA-Z]+_[A-Z][a-zA-Z]+$/;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // сессия действует 12 часов
const COOLDOWN_MS = 30_000;
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 64;
function checkCooldown(key) {
  const storageKey = 'gosPortal_cooldown_' + key;
  const lastSent = Number(localStorage.getItem(storageKey)) || 0;
  const remaining = COOLDOWN_MS - (Date.now() - lastSent);
  if (remaining > 0) {
    toast('Подождите ' + Math.ceil(remaining / 1000) + ' сек. перед следующей отправкой', 'err');
    return false;
  }
  localStorage.setItem(storageKey, String(Date.now()));
  return true;
}

const ROLES = [
  { name: 'Куратор ГОС',          group: 'Высшая администрация / Следящие', full: true },
  { name: 'ГС ГОС',               group: 'Высшая администрация / Следящие', full: true },
  { name: 'ЗГС ГОС',              group: 'Высшая администрация / Следящие', full: true },
  { name: 'След. ГОС',            group: 'Высшая администрация / Следящие', full: true },
  { name: 'ГС ЦА',                group: 'Высшая администрация / Следящие', full: true },
  { name: 'ЗГС ЦА',               group: 'Высшая администрация / Следящие', full: true },
  { name: 'ПС ЦА',                group: 'Высшая администрация / Следящие', full: true },
  { name: 'След. ЦА',             group: 'Высшая администрация / Следящие', full: true },
  { name: 'Губернатор',           group: 'Руководство',                     full: false },
  { name: 'Вице-губернатор',      group: 'Руководство',                     full: false },
  { name: 'Судья',                group: 'Судейская коллегия',              full: false },
  { name: 'Глава Insp',           group: 'Отдел инспекции',                 full: false },
  { name: 'Зам. Главы Insp',      group: 'Отдел инспекции',                 full: false },
  { name: 'Сотрудник отдела Insp',group: 'Отдел инспекции',                 full: false }
];

const FULL_ACCESS = ROLES.filter(r => r.full).map(r => r.name);
const REGISTRATION_ROLES = ROLES.map(r => r.name);
const PERMISSION_KEYS = [
  'can_write', 'can_edit_lists', 'can_add_delete',
  'can_manage_reports', 'can_approve_access', 'can_manage_roles'
];
const PERMISSION_DEFINITIONS = [
  { key: 'can_write', label: 'Писать в чат / новости / комментарии' },
  { key: 'can_edit_lists', label: 'Редактировать списки (Админы, Судьи, Insp, Весь список)' },
  { key: 'can_add_delete', label: 'Добавлять и удалять записи в списках' },
  { key: 'can_manage_reports', label: 'Проверять и закрывать отчёты / заявки' },
  { key: 'can_approve_access', label: 'Одобрять и отклонять заявки на доступ' },
  { key: 'can_manage_roles', label: 'Управлять ролями и правами (полный доступ)' }
];
function defaultPermissionsForRole(role) {
  const full = FULL_ACCESS.includes(role);
  return {
    can_write: ROLES.some(r => r.name === role),
    can_edit_lists: full,
    can_add_delete: full,
    can_manage_reports: full || CHECK_REPORT_ROLES.includes(role),
    can_approve_access: full,
    can_manage_roles: full
  };
}
// Защищённые служебные аккаунты: их нельзя удалить или сменить им роль через «Весь список».
const SEED_ACCOUNTS = [
  { nick: 'Samuel_Sung', role: 'Куратор ГОС' }
];
const GOVERNANCE_ROLES = ['Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp'];
const CHECK_REPORT_ROLES = [...FULL_ACCESS, 'Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp'];

// Какой раздел какие роли видят
const SECTION_ACCESS = {
  lawsuits:    { title: 'Справочник по искам',  roles: [...FULL_ACCESS, 'Судья'],                              edit: true },
  checks:      { title: 'График проверок',      roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  checkReports:{ title: 'Отчётность по проверкам', roles: CHECK_REPORT_ROLES, edit: true },
  orgQuestions:{ title: 'Вопросы к проверкам организациям', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  judges:      { title: 'Список Судей',         roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья'], edit: true },
  insp:        { title: 'Список сотрудников Insp', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  admins:      { title: 'Список Администрации', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья', 'Сотрудник отдела Insp'], edit: true },
  chat:        { title: 'Связь со следящими',   roles: ['Судья', ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp', ...FULL_ACCESS], edit: true },
  accessReq:   { title: 'Заявки на доступ',     roles: FULL_ACCESS,                                            edit: true },
  strikeTasks: { title: 'Запрос задания на снятие выговора / предупреждения', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья'], edit: true },
  allUsers:    { title: 'Весь список',          roles: ROLES.map(r => r.name),                                 edit: true },
  helpDesk:    { title: 'Помощь модерации',     roles: FULL_ACCESS,                                            edit: true },
  logs:        { title: 'Логи действий',         roles: FULL_ACCESS,                                            edit: false },
  settings:    { title: 'Настройки',             roles: FULL_ACCESS,                                            edit: true }
};

const SIDEBAR_SECTION_ORDER = [
  'lawsuits', 'checks', 'checkReports', 'orgQuestions',
  'judges', 'insp', 'admins', 'chat', 'accessReq', 'strikeTasks',
  'allUsers', 'helpDesk', 'logs', 'settings'
];

const NAV_ICONS = {
  dashboard:  '<path d="M3 12l9-9 9 9"/><path d="M5 10v10h14V10"/>',
  lawsuits:   '<path d="M12 3v18"/><path d="M5 7l7-4 7 4v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10z"/>',
  checks:     '<path d="M8 2v4M16 2v4"/><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M3 10h18"/>',
  checkReports: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><path d="m9 10 2 2 4-4"/>',
  orgQuestions: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2h6v2"/><path d="M9.5 10.5a2.5 2.5 0 0 1 5 .3c0 1.6-2.5 2-2.5 3.7"/><circle cx="12" cy="17.2" r="0.6" fill="currentColor"/>',
  judges:     '<path d="M12 3l2 5h5l-4 4 1.5 5.5L12 15l-4.5 2.5L9 12 5 8h5z"/>',
  insp:       '<circle cx="11" cy="7" r="4"/><path d="M4 21v-2a7 7 0 0 1 14 0v2"/><path d="M16 3l4 4M20 3l-4 4"/>',
  admins:     '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  chat:       '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  accessReq:  '<path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>',
  strikeTasks:'<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/>',
  allUsers:   '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3" cy="6" r="1"/><circle cx="3" cy="12" r="1"/><circle cx="3" cy="18" r="1"/>',
  helpDesk:   '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 0 1 5 .3c0 1.5-2.5 2-2.5 3.5"/><circle cx="12" cy="17" r="0.5" fill="currentColor"/>',
  logs:       '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>',
  settings:   '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 .6 1.7 1.7 0 0 0-.4 1.1V21a2 2 0 1 1-4 0v-.09A1.7 1.7 0 0 0 8.6 19.4a1.7 1.7 0 0 0-1.88.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-.6-1 1.7 1.7 0 0 0-1.1-.4H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 8.6a1.7 1.7 0 0 0-.34-1.88l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-.6 1.7 1.7 0 0 0 .4-1.1V3a2 2 0 1 1 4 0v.09A1.7 1.7 0 0 0 15.4 4.6a1.7 1.7 0 0 0 1.88-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9c.14.35.35.68.6 1 .3.3.7.45 1.1.4H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51.6z"/>'
};

const WEEK_DAYS = ['Понедельник','Вторник','Среда','Четверг','Пятница','Суббота','Воскресенье'];
const CHECK_STATUSES = ['Запланирована','Проведяется','Проведена','Отменена'];
const DEFAULT_ORG_QUESTION_CATEGORIES = Object.freeze([
  'Правительство', 'Полиция / МЮ', 'ФБР', 'Больница / МЗ',
  'Армия / ТСР', 'ГЦЛ (ЦА)', 'СМИ', 'Прочее'
]);

/* ============================  СЛОЙ ХРАНЕНИЯ  ============================ */
const CLOUD_OBJECT_KEYS = Object.freeze(['rolePermissions', 'userPermissions']);
const CLOUD_KEYS = Object.freeze([
  'accessRequests', 'helpRequests', 'passwordResetCodes', 'lawsuits', 'checks', 'checkReports',
  'lawsuitCategories',
  'orgQuestions', 'orgQuestionCategories',
  'judges', 'insp', 'admins', 'announcements', 'chatTickets', 'strikeTasks',
  'revokedUsers', 'logs', 'nextIds', ...CLOUD_OBJECT_KEYS
]);
const CLOUD_ARRAY_KEYS = CLOUD_KEYS.filter(key =>
  key !== 'announcements' && key !== 'nextIds' && !CLOUD_OBJECT_KEYS.includes(key));
const DB_ARRAY_KEYS = [...CLOUD_ARRAY_KEYS];
let CLOUD_SYNC = null;
const PORTAL_API_REMOTE = 'https://arizonlovegoss.vercel.app/api/portal';
const PORTAL_REQUEST_TIMEOUT_MS = 20000;
function portalApiUrl(action) {
  const hostname = window.location.hostname.toLowerCase();
  const protocol = window.location.protocol.toLowerCase();
  const isStaticHost = protocol === 'file:' ||
    hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' ||
    hostname === 'pages.dev' || hostname.endsWith('.pages.dev') ||
    hostname === 'github.io' || hostname.endsWith('.github.io') ||
    hostname === 'netlify.app' || hostname.endsWith('.netlify.app') ||
    hostname === 'netlify.com' || hostname.endsWith('.netlify.com') ||
    hostname.endsWith('.web.app') || hostname.endsWith('.firebaseapp.com') ||
    hostname.endsWith('.workers.dev');
  const base = isStaticHost ? PORTAL_API_REMOTE : '/api/portal';
  return base + '?action=' + encodeURIComponent(action);
}

async function portalRequest(action, body = {}, authenticated = true) {
  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  const token = authenticated && CLOUD_SYNC ? CLOUD_SYNC.getSessionToken() : '';
  if (token) headers.Authorization = 'Bearer ' + token;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), PORTAL_REQUEST_TIMEOUT_MS);
  let response;
  let payload;
  try {
    try {
      response = await fetch(portalApiUrl(action), {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        cache: 'no-store',
        credentials: 'omit',
        signal: controller.signal
      });
    } catch (error) {
      const timedOut = controller.signal.aborted || (error && error.name === 'AbortError');
      console.error('[Portal API] Network request failed:', error);
      throw new Error(timedOut
        ? 'Сервер портала не ответил вовремя. Попробуйте снова.'
        : 'Не удалось связаться с сервером портала.');
    }
    try {
      payload = await response.json();
    } catch {
      throw new Error(controller.signal.aborted
        ? 'Сервер портала не ответил вовремя. Попробуйте снова.'
        : 'Сервер портала вернул некорректный ответ.');
    }
  } finally {
    clearTimeout(timeoutId);
  }
  if (!response.ok) {
    const error = new Error(typeof payload.error === 'string' ? payload.error : 'Запрос отклонён сервером.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

function responseSessionToken(payload) {
  for (const value of [payload && payload.token, payload && payload.sessionToken]) {
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

function requireResponseSessionToken(payload) {
  const token = responseSessionToken(payload);
  if (!token) throw new Error('Сервер не вернул токен сессии.');
  return token;
}

function responseLoginUser(payload, fallbackNick) {
  if (!payload || typeof payload !== 'object') return null;
  const nested = payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data)
    ? payload.data
    : null;
  const user = payload.user && typeof payload.user === 'object' && !Array.isArray(payload.user)
    ? payload.user
    : nested && nested.user && typeof nested.user === 'object' && !Array.isArray(nested.user)
      ? nested.user
      : null;
  const response = nested || payload;
  if (user) {
    return {
      ...user,
      nick: user.nick || response.nick || payload.nick || fallbackNick,
      role: user.role || response.role || payload.role
    };
  }
  if (typeof response.nick === 'string' && typeof response.role === 'string') {
    return { ...response, nick: response.nick || fallbackNick };
  }
  return null;
}

function writeLocalData(key, value) {
  try {
    localStorage.setItem(DB_CONFIG.storagePrefix + key, JSON.stringify(value));
  } catch (e) {
    console.error('LocalStorage write failed:', e);
  }
}
function sanitizeClientSecrets(value) {
  if (Array.isArray(value)) return value.map(sanitizeClientSecrets);
  if (!isPlainObject(value)) return value;
  const clean = {};
  for (const [key, item] of Object.entries(value)) {
    if (/password|hash|salt|recovery.?code/i.test(key)) continue;
    clean[key] = sanitizeClientSecrets(item);
  }
  return clean;
}
const DB = {
  get(key, fallback) {
    const fb = fallback !== undefined ? fallback : (DB_ARRAY_KEYS.includes(key) ? [] : undefined);
    try {
      const raw = localStorage.getItem(DB_CONFIG.storagePrefix + key);
      if (raw === null || raw === 'undefined') return fb;
      const parsed = JSON.parse(raw);
      if (parsed === null || parsed === undefined) return fb;
      // Защита от повреждённых данных: массив ждём массивом, объект — объектом
      if (Array.isArray(fb) && !Array.isArray(parsed)) return fb;
      if (fb && typeof fb === 'object' && !Array.isArray(fb) && (typeof parsed !== 'object' || Array.isArray(parsed))) return fb;
      return parsed;
    } catch { return fb; }
  },
  set(key, value) {
    value = key === 'passwordResetCodes' ? [] : sanitizeClientSecrets(value);
    writeLocalData(key, value);
    if (CLOUD_KEYS.includes(key) && CLOUD_SYNC) return CLOUD_SYNC.write(key, value);
  }
};

/* ============================  СОСТОЯНИЕ  ============================ */
let state = {
  user: null,           // { nick, role }
  currentSection: 'dashboard',
  currentTicket: null
};
let pendingSessionRestore = null;
let lastLoginTime = 0;
const LOGIN_SESSION_GRACE_MS = 10_000;

const SEED = {
  accessRequests: [],
  strikeTasks: [],
  helpRequests: [],
  passwordResetCodes: [],
  revokedUsers: [],
  checkReports: [],
  orgQuestionCategories: [...DEFAULT_ORG_QUESTION_CATEGORIES],
  lawsuits: [
    { id: 1, title: 'Принятие иска (постановление суда)', category: 'Окружной суд', body: '[center][b][color=#FF0000]ОКРУЖНОЙ СУД ОКРУГА БЛЭЙН[/color][/b]\n[b]штат Сан-Андреас[/b][/center]\n\n[b]ИСТЕЦ:[/b] Nick_Name\n[b]ОТВЕТЧИК:[/b] Nick_Name\n[b]ДАТА ПОДАЧИ:[/b] ДД.ММ.ГГГГ\n\n[hr][/hr]\n\nЗаседание состоялось. Выслушав стороны и изучив представленные доказательства, суд\n[b]ПОСТАНОВИЛ:[/b]\n\n1. Иск Nick_Name к Nick_Name удовлетворить полностью.\n2. Взыскать с ответчика компенсацию в размере $______ в пользу истца.\n3. Решение вступает в законную силу с момента его опубликования.\n\n[hr][/hr]\n\n[b]Судья Окружного суда:[/b] Nick_Name\n[b]Подпись:[/b] _______' },
    { id: 2, title: 'Отказ в принятии иска (определение)', category: 'Окружной суд', body: '[center][b][color=#FF0000]ОКРУЖНОЙ СУД ОКРУГА БЛЭЙН[/color][/b]\n[b]штат Сан-Андреас[/b][/center]\n\n[b]ИСТЕЦ:[/b] Nick_Name\n[b]ОТВЕТЧИК:[/b] Nick_Name\n\n[hr][/hr]\n\nРассмотрев иск и приложенные материалы, суд установил, что заявленные требования не соответствуют правилам подачи исков (отсутствуют доказательства / неверное оформление / истёк срок давности).\n\nНа основании изложенного суд\n[b]ОПРЕДЕЛИЛ:[/b]\n\n1. Возвратить иск заявителю без рассмотрения.\n2. Разъяснить истцу право на повторное обращение после устранения недостатков.\n\n[hr][/hr]\n\n[b]Судья Окружного суда:[/b] Nick_Name\n[b]Подпись:[/b] _______' },
    { id: 3, title: 'Закрытие дела (верховный суд)', category: 'Верховный суд', body: '[center][b][color=#8B0000]ВЕРХОВНЫЙ СУД ШТАТА САН-АНДРЕАС[/color][/b][/center]\n\n[b]ЗАЯВИТЕЛЬ:[/b] Nick_Name\n[b]СУД ПЕРВОЙ ИНСТАНЦИИ:[/b] Окружной суд округа Блэйн\n[b]НОМЕР ДЕЛА:[/b] №_____\n\n[hr][/hr]\n\nПроверив материалы дела и доводы апелляционной жалобы, Верховный Суд\n[b]ПОСТАНОВИЛ:[/b]\n\n1. Решение Окружного суда округа Блэйн по делу №_____ оставить без изменения.\n2. Апелляционную жалобу Nick_Name — без удовлетворения.\n3. Дело считать закрытым. Дальнейшему обжалованию не подлежит.\n\n[hr][/hr]\n\n[b]Председатель Верховного Суда:[/b] Nick_Name\n[b]Подпись:[/b] _______' }
  ],
  checks: [],
  orgQuestions: [
    { id: 1, title: 'Общие вопросы при проверке Полиции LS', category: 'Полиция LS', body: '[center][b]ПРОВЕРКА: ПОЛИЦИЯ LS[/b][/center]\n\n[b]1. Устав и регламент[/b]\n— Актуальная версия устава размещена в Discord фракции?\n— Соблюдается ли субординация между сотрудниками?\n\n[b]2. Работа с гражданами[/b]\n— Как оформляется задержание и разъясняются права?\n— Ведётся ли учёт розыска и отчётов?\n\n[b]3. Вооружение и транспорт[/b]\n— Исправность служебного транспорта и наличие номеров.\n— Учёт выданного вооружения и боеприпасов.' },
    { id: 2, title: 'Блиц-опрос сотрудников Полиции LS', category: 'Полиция LS', body: '[b]Вопросы сотруднику:[/b]\n\n1. Какие основания для задержания гражданина?\n2. В каких случаях разрешено применение огнестрельного оружия?\n3. Порядок действий при задержании вооружённого преступника.\n4. Кому подчиняется сотрудник во время патруля?\n5. Как правильно составить рапорт о применении оружия?' },
    { id: 3, title: 'Общие вопросы при проверке Больницы LS', category: 'Больница LS', body: '[center][b]ПРОВЕРКА: БОЛЬНИЦА LS[/b][/center]\n\n[b]1. Приём пациентов[/b]\n— Соблюдается ли порядок регистрации обращений?\n— Оказывается ли помощь в экстренных случаях без очереди?\n\n[b]2. Медикаменты и оборудование[/b]\n— Ведётся ли учёт медикаментов?\n— Исправно ли медицинское оборудование?\n\n[b]3. Документация[/b]\n— Как заполняется история болезни?\n— Есть ли график дежурств сотрудников?' },
    { id: 4, title: 'Проверка Правительства: документы и приёмы', category: 'Правительство', body: '[center][b]ПРОВЕРКА: ПРАВИТЕЛЬСТВО[/b][/center]\n\n[b]1. Нормативные акты[/b]\n— Актуальны ли действующие постановления и указы?\n— Доступны ли они для ознакомления сотрудникам?\n\n[b]2. Приём граждан[/b]\n— Соблюдается ли график приёма?\n— Фиксируются ли обращения и жалобы?\n\n[b]3. Взаимодействие с организациями[/b]\n— Как организовано взаимодействие с Полицией и Больницей?' },
    { id: 5, title: 'Иные организации: общий шаблон проверки', category: 'Прочее', body: '[b]Общий шаблон для проверки организации:[/b]\n\n1. Актуальность устава и внутренних регламентов.\n2. Проверка состава и распределения обязанностей.\n3. Знание сотрудниками базовых регламентов.\n4. Ведение документации и отчётности.\n5. Материально-техническая база.\n6. Выявленные нарушения и сроки их устранения.' }
  ],
  judges: [],
  insp: [],
  admins: [],
  announcements: 'Добро пожаловать на портал ГОС! Здесь публикуются объявления следящих: график заседаний, проверки и важные распоряжения. Следите за обновлениями.',
  chatTickets: [],
  logs: [],
  rolePermissions: {},
  userPermissions: {},
  nextIds: { access: 4, help: 2, lawsuits: 4, checks: 4, orgQuestions: 6, judges: 3, insp: 4, admins: 4, tickets: 2, logs: 1 }
};

SEED.lawsuitCategories = [...new Set(SEED.lawsuits
  .map(item => typeof item.category === 'string' ? item.category.trim() : '')
  .filter(Boolean))];
if (!SEED.lawsuitCategories.length) SEED.lawsuitCategories = ['Прочее'];

function seedIfEmpty() {
  for (const key of Object.keys(SEED)) {
    const storageKey = DB_CONFIG.storagePrefix + key;
    if (localStorage.getItem(storageKey) === null) {
      const value = key === 'lawsuitCategories'
        ? deriveLawsuitCategories(DB.get('lawsuits', SEED.lawsuits))
        : SEED[key];
      DB.set(key, value);
    }
  }
}

seedIfEmpty();
for (const key of CLOUD_KEYS) {
  const fallback = key === 'nextIds' ? SEED.nextIds
    : key === 'announcements' ? SEED.announcements
    : CLOUD_OBJECT_KEYS.includes(key) ? {} : [];
  writeLocalData(key, key === 'passwordResetCodes' ? [] : sanitizeClientSecrets(DB.get(key, fallback)));
}

function nextId(key, persist = true) {
  const store = DB.get('nextIds', { ...SEED.nextIds });
  const id = Number.isSafeInteger(Number(store[key])) ? Number(store[key]) : 100;
  store[key] = id + 1;
  if (persist) DB.set('nextIds', store);
  else writeLocalData('nextIds', store);
  return id;
}

function logAction(action) {
  if (!state.user || !action) return;
  const logs = DB.get('logs', []) || [];
  logs.unshift({
    id: nextId('logs'),
    time: Date.now(),
    nick: state.user.nick,
    role: state.user.role,
    action
  });
  if (logs.length > 1000) logs.length = 1000;
  DB.set('logs', logs);
}

/* ============================  ХЕЛПЕРЫ UI  ============================ */
const $ = sel => document.querySelector(sel);
function escapeHTML(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
const esc = escapeHTML;
const clip = (value, max) => String(value ?? '').slice(0, max);
function applyInputLimits(root = document) {
  root.querySelectorAll('input, textarea').forEach(field => {
    let maxLength;
    if (field.tagName === 'TEXTAREA') {
      maxLength = Math.min(field.maxLength < 0 ? 2000 : field.maxLength, 2000);
    } else if (field.type === 'password') {
      maxLength = Math.min(field.maxLength < 0 ? PASSWORD_MAX_LENGTH : field.maxLength, PASSWORD_MAX_LENGTH);
    } else if (['text', 'search', 'url', 'email', 'tel'].includes(field.type)) {
      const limit = field.type === 'url' ? 2000 : 120;
      maxLength = Math.min(field.maxLength < 0 ? limit : field.maxLength, limit);
    }
    if (maxLength !== undefined) field.maxLength = maxLength;
  });
}
const initials = nick => String(nick || '?').split('_')[0].slice(0, 2).toUpperCase();

function isFounderSession(user) {
  return Boolean(user && typeof user === 'object' &&
    (user.founder === true || user.isFounder === true || user.role === 'Founder' ||
      ['Founder', 'Samuel_Sung'].includes(String(user.nick || '').trim())));
}

function createLoginSessionUser(user, loginNick, token) {
  const sessionUser = user && typeof user === 'object' && !Array.isArray(user) ? user : {};
  if (loginNick !== 'Samuel_Sung' && !isFounderSession(sessionUser)) {
    return { ...sessionUser, token };
  }
  return {
    ...sessionUser,
    nick: loginNick === 'Samuel_Sung' ? loginNick : sessionUser.nick,
    role: 'Куратор ГОС',
    token,
    founder: true,
    isFounder: true,
    full: true
  };
}

// Проверяем объект пользователя из сессии: только известная роль и корректный ник.
// Служебный флаг test (старый служебный вход) больше не принимается.
function normalizeUser(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.test === true) return null;
  // Срок действия токена проверяет сервер при каждом запросе. Не сверяем exp с локальными
  // часами: если часы устройства спешат или отстают, вход ошибочно считался недействительным.
  const expValue = Number(raw.exp);
  const exp = Number.isFinite(expValue) && expValue > 0 ? expValue : Date.now() + SESSION_TTL_MS;
  const nick = typeof raw.nick === 'string' ? raw.nick.trim() : '';
  const founder = isFounderSession(raw);
  const role = founder ? 'Куратор ГОС' : typeof raw.role === 'string' ? raw.role : '';
  const roleInfo = ROLES.find(r => r.name === role);
  const token = typeof raw.token === 'string' ? raw.token : '';
  if (!roleInfo || !token) return null;
  if (founder) {
    if (!nick || (!NICK_PATTERN.test(nick) && !['Founder', 'Samuel_Sung'].includes(nick))) return null;
    return {
      nick, role, token, founder: true, isFounder: true, full: true, status: 'approved', exp
    };
  }
  if (!NICK_PATTERN.test(nick)) return null;
  const user = { nick, role, token, status: 'approved', exp };
  if (raw.id !== undefined && raw.id !== null) user.id = raw.id;
  if (typeof raw.vk === 'string') user.vk = raw.vk;
  if (typeof raw.discord === 'string') user.discord = raw.discord;
  return user;
}

function toast(msg, type = 'info') {
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = msg;
  $('#toastRoot').appendChild(el);
  setTimeout(() => { el.classList.add('leaving'); setTimeout(() => el.remove(), 320); }, 3200);
}

function openModal(html, extraClass) {
  const root = $('#modalRoot');
  root.innerHTML = '<div class="modal glass' + (extraClass ? ' ' + extraClass : '') + '">' + html + '</div>';
  applyInputLimits(root);
  root.classList.remove('hidden');
  root.onclick = e => { if (e.target === root) closeModal(); };
}
function closeModal() { $('#modalRoot').classList.add('hidden'); $('#modalRoot').innerHTML = ''; }

function confirmModal(message) {
  return new Promise(resolve => {
    const root = $('#modalRoot');
    let settled = false;
    const finish = confirmed => {
      if (settled) return;
      settled = true;
      document.removeEventListener('keydown', onKeyDown);
      closeModal();
      root.onclick = null;
      resolve(confirmed);
    };
    const onKeyDown = event => {
      if (event.key === 'Escape') finish(false);
    };
    openModal(
      '<h3>Подтвердите действие</h3>' +
      '<p class="modal-sub" style="white-space:pre-wrap">' + esc(message) + '</p>' +
      '<div class="modal-actions">' +
        '<button type="button" class="btn btn-outline" id="confirmModalCancel">Отмена</button>' +
        '<button type="button" class="btn btn-danger" id="confirmModalAccept">Подтвердить</button>' +
      '</div>',
      'confirm-modal'
    );
    root.onclick = event => { if (event.target === root) finish(false); };
    root.querySelector('#confirmModalCancel').addEventListener('click', () => finish(false));
    root.querySelector('#confirmModalAccept').addEventListener('click', () => finish(true));
    document.addEventListener('keydown', onKeyDown);
    root.querySelector('#confirmModalCancel').focus();
  });
}

function textInputModal(title, message, placeholder, emptyError) {
  return new Promise(resolve => {
    const root = $('#modalRoot');
    let settled = false;
    const finish = value => {
      if (settled) return;
      settled = true;
      document.removeEventListener('keydown', onKeyDown);
      closeModal();
      root.onclick = null;
      resolve(value);
    };
    const submit = () => {
      const value = input.value.trim();
      if (!value) {
        toast(emptyError, 'err');
        input.focus();
        return;
      }
      finish(value);
    };
    const onKeyDown = event => {
      if (event.key === 'Escape') finish(null);
    };
    openModal(
      '<h3>' + esc(title) + '</h3>' +
      '<p class="modal-sub" style="white-space:pre-wrap">' + esc(message) + '</p>' +
      '<form id="textInputModalForm">' +
        '<textarea id="textInputModalValue" maxlength="1000" placeholder="' + esc(placeholder) + '"></textarea>' +
        '<div class="modal-actions">' +
          '<button type="button" class="btn btn-outline" id="textInputModalCancel">Отмена</button>' +
          '<button type="submit" class="btn btn-primary">Подтвердить</button>' +
        '</div>' +
      '</form>',
      'text-input-modal'
    );
    const form = root.querySelector('#textInputModalForm');
    const input = root.querySelector('#textInputModalValue');
    form.addEventListener('submit', event => {
      event.preventDefault();
      submit();
    });
    input.addEventListener('keydown', event => {
      if (event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        submit();
      }
    });
    root.querySelector('#textInputModalCancel').addEventListener('click', () => finish(null));
    root.onclick = event => { if (event.target === root) finish(null); };
    document.addEventListener('keydown', onKeyDown);
    input.focus();
  });
}

function isRevokedUser(nick) {
  const normalizedNick = String(nick || '').trim().toLowerCase();
  return (DB.get('revokedUsers', []) || []).some(item =>
    typeof item === 'string' && item.trim().toLowerCase() === normalizedNick);
}

async function clearRevokedUser(nick) {
  const normalizedNick = String(nick || '').trim().toLowerCase();
  const revoked = DB.get('revokedUsers', []);
  const updated = revoked.filter(item =>
    typeof item !== 'string' || item.trim().toLowerCase() !== normalizedNick);
  if (updated.length === revoked.length) return true;
  if (await DB.set('revokedUsers', updated) !== false) return true;
  if (await DB.set('revokedUsers', revoked) === false) {
    console.error('[Access] Не удалось восстановить блокировку ' + nick + ' в Firebase.');
  }
  return false;
}

async function pruneRevokedUsersFromPortal() {
  const revokedNicks = new Set((DB.get('revokedUsers', []) || [])
    .filter(nick => typeof nick === 'string')
    .map(nick => nick.trim().toLowerCase()));
  if (!revokedNicks.size) return { changed: false, saved: true };
  const requests = DB.get('accessRequests', []);
  const updated = requests.filter(request =>
    !request || typeof request.nick !== 'string' ||
    request.status !== 'approved' || !revokedNicks.has(request.nick.trim().toLowerCase()));
  let changed = updated.length !== requests.length;
  let saved = true;
  if (changed && (await DB.set('accessRequests', updated)) === false) saved = false;
  for (const key of ['judges', 'insp', 'admins']) {
    const roster = DB.get(key, []);
    const filtered = roster.filter(person =>
      !person || typeof person.nick !== 'string' ||
      !revokedNicks.has(person.nick.trim().toLowerCase()));
    if (filtered.length === roster.length) continue;
    changed = true;
    if ((await DB.set(key, filtered)) === false) saved = false;
  }
  return { changed, saved };
}

async function removeUserEverywhere(nick) {
  if (!canRevokeOrDeleteUsers()) {
    toast('У вас нет прав для отзыва доступа или удаления пользователей.', 'err');
    return { ok: false };
  }
  const cleanNick = String(nick || '').trim();
  const targetNick = cleanNick.toLowerCase();
  if (!targetNick) return { ok: false };

  const matchesNick = item =>
    String(item && item.nick || '').trim().toLowerCase() === targetNick;
  const updates = {
    accessRequests: DB.get('accessRequests', []).filter(item => !matchesNick(item)),
    judges: DB.get('judges', []).filter(item => !matchesNick(item)),
    insp: DB.get('insp', []).filter(item => !matchesNick(item)),
    admins: DB.get('admins', []).filter(item => !matchesNick(item))
  };
  const revokedUsers = DB.get('revokedUsers', []).filter(item =>
    typeof item !== 'string' || item.trim().toLowerCase() !== targetNick);
  revokedUsers.push(cleanNick);
  const sections = [...Object.keys(updates), 'revokedUsers'];

  if (CLOUD_SYNC) CLOUD_SYNC.protectReads(sections);
  const writes = [
    ...Object.entries(updates).map(([key, value]) => DB.set(key, value)),
    DB.set('revokedUsers', revokedUsers)
  ];
  const results = await Promise.all(writes);
  const ok = results.every(result => result !== false);
  render();
  if (!ok) console.error('[Access] Не удалось полностью удалить ' + cleanNick + ' из Firebase.');
  return { ok };
}

function icon(paths) {
  return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + paths + '</svg>';
}

/* ============================  ДОСТУП  ============================ */
const roleOf = nick => nick; // роль хранится в объекте пользователя
function currentRolePermissionMap(role) {
  const defaults = defaultPermissionsForRole(role);
  const stored = DB.get('rolePermissions', {});
  const custom = isPlainObject(stored) && isPlainObject(stored[role]) ? stored[role] : {};
  const result = {};
  for (const key of PERMISSION_KEYS) {
    result[key] = typeof custom[key] === 'boolean' ? custom[key] : Boolean(defaults[key]);
  }
  return result;
}
// Единая проверка прав: FULL_ACCESS/Основатель/Samuel_Sung — всегда true,
// затем индивидуальные права пользователя, затем права его роли.
function hasPermission(user, permKey) {
  if (!user || !PERMISSION_KEYS.includes(permKey)) return false;
  const role = typeof user.role === 'string' ? user.role : '';
  const nickKey = portalNickKey(user.nick);
  if (isFounderSession(user) || nickKey === 'samuel_sung' || FULL_ACCESS.includes(role)) return true;
  const personalMap = DB.get('userPermissions', {});
  const personal = isPlainObject(personalMap) ? personalMap[nickKey] : null;
  if (isPlainObject(personal) && typeof personal[permKey] === 'boolean') return personal[permKey];
  const roleMap = DB.get('rolePermissions', {});
  const rolePerms = isPlainObject(roleMap) ? roleMap[role] : null;
  if (isPlainObject(rolePerms) && typeof rolePerms[permKey] === 'boolean') return rolePerms[permKey];
  return Boolean(defaultPermissionsForRole(role)[permKey]);
}
function canWriteContent() { return hasPermission(state.user, 'can_write'); }
function canManageReports() { return hasPermission(state.user, 'can_manage_reports'); }
function canApproveAccessRequests() { return hasPermission(state.user, 'can_approve_access'); }
function canManageRoles() { return hasPermission(state.user, 'can_manage_roles'); }
function hasAccess(section) {
  if (!state.user) return false;
  if (isFounderSession(state.user)) return true;
  if (section === 'settings') return canManageRoles();
  const role = state.user.role;
  if (section === 'accessReq') {
    return canApproveAccessRequests() || Boolean(SECTION_ACCESS[section]?.roles.includes(role));
  }
  if (section === 'chat') {
    return canWriteContent() || Boolean(SECTION_ACCESS[section]?.roles.includes(role));
  }
  if (section === 'checkReports') {
    return canManageReports() || Boolean(SECTION_ACCESS[section]?.roles.includes(role));
  }
  if (['admins', 'judges', 'insp'].includes(section)) {
    return Boolean(SECTION_ACCESS[section]?.roles.includes(role)) ||
      canEditLists() || hasPermission(state.user, 'can_add_delete');
  }
  return Boolean(SECTION_ACCESS[section] && SECTION_ACCESS[section].roles.includes(role));
}
function canEditAll() { return Boolean(state.user && (isFounderSession(state.user) || FULL_ACCESS.includes(state.user.role))); }
function hasFullAccess() { return Boolean(state.user && (isFounderSession(state.user) || FULL_ACCESS.includes(state.user.role))); }
function isPsCaAssistant() { return Boolean(state.user && state.user.role === 'ПС ЦА'); }
function canRevokeOrDeleteUsers() { return hasPermission(state.user, 'can_add_delete') && !isPsCaAssistant(); }
function canChangeApprovedUserRoles() {
  return hasPermission(state.user, 'can_edit_lists') &&
    (hasPermission(state.user, 'can_add_delete') || hasFullAccess()) && !isPsCaAssistant();
}
function canManageStaffStrikes() { return hasPermission(state.user, 'can_edit_lists') && !isPsCaAssistant(); }
function canManageStaffWarnings() { return hasPermission(state.user, 'can_edit_lists') && !isPsCaAssistant(); }
function canEditSection(sec) { return hasAccess(sec) && SECTION_ACCESS[sec].edit && canEditAll(); }
// Редактирование списков и справочников управляется правами can_edit_lists / can_add_delete.
function canEditLists() {
  return hasPermission(state.user, 'can_edit_lists');
}
function canAddDeleteLists() {
  return hasPermission(state.user, 'can_add_delete');
}

/* ============================  ЗАЩИТА ОТ ПЕРЕБОРА ПАРОЛЕЙ  ============================ */
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_LOCK_MS = 10 * 60 * 1000;
const LOGIN_GUARD_PREFIX = 'gosPortal_loginGuard_';
const FOUNDER_GUARD_ID = 'founder';
// Счётчики попыток и время блокировки хранятся в памяти, localStorage и sessionStorage
const loginGuards = new Map();

function loginGuardKey(id) { return LOGIN_GUARD_PREFIX + id; }
function loginGuardId(nick) { return 'user_' + String(nick || '').trim().toLowerCase(); }

function persistLoginGuard(id, data) {
  loginGuards.set(id, data);
  const raw = JSON.stringify(data);
  try { localStorage.setItem(loginGuardKey(id), raw); } catch {}
  try { sessionStorage.setItem(loginGuardKey(id), raw); } catch {}
}

function clearLoginGuard(id) {
  loginGuards.set(id, { attempts: 0, lockUntil: 0 });
  try { localStorage.removeItem(loginGuardKey(id)); } catch {}
  try { sessionStorage.removeItem(loginGuardKey(id)); } catch {}
}

function loadLoginGuard(id) {
  let attempts = 0;
  let lockUntil = 0;
  for (const storage of [localStorage, sessionStorage]) {
    try {
      const raw = storage.getItem(loginGuardKey(id));
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      attempts = Math.max(attempts, Math.max(0, Math.floor(Number(parsed?.attempts) || 0)));
      lockUntil = Math.max(lockUntil, Math.max(0, Number(parsed?.lockUntil) || 0));
    } catch {}
  }
  const mem = loginGuards.get(id);
  if (mem) {
    attempts = Math.max(attempts, mem.attempts || 0);
    lockUntil = Math.max(lockUntil, mem.lockUntil || 0);
  }
  // Срок блокировки истёк — сбрасываем счётчик
  if (lockUntil && lockUntil <= Date.now()) {
    clearLoginGuard(id);
    return { attempts: 0, lockUntil: 0 };
  }
  const data = { attempts, lockUntil };
  loginGuards.set(id, data);
  return data;
}

function getLoginLockRemaining(id) {
  const guard = loadLoginGuard(id);
  return Math.max(0, guard.lockUntil - Date.now());
}

function recordSecurityIncident(nick, role, action) {
  const logs = DB.get('logs', []);
  logs.unshift({ id: nextId('logs'), time: Date.now(), nick, role, action });
  if (logs.length > 1000) logs.length = 1000;
  DB.set('logs', logs);
}

function registerLoginFailure(id, displayNick, role = 'Авторизация') {
  const now = Date.now();
  const guard = loadLoginGuard(id);
  if (guard.lockUntil > now) return guard;
  const attempts = guard.attempts + 1;
  if (attempts >= LOGIN_MAX_ATTEMPTS) {
    const locked = { attempts, lockUntil: now + LOGIN_LOCK_MS };
    persistLoginGuard(id, locked);
    recordSecurityIncident(displayNick, role,
      'Блокировка входа на ' + Math.round(LOGIN_LOCK_MS / 60000) + ' мин. после ' + LOGIN_MAX_ATTEMPTS +
      ' неудачных попыток подряд (' + displayNick + ')');
    return locked;
  }
  const next = { attempts, lockUntil: 0 };
  persistLoginGuard(id, next);
  return next;
}

function formatLockTime(ms) {
  const total = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(total / 60) + ':' + String(total % 60).padStart(2, '0');
}

function refreshLoginLocks() {
  const auth = $('#authScreen');
  if (!auth || auth.classList.contains('hidden')) return;

  const nickInput = $('#loginNick');
  const nick = nickInput ? nickInput.value.trim() : '';
  const guardId = NICK_PATTERN.test(nick) ? loginGuardId(nick) : null;
  const remaining = guardId ? getLoginLockRemaining(guardId) : 0;
  const loginBtn = $('#loginForm button[type="submit"]');
  const loginMsg = $('#loginLockMsg');
  if (loginBtn) loginBtn.disabled = remaining > 0;
  if (loginMsg) {
    if (remaining > 0) {
      loginMsg.textContent = 'Вход для ' + nick + ' заблокирован. Попробуйте через ' + formatLockTime(remaining);
      loginMsg.classList.remove('hidden');
    } else {
      loginMsg.textContent = '';
      loginMsg.classList.add('hidden');
    }
  }

  const founderRemaining = getLoginLockRemaining(FOUNDER_GUARD_ID);
  const founderBtn = $('#founderBtn');
  const founderMsg = $('#founderLockMsg');
  if (founderBtn) founderBtn.disabled = founderRemaining > 0;
  if (founderMsg) {
    if (founderRemaining > 0) {
      founderMsg.textContent = 'Вход для Основателя заблокирован. Попробуйте через ' + formatLockTime(founderRemaining);
      founderMsg.classList.remove('hidden');
    } else {
      founderMsg.textContent = '';
      founderMsg.classList.add('hidden');
    }
  }
}

function failUserLogin(guardId, nick, message) {
  const guard = registerLoginFailure(guardId, nick, 'Авторизация');
  refreshLoginLocks();
  if (guard.lockUntil > Date.now()) {
    toast('Слишком много неудачных попыток. Вход заблокирован на 5 минут', 'err');
    return;
  }
  toast(message + ' Осталось попыток: ' + (LOGIN_MAX_ATTEMPTS - guard.attempts), 'err');
}

/* ============================  АВТОРИЗАЦИЯ  ============================ */
function openFounderModal() {
  const lockRemaining = getLoginLockRemaining(FOUNDER_GUARD_ID);
  if (lockRemaining > 0) {
    refreshLoginLocks();
    return toast('Вход для Основателя заблокирован. Попробуйте через ' + formatLockTime(lockRemaining), 'err');
  }
  openModal(
    '<h3>Вход для Основателя</h3>' +
    '<p class="modal-sub">Введите мастер-пароль создателя портала. После 5 неудачных попыток вход блокируется на 5 минут.</p>' +
    '<form id="founderForm" autocomplete="off">' +
    '<input type="password" id="founderPassword" maxlength="64" placeholder="Мастер-пароль" autocomplete="current-password" required>' +
    '<div id="founderModalErr" style="font-size:12.5px;color:#ff8fa3;min-height:18px;margin-top:4px"></div>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary" id="founderSubmit">Войти</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#founderForm').addEventListener('submit', async e => {
    e.preventDefault();
    const password = $('#founderPassword').value.trim();
    const btn = $('#founderSubmit');
    const err = $('#founderModalErr');
    const remaining = getLoginLockRemaining(FOUNDER_GUARD_ID);
    if (remaining > 0) {
      closeModal(); refreshLoginLocks();
      return toast('Вход для Основателя заблокирован. Попробуйте через ' + formatLockTime(remaining), 'err');
    }
    if (!password || password.length > PASSWORD_MAX_LENGTH) {
      err.textContent = 'Введите мастер-пароль (до ' + PASSWORD_MAX_LENGTH + ' символов).';
      return;
    }
    btn.disabled = true; btn.textContent = 'Вход...';
    try {
      const result = await portalRequest('login', { nick: 'Samuel_Sung', password }, false);
      await completePortalLogin(result, 'Samuel_Sung', FOUNDER_GUARD_ID, 'Вход Основателя выполнен: полный доступ');
      closeModal();
      return;
    } catch (error) {
      let errorMessage;
      if (error.status === 401) {
        const guard = registerLoginFailure(FOUNDER_GUARD_ID, 'Founder', 'Основатель');
        refreshLoginLocks();
        if (guard.lockUntil > Date.now()) {
          closeModal();
          return toast('Вход для Основателя заблокирован на 5 минут', 'err');
        }
        errorMessage = 'Неверный мастер-пароль. Осталось попыток: ' + (LOGIN_MAX_ATTEMPTS - guard.attempts);
      } else if (error.status === 429) {
        errorMessage = error.message || 'Слишком много попыток. Попробуйте позже.';
      } else if (error.status === 503) {
        errorMessage = 'Вход Основателя не настроен на сервере. Обратитесь к администратору.';
      } else {
        errorMessage = error.message || 'Не удалось выполнить вход. Попробуйте снова.';
      }
      err.textContent = errorMessage;
      toast(errorMessage, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Войти';
    }
    const field = $('#founderPassword');
    if (field) {
      field.value = '';
      field.focus();
    }
  });
  setTimeout(() => $('#founderPassword')?.focus(), 0);
}

function initAuthScreen() {
  applyInputLimits(document);
  const sel = $('#applyRole');
  const groups = {};
  ROLES.filter(r => REGISTRATION_ROLES.includes(r.name)).forEach(r => { (groups[r.group] = groups[r.group] || []).push(r.name); });
  for (const g of Object.keys(groups)) {
    const og = document.createElement('optgroup');
    og.label = g;
    groups[g].forEach(name => {
      const o = document.createElement('option');
      o.value = name; o.textContent = name;
      og.appendChild(o);
    });
    sel.appendChild(og);
  }

  const applyNick = $('#applyNick');
  const lookupButton = document.createElement('button');
  lookupButton.type = 'button';
  lookupButton.className = 'btn btn-outline';
  lookupButton.textContent = 'Я лидер / зам / судья / админ (подтянуть с r-arrow)';
  lookupButton.style.margin = '8px 0';
  const lookupStatus = document.createElement('div');
  lookupStatus.setAttribute('role', 'status');
  lookupStatus.setAttribute('aria-live', 'polite');
  lookupStatus.style.cssText = 'margin:0 0 10px;color:var(--muted);font-size:12px;line-height:1.45';
  applyNick.insertAdjacentElement('afterend', lookupButton);
  lookupButton.insertAdjacentElement('afterend', lookupStatus);

  const applyVk = $('#applyVk');
  const applyNoVk = $('#applyNoVk');
  const applyDiscord = $('#applyDiscord');
  const applyDiscordWrap = $('#applyDiscordWrap');
  const updateContactRequirements = () => {
    const discordRequired = applyNoVk.checked || !applyVk.value.trim();
    applyDiscordWrap.classList.toggle('hidden', !discordRequired);
    applyDiscord.required = discordRequired;
    applyVk.required = !discordRequired;
  };
  applyVk.addEventListener('input', updateContactRequirements);
  applyNoVk.addEventListener('change', updateContactRequirements);
  applyDiscord.addEventListener('input', updateContactRequirements);
  updateContactRequirements();

  let verifiedRArrowProfile = null;
  applyNick.addEventListener('input', () => {
    verifiedRArrowProfile = null;
    lookupStatus.textContent = '';
  });
  sel.addEventListener('change', () => {
    if (verifiedRArrowProfile && sel.value !== verifiedRArrowProfile.role) {
      verifiedRArrowProfile = null;
      lookupStatus.textContent = '';
    }
  });
  lookupButton.addEventListener('click', async () => {
    const nick = clip(applyNick.value.trim(), 32);
    if (!NICK_PATTERN.test(nick)) {
      lookupStatus.textContent = 'Введите игровой Nick_Name в формате Nick_Name, затем повторите проверку.';
      return;
    }
    lookupButton.disabled = true;
    lookupStatus.textContent = 'Обращаемся к серверу r-arrow…';
    try {
      const response = await fetch('/api/portal?action=rArrowLookup&nick=' + encodeURIComponent(nick), {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ nick })
      });
      const payload = await response.json();
      if (applyNick.value.trim() !== nick) return;
      if (!response.ok) {
        console.error('[r-arrow lookup] Server error (HTTP ' + response.status + ').');
        lookupStatus.textContent = 'Ошибка сервера при проверке r-arrow. Попробуйте снова.';
        return;
      }
      if (payload && payload.found === true) {
        const detectedRole = typeof payload.detectedRole === 'string' ? payload.detectedRole.trim() : '';
        const roleMatched = Boolean(detectedRole && REGISTRATION_ROLES.includes(detectedRole));
        if (roleMatched) sel.value = detectedRole;
        applyVk.value = payload.vk_url || '';
        applyDiscord.value = payload.discord_id || '';
        applyNoVk.checked = !payload.vk_url;
        updateContactRequirements();
        if (roleMatched) {
          verifiedRArrowProfile = { nick: nick.toLowerCase(), role: detectedRole };
          lookupStatus.textContent = 'Профиль найден на r-arrow! Должность и контакты подставлены — придумайте пароль и отправьте заявку';
        } else {
          verifiedRArrowProfile = null;
          lookupStatus.textContent = 'Профиль найден на r-arrow! Контакты подставлены, но должность не удалось сопоставить — выберите её вручную и отправьте заявку.';
        }
      } else {
        verifiedRArrowProfile = null;
        lookupStatus.textContent = 'Ник не найден среди действующих лидеров, замов, судей и администрации r-arrow — просто укажите ВК или Discord вручную';
      }
    } catch (error) {
      console.error('[r-arrow lookup] Profile lookup failed:', error);
      lookupStatus.textContent = 'Ошибка связи с сервером. Попробуйте снова.';
    } finally {
      lookupButton.disabled = false;
    }
  });

  $('#applyForm').addEventListener('submit', async e => {
    e.preventDefault();
    const nick = clip($('#applyNick').value.trim(), 32);
    const password = $('#applyPassword').value;
    const role = $('#applyRole').value;
    const vkInput = applyVk.value.trim();
    const cleanVkUrl = normalizeVkUrl(vkInput);
    const discordInput = applyDiscord.value.trim();
    const cleanDiscord = normalizeDiscordContact(discordInput);
    if (!NICK_PATTERN.test(nick)) return toast('Ник должен быть в формате Nick_Name, например Ivan_Petrov', 'err');
    if (vkInput && !cleanVkUrl) return toast('Укажите корректную ссылку или ID ВКонтакте (vk.com или vk.ru).', 'err');
    if (discordInput && cleanDiscord === null) {
      return toast('Discord должен быть username (2–32 символа) или ID из 17–20 цифр.', 'err');
    }
    if (!cleanVkUrl && !cleanDiscord) return toast('Укажите ссылку/ID ВКонтакте или Discord username/ID.', 'err');
    if (password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) return toast('Пароль должен содержать от ' + PASSWORD_MIN_LENGTH + ' до ' + PASSWORD_MAX_LENGTH + ' символов', 'err');
    if (!REGISTRATION_ROLES.includes(role)) return toast('Выберите должность из списка', 'err');
    if (!checkCooldown('access')) return;
    try {
      const result = await portalRequest('register', {
        nick,
        password,
        role,
        vk: cleanVkUrl,
        discord: cleanDiscord || ''
      }, false);
      CLOUD_SYNC.setSessionToken(requireResponseSessionToken(result));
      savePendingLogin({ nick, role });
      showPending({ nick, role });
      await CLOUD_SYNC.pull();
      toast('Заявка отправлена на ручное рассмотрение.', 'info');
    } catch (error) {
      localStorage.removeItem('gosPortal_cooldown_access');
      const message = error.status === 409
        ? 'Заявка с этим ником уже существует.'
        : error.status === 429
          ? 'Достигнут лимит заявок. Попробуйте позже.'
          : error.message;
      toast(message, 'err');
    }
  });

  const loginForm = $('#loginForm');
  loginForm.addEventListener('submit', async e => {
    e.preventDefault();
    const nick = clip($('#loginNick').value.trim(), 32);
    const password = $('#loginPassword').value.trim();
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    const guardId = loginGuardId(nick);
    const lockRemaining = getLoginLockRemaining(guardId);
    if (lockRemaining > 0) {
      refreshLoginLocks();
      return toast('Вход заблокирован. Попробуйте через ' + formatLockTime(lockRemaining), 'err');
    }
    if (password.length < PASSWORD_MIN_LENGTH) {
      return failUserLogin(guardId, nick, 'Пароль должен содержать минимум ' + PASSWORD_MIN_LENGTH + ' символов.');
    }
    if (password.length > PASSWORD_MAX_LENGTH) {
      return failUserLogin(guardId, nick, 'Пароль должен содержать не более ' + PASSWORD_MAX_LENGTH + ' символов.');
    }
    const loginButton = loginForm.querySelector('button[type="submit"]');
    if (loginButton) {
      loginButton.disabled = true;
      loginButton.textContent = 'Вход...';
    }
    try {
      const result = await portalRequest('login', { nick, password }, false);
      if (result.pending) {
        const token = requireResponseSessionToken(result);
        lastLoginTime = Date.now();
        CLOUD_SYNC.setSessionToken(token);
        clearLoginGuard(guardId);
        const pendingUser = responseLoginUser(result, nick);
        savePendingLogin(pendingUser);
        showPending(pendingUser);
        await CLOUD_SYNC.sync();
        return;
      }
      await completePortalLogin(result, nick, guardId, 'Вход выполнен.');
      const passwordField = $('#loginPassword');
      if (passwordField) passwordField.value = '';
    } catch (error) {
      if (error.status === 400 || error.status === 403 || error.status === 429) {
        toast(error.message || 'Не удалось выполнить вход.', 'err');
      } else {
        failUserLogin(guardId, nick, error.status === 401
          ? (error.message || 'Неверный пароль.')
          : error.status === 503
            ? 'Сервис входа временно не настроен. Обратитесь к администратору.'
            : (error.message || 'Не удалось выполнить вход. Попробуйте снова.'));
      }
    } finally {
      if (loginButton) {
        loginButton.disabled = false;
        loginButton.textContent = 'Войти';
        refreshLoginLocks();
      }
    }
  });

  $('#founderBtn').addEventListener('click', openFounderModal);
  document.addEventListener('keydown', e => {
    if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'f') {
      e.preventDefault();
      const auth = $('#authScreen');
      if (auth && !auth.classList.contains('hidden')) {
        $('#founderBtn').hidden = false;
        $('#founderBtn').classList.remove('hidden');
        refreshLoginLocks();
      }
    }
  });
  $('#loginNick').addEventListener('input', refreshLoginLocks);
  setInterval(refreshLoginLocks, 500);
  $('#pendingBackBtn').addEventListener('click', () => {
    clearPendingLogin();
    if (CLOUD_SYNC) CLOUD_SYNC.setSessionToken('');
    showScreen('authScreen');
    refreshLoginLocks();
  });

  $('#helpModBtn').addEventListener('click', openHelpModal);
  $('#helpModBtn2').addEventListener('click', openHelpModal);
  $('#passwordRecoveryBtn').addEventListener('click', openPasswordRecoveryModal);

  // Восстановление сессии: принимаем только корректный объект пользователя
  const saved = localStorage.getItem('gosPortal_session');
  if (saved) {
    try {
      const user = normalizeUser(JSON.parse(saved));
      if (user) {
        if (CLOUD_SYNC && !CLOUD_SYNC.isReady()) pendingSessionRestore = user;
        else enterApp(user);
        return;
      }
    } catch {}
    localStorage.removeItem('gosPortal_session');
  }
  const pending = getPendingLogin();
  if (pending) { showPending(pending); return; }
  showScreen('authScreen');
  refreshLoginLocks();
}

function openPasswordRecoveryModal() {
  let recoveryNick = '';
  openModal(
    '<h3>Восстановление доступа</h3>' +
    '<p class="modal-sub">Укажите Nick_Name и Discord. Следящий проверит заявку и отправит одноразовый код вам в Discord.</p>' +
    '<form id="passwordResetRequestForm">' +
      '<label style="font-size:12px;color:var(--muted)">Игровой Nick_Name</label>' +
      '<input type="text" id="passwordResetNick" maxlength="32" placeholder="Nick_Name" required>' +
      '<label style="font-size:12px;color:var(--muted)">Discord (username или ID)</label>' +
      '<input type="text" id="passwordResetDiscord" maxlength="100" placeholder="username или Discord ID" required>' +
      '<div class="modal-actions"><button type="submit" class="btn btn-primary">Запросить одноразовый код</button></div>' +
    '</form>' +
    '<div id="passwordResetStep2" class="hidden">' +
      '<p class="modal-sub">Запрос принят. После получения кода от следящего введите его и задайте новый пароль.</p>' +
      '<form id="passwordResetCompleteForm">' +
        '<label style="font-size:12px;color:var(--muted)">Ваш игровой Nick_Name</label>' +
        '<input type="text" id="passwordResetNick2" maxlength="32" placeholder="Nick_Name" required>' +
        '<label style="font-size:12px;color:var(--muted)">Одноразовый код</label>' +
        '<input type="text" id="passwordResetCode" maxlength="10" placeholder="GOS-492810" autocomplete="one-time-code" required>' +
        '<label style="font-size:12px;color:var(--muted)">Новый пароль (минимум 8 символов)</label>' +
        '<input type="password" id="passwordResetNewPassword" minlength="8" maxlength="64" autocomplete="new-password" required>' +
        '<div class="modal-actions"><button type="submit" class="btn btn-primary">Восстановить доступ и войти</button></div>' +
      '</form>' +
    '</div>'
  );

  $('#passwordResetRequestForm').addEventListener('submit', async event => {
    event.preventDefault();
    const nick = clip($('#passwordResetNick').value.trim(), 32);
    const discordInput = $('#passwordResetDiscord').value.trim();
    const discord = normalizeDiscordContact(discordInput);
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    if (!discordInput || !discord) return toast('Укажите корректный Discord username или ID.', 'err');
    if (!checkCooldown('password_reset_' + nick.toLowerCase())) return;
    try {
      await portalRequest('request-reset', { nick, discord }, false);
    } catch (error) {
      localStorage.removeItem('gosPortal_cooldown_password_reset_' + nick.toLowerCase());
      return toast(error.message, 'err');
    }
    recoveryNick = nick;
    $('#passwordResetRequestForm').classList.add('hidden');
    $('#passwordResetStep2').classList.remove('hidden');
    $('#passwordResetCode').focus();
  });

  $('#passwordResetCompleteForm').addEventListener('submit', async event => {
    event.preventDefault();
    const nick = clip($('#passwordResetNick2').value.trim(), 32);
    const code = $('#passwordResetCode').val().trim().toUpperCase();
    const newPassword = $('#passwordResetNewPassword').val();
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    if (!code || code.length < 6) return toast('Введите код восстановления', 'err');
    if (!newPassword || newPassword.length < 8) return toast('Введите пароль минимум 8 символов', 'err');
    try {
      await portalRequest('reset-password', { nick, code, newPassword }, false);
    } catch (error) {
      return toast(error.message, 'err');
    }
    recoveryNick = nick;
    $('#passwordResetCompleteForm').classList.add('hidden');
    $('#passwordResetRequestForm').classList.add('hidden');
    // Автоматический вход после восстановления
    // TODO: можно реализовать вход через получение токена
  });

  $('#passwordResetCompleteForm').addEventListener('submit', async event => {
    event.preventDefault();
    const password = $('#passwordResetNewPassword').value;
    if (password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
      return toast('Пароль должен содержать от ' + PASSWORD_MIN_LENGTH + ' до ' + PASSWORD_MAX_LENGTH + ' символов.', 'err');
    }
    await completePasswordRecovery(
      recoveryNick,
      $('#passwordResetCode').value.trim().toUpperCase(),
      password
    );
  });
}

async function completePasswordRecovery(nick, code, newPassword) {
  if (!NICK_PATTERN.test(nick) || !/^GOS-\d{6}$/.test(code)) {
    return toast('Проверьте Nick_Name и формат кода GOS-123456.', 'err');
  }
  const guardId = loginGuardId(nick);
  const remainingLock = getLoginLockRemaining(guardId);
  if (remainingLock > 0) {
    refreshLoginLocks();
    return toast('Слишком много попыток. Попробуйте через ' + formatLockTime(remainingLock), 'err');
  }
  try {
    const result = await portalRequest('reset-password', { nick, code, newPassword }, false);
    await completePortalLogin(result, nick, guardId, 'Доступ восстановлен. Вы вошли в портал.');
    closeModal();
  } catch (error) {
    if (error.status === 401) return failUserLogin(guardId, nick, 'Код неверный или срок его действия истёк.');
    toast(error.message, 'err');
  }
}

function showScreen(id) {
  ['authScreen', 'pendingScreen', 'appScreen'].forEach(s => {
    $('#' + s).classList.toggle('hidden', s !== id);
  });
}

/* ---------- Ожидание одобрения заявки и автоматический вход ---------- */
const PENDING_LOGIN_KEY = 'gosPortal_pendingLogin';

function savePendingLogin(info) {
  const nick = clip(info && info.nick, 32).trim();
  const role = clip(info && info.role, 64);
  if (!nick || !ROLES.some(r => r.name === role)) return null;
  const data = { nick, role };
  try { localStorage.setItem(PENDING_LOGIN_KEY, JSON.stringify(data)); } catch {}
  // Старый ключ в sessionStorage поддерживаем для совместимости уже открытых вкладок.
  try { sessionStorage.setItem('gosPortal_pending', JSON.stringify(data)); } catch {}
  return data;
}

function getPendingLogin() {
  const sources = [
    { storage: localStorage, key: PENDING_LOGIN_KEY },
    { storage: sessionStorage, key: 'gosPortal_pending' }
  ];
  for (const { storage, key } of sources) {
    try {
      const raw = storage.getItem(key);
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      const nick = typeof parsed?.nick === 'string' ? parsed.nick.trim() : '';
      const role = typeof parsed?.role === 'string' ? parsed.role : '';
      if (nick && ROLES.some(r => r.name === role)) {
        if (storage === sessionStorage) {
          try { localStorage.setItem(PENDING_LOGIN_KEY, JSON.stringify({ nick, role })); } catch {}
        }
        return { nick, role };
      }
      storage.removeItem(key);
    } catch {
      try { storage.removeItem(key); } catch {}
    }
  }
  return null;
}

function clearPendingLogin() {
  try { localStorage.removeItem(PENDING_LOGIN_KEY); } catch {}
  try { sessionStorage.removeItem('gosPortal_pending'); } catch {}
}

function showPending(info) {
  const pending = savePendingLogin(info) || info;
  showScreen('pendingScreen');
  $('#pendingInfo').innerHTML =
    '<b>Ник:</b> ' + esc(pending.nick) + '<br><b>Должность:</b> ' + esc(pending.role);
}

// Вызывается после каждого успешного опроса Firebase. Пока игрок на экране ожидания,
// следим за его заявкой: одобрили — автоматически входим, отклонили — возвращаем форму входа.
function checkPendingLogin() {
  if (state.user) return false;
  const pendingScreen = $('#pendingScreen');
  if (!pendingScreen || pendingScreen.classList.contains('hidden')) return false;
  const pending = getPendingLogin();
  if (!pending) return false;

  const reqs = DB.get('accessRequests', []);
  if (!Array.isArray(reqs)) return false;
  const mine = reqs
    .filter(r => r && typeof r === 'object' && typeof r.nick === 'string' &&
      r.nick.toLowerCase() === pending.nick.toLowerCase())
    .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0];
  if (!mine) return false;

  if (mine.status === 'approved') {
    clearPendingLogin();
    const exp = Date.now() + SESSION_TTL_MS;
    const ok = enterApp({
      nick: mine.nick,
      role: mine.role,
      exp,
      token: CLOUD_SYNC ? CLOUD_SYNC.getSessionToken() : ''
    });
    if (!ok) {
      showScreen('authScreen');
      refreshLoginLocks();
      return true;
    }
    clearLoginGuard(loginGuardId(mine.nick));
    toast('Ваша заявка одобрена! Вход выполнен.', 'ok');
    render();
    return true;
  }

  if (mine.status === 'rejected') {
    clearPendingLogin();
    if (CLOUD_SYNC) CLOUD_SYNC.setSessionToken('');
    showScreen('authScreen');
    refreshLoginLocks();
    toast('Ваша заявка отклонена модерацией.', 'err');
    return true;
  }
  return false;
}

// Если у активного пользователя отозвали доступ или сменили роль в Firebase,
// завершаем его сессию при ближайшем опросе.
function enforceCurrentSession() {
  if (!state.user) return true;
  if (lastLoginTime && Date.now() - lastLoginTime < LOGIN_SESSION_GRACE_MS) return true;
  if (isFounderSession(state.user)) return true;
  const reqs = DB.get('accessRequests', []);
  const valid = Array.isArray(reqs) && reqs.some(r =>
    r && typeof r === 'object' && typeof r.nick === 'string' &&
    r.nick.toLowerCase() === state.user.nick.toLowerCase() &&
    r.status === 'approved' && r.role === state.user.role
  );
  if (valid) return true;

  const nick = state.user.nick;
  state.user = null;
  state.currentSection = 'dashboard';
  state.currentTicket = null;
  try { localStorage.removeItem('gosPortal_session'); } catch {}
  closeModal();
  showScreen('authScreen');
  refreshLoginLocks();
  toast('Доступ для ' + nick + ' отозван или роль изменена. Войдите снова.', 'err');
  return false;
}

function enterApp(rawUser, options = {}) {
  if (CLOUD_SYNC && !CLOUD_SYNC.isReady() && options.allowBeforeSync !== true) return false;
  const user = normalizeUser(rawUser);
  if (!user) {
    localStorage.removeItem('gosPortal_session');
    showScreen('authScreen');
    refreshLoginLocks();
    return false;
  }
  state.user = user;
  state.currentSection = 'dashboard';
  state.currentTicket = null;
  clearPendingLogin();
  localStorage.setItem('gosPortal_session', JSON.stringify(user));
  showScreen('appScreen');
  $('#userNick').textContent = user.nick;
  $('#userRole').textContent = user.role;
  buildNav();
  // Сразу открываем панель управления после успешного входа.
  render();
  return true;
}

async function completePortalLogin(result, fallbackNick, guardId, successMessage) {
  const token = requireResponseSessionToken(result);
  const loginUser = createLoginSessionUser(responseLoginUser(result, fallbackNick), fallbackNick, token);
  const user = normalizeUser(loginUser);
  if (!user) throw new Error('Сервер вернул некорректные данные пользователя.');
  lastLoginTime = Date.now();
  CLOUD_SYNC.setSessionToken(token);
  writeLocalData('session', user);
  const sync = typeof CLOUD_SYNC.sync === 'function' ? CLOUD_SYNC.sync : CLOUD_SYNC.pull;
  const synced = await sync();
  if (synced === false && !CLOUD_SYNC.getSessionToken()) {
    throw new Error('Сессия сервера недействительна. Войдите снова.');
  }
  if (!enterApp(user, { allowBeforeSync: true })) {
    CLOUD_SYNC.setSessionToken('');
    throw new Error('Не удалось открыть портал.');
  }
  if (guardId) clearLoginGuard(guardId);
  if (successMessage) toast(successMessage, 'ok');
}

function logout() {
  localStorage.removeItem('gosPortal_session');
  if (CLOUD_SYNC) CLOUD_SYNC.setSessionToken('');
  state.user = null;
  state.currentSection = 'dashboard';
  state.currentTicket = null;
  closeModal();
  $('#founderBtn').hidden = true;
  $('#founderBtn').classList.add('hidden');
  $('#loginPassword').value = '';
  showScreen('authScreen');
  refreshLoginLocks();
}

function initializeProfileSettings() {
  const profileChip = $('#userNick')?.closest('.user-chip');
  if (!profileChip) return;
  profileChip.setAttribute('role', 'button');
  profileChip.setAttribute('tabindex', '0');
  profileChip.setAttribute('aria-haspopup', 'dialog');
  profileChip.setAttribute('aria-label', 'Настройки личного профиля');
  profileChip.setAttribute('title', 'Настройки личного профиля');
  profileChip.style.position = 'relative';
  profileChip.style.paddingRight = '42px';
  profileChip.style.cursor = 'pointer';

  const gear = document.createElement('span');
  gear.setAttribute('aria-hidden', 'true');
  gear.innerHTML = icon('<circle cx="12" cy="12" r="3"/><path d="m19.4 15 .1.1a1.7 1.7 0 0 1-2.4 2.4l-.1-.1a1.7 1.7 0 0 0-2.9 1.2v.2a1.7 1.7 0 0 1-3.4 0v-.2a1.7 1.7 0 0 0-2.9-1.2l-.1.1a1.7 1.7 0 0 1-2.4-2.4l.1-.1a1.7 1.7 0 0 0-1.2-2.9H4a1.7 1.7 0 0 1 0-3.4h.2a1.7 1.7 0 0 0 1.2-2.9l-.1-.1a1.7 1.7 0 0 1 2.4-2.4l.1.1a1.7 1.7 0 0 0 2.9-1.2V2a1.7 1.7 0 0 1 3.4 0v.2a1.7 1.7 0 0 0 2.9 1.2l.1-.1a1.7 1.7 0 0 1 2.4 2.4l-.1.1a1.7 1.7 0 0 0 1.2 2.9h.2a1.7 1.7 0 0 1 0 3.4h-.2a1.7 1.7 0 0 0-1.2 2.9z"/>');
  gear.style.cssText = 'position:absolute;right:13px;top:50%;transform:translateY(-50%);color:var(--violet-2);';
  const gearIcon = gear.querySelector('svg');
  if (gearIcon) {
    gearIcon.style.width = '18px';
    gearIcon.style.height = '18px';
  }
  profileChip.appendChild(gear);

  const openSettings = () => {
    if (state.user) openUserProfileSettings();
  };
  profileChip.addEventListener('click', openSettings);
  profileChip.addEventListener('keydown', event => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    event.preventDefault();
    openSettings();
  });
}

function findLocalAccountForUser(user, accounts) {
  if (!user || typeof user.nick !== 'string') return null;
  const nickKey = user.nick.trim().toLowerCase();
  const list = Array.isArray(accounts) ? accounts : DB.get('accessRequests', []);
  return (Array.isArray(list) ? list : [])
    .filter(item => item && typeof item.nick === 'string' &&
      item.nick.trim().toLowerCase() === nickKey)
    .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0] || null;
}

function openUserProfileSettings() {
  if (!state.user) return;
  const account = findLocalAccountForUser(state.user) || {};
  const displayNick = account.nick || state.user.nick;
  const displayRole = account.role || state.user.role;
  const initialVk = account.vk_url || account.vk || state.user.vk || '';
  const initialDiscord = account.discord_id || account.discord || state.user.discord || '';
  openModal(
    '<h3>Настройки личного профиля</h3>' +
    '<p class="modal-sub">' + esc(displayNick) + ' · ' + esc(displayRole) + '</p>' +
    '<form id="profileSettingsForm">' +
      '<label style="font-size:12px;color:var(--muted)">ВКонтакте (ссылка, ID или @имя)</label>' +
      '<input type="text" id="profileVk" maxlength="120" value="' + esc(initialVk) + '" placeholder="https://vk.ru/id...">' +
      '<label style="font-size:12px;color:var(--muted)">Discord (имя пользователя или ID)</label>' +
      '<input type="text" id="profileDiscord" maxlength="100" value="' + esc(initialDiscord) + '" placeholder="username или ID">' +
      '<hr style="border:0;border-top:1px solid var(--glass-brd);margin:16px 0">' +
      '<p class="modal-sub">Чтобы сменить пароль, заполните все три поля ниже.</p>' +
      '<label style="font-size:12px;color:var(--muted)">Текущий пароль</label>' +
      '<input type="password" id="profileCurrentPassword" maxlength="64" autocomplete="current-password">' +
      '<label style="font-size:12px;color:var(--muted)">Новый пароль (от 8 до 64 символов)</label>' +
      '<input type="password" id="profileNewPassword" minlength="8" maxlength="64" autocomplete="new-password">' +
      '<label style="font-size:12px;color:var(--muted)">Повторите новый пароль</label>' +
      '<input type="password" id="profileConfirmPassword" minlength="8" maxlength="64" autocomplete="new-password">' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="profileSettingsCancel">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div>' +
    '</form>',
    'modal-wide'
  );
  $('#profileSettingsCancel').addEventListener('click', closeModal);
  $('#profileVk').focus();
  $('#profileSettingsForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!state.user) return;

    const vkInput = $('#profileVk').value.trim();
    const vk = normalizeVkUrl(vkInput);
    if (vkInput && !vk) return toast('Укажите корректный ID или HTTPS-ссылку ВКонтакте.', 'err');
    const discordInput = $('#profileDiscord').value.trim();
    const discord = normalizeDiscordContact(discordInput);
    if (discordInput && !discord) return toast('Укажите корректное имя пользователя или ID Discord.', 'err');

    const currentPassword = $('#profileCurrentPassword').value;
    const newPassword = $('#profileNewPassword').value;
    const confirmPassword = $('#profileConfirmPassword').value;
    const passwordFieldsUsed = Boolean(currentPassword || newPassword || confirmPassword);
    if (passwordFieldsUsed) {
      if (!currentPassword || !newPassword || !confirmPassword) {
        return toast('Для смены пароля заполните текущий пароль и оба поля нового пароля.', 'err');
      }
      if (newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
        return toast('Новый пароль должен содержать от ' + PASSWORD_MIN_LENGTH + ' до ' + PASSWORD_MAX_LENGTH + ' символов.', 'err');
      }
      if (newPassword !== confirmPassword) return toast('Новые пароли не совпадают.', 'err');
    }

    const latest = DB.get('accessRequests', []);
    const currentAccount = findLocalAccountForUser(state.user, latest);
    const oldVk = normalizeVkUrl(
      currentAccount ? currentAccount.vk_url || currentAccount.vk || '' : state.user.vk || ''
    );
    const oldDiscord = normalizeDiscordContact(
      currentAccount ? currentAccount.discord_id || currentAccount.discord || '' : state.user.discord || ''
    ) || '';
    const contactsChanged = oldVk !== vk || oldDiscord !== discord;
    if (!contactsChanged && !passwordFieldsUsed) {
      return toast('Изменений нет.', 'info');
    }
    let result;
    try {
      result = await portalRequest('profile', {
        vk,
        discord,
        currentPassword: passwordFieldsUsed ? currentPassword : '',
        newPassword: passwordFieldsUsed ? newPassword : ''
      });
    } catch (error) {
      return toast(error.message, 'err');
    }
    let rosterSync = { ok: true };
    if (result && result.account) {
      if (typeof result.account.vk === 'string') state.user.vk = result.account.vk;
      if (typeof result.account.discord === 'string') state.user.discord = result.account.discord;
      writeLocalData('session', state.user);
      if (currentAccount) {
        Object.assign(currentAccount, result.account);
        writeLocalData('accessRequests', latest);
        rosterSync = await syncUserToRoleList(currentAccount, false);
      }
    }
    logAction('Обновил личный профиль' + (passwordFieldsUsed ? ' и пароль' : ''));
    closeModal();
    render();
    toast(rosterSync.ok
      ? (passwordFieldsUsed ? 'Профиль и пароль обновлены.' : 'Контакты обновлены.')
      : 'Профиль сохранён, но списки должностей обновились не полностью.',
    rosterSync.ok ? 'ok' : 'err');
  });
}

/* ---------- Помощь модерации ---------- */
function openHelpModal() {
  openModal(
    '<h3>Помощь модерации</h3>' +
    '<p class="modal-sub">Опишите проблему — обращение попадёт в панель модерации к следящим. Либо свяжитесь с нами напрямую:</p>' +
    '<div style="font-size:13px;line-height:1.9;margin-bottom:14px;color:#d8cfe4">' +
    'VK модерации: <b>vk.com/gos_portal_help</b><br>Discord: <b>gos_help#0001</b></div>' +
    '<form id="helpForm">' +
    '<input type="text" id="helpNick" placeholder="Ваш игровой Nick_Name" maxlength="32" required>' +
    '<textarea id="helpText" placeholder="Опишите проблему..." maxlength="1000" required></textarea>' +
    '<div class="modal-actions"><button type="submit" class="btn btn-primary">Отправить</button></div></form>'
  );
  $('#helpForm').addEventListener('submit', async e => {
    e.preventDefault();
    const nick = clip($('#helpNick').value.trim(), 32);
    const message = clip($('#helpText').value.trim(), 1000);
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    if (!message) return toast('Опишите проблему', 'err');
    if (!checkCooldown('help')) return;
    try {
      await portalRequest('help', { nick, message }, false);
    } catch (error) {
      localStorage.removeItem('gosPortal_cooldown_help');
      return toast(error.message, 'err');
    }
    closeModal();
    toast('Обращение отправлено модераторам', 'ok');
  });
}

/* ============================  НАВИГАЦИЯ  ============================ */
function buildNav() {
  const nav = $('#sideNav');
  nav.innerHTML = '';
  const items = [{ key: 'dashboard', title: 'Главная' }].concat(
    SIDEBAR_SECTION_ORDER.filter(key => hasAccess(key))
      .map(key => ({ key, title: SECTION_ACCESS[key].title }))
  );
  items.forEach(it => {
    const div = document.createElement('div');
    div.className = 'nav-item';
    div.dataset.key = it.key;
    div.innerHTML = icon(NAV_ICONS[it.key] || NAV_ICONS.dashboard) + '<span>' + esc(it.title) + '</span>';
    div.addEventListener('click', () => { navigate(it.key); $('#sidebar').classList.remove('open'); $('#burger').classList.remove('open'); });
    nav.appendChild(div);
  });
  updateNavBadges();
}

function updateNavBadges() {
  if (!state.user) return;
  const reqList = DB.get('accessRequests', []);
  const helpList = DB.get('helpRequests', []);
  const strikeTasks = DB.get('strikeTasks', []);
  const pendingCount = (Array.isArray(reqList) ? reqList : []).filter(r => r && r.status === 'pending').length;
  const helpCount = (Array.isArray(helpList) ? helpList : []).filter(h => h && h.status === 'open').length;
  const strikeTaskCount = (Array.isArray(strikeTasks) ? strikeTasks : []).filter(task =>
    task && (task.status === 'На рассмотрении' ||
      (task.status === 'Выполняется' && task.proofReviewStatus === 'pending'))
  ).length;
  document.querySelectorAll('.nav-item').forEach(el => {
    el.querySelector('.nav-badge')?.remove();
    let count = 0;
    if (el.dataset.key === 'accessReq' && hasAccess('accessReq')) count = pendingCount;
    if (el.dataset.key === 'helpDesk' && hasAccess('helpDesk')) count = helpCount;
    if (el.dataset.key === 'strikeTasks' && hasFullAccess()) count = strikeTaskCount;
    if (count > 0) el.insertAdjacentHTML('beforeend', '<span class="nav-badge">' + count + '</span>');
  });
}

function navigate(section) {
  if (section !== 'dashboard' && !hasAccess(section)) return toast('Нет доступа к разделу', 'err');
  state.currentSection = section;
  render();
}

// Перерисовывает активный экран/счётчики для текущего пользователя.
// Используется после входа, навигации и обновления данных из Firebase.
function render() {
  if (!state.user) return;
  const content = $('#mainContent');
  if (!content) return;
  let section = state.currentSection || 'dashboard';
  if (section !== 'dashboard' && !hasAccess(section)) {
    section = 'dashboard';
    state.currentSection = section;
  }
  document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.key === section));
  const renderers = {
    lawsuits: renderLawsuits, checks: renderChecks, checkReports: renderCheckReports,
    orgQuestions: renderOrgQuestions, judges: renderStaff,
    insp: renderStaff, admins: renderStaff, chat: renderChat,
    accessReq: renderAccessRequests, strikeTasks: renderStrikeTasks,
    allUsers: renderAllUsers, helpDesk: renderHelpDesk, logs: renderLogs,
    settings: renderSettings
  };
  if (section === 'dashboard') renderDashboard(content);
  else (renderers[section] || renderDashboard)(content, section);
  updateNavBadges();
}

/* ============================  ГЛАВНАЯ  ============================ */
function renderDashboard(root) {
  const reqs = DB.get('accessRequests', []);
  const pend = (Array.isArray(reqs) ? reqs : []).filter(r => r && r.status === 'pending').length;
  const editable = canEditAll();
  const canWrite = canWriteContent();
  const canImportBackup = canRevokeOrDeleteUsers();
  const announce = DB.get('announcements', '');
  const dbModeBadge = '<div style="margin-top:8px"><span class="badge ok" title="Рабочие разделы синхронизируются с Firebase Realtime Database">Портал: Firebase (облачная БД)</span>' +
    '<p class="muted" style="font-size:12px;margin-top:6px">Все рабочие разделы синхронизируются между устройствами через Firebase. Локальное хранилище используется только как кэш.</p></div>';
  root.innerHTML =
    '<div class="page-head"><h2>Добро пожаловать, ' + esc(state.user.nick) + '</h2>' +
    '<p>Должность: <b style="color:var(--violet-2)">' + esc(state.user.role) + '</b></p>' + dbModeBadge + '</div>' +
    '<div class="stat-grid">' +
      '<div class="stat-card glass"><div class="stat-num">' + DB.get('judges', []).length + '</div><div class="stat-label">Судей в списке</div></div>' +
      '<div class="stat-card glass"><div class="stat-num">' + DB.get('insp', []).length + '</div><div class="stat-label">Сотрудников Insp</div></div>' +
      '<div class="stat-card glass"><div class="stat-num">' + pend + '</div><div class="stat-label">Активных заявок на доступ</div></div>' +
      '<div class="stat-card glass"><div class="stat-num">' + DB.get('lawsuits', []).length + '</div><div class="stat-label">Статей в справочнике по искам</div></div>' +
    '</div>' +
    (editable ?
      '<div class="panel glass"><h3 style="margin-bottom:8px">Резервное копирование</h3>' +
      '<p class="muted" style="font-size:13.5px;line-height:1.7">' +
        (canImportBackup
          ? 'Скачайте JSON со всеми шаблонами, графиками, списками и заявками или загрузите ранее сохранённый файл. Импорт заменит текущие данные этих разделов.'
          : 'Можно скачать JSON-резервную копию портала. Импорт данных доступен другим следящим.') +
      '</p>' +
      '<div class="backup-actions">' +
        '<button class="btn btn-primary btn-sm" id="exportData" type="button">Экспорт данных (JSON)</button>' +
        (canImportBackup
          ? '<button class="btn btn-outline btn-sm" id="importData" type="button">Импорт данных</button>' +
            '<input type="file" id="importFile" accept="application/json,.json" hidden>'
          : '<span class="muted" style="font-size:12px">Импорт доступен только другим следящим</span>') +
      '</div></div>' : '') +
    '<div class="panel glass"><div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap">' +
    '<h3>Объявления следящих</h3>' +
    (canWrite ? '<button class="btn btn-primary btn-sm" id="editAnnounce">Редактировать</button>' : '') + '</div>' +
    '<p style="font-size:13.5px;line-height:1.7;white-space:pre-wrap">' + esc(announce) + '</p></div>' +
    '<div class="panel glass"><h3 style="margin-bottom:10px">Правила портала</h3>' +
    '<p class="muted" style="font-size:13.5px;line-height:1.7">Выберите раздел в меню слева. Следящие и высшая администрация могут добавлять, редактировать и удалять любые записи. Руководство и отдел Insp работают с графиком проверок, вопросами к проверкам организаций и списками. Судьи и сотрудники Insp могут просматривать списки и писать в «Связь со следящими».</p></div>';

  $('#exportData')?.addEventListener('click', exportBackup);
  $('#importData')?.addEventListener('click', () => $('#importFile').click());
  $('#importFile')?.addEventListener('change', e => {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (file) importBackup(file);
  });

  $('#editAnnounce')?.addEventListener('click', () => {
    openModal(
      '<h3>Редактировать объявления</h3>' +
      '<form id="annForm"><textarea id="annText" maxlength="1000" style="min-height:160px" required>' + esc(DB.get('announcements', '')) + '</textarea>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
    );
    $('#cancelM').addEventListener('click', closeModal);
    $('#annForm').addEventListener('submit', e => {
      e.preventDefault();
      if (!canWriteContent()) return toast('Нет прав на изменение объявлений.', 'err');
      DB.set('announcements', clip($('#annText').value.trim(), 1000));
      closeModal(); toast('Объявления сохранены', 'ok');
      renderDashboard($('#mainContent'));
    });
  });
}

const BACKUP_KEYS = ['lawsuits', 'checks', 'orgQuestions', 'judges', 'insp', 'admins', 'accessRequests'];
const BACKUP_DATA_KEYS = [...BACKUP_KEYS, 'nextIds'];
const BACKUP_ENVELOPE_KEYS = ['portal', 'version', 'exportedAt', 'data'];
const BACKUP_NEXT_ID_KEYS = Object.keys(SEED.nextIds);
const BACKUP_MAX_FILE_BYTES = 2 * 1024 * 1024;
const BACKUP_MAX_ITEMS = 500;
const BACKUP_MAX_DEPTH = 4;

function sanitizeAccessRequestForExport(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) return null;
  // Белый список полей: хэши, соли и любые неизвестные поля в резервную копию не попадают
  return { id: req.id, nick: req.nick, role: req.role, status: req.status, time: req.time };
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function exceedsBackupDepth(value, depth = 1) {
  if (depth > BACKUP_MAX_DEPTH) return true;
  if (value === null || typeof value !== 'object') return false;
  const children = Array.isArray(value) ? value : Object.values(value);
  return children.some(child => child !== null && typeof child === 'object' && exceedsBackupDepth(child, depth + 1));
}

// Проверяем и нормализуем записи каждого раздела: только известные поля, корректные типы и лимиты.
// Это защищает от «мусорного» импорта, подмены ролей и прототип-загрязнения.
function sanitizeImportedSection(key, items) {
  const bad = { ok: false, error: 'Некорректные данные в разделе «' + key + '».' };
  const read = (obj, field, max, fallback = '') => {
    const v = obj[field];
    if (v === undefined || v === null) return { ok: true, value: fallback };
    if (typeof v === 'number' && Number.isFinite(v)) return { ok: true, value: String(v).slice(0, max) };
    if (typeof v !== 'string') return { ok: false };
    return { ok: true, value: v.slice(0, max) };
  };
  const out = [];
  const ids = new Set();
  for (const raw of items) {
    if (!isPlainObject(raw)) return bad;
    const id = Number(raw.id);
    if (!Number.isSafeInteger(id) || id < 0 || ids.has(id)) return bad;
    ids.add(id);
    let item;
    if (key === 'lawsuits' || key === 'orgQuestions') {
      const title = read(raw, 'title', 100);
      const category = read(raw, 'category', 50);
      const body = read(raw, 'body', 10000);
      if (!title.ok || !category.ok || !body.ok || !title.value.trim() || !body.value) return bad;
      const categories = key === 'lawsuits' ? getLawsuitCategories() : getOrgQuestionCategories();
      item = {
        id,
        title: title.value.trim(),
        category: categories.includes(category.value)
          ? category.value
          : key === 'lawsuits'
            ? normalizeLawsuitCategory(category.value, categories)
            : normalizeOrgQuestionCategory(category.value, categories),
        body: body.value
      };
    } else if (key === 'checks') {
      const day = read(raw, 'day', 30);
      const fraction = read(raw, 'fraction', 100);
      const time = read(raw, 'time', 100);
      const insp = read(raw, 'insp', 100);
      const status = read(raw, 'status', 30);
      if (!day.ok || !fraction.ok || !time.ok || !insp.ok || !status.ok) return bad;
      if (!WEEK_DAYS.includes(day.value)) return bad;
      item = {
        id, day: day.value, fraction: fraction.value, time: time.value, insp: insp.value,
        status: CHECK_STATUSES.includes(status.value) ? status.value : 'Запланирована'
      };
    } else if (key === 'judges' || key === 'insp' || key === 'admins') {
      const nick = read(raw, 'nick', 32);
      const role = read(raw, 'role', 50);
      const vk = read(raw, 'vk', 100);
      const discord = read(raw, 'discord', 100);
      if (!nick.ok || !role.ok || !vk.ok || !discord.ok || !NICK_PATTERN.test(nick.value)) return bad;
      if (!ROLES.some(r => r.name === role.value)) return bad;
      const strikes = raw.strikes === undefined || raw.strikes === null ? 0 : Number(raw.strikes);
      const warnings = raw.warnings === undefined || raw.warnings === null ? 0 : Number(raw.warnings);
      if (!Number.isFinite(strikes) || !Number.isFinite(warnings)) return bad;
      item = {
        id, nick: nick.value, role: role.value, vk: vk.value, discord: discord.value,
        strikes: Math.min(3, Math.max(0, Math.floor(strikes))),
        warnings: Math.min(3, Math.max(0, Math.floor(warnings)))
      };
    } else if (key === 'accessRequests') {
      const nick = read(raw, 'nick', 32);
      const role = read(raw, 'role', 50);
      const status = read(raw, 'status', 20);
      if (!nick.ok || !role.ok || !status.ok || !NICK_PATTERN.test(nick.value)) return bad;
      const roleInfo = ROLES.find(r => r.name === role.value);
      if (!roleInfo) return bad;
      if (!['pending', 'approved', 'rejected'].includes(status.value)) return bad;
      const time = raw.time === undefined ? Date.now() : Number(raw.time);
      if (!Number.isFinite(time)) return bad;
      item = { id, nick: nick.value, role: role.value, status: status.value, time: Math.max(0, Math.floor(time)) };
    } else {
      return bad;
    }
    out.push(item);
  }
  return { ok: true, values: out };
}

function validateBackupPayload(parsed) {
  if (!isPlainObject(parsed)) return { ok: false, error: 'Файл должен содержать JSON-объект портала.' };
  if (exceedsBackupDepth(parsed)) {
    return { ok: false, error: 'Структура файла слишком вложенная (максимум ' + BACKUP_MAX_DEPTH + ' уровня).' };
  }
  const topKeys = Object.keys(parsed);
  let data = parsed;
  const isEnvelope = topKeys.some(key => BACKUP_ENVELOPE_KEYS.includes(key));
  if (isEnvelope) {
    if (!topKeys.every(key => BACKUP_ENVELOPE_KEYS.includes(key))) {
      return { ok: false, error: 'Файл содержит недопустимые ключи.' };
    }
    if (parsed.portal !== undefined && parsed.portal !== 'gos-portal') {
      return { ok: false, error: 'Файл не является резервной копией портала.' };
    }
    if (parsed.version !== undefined && (typeof parsed.version !== 'number' || !Number.isFinite(parsed.version))) {
      return { ok: false, error: 'Некорректные метаданные резервной копии.' };
    }
    if (parsed.exportedAt !== undefined && typeof parsed.exportedAt !== 'string') {
      return { ok: false, error: 'Некорректные метаданные резервной копии.' };
    }
    if (!isPlainObject(parsed.data)) return { ok: false, error: 'В файле отсутствует объект data.' };
    data = parsed.data;
  }
  if (!isPlainObject(data)) return { ok: false, error: 'Данные резервной копии должны быть объектом.' };
  const dataKeys = Object.keys(data);
  if (!dataKeys.every(key => BACKUP_DATA_KEYS.includes(key))) {
    return { ok: false, error: 'Файл содержит недопустимые ключи портала.' };
  }
  const cleaned = {};
  for (const key of BACKUP_KEYS) {
    // Старые резервные копии могут не содержать новый раздел вопросов
    if (key === 'orgQuestions' && data[key] === undefined) continue;
    if (!Array.isArray(data[key])) return { ok: false, error: 'В файле нет шаблонов, графиков, списков и заявок.' };
    if (data[key].length > BACKUP_MAX_ITEMS) {
      return { ok: false, error: 'Массив «' + key + '» превышает лимит ' + BACKUP_MAX_ITEMS + ' элементов.' };
    }
    const section = sanitizeImportedSection(key, data[key]);
    if (!section.ok) return section;
    cleaned[key] = section.values;
  }
  if (data.nextIds !== undefined) {
    if (!isPlainObject(data.nextIds)) return { ok: false, error: 'Некорректный блок nextIds.' };
    const badNextIds = Object.keys(data.nextIds).some(key =>
      !BACKUP_NEXT_ID_KEYS.includes(key) ||
      typeof data.nextIds[key] !== 'number' ||
      !Number.isFinite(data.nextIds[key]) ||
      !Number.isSafeInteger(data.nextIds[key]) ||
      data.nextIds[key] < 0 ||
      data.nextIds[key] > 1_000_000_000
    );
    if (badNextIds) return { ok: false, error: 'Некорректный блок nextIds.' };
    cleaned.nextIds = { ...data.nextIds };
  }
  if (!Object.keys(cleaned).length) return { ok: false, error: 'В файле нет данных портала.' };
  return { ok: true, data: cleaned };
}

function exportBackup() {
  const data = {};
  BACKUP_KEYS.forEach(key => {
    const value = DB.get(key, []);
    if (key === 'accessRequests' && Array.isArray(value)) {
      data[key] = value.map(sanitizeAccessRequestForExport).filter(Boolean);
    } else {
      data[key] = value;
    }
  });
  data.nextIds = DB.get('nextIds', {});
  const payload = {
    portal: 'gos-portal',
    version: 1,
    exportedAt: new Date().toISOString(),
    data
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const link = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
  link.href = URL.createObjectURL(blob);
  link.download = 'gos-portal-backup-' + stamp + '.json';
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(link.href);
  toast('Файл резервной копии скачан', 'ok');
}

function importBackup(file) {
  if (!canRevokeOrDeleteUsers()) return;
  if (!file) return;
  if (file.size > BACKUP_MAX_FILE_BYTES) {
    return toast('Файл слишком большой. Максимальный размер резервной копии — 2 МБ.', 'err');
  }
  const reader = new FileReader();
  reader.onerror = () => toast('Не удалось прочитать файл. Нужен JSON-экспорт портала.', 'err');
  reader.onload = async () => {
    if (!canRevokeOrDeleteUsers()) return;
    let parsed;
    try { parsed = JSON.parse(String(reader.result || '')); }
    catch { return toast('Не удалось прочитать файл. Нужен JSON-экспорт портала.', 'err'); }
    const checked = validateBackupPayload(parsed);
    if (!checked.ok) return toast(checked.error, 'err');
    const data = checked.data;
    if (!await confirmModal('Текущие шаблоны, графики, списки и заявки будут заменены данными из файла. Продолжить?')) return;
    if (!canRevokeOrDeleteUsers()) return;
    BACKUP_KEYS.forEach(key => { if (data[key] !== undefined) DB.set(key, data[key]); });
    if (data.nextIds && typeof data.nextIds === 'object') {
      const current = DB.get('nextIds', {});
      const merged = { ...current };
      Object.entries(data.nextIds).forEach(([key, value]) => {
        merged[key] = Math.max(Number(current[key]) || 0, Number(value) || 0);
      });
      DB.set('nextIds', merged);
    }
    logAction('Импортировал резервную копию данных');
    toast('Данные импортированы', 'ok');
    updateNavBadges();
    renderDashboard($('#mainContent'));
  };
  reader.readAsText(file);
}

/* ============================  СПРАВОЧНИК ПО ИСКАМ  ============================ */
const LAWSUIT_CATEGORY_LIMIT = 100;
let lawsuitQuery = '';
let lawsuitCategory = 'Все';
const ICON_PENCIL = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg>';
const ICON_TRASH = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg>';

function deriveLawsuitCategories(items = DB.get('lawsuits', [])) {
  const categories = [];
  const seen = new Set();
  for (const item of Array.isArray(items) ? items : []) {
    if (!item || typeof item.category !== 'string') continue;
    const category = item.category.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 50);
    if (!category || category.toLowerCase() === 'все' || seen.has(category.toLowerCase())) continue;
    seen.add(category.toLowerCase());
    categories.push(category);
  }
  return categories.length ? categories : ['Прочее'];
}

function normalizeLawsuitCategories(value) {
  const categories = [];
  const seen = new Set();
  const candidates = Array.isArray(value) ? value.slice(0, 500) : deriveLawsuitCategories();
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue;
    const category = clip(candidate.replace(/[\u0000-\u001f\u007f]/g, '').trim(), 50);
    if (!category || category.toLowerCase() === 'все' || seen.has(category.toLowerCase())) continue;
    if (categories.length >= LAWSUIT_CATEGORY_LIMIT) break;
    seen.add(category.toLowerCase());
    categories.push(category);
  }
  return categories;
}

function getLawsuitCategories() {
  return normalizeLawsuitCategories(DB.get('lawsuitCategories', deriveLawsuitCategories()));
}

function normalizeLawsuitCategory(value, categories = getLawsuitCategories()) {
  const category = String(value || '').trim();
  if (categories.includes(category)) return category;
  return categories.includes('Прочее') ? 'Прочее' : category;
}

function renderLawsuits(root, _section, keepFocus) {
  const items = DB.get('lawsuits', []) || [];
  const editable = canEditAll();
  const categories = getLawsuitCategories();
  if (lawsuitCategory !== 'Все' && !categories.includes(lawsuitCategory)) lawsuitCategory = 'Все';
  const q = lawsuitQuery.trim().toLowerCase();
  const filtered = items.filter(l => {
    if (lawsuitCategory !== 'Все' && normalizeLawsuitCategory(l.category, categories) !== lawsuitCategory) return false;
    if (!q) return true;
    return (l.title || '').toLowerCase().includes(q) || (l.body || '').toLowerCase().includes(q);
  });
  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(SECTION_ACCESS.lawsuits.title) + '</h2>' +
    '<p>Шаблоны судебных постановлений и ответов для форума. Нажмите на карточку, чтобы раскрыть полный текст.</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addLawsuit">+ Добавить шаблон</button></div>' : '') + '</div>' +
    '<div class="ls-toolbar glass">' +
      '<input type="search" id="lsSearch" maxlength="100" placeholder="Поиск по названию или тексту..." value="' + esc(lawsuitQuery) + '">' +
      '<div class="filter-row">' + ['Все', ...categories].map(c =>
        '<button type="button" class="filter-chip' + (c === lawsuitCategory ? ' active' : '') + '" data-cat="' + esc(c) + '">' + esc(c) + '</button>'
      ).join('') +
      (editable
        ? '<button type="button" class="btn btn-outline btn-sm" id="addLawsuitCategory">+ Добавить фильтр</button>' +
          '<button type="button" class="btn btn-outline btn-sm" id="manageLawsuitCategories">Управление фильтрами</button>'
        : '') +
      '</div>' +
      '<div class="ls-count">Найдено: ' + filtered.length + ' из ' + items.length + '</div>' +
    '</div>' +
    (filtered.length ? filtered.map(l => {
      const preview = String(l.body || '').split('\n').slice(0, 2).join('\n');
      return '<div class="acc-item glass ls-card" data-id="' + esc(l.id) + '">' +
        '<div class="ls-head">' +
          '<div class="ls-head-info">' +
            '<span class="badge violet">' + esc(normalizeLawsuitCategory(l.category, categories)) + '</span>' +
            '<div class="ls-title">' + esc(l.title) + '</div>' +
            '<div class="ls-preview">' + esc(preview) + '</div>' +
          '</div>' +
          '<div class="ls-tools">' +
            '<button class="btn btn-outline btn-sm copy-ls">Скопировать текст</button>' +
            (editable ? '<button class="btn btn-icon edit-ls" title="Редактировать">' + ICON_PENCIL + '</button>' +
                       '<button class="btn btn-icon danger del-ls" title="Удалить">' + ICON_TRASH + '</button>' : '') +
            '<svg class="acc-arrow" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>' +
          '</div>' +
        '</div>' +
        '<div class="acc-body"><div class="acc-content">' + esc(l.body || '') + '</div></div>' +
      '</div>';
    }).join('') : '<div class="panel glass empty-state">' + (items.length ? 'Ничего не найдено' : 'Шаблонов пока нет') + '</div>');

  const search = $('#lsSearch');
  search.addEventListener('input', () => {
    const start = search.selectionStart;
    lawsuitQuery = search.value;
    renderLawsuits(root, null, start);
  });
  root.querySelectorAll('.filter-chip').forEach(btn => {
    btn.addEventListener('click', () => {
      lawsuitCategory = btn.dataset.cat;
      renderLawsuits(root);
    });
  });

  $('#addLawsuit')?.addEventListener('click', () => lawsuitModal());
  $('#addLawsuitCategory')?.addEventListener('click', () => openAddLawsuitCategoryModal(root));
  $('#manageLawsuitCategories')?.addEventListener('click', () => openLawsuitCategoriesModal(root));
  root.querySelectorAll('.ls-card').forEach(item => {
    const id = item.dataset.id;
    item.querySelector('.ls-head').addEventListener('click', e => {
      if (e.target.closest('button')) return;
      item.classList.toggle('open');
    });
    item.querySelector('.copy-ls')?.addEventListener('click', e => copyTemplate(item, id, e.currentTarget));
    item.querySelector('.edit-ls')?.addEventListener('click', () => {
      const l = (DB.get('lawsuits', []) || []).find(x => x.id == id);
      lawsuitModal(l);
    });
    item.querySelector('.del-ls')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      if (!await confirmModal('Удалить шаблон?')) return;
      DB.set('lawsuits', (DB.get('lawsuits', []) || []).filter(x => x.id != id));
      toast('Шаблон удалён', 'ok'); renderLawsuits(root);
    });
  });
  if (keepFocus != null && search) {
    const again = $('#lsSearch');
    again.focus();
    const pos = Math.min(keepFocus, again.value.length);
    again.setSelectionRange(pos, pos);
  }
}

function openAddLawsuitCategoryModal(root) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>Добавить фильтр исков</h3>' +
    '<form id="lawsuitCategoryForm">' +
      '<label style="font-size:12px;color:var(--muted)">Название новой категории</label>' +
      '<input type="text" id="lawsuitCategoryName" maxlength="50" placeholder="Например: Гражданские" required>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelLawsuitCategory">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div>' +
    '</form>',
    'modal-wide'
  );
  $('#cancelLawsuitCategory').addEventListener('click', closeModal);
  $('#lawsuitCategoryName').focus();
  $('#lawsuitCategoryForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasFullAccess()) return;
    const name = cleanCategoryName($('#lawsuitCategoryName').value);
    if (!name || name.toLowerCase() === 'все') {
      return toast('Введите название категории, отличное от «Все».', 'err');
    }
    const latest = getLawsuitCategories();
    if (latest.some(category => category.toLowerCase() === name.toLowerCase())) {
      return toast('Такая категория уже существует.', 'err');
    }
    if (latest.length >= LAWSUIT_CATEGORY_LIMIT) {
      return toast('Достигнут лимит категорий (' + LAWSUIT_CATEGORY_LIMIT + ').', 'err');
    }
    const templates = DB.get('lawsuits', []);
    if (!await persistCategoryAndRecords(
      'lawsuitCategories', 'lawsuits', latest, [...latest, name], templates, templates
    )) return;
    lawsuitCategory = name;
    closeModal();
    renderLawsuits(root);
    toast('Фильтр добавлен.', 'ok');
  });
}

function openLawsuitCategoryEditModal(root, oldCategory) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>Переименовать фильтр исков</h3>' +
    '<form id="lawsuitCategoryEditForm">' +
      '<label style="font-size:12px;color:var(--muted)">Название категории</label>' +
      '<input type="text" id="lawsuitCategoryEditName" maxlength="50" value="' + esc(oldCategory) + '" required>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelLawsuitCategoryEdit">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div>' +
    '</form>',
    'modal-wide'
  );
  $('#cancelLawsuitCategoryEdit').addEventListener('click', () => openLawsuitCategoriesModal(root));
  $('#lawsuitCategoryEditName').focus();
  $('#lawsuitCategoryEditForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasFullAccess()) return;
    const name = cleanCategoryName($('#lawsuitCategoryEditName').value);
    if (!name || name.toLowerCase() === 'все') {
      return toast('Введите название категории, отличное от «Все».', 'err');
    }
    const previousCategories = getLawsuitCategories();
    const categoryIndex = previousCategories.indexOf(oldCategory);
    if (categoryIndex < 0) return toast('Категория уже изменилась. Откройте управление фильтрами повторно.', 'err');
    if (name !== oldCategory && previousCategories.some(category =>
      category !== oldCategory && category.toLowerCase() === name.toLowerCase())) {
      return toast('Такая категория уже существует.', 'err');
    }
    if (name === oldCategory) return openLawsuitCategoriesModal(root);

    const nextCategories = [...previousCategories];
    nextCategories[categoryIndex] = name;
    const previousTemplates = DB.get('lawsuits', []);
    const nextTemplates = previousTemplates.map(template =>
      template && normalizeLawsuitCategory(template.category, previousCategories) === oldCategory
        ? { ...template, category: name }
        : template);
    if (!await persistCategoryAndRecords(
      'lawsuitCategories', 'lawsuits',
      previousCategories, nextCategories, previousTemplates, nextTemplates
    )) return;
    if (lawsuitCategory === oldCategory) lawsuitCategory = name;
    closeModal();
    renderLawsuits(root);
    toast('Фильтр переименован, связанные шаблоны обновлены.', 'ok');
  });
}

function openLawsuitCategoriesModal(root) {
  if (!hasFullAccess()) return;
  const categories = getLawsuitCategories();
  openModal(
    '<h3>Управление фильтрами исков</h3>' +
    '<p class="modal-sub">Переименование обновит категории у шаблонов. При удалении шаблоны будут перенесены в «Прочее», если такой фильтр есть.</p>' +
    '<div id="lawsuitCategoryList">' +
      (categories.length
        ? categories.map(category =>
            '<div class="panel glass" style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;padding:10px 12px">' +
              '<span>' + esc(category) + '</span>' +
              '<div class="actions">' +
                '<button type="button" class="btn btn-icon" title="Переименовать" aria-label="Переименовать категорию" data-edit-lawsuit-category="' + esc(category) + '">' + ICON_PENCIL + '</button>' +
                '<button type="button" class="btn btn-icon danger" title="Удалить" aria-label="Удалить категорию" data-remove-lawsuit-category="' + esc(category) + '">' + ICON_TRASH + '</button>' +
              '</div>' +
            '</div>'
          ).join('')
        : '<div class="muted">Категорий пока нет.</div>') +
    '</div>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="closeLawsuitCategories">Закрыть</button></div>',
    'modal-wide'
  );
  $('#closeLawsuitCategories').addEventListener('click', closeModal);
  $('#modalRoot').querySelectorAll('[data-edit-lawsuit-category]').forEach(button => {
    button.addEventListener('click', () =>
      openLawsuitCategoryEditModal(root, button.dataset.editLawsuitCategory));
  });
  $('#modalRoot').querySelectorAll('[data-remove-lawsuit-category]').forEach(button => {
    button.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      const category = button.dataset.removeLawsuitCategory;
      if (!await confirmModal('Удалить фильтр «' + category + '»?')) {
        return openLawsuitCategoriesModal(root);
      }
      const previousCategories = getLawsuitCategories();
      if (!previousCategories.includes(category)) {
        return toast('Фильтр уже удалён.', 'info');
      }
      const nextCategories = previousCategories.filter(item => item !== category);
      const previousTemplates = DB.get('lawsuits', []);
      const hasFallback = nextCategories.includes('Прочее');
      const nextTemplates = hasFallback
        ? previousTemplates.map(template =>
            template && normalizeLawsuitCategory(template.category, previousCategories) === category
              ? { ...template, category: 'Прочее' }
              : template)
        : previousTemplates;
      if (!await persistCategoryAndRecords(
        'lawsuitCategories', 'lawsuits',
        previousCategories, nextCategories, previousTemplates, nextTemplates
      )) return;
      if (lawsuitCategory === category) lawsuitCategory = 'Все';
      closeModal();
      renderLawsuits(root);
      toast('Фильтр удалён.', 'ok');
    });
  });
}

async function copyTemplate(item, id, btn, storeKey = 'lawsuits') {
  const l = (DB.get(storeKey, []) || []).find(x => x.id == id);
  const text = l ? (l.body || '') : '';
  let ok = false;
  try { await navigator.clipboard.writeText(text); ok = true; } catch {}
  if (!ok) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;opacity:0';
    document.body.appendChild(ta);
    ta.select();
    try { ok = document.execCommand('copy'); } catch {}
    ta.remove();
  }
  btn.textContent = ok ? 'Скопировано!' : 'Ошибка копирования';
  btn.classList.add(ok ? 'copied' : 'copy-fail');
  toast(ok ? 'Текст шаблона скопирован' : 'Не удалось скопировать', ok ? 'ok' : 'err');
  setTimeout(() => {
    btn.textContent = 'Скопировать текст';
    btn.classList.remove('copied', 'copy-fail');
  }, 2000);
}

function lawsuitModal(existing) {
  if (!hasFullAccess()) return;
  const categories = getLawsuitCategories();
  openModal(
    '<h3>' + (existing ? 'Редактировать шаблон' : 'Новый шаблон') + '</h3>' +
    '<p class="modal-sub">Вставляйте длинные тексты с форума — все отступы и переносы строк сохранятся.</p>' +
    '<form id="lsForm">' +
    '<input type="text" id="lsTitle" maxlength="100" placeholder="Название шаблона (например: Принятие иска)" value="' + esc(existing?.title || '') + '" required>' +
    '<label style="font-size:12px;color:var(--muted)">Категория</label>' +
    '<select id="lsCategory">' + (categories.length
      ? categories.map(category => '<option value="' + esc(category) + '"' +
          (category === normalizeLawsuitCategory(existing?.category, categories) ? ' selected' : '') +
          '>' + esc(category) + '</option>').join('')
      : '<option value="">Нет категорий — сначала добавьте фильтр</option>') + '</select>' +
    '<textarea id="lsBody" class="ls-textarea" rows="14" maxlength="2000" placeholder="Полный текст постановления или ответа..." required>' + esc(existing?.body || '') + '</textarea>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>',
    'modal-wide'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#lsForm').addEventListener('submit', e => {
    if (!hasFullAccess()) return;
    e.preventDefault();
    const list = DB.get('lawsuits', []);
    const title = clip($('#lsTitle').value.trim(), 100);
    const body = clip($('#lsBody').value, 2000);
    const rawCategory = $('#lsCategory').value;
    if (!title || !body.trim()) return toast('Заполните название и текст шаблона', 'err');
    const availableCategories = getLawsuitCategories();
    if (!availableCategories.length) return toast('Сначала добавьте категорию-фильтр.', 'err');
    if (!availableCategories.includes(rawCategory)) {
      return toast('Категория изменилась. Откройте форму повторно.', 'err');
    }
    const data = {
      title, body, category: rawCategory
    };
    if (existing) {
      const target = list.find(x => x.id === existing.id);
      if (target) Object.assign(target, data);
    } else {
      if (list.length >= 500) return toast('Достигнут лимит шаблонов (500)', 'err');
      list.push({ id: nextId('lawsuits'), ...data });
    }
    DB.set('lawsuits', list);
    closeModal(); toast('Шаблон сохранён', 'ok');
    renderLawsuits($('#mainContent'));
  });
}

/* ============================  ВОПРОСЫ К ПРОВЕРКАМ ОРГАНИЗАЦИЯМ  ============================ */
const ORG_QUESTION_CATEGORY_ALIASES = {
  'Полиция LS': 'Полиция / МЮ',
  'Больница LS': 'Больница / МЗ'
};
const ORG_QUESTION_CATEGORY_LIMIT = 100;
let orgQuestionQuery = '';
let orgQuestionCategory = 'Все';

function normalizeOrgQuestionCategories(value) {
  const categories = [];
  const seen = new Set();
  const candidates = Array.isArray(value)
    ? value.slice(0, 500)
    : DEFAULT_ORG_QUESTION_CATEGORIES;
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue;
    const name = clip(candidate.replace(/[\u0000-\u001f\u007f]/g, '').trim(), 50);
    if (!name || name.toLowerCase() === 'все') continue;
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    if (categories.length >= ORG_QUESTION_CATEGORY_LIMIT) break;
    seen.add(key);
    categories.push(name);
  }
  return categories;
}

function getOrgQuestionCategories() {
  return normalizeOrgQuestionCategories(DB.get(
    'orgQuestionCategories', DEFAULT_ORG_QUESTION_CATEGORIES
  ));
}

function normalizeOrgQuestionCategory(value, categories = getOrgQuestionCategories()) {
  const category = String(value || '').trim();
  if (categories.includes(category)) return category;
  const aliased = Object.prototype.hasOwnProperty.call(ORG_QUESTION_CATEGORY_ALIASES, category)
    ? ORG_QUESTION_CATEGORY_ALIASES[category]
    : '';
  if (categories.includes(aliased)) return aliased;
  return categories.includes('Прочее') ? 'Прочее' : category;
}

function renderOrgQuestions(root, _section, keepFocus) {
  const items = DB.get('orgQuestions', []) || [];
  const editable = canEditAll();
  const categories = getOrgQuestionCategories();
  if (orgQuestionCategory !== 'Все' && !categories.includes(orgQuestionCategory)) {
    orgQuestionCategory = 'Все';
  }
  const q = orgQuestionQuery.trim().toLowerCase();
  const filtered = items.filter(item => {
    if (orgQuestionCategory !== 'Все' &&
        normalizeOrgQuestionCategory(item.category, categories) !== orgQuestionCategory) return false;
    if (!q) return true;
    return (item.title || '').toLowerCase().includes(q) || (item.body || '').toLowerCase().includes(q);
  });
  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(SECTION_ACCESS.orgQuestions.title) + '</h2>' +
    '<p>Вопросы для проверок всех основных государственных структур. Нажмите на карточку, чтобы раскрыть полный текст.</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addOrgQuestion">+ Добавить вопрос</button></div>' : '') + '</div>' +
    '<div class="ls-toolbar glass">' +
      '<input type="search" id="oqSearch" maxlength="100" placeholder="Поиск по вопросам..." value="' + esc(orgQuestionQuery) + '">' +
      '<div class="filter-row">' + ['Все', ...categories].map(c =>
        '<button type="button" class="filter-chip' + (c === orgQuestionCategory ? ' active' : '') + '" data-cat="' + esc(c) + '">' + esc(c) + '</button>'
      ).join('') +
      (editable
        ? '<button type="button" class="btn btn-outline btn-sm" id="addOrgQuestionCategory">+ Добавить фильтр</button>' +
          '<button type="button" class="btn btn-outline btn-sm" id="manageOrgQuestionCategories">Управление фильтрами</button>'
        : '') +
      '</div>' +
      '<div class="ls-count">Найдено: ' + filtered.length + ' из ' + items.length + '</div>' +
    '</div>' +
    (filtered.length ? filtered.map(item => {
      const preview = String(item.body || '').split('\n').slice(0, 2).join('\n');
      return '<div class="acc-item glass ls-card" data-id="' + esc(item.id) + '">' +
        '<div class="ls-head">' +
          '<div class="ls-head-info">' +
            '<span class="badge violet">' + esc(normalizeOrgQuestionCategory(item.category, categories)) + '</span>' +
            '<div class="ls-title">' + esc(item.title) + '</div>' +
            '<div class="ls-preview">' + esc(preview) + '</div>' +
          '</div>' +
          '<div class="ls-tools">' +
            '<button class="btn btn-outline btn-sm copy-oq">Скопировать текст</button>' +
            (editable ? '<button class="btn btn-icon edit-oq" title="Редактировать">' + ICON_PENCIL + '</button>' +
                       '<button class="btn btn-icon danger del-oq" title="Удалить">' + ICON_TRASH + '</button>' : '') +
            '<svg class="acc-arrow" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>' +
          '</div>' +
        '</div>' +
        '<div class="acc-body"><div class="acc-content">' + esc(item.body || '') + '</div></div>' +
      '</div>';
    }).join('') : '<div class="panel glass empty-state">' + (items.length ? 'Ничего не найдено' : 'Вопросов пока нет') + '</div>');

  const search = $('#oqSearch');
  search.addEventListener('input', () => {
    const start = search.selectionStart;
    orgQuestionQuery = search.value;
    renderOrgQuestions(root, null, start);
  });
  root.querySelectorAll('.filter-chip').forEach(btn => {
    btn.addEventListener('click', () => {
      orgQuestionCategory = btn.dataset.cat;
      renderOrgQuestions(root);
    });
  });

  $('#addOrgQuestion')?.addEventListener('click', () => orgQuestionModal());
  $('#addOrgQuestionCategory')?.addEventListener('click', () => openAddOrgQuestionCategoryModal(root));
  $('#manageOrgQuestionCategories')?.addEventListener('click', () => openOrgQuestionCategoriesModal(root));
  root.querySelectorAll('.ls-card').forEach(card => {
    const id = card.dataset.id;
    card.querySelector('.ls-head').addEventListener('click', e => {
      if (e.target.closest('button')) return;
      card.classList.toggle('open');
    });
    card.querySelector('.copy-oq')?.addEventListener('click', e => copyTemplate(card, id, e.currentTarget, 'orgQuestions'));
    card.querySelector('.edit-oq')?.addEventListener('click', () => {
      const item = (DB.get('orgQuestions', []) || []).find(x => x.id == id);
      orgQuestionModal(item);
    });
    card.querySelector('.del-oq')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      if (!await confirmModal('Удалить вопрос?')) return;
      DB.set('orgQuestions', (DB.get('orgQuestions', []) || []).filter(x => x.id != id));
      toast('Вопрос удалён', 'ok'); renderOrgQuestions(root);
    });
  });
  if (keepFocus != null && search) {
    const again = $('#oqSearch');
    again.focus();
    const pos = Math.min(keepFocus, again.value.length);
    again.setSelectionRange(pos, pos);
  }
}

async function persistCategoryAndRecords(categoryKey, recordsKey, previousCategories, nextCategories, previousRecords, nextRecords) {
  if (await DB.set(categoryKey, nextCategories) === false) {
    if (await DB.set(categoryKey, previousCategories) === false) {
      console.error('[Categories] Не удалось восстановить раздел «' + categoryKey + '» после ошибки сохранения.');
    }
    return false;
  }
  if (JSON.stringify(previousRecords) === JSON.stringify(nextRecords)) return true;
  if (await DB.set(recordsKey, nextRecords) !== false) return true;

  const rollbackResults = await Promise.all([
    DB.set(categoryKey, previousCategories),
    DB.set(recordsKey, previousRecords)
  ]);
  if (rollbackResults.some(result => result === false)) {
    console.error('[Categories] Не удалось полностью отменить операцию над «' + categoryKey + '».');
  }
  return false;
}

function cleanCategoryName(value) {
  return clip(String(value || '').replace(/[\u0000-\u001f\u007f]/g, '').trim(), 50);
}

function openAddOrgQuestionCategoryModal(root) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>Добавить фильтр</h3>' +
    '<form id="orgQuestionCategoryForm">' +
      '<label style="font-size:12px;color:var(--muted)">Название новой категории</label>' +
      '<input type="text" id="orgQuestionCategoryName" maxlength="50" placeholder="Например: Автошкола или ТСР" required>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelOrgQuestionCategory">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div>' +
    '</form>',
    'modal-wide'
  );
  $('#cancelOrgQuestionCategory').addEventListener('click', closeModal);
  $('#orgQuestionCategoryName').focus();
  $('#orgQuestionCategoryForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasFullAccess()) return;
    const name = cleanCategoryName($('#orgQuestionCategoryName').value);
    if (!name || name.toLowerCase() === 'все') {
      return toast('Введите название категории, отличное от «Все».', 'err');
    }
    const latest = getOrgQuestionCategories();
    if (latest.some(category => category.toLowerCase() === name.toLowerCase())) {
      return toast('Такая категория уже существует.', 'err');
    }
    if (latest.length >= ORG_QUESTION_CATEGORY_LIMIT) {
      return toast('Достигнут лимит категорий (' + ORG_QUESTION_CATEGORY_LIMIT + ').', 'err');
    }
    const questions = DB.get('orgQuestions', []);
    if (!await persistCategoryAndRecords(
      'orgQuestionCategories', 'orgQuestions', latest, [...latest, name], questions, questions
    )) return;
    orgQuestionCategory = name;
    closeModal();
    renderOrgQuestions(root);
    toast('Фильтр добавлен.', 'ok');
  });
}

function openOrgQuestionCategoryEditModal(root, oldCategory) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>Переименовать фильтр</h3>' +
    '<form id="orgQuestionCategoryEditForm">' +
      '<label style="font-size:12px;color:var(--muted)">Название категории</label>' +
      '<input type="text" id="orgQuestionCategoryEditName" maxlength="50" value="' + esc(oldCategory) + '" required>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelOrgQuestionCategoryEdit">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div>' +
    '</form>',
    'modal-wide'
  );
  $('#cancelOrgQuestionCategoryEdit').addEventListener('click', () => openOrgQuestionCategoriesModal(root));
  $('#orgQuestionCategoryEditName').focus();
  $('#orgQuestionCategoryEditForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasFullAccess()) return;
    const name = cleanCategoryName($('#orgQuestionCategoryEditName').value);
    if (!name || name.toLowerCase() === 'все') {
      return toast('Введите название категории, отличное от «Все».', 'err');
    }
    const previousCategories = getOrgQuestionCategories();
    const categoryIndex = previousCategories.indexOf(oldCategory);
    if (categoryIndex < 0) return toast('Категория уже изменилась. Откройте управление фильтрами повторно.', 'err');
    if (name !== oldCategory && previousCategories.some(category =>
      category !== oldCategory && category.toLowerCase() === name.toLowerCase())) {
      return toast('Такая категория уже существует.', 'err');
    }
    if (name === oldCategory) {
      return openOrgQuestionCategoriesModal(root);
    }

    const nextCategories = [...previousCategories];
    nextCategories[categoryIndex] = name;
    const previousQuestions = DB.get('orgQuestions', []);
    const nextQuestions = previousQuestions.map(question =>
      question && normalizeOrgQuestionCategory(question.category, previousCategories) === oldCategory
        ? { ...question, category: name }
        : question);
    if (!await persistCategoryAndRecords(
      'orgQuestionCategories', 'orgQuestions',
      previousCategories, nextCategories, previousQuestions, nextQuestions
    )) return;
    if (orgQuestionCategory === oldCategory) orgQuestionCategory = name;
    closeModal();
    renderOrgQuestions(root);
    toast('Фильтр переименован, связанные вопросы обновлены.', 'ok');
  });
}

function openOrgQuestionCategoriesModal(root) {
  if (!hasFullAccess()) return;
  const categories = getOrgQuestionCategories();
  openModal(
    '<h3>Управление фильтрами</h3>' +
    '<p class="modal-sub">Переименование обновит категории у связанных вопросов. При удалении вопросы будут перенесены в «Прочее», если такой фильтр есть.</p>' +
    '<div id="orgQuestionCategoryList">' +
      (categories.length
        ? categories.map(category =>
            '<div class="panel glass" style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;padding:10px 12px">' +
              '<span>' + esc(category) + '</span>' +
              '<div class="actions">' +
                '<button type="button" class="btn btn-outline btn-sm" data-edit-org-question-category="' + esc(category) + '">Переименовать</button>' +
                '<button type="button" class="btn btn-outline btn-sm" data-remove-org-question-category="' + esc(category) + '">Удалить</button>' +
              '</div>' +
            '</div>'
          ).join('')
        : '<div class="muted">Фильтров пока нет.</div>') +
    '</div>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="closeOrgQuestionCategories">Закрыть</button></div>',
    'modal-wide'
  );
  $('#closeOrgQuestionCategories').addEventListener('click', closeModal);
  $('#modalRoot').querySelectorAll('[data-edit-org-question-category]').forEach(button => {
    button.addEventListener('click', () =>
      openOrgQuestionCategoryEditModal(root, button.dataset.editOrgQuestionCategory));
  });
  $('#modalRoot').querySelectorAll('[data-remove-org-question-category]').forEach(button => {
    button.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      const category = button.dataset.removeOrgQuestionCategory;
      if (!await confirmModal('Удалить фильтр «' + category + '»?')) {
        return openOrgQuestionCategoriesModal(root);
      }
      const previousCategories = getOrgQuestionCategories();
      if (!previousCategories.includes(category)) {
        return toast('Фильтр уже удалён.', 'info');
      }
      const nextCategories = previousCategories.filter(item => item !== category);
      const previousQuestions = DB.get('orgQuestions', []);
      const hasFallback = nextCategories.includes('Прочее');
      const nextQuestions = hasFallback
        ? previousQuestions.map(question =>
            question && normalizeOrgQuestionCategory(question.category, previousCategories) === category
              ? { ...question, category: 'Прочее' }
              : question)
        : previousQuestions;
      if (!await persistCategoryAndRecords(
        'orgQuestionCategories', 'orgQuestions',
        previousCategories, nextCategories, previousQuestions, nextQuestions
      )) return;
      if (orgQuestionCategory === category) orgQuestionCategory = 'Все';
      closeModal();
      renderOrgQuestions(root);
      toast('Фильтр удалён.', 'ok');
    });
  });
}

function orgQuestionModal(existing) {
  if (!hasFullAccess()) return;
  const categories = getOrgQuestionCategories();
  openModal(
    '<h3>' + (existing ? 'Редактировать вопрос' : 'Новый вопрос') + '</h3>' +
    '<p class="modal-sub">Вопросы и памятки для проверок организаций — все отступы и переносы строк сохранятся.</p>' +
    '<form id="oqForm">' +
    '<input type="text" id="oqTitle" maxlength="100" placeholder="Название вопроса (например: Проверка ФБР)" value="' + esc(existing?.title || '') + '" required>' +
    '<label style="font-size:12px;color:var(--muted)">Категория</label>' +
    '<select id="oqCategory">' + (categories.length
      ? categories.map(c => '<option value="' + esc(c) + '"' +
          (c === normalizeOrgQuestionCategory(existing?.category, categories) ? ' selected' : '') + '>' + esc(c) + '</option>').join('')
      : '<option value="">Нет категорий — сначала добавьте фильтр</option>') + '</select>' +
    '<textarea id="oqBody" class="ls-textarea" rows="14" maxlength="2000" placeholder="Список вопросов и пояснений..." required>' + esc(existing?.body || '') + '</textarea>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>',
    'modal-wide'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#oqForm').addEventListener('submit', e => {
    if (!hasFullAccess()) return;
    e.preventDefault();
    const list = DB.get('orgQuestions', []);
    const title = clip($('#oqTitle').value.trim(), 100);
    const body = clip($('#oqBody').value, 2000);
    const rawCategory = $('#oqCategory').value;
    if (!title || !body.trim()) return toast('Заполните название и текст вопроса', 'err');
    const availableCategories = getOrgQuestionCategories();
    if (!availableCategories.length) return toast('Сначала добавьте категорию-фильтр.', 'err');
    if (!availableCategories.includes(rawCategory)) {
      return toast('Категория изменилась. Откройте форму повторно.', 'err');
    }
    const data = {
      title, body,
      category: rawCategory
    };
    if (existing) {
      const target = list.find(x => x.id === existing.id);
      if (target) Object.assign(target, data);
    } else {
      if (list.length >= 500) return toast('Достигнут лимит вопросов (500)', 'err');
      list.push({ id: nextId('orgQuestions'), ...data });
    }
    DB.set('orgQuestions', list);
    closeModal(); toast('Вопрос сохранён', 'ok');
    renderOrgQuestions($('#mainContent'));
  });
}

/* ============================  ГРАФИК ПРОВЕРОК  ============================ */
const CHECK_COLS = ['day', 'fraction', 'time', 'insp', 'status'];

function renderChecks(root) {
  const rows = DB.get('checks', []) || [];
  const editable = canEditAll();
  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(SECTION_ACCESS.checks.title) + '</h2>' +
    '<p>' + (editable ? 'Кликните по ячейке, чтобы изменить значение. Изменения сохраняются автоматически.' : 'Просмотр графика проверок.') + '</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addCheck">+ Добавить запись</button></div>' : '') + '</div>' +
    '<div class="table-wrap"><table><thead><tr>' +
    ['День недели', 'Фракция', 'Время', 'Ответственный от Insp', 'Статус проверки'].map(h => '<th>' + h + '</th>').join('') +
    (editable ? '<th></th>' : '') + '</tr></thead><tbody id="checksBody">' +
    (rows.length ? rows.map(r =>
      '<tr data-id="' + esc(r.id) + '">' +
      CHECK_COLS.map(col => {
        if (col === 'status' && editable)
          return '<td><select class="cell-status">' + CHECK_STATUSES.map(s => '<option' + (s === r.status ? ' selected' : '') + '>' + s + '</option>').join('') + '</select></td>';
        if (col === 'day' && editable)
          return '<td><select class="cell-day">' + WEEK_DAYS.map(d => '<option' + (d === r.day ? ' selected' : '') + '>' + d + '</option>').join('') + '</select></td>';
        return '<td ' + (editable ? 'contenteditable="true"' : '') + '>' + esc(r[col]) + '</td>';
      }).join('') +
      (editable ? '<td style="white-space:nowrap"><button class="btn btn-icon edit-check" title="Редактировать"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg></button> <button class="btn btn-icon danger del-check" title="Удалить"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg></button></td>' : '') + '</tr>'
    ).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:30px">График пуст</td></tr>') +
    '</tbody></table></div>';

  if (!editable) return;
  $('#addCheck').addEventListener('click', () => checkModal(null));
  root.querySelectorAll('tr[data-id]').forEach(tr => {
    const id = Number(tr.dataset.id);
    tr.querySelectorAll('td[contenteditable]').forEach(td => {
      td.addEventListener('paste', e => {
        e.preventDefault();
        const pasted = e.clipboardData.getData('text/plain').slice(0, 100);
        document.execCommand('insertText', false, pasted);
      });
      td.addEventListener('blur', () => {
        if (!hasFullAccess()) return;
        const list = DB.get('checks', []); const row = list.find(x => x.id === id);
        const col = CHECK_COLS[Array.from(tr.children).indexOf(td)];
        const value = td.textContent.trim().slice(0, 100);
        td.textContent = value;
        if (row && row[col] !== value) { row[col] = value; DB.set('checks', list); toast('Сохранено', 'ok'); }
      });
    });
    tr.querySelector('.cell-day')?.addEventListener('change', e => saveCell(id, 'day', e.target.value));
    tr.querySelector('.cell-status')?.addEventListener('change', e => saveCell(id, 'status', e.target.value));
    tr.querySelector('.edit-check')?.addEventListener('click', () => {
      checkModal(DB.get('checks', []).find(x => x.id === id));
    });
    tr.querySelector('.del-check')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      if (!await confirmModal('Удалить строку графика?')) return;
      const list = DB.get('checks', []);
      const row = list.find(x => x.id === id);
      DB.set('checks', list.filter(x => x.id !== id));
      if (row) logAction('Удалил запись из графика проверок: ' + row.day + ', ' + row.fraction);
      toast('Строка удалена', 'ok'); renderChecks(root);
    });
  });
}
function checkModal(existing) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>' + (existing ? 'Редактировать запись графика' : 'Новая запись графика') + '</h3>' +
    '<form id="cForm">' +
    '<label style="font-size:12px;color:var(--muted)">День недели</label>' +
    '<select id="cDay">' + WEEK_DAYS.map(d => '<option' + (d === existing?.day ? ' selected' : '') + '>' + d + '</option>').join('') + '</select>' +
    '<input type="text" id="cFraction" maxlength="100" placeholder="Фракция" value="' + esc(existing?.fraction || '') + '" required>' +
    '<input type="text" id="cTime" maxlength="100" placeholder="Время (18:00)" value="' + esc(existing?.time || '') + '" required>' +
    '<input type="text" id="cInsp" maxlength="32" placeholder="Ответственный от Insp" value="' + esc(existing?.insp || '') + '" required>' +
    '<label style="font-size:12px;color:var(--muted)">Статус проверки</label>' +
    '<select id="cStatus">' + CHECK_STATUSES.map(s => '<option' + (s === existing?.status ? ' selected' : '') + '>' + s + '</option>').join('') + '</select>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#cForm').addEventListener('submit', e => {
    if (!hasFullAccess()) return;
    e.preventDefault();
    const list = DB.get('checks', []);
    const day = $('#cDay').value;
    const status = $('#cStatus').value;
    if (!WEEK_DAYS.includes(day) || !CHECK_STATUSES.includes(status)) return toast('Некорректное значение поля', 'err');
    const data = {
      day, fraction: clip($('#cFraction').value.trim(), 120),
      time: clip($('#cTime').value.trim(), 120), insp: clip($('#cInsp').value.trim(), 32), status
    };
    if (!data.fraction || !data.time || !data.insp) return toast('Заполните все поля', 'err');
    if (existing) {
      const target = list.find(x => x.id === existing.id);
      if (target) Object.assign(target, data);
    } else {
      if (list.length >= 500) return toast('Достигнут лимит записей графика (500)', 'err');
      list.push({ id: nextId('checks'), ...data });
      logAction('Добавил запись в график проверок: ' + data.day + ', ' + data.fraction);
    }
    DB.set('checks', list);
    closeModal(); toast('Сохранено', 'ok');
    renderChecks($('#mainContent'));
  });
}

function saveCell(id, col, val) {
  if (!hasFullAccess() || !CHECK_COLS.includes(col)) return;
  const value = clip(val, 100);
  if (col === 'day' && !WEEK_DAYS.includes(value)) return;
  if (col === 'status' && !CHECK_STATUSES.includes(value)) return;
  const list = DB.get('checks', []); const row = list.find(x => x.id === id);
  if (row) { row[col] = value; DB.set('checks', list); toast('Сохранено', 'ok'); }
}

const REPORT_SCORES = [0, 1, 2, 3, 4, 5];

function localDateKey(date) {
  return date.getFullYear() + '-' + String(date.getMonth() + 1).padStart(2, '0') +
    '-' + String(date.getDate()).padStart(2, '0');
}

function getCurrentWeekPeriod(reference = new Date()) {
  const start = new Date(reference.getFullYear(), reference.getMonth(),
    reference.getDate() - ((reference.getDay() + 6) % 7));
  const end = new Date(start.getFullYear(), start.getMonth(), start.getDate() + 6);
  const startKey = localDateKey(start);
  const endKey = localDateKey(end);
  return {
    start: startKey,
    end: endKey,
    label: formatReportDate(startKey) + ' — ' + formatReportDate(endKey)
  };
}

function getWeekEndKey(startKey) {
  const parts = String(startKey || '').split('-').map(Number);
  if (parts.length !== 3 || parts.some(part => !Number.isInteger(part))) return '';
  return localDateKey(new Date(parts[0], parts[1] - 1, parts[2] + 6));
}

function formatReportDate(dateKey) {
  const parts = String(dateKey || '').split('-').map(Number);
  if (parts.length !== 3 || parts.some(part => !Number.isInteger(part))) return '—';
  return new Date(parts[0], parts[1] - 1, parts[2]).toLocaleDateString('ru-RU');
}

function normalizeHttpsUrl(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  try {
    const url = new URL(text);
    if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) return '';
    return url.href;
  } catch {
    return '';
  }
}

function normalizeHttpsLinks(value) {
  const entries = String(value || '').split(/\r?\n/).map(link => link.trim()).filter(Boolean);
  if (!entries.length || entries.length > 10) return null;
  const links = entries.map(normalizeHttpsUrl);
  return links.every(Boolean) ? Array.from(new Set(links)) : null;
}

function reportLinksHtml(links) {
  const values = Array.isArray(links) ? links : [links];
  const safeLinks = values.map(normalizeHttpsUrl).filter(Boolean);
  if (!safeLinks.length) return '—';
  return safeLinks.map((link, index) =>
    '<a href="' + esc(link) + '" target="_blank" rel="noopener noreferrer">Ссылка ' + (index + 1) + '</a>'
  ).join('<br>');
}

function reportId(prefix) {
  return prefix + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
}

function isReportScore(value) {
  return value !== null && value !== undefined && value !== '' &&
    Number.isInteger(Number(value)) && REPORT_SCORES.includes(Number(value));
}

function canEditCheckReport(report) {
  return Boolean(state.user && report && canManageReports());
}

function renderCheckReports(root) {
  if (!hasAccess('checkReports')) return;
  const canManage = canManageReports();
  const records = DB.get('checkReports', []);
  const data = Array.isArray(records) ? records : [];
  const period = getCurrentWeekPeriod();
  const view = root.dataset.checkReportsView === 'archive' ? 'archive' : 'week';
  const currentReports = data.filter(item =>
    item && item.kind === 'report' && item.weekStart === period.start);
  const weekArchive = data.find(item =>
    item && item.kind === 'archive' && item.weekStart === period.start);

  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.checkReports.title) + '</h2>' +
      '<p>Результаты проверок организаций за текущую неделю и архив завершённых недель.</p></div>' +
    '<div class="ls-toolbar glass" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">' +
      '<button type="button" class="btn ' + (view === 'week' ? 'btn-primary' : 'btn-outline') + '" data-check-report-view="week">Эта неделя</button>' +
      '<button type="button" class="btn ' + (view === 'archive' ? 'btn-primary' : 'btn-outline') + '" data-check-report-view="archive">Архив</button>' +
    '</div>' +
    (view === 'week'
      ? '<div class="page-head" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">' +
          '<div><h3>Неделя ' + esc(formatReportDate(period.start)) + ' — ' + esc(formatReportDate(period.end)) + '</h3></div>' +
          '<div class="actions">' +
            (canManage && !weekArchive ? '<button type="button" class="btn btn-primary btn-sm" id="addCheckReport">Добавить отчёт / проверку</button>' : '') +
            (canManage ? '<button type="button" class="btn btn-outline btn-sm" id="closeCheckReportWeek"' +
              (!currentReports.length || weekArchive ? ' disabled' : '') + '>Закрыть неделю (перенести в Архив)</button>' : '') +
          '</div></div>' +
          (weekArchive ? '<div class="panel glass">Эта неделя уже закрыта и находится в архиве.</div>' : '') +
          '<div class="table-wrap"><table><thead><tr><th>День</th><th>Организация</th><th>Проверяющий</th><th>Оценка</th><th>Доказательства</th><th>Комментарий</th><th></th></tr></thead><tbody>' +
            WEEK_DAYS.map(day => {
              const dayReports = currentReports.filter(report => report.day === day);
              if (!dayReports.length) {
                return '<tr><td>' + esc(day) + '</td><td colspan="6" class="muted">Отчётов нет</td></tr>';
              }
              return dayReports.map(report => {
                const actions = canManage && !weekArchive && canEditCheckReport(report)
                  ? '<button type="button" class="btn btn-outline btn-sm edit-check-report" data-id="' + esc(report.id) + '">Изменить</button>'
                  : '—';
                return '<tr><td>' + esc(day) + '</td><td>' + esc(report.organization || '') + '</td>' +
                  '<td>' + esc(report.inspector || '') + '</td><td>' + esc(report.score) + '/5</td>' +
                  '<td>' + reportLinksHtml(report.evidence) + '</td>' +
                  '<td style="white-space:pre-wrap">' + esc(report.comment || '—') + '</td><td>' + actions + '</td></tr>';
              }).join('');
            }).join('') +
          '</tbody></table></div>'
      : renderCheckReportArchive(data, period.start));

  root.querySelectorAll('[data-check-report-view]').forEach(button => {
    button.addEventListener('click', () => {
      root.dataset.checkReportsView = button.dataset.checkReportView;
      renderCheckReports(root);
    });
  });
  root.querySelector('#addCheckReport')?.addEventListener('click', () => openCheckReportModal(null));
  root.querySelector('#closeCheckReportWeek')?.addEventListener('click', async () => {
    if (!canManageReports()) return toast('Нет прав проверять и закрывать отчёты.', 'err');
    const latest = DB.get('checkReports', []);
    const currentPeriod = getCurrentWeekPeriod();
    if (latest.some(item => item && item.kind === 'archive' && item.weekStart === currentPeriod.start)) {
      return toast('Эта неделя уже закрыта.', 'info');
    }
    const reports = latest.filter(item =>
      item && item.kind === 'report' && item.weekStart === currentPeriod.start);
    if (!reports.length) return toast('На этой неделе пока нет отчётов для архива.', 'info');
    if (!await confirmModal('Перенести все отчёты за неделю ' + currentPeriod.label + ' в архив и очистить текущий список?')) return;
    const archive = {
      kind: 'archive',
      id: reportId('check-archive'),
      weekStart: currentPeriod.start,
      weekEnd: currentPeriod.end,
      weekLabel: currentPeriod.label,
      reports: reports.map(report => ({ ...report })),
      closedAt: Date.now(),
      closedBy: state.user.nick
    };
    const remaining = latest.filter(item =>
      !item || item.kind !== 'report' || item.weekStart !== currentPeriod.start);
    remaining.push(archive);
    if (await DB.set('checkReports', remaining) === false) return;
    logAction('Закрыл неделю отчётности по проверкам: ' + archive.weekLabel);
    toast('Отчёты перенесены в архив.', 'ok');
    renderCheckReports(root);
  });
  root.querySelectorAll('.edit-check-report').forEach(button => {
    button.addEventListener('click', () => {
      const report = DB.get('checkReports', []).find(item =>
        item && item.kind === 'report' && String(item.id) === String(button.dataset.id));
      if (report) openCheckReportModal(report);
    });
  });
}

function renderCheckReportArchive(data, currentWeekStart) {
  const archives = data.filter(item => item && item.kind === 'archive').map(item => ({
    weekStart: item.weekStart,
    weekEnd: item.weekEnd || getWeekEndKey(item.weekStart),
    reports: Array.isArray(item.reports)
      ? item.reports.filter(report => report && typeof report === 'object')
      : [],
    closed: true
  }));
  const archivedStarts = new Set(archives.map(item => item.weekStart));
  const unclosed = new Map();
  data.filter(item => item && item.kind === 'report' &&
    typeof item.weekStart === 'string' && item.weekStart < currentWeekStart &&
    !archivedStarts.has(item.weekStart)).forEach(report => {
      const reports = unclosed.get(report.weekStart) || [];
      reports.push(report);
      unclosed.set(report.weekStart, reports);
    });
  unclosed.forEach((reports, weekStart) => archives.push({
    weekStart, weekEnd: getWeekEndKey(weekStart), reports, closed: false
  }));
  archives.sort((a, b) => String(b.weekStart).localeCompare(String(a.weekStart)));
  if (!archives.length) return '<div class="panel glass empty-state">Архив пока пуст.</div>';
  return archives.map(archive =>
    '<details class="panel glass" style="margin-bottom:12px"><summary style="cursor:pointer;font-weight:700">' +
      esc(formatReportDate(archive.weekStart)) + ' — ' + esc(formatReportDate(archive.weekEnd)) +
      ' · ' + archive.reports.length + ' отчётов' +
      (!archive.closed ? ' · неделя не закрыта' : '') + '</summary>' +
      '<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>День</th><th>Организация</th><th>Проверяющий</th><th>Оценка</th><th>Доказательства</th><th>Комментарий</th></tr></thead><tbody>' +
        archive.reports.map(report =>
          '<tr><td>' + esc(report.day || '') + '</td><td>' + esc(report.organization || '') + '</td>' +
          '<td>' + esc(report.inspector || '') + '</td><td>' + esc(report.score) + '/5</td>' +
          '<td>' + reportLinksHtml(report.evidence) + '</td>' +
          '<td style="white-space:pre-wrap">' + esc(report.comment || '—') + '</td></tr>'
        ).join('') +
      '</tbody></table></div></details>'
  ).join('');
}

function openCheckReportModal(existing) {
  if (!hasAccess('checkReports')) return;
  if (!canManageReports()) return toast('Нет прав проверять и закрывать отчёты.', 'err');
  if (existing && !canEditCheckReport(existing)) return toast('Нет доступа к редактированию этого отчёта.', 'err');
  const period = getCurrentWeekPeriod();
  const values = existing || {};
  openModal(
    '<h3>' + (existing ? 'Редактировать отчёт / проверку' : 'Новый отчёт / проверка') + '</h3>' +
    '<form id="checkReportForm">' +
      '<label style="font-size:12px;color:var(--muted)">День недели</label>' +
      '<select id="checkReportDay">' + WEEK_DAYS.map(day =>
        '<option' + (day === values.day ? ' selected' : '') + '>' + esc(day) + '</option>').join('') + '</select>' +
      '<label style="font-size:12px;color:var(--muted)">Организация</label>' +
      '<input type="text" id="checkReportOrganization" maxlength="120" value="' + esc(values.organization || '') + '" placeholder="Название любой организации" required>' +
      '<label style="font-size:12px;color:var(--muted)">Проверяющий</label>' +
      '<input type="text" id="checkReportInspector" maxlength="32" value="' + esc(values.inspector || state.user.nick) + '" required>' +
      '<label style="font-size:12px;color:var(--muted)">Оценка</label>' +
      '<select id="checkReportScore">' + REPORT_SCORES.map(score =>
        '<option value="' + score + '"' + (isReportScore(values.score) && Number(values.score) === score ? ' selected' : '') + '>' + score + '/5</option>').join('') + '</select>' +
      '<label style="font-size:12px;color:var(--muted)">Ссылка на доказательства / фрапс (HTTPS)</label>' +
      '<input type="url" id="checkReportEvidence" maxlength="2000" value="' + esc(values.evidence || '') + '" placeholder="https://..." >' +
      '<label style="font-size:12px;color:var(--muted)">Комментарий</label>' +
      '<textarea id="checkReportComment" maxlength="2000" placeholder="Комментарий к проверке...">' + esc(values.comment || '') + '</textarea>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить отчёт</button></div></form>'
  );
  $('#cancelM')?.addEventListener('click', closeModal);
  $('#checkReportForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasAccess('checkReports') || !canManageReports() || (existing && !canEditCheckReport(existing))) {
      return toast('Нет прав проверять и закрывать отчёты.', 'err');
    }
    if (getCurrentWeekPeriod().start !== period.start) {
      return toast('Неделя изменилась. Откройте форму заново для текущего периода.', 'err');
    }
    const latest = DB.get('checkReports', []);
    if (latest.some(item => item && item.kind === 'archive' && item.weekStart === period.start)) {
      return toast('Эта неделя уже закрыта для новых отчётов.', 'err');
    }
    const day = $('#checkReportDay').value;
    const organization = clip($('#checkReportOrganization').value.trim(), 120);
    const inspector = clip($('#checkReportInspector').value.trim(), 32);
    const score = Number($('#checkReportScore').value);
    const evidenceInput = clip($('#checkReportEvidence').value.trim(), 2000);
    const evidence = evidenceInput ? normalizeHttpsUrl(evidenceInput) : '';
    const comment = clip($('#checkReportComment').value.trim(), 2000);
    if (!WEEK_DAYS.includes(day) || !organization || !inspector ||
        !Number.isInteger(score) || !REPORT_SCORES.includes(score)) {
      return toast('Заполните организацию, проверяющего и корректную оценку.', 'err');
    }
    if (evidenceInput && !evidence) return toast('Ссылка на доказательства должна начинаться с https://.', 'err');
    if (!checkCooldown('checkReport_' + state.user.nick.toLowerCase())) return;
    const now = Date.now();
    if (existing) {
      const target = latest.find(item =>
        item && item.kind === 'report' && String(item.id) === String(existing.id));
      if (!target || target.weekStart !== period.start || !canEditCheckReport(target)) {
        return toast('Отчёт уже изменён или недоступен.', 'err');
      }
      Object.assign(target, { day, organization, inspector, score, evidence, comment, updatedAt: now });
    } else {
      if (latest.filter(item => item && item.kind === 'report' && item.weekStart === period.start).length >= 500) {
        return toast('Достигнут лимит отчётов за неделю (500).', 'err');
      }
      latest.push({
        kind: 'report', id: reportId('check-report'), weekStart: period.start, day,
        organization, inspector, score, evidence, comment,
        authorNick: state.user.nick, authorRole: state.user.role, createdAt: now, updatedAt: now
      });
    }
    if (await DB.set('checkReports', latest) === false) return;
    logAction((existing ? 'Изменил' : 'Добавил') + ' отчёт по проверке: ' + organization + ' (' + day + ')');
    closeModal();
    toast('Отчёт сохранён.', 'ok');
    renderCheckReports($('#mainContent'));
  });
}

/* ============================  СПИСКИ ПЕРСОНАЛА  ============================ */
const STAFF_CONFIG = {
  judges: { title: 'Список Судей', sub: 'Судейская коллегия портала.' },
  insp:   { title: 'Список сотрудников Insp', sub: 'Отдел инспекции.' },
  admins: { title: 'Список Администрации', sub: 'Высшая администрация и следящие.' }
};

const ROLE_ROSTER_SECTIONS = ['judges', 'insp', 'admins'];

function rosterCounterValue(person, field) {
  const value = Number(person && person[field]);
  return Number.isFinite(value) ? Math.min(3, Math.max(0, Math.floor(value))) : 0;
}

function rosterSectionForRole(role) {
  if (role === 'Судья') return 'judges';
  if ([
    'Губернатор', 'Вице-губернатор',
    'Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp'
  ].includes(role)) return 'insp';
  if (FULL_ACCESS.includes(role)) return 'admins';
  return null;
}

function rosterSectionFallbackRole(section) {
  if (section === 'judges') return 'Судья';
  if (section === 'insp') return 'Сотрудник отдела Insp';
  if (section === 'admins') return 'След. ГОС';
  return '';
}

function portalNickKey(nick) {
  return String(nick || '').trim().toLowerCase();
}

function compareRosterNicks(a, b) {
  const left = portalNickKey(a && a.nick);
  const right = portalNickKey(b && b.nick);
  return left < right ? -1 : left > right ? 1 : 0;
}

async function syncUserToRoleList(userObj, persist = true, previousNick = '') {
  if (!userObj || userObj.status !== 'approved' ||
      typeof userObj.nick !== 'string' || !userObj.nick.trim()) {
    return { ok: true, changed: false, sections: [] };
  }

  const normalizedNick = userObj.nick.trim().toLowerCase();
  const targetNicks = new Set([normalizedNick, String(previousNick || '').trim().toLowerCase()].filter(Boolean));
  if (isRevokedUser(normalizedNick)) {
    return { ok: false, changed: false, sections: [] };
  }
  const previousLists = Object.fromEntries(ROLE_ROSTER_SECTIONS.map(section =>
    [section, DB.get(section, [])]));
  const previousCards = ROLE_ROSTER_SECTIONS
    .flatMap(section => previousLists[section].filter(person =>
      person && typeof person.nick === 'string' && targetNicks.has(person.nick.trim().toLowerCase())));
  const previous = previousCards.find(person => person.vk || person.discord) || previousCards[0];
  const previousStrikes = previousCards.reduce((max, person) =>
    Math.max(max, rosterCounterValue(person, 'strikes')), 0);
  const previousWarnings = previousCards.reduce((max, person) =>
    Math.max(max, rosterCounterValue(person, 'warnings')), 0);
  const updatedLists = Object.fromEntries(ROLE_ROSTER_SECTIONS.map(section =>
    [section, previousLists[section].filter(person =>
      !person || typeof person.nick !== 'string' || !targetNicks.has(person.nick.trim().toLowerCase()))]));
  const section = rosterSectionForRole(userObj.role);
  const previousInSection = section ? previousLists[section].find(person =>
    person && typeof person.nick === 'string' && targetNicks.has(person.nick.trim().toLowerCase())) : null;

  if (section) {
    const discord = userObj.discord_id || userObj.discord ||
      (previousCards.find(person => person.discord) || {}).discord || '';
    const vk = userObj.vk_url || userObj.vk ||
      (previousCards.find(person => person.vk) || {}).vk || '';
    updatedLists[section].push({
      ...(previous || {}),
      id: previousInSection && previousInSection.id !== undefined ? previousInSection.id : nextId(section, persist),
      nick: userObj.nick,
      role: userObj.role,
      vk: clip(String(vk), 100),
      discord: clip(String(discord), 100),
      strikes: previousStrikes,
      warnings: previousWarnings
    });
    updatedLists[section].sort(compareRosterNicks);
  }

  const changedSections = ROLE_ROSTER_SECTIONS.filter(key =>
    JSON.stringify(previousLists[key]) !== JSON.stringify(updatedLists[key]));
  if (!changedSections.length) return { ok: true, changed: false, sections: [] };

  if (!persist) {
    changedSections.forEach(key => writeLocalData(key, updatedLists[key]));
    return { ok: true, changed: true, sections: changedSections };
  }

  const results = await Promise.all(changedSections.map(key => DB.set(key, updatedLists[key])));
  return {
    ok: results.every(result => result !== false),
    changed: true,
    sections: changedSections
  };
}

async function syncApprovedUsersToRoleLists(users = DB.get('accessRequests', [])) {
  const previousNextIds = JSON.stringify(DB.get('nextIds', { ...SEED.nextIds }));
  const changedSections = new Set();
  const requests = Array.isArray(users) ? users.slice() : [];
  const approvedByNick = new Map();
  for (const user of requests) {
    if (!user || user.status !== 'approved' || typeof user.nick !== 'string' ||
        !user.nick.trim() || isRevokedUser(user.nick)) continue;
    const key = portalNickKey(user.nick);
    const previous = approvedByNick.get(key);
    if (!previous || (Number(user.time) || 0) >= (Number(previous.time) || 0)) {
      approvedByNick.set(key, user);
    }
  }

  // Обратная синхронизация: участники, добавленные напрямую в «Следящие»,
  // «Судей» или «Инспекторов», получают одобренную запись в accessRequests,
  // чтобы всегда отображаться во «Всём списке» и входить в портал.
  let maxId = Math.max(Date.now(), ...requests.map(user => Number(user && user.id) || 0));
  let requestsChanged = false;
  for (const section of ROLE_ROSTER_SECTIONS) {
    for (const person of (DB.get(section, []) || [])) {
      if (!person || typeof person.nick !== 'string' || !person.nick.trim() ||
          isRevokedUser(person.nick)) continue;
      const key = portalNickKey(person.nick);
      const rosterVk = normalizeVkUrl(person.vk) || String(person.vk || '').trim();
      const rosterDiscord = normalizeDiscordContact(person.discord) || String(person.discord || '').trim();
      const rosterRole = ROLES.some(item => item.name === person.role)
        ? person.role
        : rosterSectionFallbackRole(section);
      if (!rosterRole) continue;
      const existing = approvedByNick.get(key);
      if (existing) {
        let enriched = false;
        if (rosterVk && !(existing.vk_url || existing.vk)) {
          existing.vk_url = rosterVk;
          if (!existing.vk) existing.vk = rosterVk;
          enriched = true;
        }
        if (rosterDiscord && !(existing.discord_id || existing.discord)) {
          existing.discord_id = rosterDiscord;
          if (!existing.discord) existing.discord = rosterDiscord;
          enriched = true;
        }
        if (enriched) requestsChanged = true;
        continue;
      }
      const known = requests
        .filter(user => user && typeof user.nick === 'string' && portalNickKey(user.nick) === key)
        .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0];
      if (known) {
        known.nick = person.nick.trim();
        known.status = 'approved';
        known.role = rosterRole;
        if (rosterVk) { known.vk = rosterVk; known.vk_url = rosterVk; }
        if (rosterDiscord) { known.discord = rosterDiscord; known.discord_id = rosterDiscord; }
        approvedByNick.set(key, known);
        requestsChanged = true;
      } else {
        const created = {
          id: ++maxId,
          nick: person.nick.trim(),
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
  if (requestsChanged) writeLocalData('accessRequests', requests);

  for (const user of approvedByNick.values()) {
    const result = await syncUserToRoleList(user, false);
    if (!result.ok) return false;
    result.sections.forEach(section => changedSections.add(section));
  }
  const writes = Array.from(changedSections, section => DB.set(section, DB.get(section, [])));
  if (requestsChanged) writes.push(DB.set('accessRequests', requests));
  if (JSON.stringify(DB.get('nextIds', { ...SEED.nextIds })) !== previousNextIds) {
    writes.push(DB.set('nextIds', DB.get('nextIds', { ...SEED.nextIds })));
  }
  const results = await Promise.all(writes);
  return results.every(result => result !== false);
}

function renderStaff(root, section) {
  const cfg = STAFF_CONFIG[section];
  const people = DB.get(section, []) || [];
  const editable = canEditLists();
  const canAdd = canAddDeleteLists();
  const canDelete = canRevokeOrDeleteUsers();
  const canChangeStrikes = canManageStaffStrikes();
  const canChangeWarnings = canManageStaffWarnings();
  const showActions = editable || canDelete || canChangeStrikes || canChangeWarnings;
  const roleOptions = (editable || canAdd) ? ROLES.map(r => r.name)
    : section === 'judges' ? ['Судья']
    : section === 'insp' ? ['Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp']
    : FULL_ACCESS.concat(['Губернатор', 'Вице-губернатор']);

  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(cfg.title) + '</h2><p>' + esc(cfg.sub) + '</p></div>' +
    (canAdd ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addPerson">+ Добавить запись</button></div>' : '') + '</div>' +
    '<div class="person-grid">' +
    (people.length ? people.map(p =>
      '<div class="person-card glass" data-id="' + esc(p.id) + '">' +
        '<div class="person-top"><div class="avatar">' + esc(initials(p.nick)) + '</div>' +
        '<div><div class="person-name">' + esc(p.nick) + '</div><div class="person-role">' + esc(p.role) + '</div></div></div>' +
        '<div class="person-meta">' +
          '<span>' + icon(NAV_ICONS.chat) + ' VK: ' + esc(p.vk || 'Не указан') + '</span>' +
          '<span>' + icon(NAV_ICONS.chat) + ' Discord: ' + esc(p.discord || '—') + '</span>' +
          '<span>Выговоры: <b class="strikes ' + (rosterCounterValue(p, 'strikes') >= 2 ? 'high' : rosterCounterValue(p, 'strikes') === 1 ? 'mid' : 'low') + '">' + rosterCounterValue(p, 'strikes') + '/3</b></span>' +
          '<span>Предупреждения: <b class="strikes ' + (rosterCounterValue(p, 'warnings') >= 2 ? 'high' : rosterCounterValue(p, 'warnings') === 1 ? 'mid' : 'low') + '">' + rosterCounterValue(p, 'warnings') + '/3</b></span>' +
        '</div>' +
        (showActions ? '<div class="person-actions">' +
          '<span class="status-pill ' + (rosterCounterValue(p, 'strikes') >= 3 ? 'rejected' : rosterCounterValue(p, 'strikes') >= 1 ? 'pending' : 'approved') + '">' + (rosterCounterValue(p, 'strikes') >= 3 ? 'Уволен' : 'Активен') + '</span>' +
          (editable ? '<button class="btn btn-icon edit-p" title="Редактировать">' + '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg></button>' : '') +
          (canChangeStrikes ? '<button type="button" class="btn btn-outline btn-sm roster-counter-btn" data-field="strikes" data-delta="1">+ Выговор</button>' +
            '<button type="button" class="btn btn-outline btn-sm roster-counter-btn" data-field="strikes" data-delta="-1">- Выговор</button>' : '') +
          (canChangeWarnings ? '<button type="button" class="btn btn-outline btn-sm roster-counter-btn" data-field="warnings" data-delta="1">+ Пред</button>' +
            '<button type="button" class="btn btn-outline btn-sm roster-counter-btn" data-field="warnings" data-delta="-1">- Пред</button>' : '') +
          (canDelete ? '<button class="btn btn-icon danger del-p" title="Удалить">' + '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg></button>' : '') +
        '</div>' : '') + '</div>'
    ).join('') : '<div class="panel glass empty-state" style="grid-column:1/-1">Список пуст</div>') + '</div>';

  if (!showActions) return;
  $('#addPerson')?.addEventListener('click', () => {
    if (!canAddDeleteLists()) return toast('Нет прав добавлять записи в списки.', 'err');
    personModal(section, roleOptions, null);
  });
  root.querySelectorAll('.person-card').forEach(card => {
    const id = Number(card.dataset.id);
    card.querySelector('.edit-p')?.addEventListener('click', () => {
      if (!canEditLists()) return toast('Нет прав редактировать списки.', 'err');
      personModal(section, roleOptions, DB.get(section).find(x => x.id === id));
    });
    card.querySelectorAll('.roster-counter-btn').forEach(button => {
      button.addEventListener('click', () => openRosterCounterModal(
        section, id, button.dataset.field, Number(button.dataset.delta)
      ));
    });
    card.querySelector('.del-p')?.addEventListener('click', async () => {
      if (!canRevokeOrDeleteUsers()) return toast('Нет прав удалять записи из списков.', 'err');
      const person = DB.get(section).find(x => x.id === id);
      if (!person) return toast('Сотрудник не найден', 'err');
      if (!await confirmModal('Полностью удалить ' + person.nick + ' из портала и Firebase? Доступ будет отозван во всех списках.')) return;
      logAction('Полностью удалил пользователя из списка «' + cfg.title + '»: ' + person.nick);
      const result = await removeUserEverywhere(person.nick);
      toast(result.ok ? 'Доступ отозван, пользователь удалён из всех списков' : 'Удаление выполнено локально, но не все данные сохранены в Firebase',
        result.ok ? 'ok' : 'err');
    });
  });
}

function personModal(section, roleOptions, existing) {
  if (existing ? !canEditLists() : !canAddDeleteLists()) {
    return toast(existing ? 'Нет прав редактировать списки.' : 'Нет прав добавлять записи в списки.', 'err');
  }
  openModal(
    '<h3>' + (existing ? 'Редактировать сотрудника' : 'Новый сотрудник') + '</h3>' +
    '<form id="pForm">' +
    '<input type="text" id="pNick" maxlength="32" placeholder="Nick_Name" value="' + esc(existing?.nick || '') + '" required>' +
    '<select id="pRole"' + (existing && isPsCaAssistant() ? ' disabled' : '') + '>' +
      roleOptions.map(r => '<option' + (r === existing?.role ? ' selected' : '') + '>' + esc(r) + '</option>').join('') +
    '</select>' +
    '<input type="text" id="pVk" maxlength="100" placeholder="ВК (vk.com/...)" value="' + esc(existing?.vk || '') + '">' +
    '<input type="text" id="pDiscord" maxlength="100" placeholder="Discord (nick#0000)" value="' + esc(existing?.discord || '') + '">' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#pForm').addEventListener('submit', async e => {
    e.preventDefault();
    if (existing ? !canEditLists() : !canAddDeleteLists()) {
      return toast(existing ? 'Нет прав редактировать списки.' : 'Нет прав добавлять записи в списки.', 'err');
    }
    const list = DB.get(section, []);
    const nick = clip($('#pNick').value.trim(), 32);
    const role = $('#pRole').value;
    if (!NICK_PATTERN.test(nick)) return toast('Ник должен быть в формате Nick_Name, например Ivan_Petrov', 'err');
    if (!roleOptions.includes(role)) return toast('Некорректная роль', 'err');
    if (existing && rosterSectionForRole(role) !== section && !canAddDeleteLists()) {
      return toast('Для перемещения пользователя в другой список нужно право добавления и удаления записей.', 'err');
    }
    if (existing && isPsCaAssistant() && role !== existing.role) {
      return toast('ПС ЦА не может менять или снимать роль существующего пользователя.', 'err');
    }
    const data = {
      nick, role,
      vk: clip($('#pVk').value.trim(), 120), discord: clip($('#pDiscord').value.trim(), 120),
      strikes: rosterCounterValue(existing, 'strikes'),
      warnings: rosterCounterValue(existing, 'warnings')
    };
    const requests = DB.get('accessRequests', []) || [];
    const previousNick = existing ? String(existing.nick || '').trim() : '';
    const findRequestByNick = (value, approvedOnly) => requests
      .filter(user => user && typeof user.nick === 'string' &&
        String(user.nick).trim().toLowerCase() === value &&
        (!approvedOnly || user.status === 'approved'))
      .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0))[0];
    const linkedUser = findRequestByNick((previousNick || nick).toLowerCase(), true) ||
      findRequestByNick(nick.toLowerCase(), true) ||
      findRequestByNick((previousNick || nick).toLowerCase(), false) ||
      findRequestByNick(nick.toLowerCase(), false);
    if (isPsCaAssistant() && linkedUser && role !== linkedUser.role) {
      return toast('ПС ЦА не может менять или снимать роль существующего пользователя.', 'err');
    }
    if (linkedUser && previousNick.toLowerCase() !== nick.toLowerCase() &&
        requests.some(user => user && user.status === 'approved' && user !== linkedUser &&
          String(user.nick || '').trim().toLowerCase() === nick.toLowerCase())) {
      return toast('Этот ник уже принадлежит другому одобренному пользователю.', 'err');
    }
    if (!existing && !linkedUser && list.length >= 500) {
      return toast('Достигнут лимит записей списка (500)', 'err');
    }

    if (linkedUser) {
      linkedUser.nick = nick;
      linkedUser.role = role;
      linkedUser.status = 'approved';
      linkedUser.vk = data.vk;
      linkedUser.vk_url = normalizeVkUrl(data.vk) || '';
      linkedUser.discord = data.discord;
      linkedUser.discord_id = data.discord;
      if (await DB.set('accessRequests', requests) === false) return;
      const synced = await syncUserToRoleList(linkedUser, true, previousNick);
      if (!synced.ok) return toast('Данные пользователя сохранены, но списки ролей обновились не полностью.', 'err');
      const linked = await syncApprovedUsersToRoleLists();
      if (!linked) return toast('Запись сохранена, но не удалось синхронизировать её со «Всем списком».', 'err');
      logAction((existing ? 'Изменил' : 'Добавил') + ' запись сотрудника: ' + data.nick + ' (' + role + ')');
    } else {
      const synced = await syncUserToRoleList({ ...data, status: 'approved' }, true, previousNick);
      if (!synced.ok) return toast('Не удалось сохранить запись сотрудника в Firebase.', 'err');
      const linked = await syncApprovedUsersToRoleLists();
      if (!linked) return toast('Запись сохранена, но не удалось синхронизировать её со «Всем списком».', 'err');
      logAction((existing ? 'Изменил' : 'Добавил') + ' запись в список «' + STAFF_CONFIG[section].title + '»: ' + data.nick);
    }
    closeModal();
    toast('Сохранено', 'ok');
    render();
  });
}

function openRosterCounterModal(section, id, field, delta) {
  const isStrike = field === 'strikes';
  const isWarning = field === 'warnings';
  if ((!isStrike && !isWarning) || ![-1, 1].includes(delta)) return;
  if (isStrike ? !canManageStaffStrikes() : !canManageStaffWarnings()) {
    return toast('У вас нет прав для изменения этого счётчика.', 'err');
  }
  const person = (DB.get(section, []) || []).find(item => String(item.id) === String(id));
  if (!person) return toast('Сотрудник не найден.', 'err');
  const label = isStrike ? 'выговор' : 'предупреждение';
  const current = rosterCounterValue(person, field);
  if ((delta > 0 && current >= 3) || (delta < 0 && current <= 0)) {
    return toast(delta > 0 ? 'Достигнут максимум 3.' : 'Счётчик уже равен 0.', 'err');
  }

  openModal(
    '<h3>' + (delta > 0 ? 'Добавить ' : 'Снять ') + label + '</h3>' +
    '<p class="modal-sub">Участник: <b>' + esc(person.nick) + '</b> · Сейчас: ' + current + '/3</p>' +
    '<form id="rosterCounterForm">' +
      '<textarea id="rosterCounterReason" maxlength="1000" placeholder="Укажите причину" required></textarea>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Подтвердить</button></div></form>'
  );
  $('#cancelM')?.addEventListener('click', closeModal);
  $('#rosterCounterReason')?.focus();
  $('#rosterCounterForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (isStrike ? !canManageStaffStrikes() : !canManageStaffWarnings()) {
      return toast('У вас нет прав для изменения этого счётчика.', 'err');
    }
    const reason = clip($('#rosterCounterReason')?.value.trim() || '', 1000);
    if (!reason) return toast('Укажите причину.', 'err');
    const latest = DB.get(section, []) || [];
    const target = latest.find(item => String(item.id) === String(id));
    if (!target) return toast('Сотрудник не найден.', 'err');
    const previous = rosterCounterValue(target, field);
    const next = previous + delta;
    if (next < 0 || next > 3) return toast('Счётчик уже изменился и больше не может быть обновлён.', 'err');
    target[field] = next;
    if (await DB.set(section, latest) === false) return;
    const action = delta > 0 ? 'Добавил ' : 'Снял ';
    logAction(action + label + ' у ' + target.nick + ': ' + previous + '/3 → ' + next + '/3. Причина: ' + reason);
    closeModal();
    toast((isStrike ? 'Выговоры' : 'Предупреждения') + ' обновлены.', 'ok');
    renderStaff($('#mainContent'), section);
  });
}

/* ============================  ЗАЯВКИ НА ДОСТУП  ============================ */
function renderAccessRequests(root) {
  const canApprove = canApproveAccessRequests();
  const reqs = (DB.get('accessRequests', []) || []).slice().sort((a, b) => b.time - a.time);
  const statusLabels = { pending: 'На рассмотрении', approved: 'Одобрено', rejected: 'Отклонено' };
  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.accessReq.title) + '</h2><p>Одобряйте или отклоняйте заявки на регистрацию в портале.</p></div>' +
    (reqs.length ? reqs.map(r => {
      const applicantVk = r.status === 'pending' ? normalizeVkUrl(r.vk || r.vk_url) : '';
        const applicantDiscord = r.status === 'pending'
          ? normalizeDiscordContact(r.discord || r.discord_id || '')
          : '';
        const applicantDiscordHtml = applicantDiscord
          ? '<div class="req-time">' +
              (applicantVk ? 'Discord: ' : '<span class="badge pending">Нет ВК</span> · Discord: ') +
              '<button type="button" class="btn btn-outline btn-sm copy-discord-btn" data-discord-id="' +
                esc(applicantDiscord) + '" title="Скопировать Discord">' + esc(applicantDiscord) + '</button></div>'
          : (r.status === 'pending' && !applicantVk
            ? '<div class="req-time">Контакт не указан</div>'
            : '');
      return '<div class="request-card glass" data-id="' + esc(r.id) + '">' +
        '<div class="req-info"><div class="req-nick">' + esc(r.nick) + '</div>' +
        (r.status === 'pending' && canApprove
          ? '<select class="approve-role">' +
            (!ROLES.some(role => role.name === r.role) ? '<option value="" selected disabled>Некорректная должность</option>' : '') +
            ROLES.map(role => '<option value="' + esc(role.name) + '"' + (role.name === r.role ? ' selected' : '') + '>' + esc(role.name) + '</option>').join('') +
            '</select>'
          : '<div class="req-role">' + esc(r.role) + '</div>') +
        (applicantVk
          ? '<div class="req-time">ВКонтакте: <a href="' + esc(applicantVk) + '" target="_blank" rel="noopener noreferrer">Открыть профиль</a></div>'
          : '') +
        applicantDiscordHtml +
        '<div class="req-time">' + new Date(r.time).toLocaleString('ru-RU') + '</div></div>' +
        '<span class="status-pill ' + (Object.prototype.hasOwnProperty.call(statusLabels, r.status) ? r.status : 'rejected') + '">' + (Object.prototype.hasOwnProperty.call(statusLabels, r.status) ? statusLabels[r.status] : 'Отклонено') + '</span>' +
        (r.status === 'pending' && canApprove ? '<div class="request-actions">' +
          '<button class="btn btn-ok btn-sm approve-r">Одобрить</button>' +
          '<button class="btn btn-danger btn-sm reject-r">Отклонить</button></div>' : '') +
      '</div>';
    }).join('') : '<div class="panel glass empty-state">Заявок нет</div>');

  root.querySelectorAll('.request-card').forEach(card => {
    const id = Number(card.dataset.id);
    card.querySelector('.approve-r')?.addEventListener('click', () => {
      const role = card.querySelector('.approve-role')?.value;
      setReqStatus(id, 'approved', root, role);
    });
    card.querySelector('.reject-r')?.addEventListener('click', () => setReqStatus(id, 'rejected', root));
  });
  bindDiscordCopyButtons(root);
}

async function setReqStatus(id, status, root, role) {
  if (!canApproveAccessRequests() || !['approved', 'rejected'].includes(status)) {
    return toast('Нет прав одобрять и отклонять заявки на доступ.', 'err');
  }
  const reqs = DB.get('accessRequests', []);
  const r = reqs.find(x => String(x.id) === String(id));
  if (!r) return toast('Заявка не найдена', 'err');
  if (r.status !== 'pending') return toast('Эта заявка уже рассмотрена.', 'err');
  const approvedRole = role === undefined ? r.role : role;
  if (status === 'approved') {
    if (!ROLES.some(x => x.name === approvedRole)) return toast('Выберите корректную должность', 'err');
  }
  const latest = DB.get('accessRequests', []);
  const target = latest.find(x => String(x.id) === String(id));
  if (!target) return toast('Заявка не найдена', 'err');
  target.status = status;
  if (status === 'approved') target.role = approvedRole;
  if (await DB.set('accessRequests', latest) === false) return;
  if (status === 'approved' && !(await clearRevokedUser(target.nick))) {
    const currentRequests = DB.get('accessRequests', []);
    const currentTarget = currentRequests.find(item => String(item.id) === String(id));
    if (currentTarget) {
      currentTarget.status = 'pending';
      await DB.set('accessRequests', currentRequests);
    }
    toast('Не удалось снять блокировку пользователя в Firebase. Заявка оставлена на рассмотрении.', 'err');
    renderAccessRequests(root);
    updateNavBadges();
    return;
  }
  // Если у одобряющего нет прав добавлять/удалять записи списков, обновляем списки
  // только локально; сервер синхронизирует их сам при следующем sync (reconcileRoleLists).
  const rosterSynced = status === 'approved'
    ? (await syncUserToRoleList(target, canAddDeleteLists())).ok
    : true;
  logAction((status === 'approved' ? 'Одобрил заявку: ' : 'Отклонил заявку: ') + r.nick + ' (' + (status === 'approved' ? approvedRole : r.role) + ')');
  if (status === 'approved' && !rosterSynced) logAction('Не удалось полностью обновить списки должностей для ' + target.nick);
  toast(status === 'approved'
    ? rosterSynced ? 'Заявка одобрена' : 'Заявка одобрена, но список должностей обновлён не полностью'
    : 'Заявка отклонена', status === 'approved' ? rosterSynced ? 'ok' : 'err' : 'info');
  renderAccessRequests(root);
  updateNavBadges();
}

/* ==================== ЗАПРОСЫ ЗАДАНИЙ НА СНЯТИЕ ВЫГОВОРА ==================== */
const STRIKE_TASK_STATUSES = ['На рассмотрении', 'Выполняется', 'Выполнено'];

function normalizeEvidenceUrl(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  try {
    const url = new URL(text);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : '';
  } catch {
    return '';
  }
}

function newStrikeTaskId() {
  const unique = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : Math.random().toString(36).slice(2);
  return 'strike_' + Date.now().toString(36) + '_' + unique;
}

async function persistStrikeTask(id, updates) {
  const task = DB.get('strikeTasks', [])
    .find(item => item && String(item.id) === String(id));
  if (!task) {
    toast('Запрос задания не найден', 'err');
    return null;
  }
  const latest = DB.get('strikeTasks', []);
  const target = latest.find(item => item && String(item.id) === String(id));
  if (!target) {
    toast('Запрос был удалён до сохранения изменений.', 'err');
    return null;
  }
  Object.assign(target, updates);
  if (await DB.set('strikeTasks', latest) === false) return null;
  return target;
}

function findStaffPenalty(nick, field) {
  if (!['strikes', 'warnings'].includes(field)) return null;
  const normalizedNick = String(nick || '').trim().toLowerCase();
  for (const section of ROLE_ROSTER_SECTIONS) {
    const people = DB.get(section, []);
    const person = people.find(item =>
      item && typeof item.nick === 'string' &&
      item.nick.trim().toLowerCase() === normalizedNick &&
      rosterCounterValue(item, field) > 0
    );
    if (person) return { section, person, count: rosterCounterValue(person, field) };
  }
  return null;
}

async function removeOneStaffPenalty(nick, field) {
  if (!['strikes', 'warnings'].includes(field) ||
      (field === 'strikes' ? !canManageStaffStrikes() : !canManageStaffWarnings())) return null;
  const match = findStaffPenalty(nick, field);
  if (!match) return null;
  const { section, person } = match;
  const people = DB.get(section, []);
  const target = people.find(item => item && String(item.id) === String(person.id));
  if (!target || rosterCounterValue(target, field) <= 0) return null;
  const previous = rosterCounterValue(target, field);
  target[field] = previous - 1;
  if (await DB.set(section, people) === false) {
    return { section, previous, remaining: target[field], saved: false };
  }
  return { section, previous, remaining: target[field], saved: true };
}

function renderStrikeTasks(root) {
  if (!hasAccess('strikeTasks')) return;
  const isFollower = hasFullAccess();
  const currentNick = state.user.nick.toLowerCase();
  const storedTasks = DB.get('strikeTasks', []);
  const ownTasks = (Array.isArray(storedTasks) ? storedTasks : [])
    .filter(task => task && typeof task.authorNick === 'string' &&
      (isFollower || task.authorNick.toLowerCase() === currentNick))
    .sort((a, b) => (Number(b.createdAt) || 0) - (Number(a.createdAt) || 0));
  const selectedStatus = isFollower ? (root.querySelector('#strikeTaskFilter')?.value || 'Все') : 'Все';
  const tasks = selectedStatus === 'Все' ? ownTasks : ownTasks.filter(task => task.status === selectedStatus);
  const statusStyles = {
    'На рассмотрении': 'background:rgba(250,190,60,.14);border:1px solid rgba(250,190,60,.35);color:#f5c451',
    'Выполняется': 'background:rgba(80,150,255,.14);border:1px solid rgba(80,150,255,.35);color:#80b5ff',
    'Выполнено': 'background:rgba(45,212,167,.12);border:1px solid rgba(45,212,167,.3);color:var(--ok)'
  };
  const statusHtml = status => '<span class="status-pill" style="' +
    (statusStyles[status] || statusStyles['На рассмотрении']) + '">' + escapeHTML(status) + '</span>';

  root.innerHTML =
    '<div class="page-head"><h2>' + escapeHTML(SECTION_ACCESS.strikeTasks.title) + '</h2>' +
      '<p>Запросите задание для снятия одного выговора или предупреждения и отправьте доказательства выполнения.</p></div>' +
    '<form id="strikeTaskCreateForm" class="panel glass" style="margin-bottom:14px">' +
      '<h3 style="margin-bottom:10px">Новый запрос</h3>' +
      '<label style="font-size:12px;color:var(--muted)">Тип наказания</label>' +
      '<select id="strikeTaskPenaltyType">' +
        '<option value="strikes">Снятие выговора</option>' +
        '<option value="warnings">Снятие предупреждения</option>' +
      '</select>' +
      '<label style="font-size:12px;color:var(--muted)">Причина запроса</label>' +
      '<textarea id="strikeTaskReason" maxlength="1000" placeholder="Опишите причину снятия выбранного наказания..." required></textarea>' +
      '<p id="strikeTaskCurrentCount" class="muted" style="margin:8px 0 12px"></p>' +
      '<label style="font-size:12px;color:var(--muted)">Комментарий</label>' +
      '<textarea id="strikeTaskComment" maxlength="1000" placeholder="Дополнительный комментарий..." required></textarea>' +
      '<button type="submit" class="btn btn-primary">Отправить запрос</button>' +
    '</form>' +
    (isFollower ? '<div class="ls-toolbar glass" style="margin-bottom:14px">' +
      '<label style="font-size:12px;color:var(--muted)">Фильтр статуса</label>' +
      '<select id="strikeTaskFilter">' +
        ['Все', ...STRIKE_TASK_STATUSES].map(status =>
          '<option value="' + escapeHTML(status) + '"' + (status === selectedStatus ? ' selected' : '') + '>' + escapeHTML(status) + '</option>'
        ).join('') +
      '</select></div>' : '') +
    (tasks.length ? tasks.map(task => {
      const status = STRIKE_TASK_STATUSES.includes(task.status) ? task.status : 'На рассмотрении';
      const proofUrl = normalizeEvidenceUrl(task.proof);
      const proofReviewPending = task.status === 'Выполняется' && task.proofReviewStatus === 'pending';
      const canSubmitProof = task.status === 'Выполняется' &&
        task.authorNick.toLowerCase() === currentNick && task.proofReviewStatus !== 'pending';
      let controls = '';
      if (isFollower && task.status === 'На рассмотрении') {
        controls = '<form class="strike-issue-form" style="margin-top:12px">' +
          '<label style="font-size:12px;color:var(--muted)">Текст задания</label>' +
          '<textarea class="strike-task-text" maxlength="2000" placeholder="Введите задание..." required></textarea>' +
          '<button type="submit" class="btn btn-primary btn-sm">Выдать задание</button></form>';
      } else if (isFollower && proofReviewPending) {
        controls = '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">' +
          (canManageStaffStrikes()
            ? '<button type="button" class="btn btn-ok btn-sm strike-approve-proof">Подтвердить выполнение</button>'
            : '') +
          '<button type="button" class="btn btn-danger btn-sm strike-reject-proof">Отклонить доказательства</button></div>';
      } else if (canSubmitProof) {
        controls = '<form class="strike-proof-form" style="margin-top:12px">' +
          '<label style="font-size:12px;color:var(--muted)">Ссылка на доказательства</label>' +
          '<input type="url" class="strike-proof-url" maxlength="1000" placeholder="https://..." required>' +
          '<button type="submit" class="btn btn-primary btn-sm">Отправить доказательства</button></form>';
      } else if (task.status === 'Выполнено' && isFollower) {
        controls = '<button type="button" class="btn btn-danger btn-sm strike-delete-task" style="margin-top:12px">Удалить закрытый запрос</button>';
      }
      return '<article class="panel glass strike-task-card" data-id="' + escapeHTML(task.id) + '" style="margin-bottom:12px">' +
        '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px">' +
          '<b style="font-family:Montserrat">' + escapeHTML(task.authorNick || 'Неизвестный пользователь') + '</b>' +
          '<span class="muted">' + escapeHTML(task.authorRole || '') + '</span>' +
          statusHtml(status) +
          '<span class="muted" style="margin-left:auto;font-size:12px">' +
            escapeHTML(task.createdAt ? new Date(task.createdAt).toLocaleString('ru-RU') : '—') + '</span></div>' +
        '<p><b>Причина:</b> ' + escapeHTML(task.reason || '') + '</p>' +
        '<p><b>Наказание:</b> ' + (task.penaltyType === 'warnings' ? 'Снятие предупреждения' : 'Снятие выговора') + '</p>' +
        '<p><b>Текущее количество ' + (task.penaltyType === 'warnings' ? 'предупреждений' : 'выговоров') + ':</b> ' +
          escapeHTML(task.currentPenaltyCount === undefined ? task.currentStrikes : task.currentPenaltyCount) + '/3</p>' +
        '<p><b>Комментарий:</b> ' + escapeHTML(task.comment || '—') + '</p>' +
        (task.task ? '<div style="margin-top:10px"><b>Задание:</b><p style="white-space:pre-wrap">' + escapeHTML(task.task) + '</p></div>' : '') +
        (proofUrl ? '<p style="margin-top:8px"><b>Доказательства:</b> <a href="' + escapeHTML(proofUrl) + '" target="_blank" rel="noopener noreferrer">Открыть ссылку</a></p>' : '') +
        (proofReviewPending ? '<p class="muted" style="margin-top:6px">Доказательства ожидают проверки.</p>' : '') +
        (task.proofReviewStatus === 'rejected' && task.reviewComment
          ? '<p style="margin-top:8px;color:#ff9aa8"><b>Комментарий следящего:</b> ' + escapeHTML(task.reviewComment) + '</p>' : '') +
        controls + '</article>';
    }).join('') : '<div class="panel glass empty-state">Запросов нет</div>');

  root.querySelector('#strikeTaskFilter')?.addEventListener('change', () => renderStrikeTasks(root));
  const penaltyTypeSelect = root.querySelector('#strikeTaskPenaltyType');
  const currentPenaltyCount = root.querySelector('#strikeTaskCurrentCount');
  const updatePenaltyCount = () => {
    const field = penaltyTypeSelect.value;
    const match = findStaffPenalty(state.user.nick, field);
    const count = match ? match.count : 0;
    currentPenaltyCount.textContent = 'Текущее количество ' +
      (field === 'warnings' ? 'предупреждений' : 'выговоров') + ': ' + count + '/3';
  };
  penaltyTypeSelect.addEventListener('change', updatePenaltyCount);
  updatePenaltyCount();
  root.querySelector('#strikeTaskCreateForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasAccess('strikeTasks') || !state.user) return;
    const reason = clip(root.querySelector('#strikeTaskReason').value.trim(), 1000);
    const penaltyType = penaltyTypeSelect.value;
    const comment = clip(root.querySelector('#strikeTaskComment').value.trim(), 1000);
    if (!reason || !comment) return toast('Укажите причину и комментарий.', 'err');
    if (!['strikes', 'warnings'].includes(penaltyType)) {
      return toast('Выберите корректный тип наказания.', 'err');
    }
    const penalty = findStaffPenalty(state.user.nick, penaltyType);
    if (!penalty) return toast('В списках не найдено наказание этого типа для снятия.', 'err');
    if (!checkCooldown('strikeTask_' + state.user.nick.toLowerCase())) return;
    const now = Date.now();
    const task = {
      id: newStrikeTaskId(),
      authorNick: state.user.nick,
      authorRole: state.user.role,
      penaltyType,
      reason,
      currentPenaltyCount: penalty.count,
      currentStrikes: penaltyType === 'strikes' ? penalty.count : undefined,
      comment,
      status: 'На рассмотрении',
      task: '',
      proof: '',
      proofReviewStatus: '',
      createdAt: now,
      updatedAt: now
    };
    const latest = DB.get('strikeTasks', []);
    if (!latest.some(item => item && String(item.id) === String(task.id))) latest.push(task);
    if (await DB.set('strikeTasks', latest) === false) {
      localStorage.removeItem('gosPortal_cooldown_strikeTask_' + task.authorNick.toLowerCase());
      return;
    }
    logAction('Создал запрос задания на ' +
      (penaltyType === 'warnings' ? 'снятие предупреждения' : 'снятие выговора') + ': ' + task.authorNick);
    toast('Запрос отправлен на рассмотрение.', 'ok');
    renderStrikeTasks(root);
    updateNavBadges();
  });

  root.querySelectorAll('.strike-task-card').forEach(card => {
    const id = card.dataset.id;
    card.querySelector('.strike-issue-form')?.addEventListener('submit', async event => {
      event.preventDefault();
      if (!hasFullAccess()) return;
      const taskText = clip(card.querySelector('.strike-task-text').value.trim(), 2000);
      if (!taskText) return toast('Введите текст задания.', 'err');
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'На рассмотрении') return toast('Этот запрос уже изменён.', 'err');
      const now = Date.now();
      const saved = await persistStrikeTask(id, {
        task: taskText,
        status: 'Выполняется',
        assignedBy: state.user.nick,
        assignedAt: now,
        updatedAt: now
      });
      if (!saved) return;
      logAction('Выдал задание по запросу на снятие наказания: ' + saved.authorNick);
      toast('Задание выдано.', 'ok');
      renderStrikeTasks(root);
      updateNavBadges();
    });

    card.querySelector('.strike-proof-form')?.addEventListener('submit', async event => {
      event.preventDefault();
      if (!hasAccess('strikeTasks')) return;
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'Выполняется' ||
          current.authorNick.toLowerCase() !== state.user.nick.toLowerCase() ||
          current.proofReviewStatus === 'pending') return toast('Нельзя отправить доказательства для этого запроса.', 'err');
      const proof = normalizeEvidenceUrl(card.querySelector('.strike-proof-url').value);
      if (!proof) return toast('Укажите действительную ссылку с префиксом http:// или https://.', 'err');
      const now = Date.now();
      const saved = await persistStrikeTask(id, {
        proof,
        proofReviewStatus: 'pending',
        proofSubmittedAt: now,
        reviewComment: '',
        updatedAt: now
      });
      if (!saved) return;
      logAction('Отправил доказательства задания на проверку: ' + saved.authorNick);
      toast('Доказательства отправлены следящим на проверку.', 'ok');
      renderStrikeTasks(root);
      updateNavBadges();
    });

    card.querySelector('.strike-approve-proof')?.addEventListener('click', async () => {
      if (!canManageStaffStrikes()) return;
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'Выполняется' || current.proofReviewStatus !== 'pending') {
        return toast('Доказательства уже обработаны.', 'err');
      }
      const requestedPenalty = current.penaltyType === 'warnings' ? 'warnings' : 'strikes';
      if (!findStaffPenalty(current.authorNick, requestedPenalty)) {
        return toast('Наказание этого типа больше не найдено в списках.', 'err');
      }
      const now = Date.now();
      const saved = await persistStrikeTask(id, {
        status: 'Выполнено',
        proofReviewStatus: 'approved',
        proofReviewedAt: now,
        reviewedBy: state.user.nick,
        updatedAt: now
      });
      if (!saved) return;
      const penaltyType = saved.penaltyType === 'warnings' ? 'warnings' : 'strikes';
      const penaltyLabel = penaltyType === 'warnings' ? 'предупреждение' : 'выговор';
      const deduction = await removeOneStaffPenalty(saved.authorNick, penaltyType);
      if (deduction?.saved) {
        logAction('Снял одно ' + penaltyLabel + ' у ' + saved.authorNick + ' (' + deduction.section + '): ' +
          deduction.previous + ' → ' + deduction.remaining);
      } else if (deduction) {
        logAction('Подтвердил выполнение задания ' + saved.authorNick +
          ', но Firebase не сохранил снятие наказания из списка «' + deduction.section + '»');
      } else {
        logAction('Подтвердил выполнение задания по запросу ' + saved.authorNick +
          '; наказание не найдено в списках Судей/Insp/Администрации');
      }
      toast(deduction?.saved
        ? 'Выполнение подтверждено, одно наказание снято.'
        : deduction
          ? 'Задание подтверждено, но наказание не сохранено в Firebase. Повторите изменение списка вручную.'
          : 'Выполнение подтверждено; наказание этого типа в списках не найдено.',
        deduction?.saved ? 'ok' : deduction ? 'err' : 'info');
      renderStrikeTasks(root);
      updateNavBadges();
    });

    card.querySelector('.strike-reject-proof')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'Выполняется' || current.proofReviewStatus !== 'pending') {
        return toast('Доказательства уже обработаны.', 'err');
      }
      const commentInput = await textInputModal(
        'Отклонение доказательств',
        'Укажите комментарий с причиной отклонения. Enter — подтвердить, Shift+Enter — новая строка.',
        'Причина отклонения / что нужно исправить...',
        'Укажите комментарий для доработки доказательств.'
      );
      if (commentInput === null) return;
      const reviewComment = clip(commentInput, 1000).trim();
      if (!reviewComment) return toast('Укажите комментарий для доработки доказательств.', 'err');
      const now = Date.now();
      const saved = await persistStrikeTask(id, {
        proofReviewStatus: 'rejected',
        reviewComment,
        proofReviewedAt: now,
        reviewedBy: state.user.nick,
        updatedAt: now
      });
      if (!saved) return;
      logAction('Отклонил доказательства ' + saved.authorNick + ' и вернул задание на доработку');
      toast('Доказательства отклонены; игрок может отправить новую ссылку.', 'info');
      renderStrikeTasks(root);
      updateNavBadges();
    });

    card.querySelector('.strike-delete-task')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'Выполнено') return toast('Удалять можно только закрытые запросы.', 'err');
      if (!await confirmModal('Удалить закрытый запрос ' + current.authorNick + '?')) return;
      if (await DB.set('strikeTasks', DB.get('strikeTasks', [])
        .filter(item => String(item.id) !== String(id))) === false) return;
      logAction('Удалил закрытый запрос на снятие наказания: ' + current.authorNick);
      toast('Запрос удалён.', 'ok');
      renderStrikeTasks(root);
      updateNavBadges();
    });
  });
}

/* ============================  ВЕСЬ СПИСОК ПОЛЬЗОВАТЕЛЕЙ  ============================ */
function roleGroupInfo(role) {
  const info = ROLES.find(r => r.name === role);
  if (!info) return { group: 'Другая роль', cls: 'violet', full: false };
  let cls = 'violet';
  if (info.full) cls = 'err';
  else if (info.group === 'Руководство') cls = 'warn';
  else if (info.group === 'Отдел инспекции') cls = 'ok';
  return { group: info.group, cls, full: info.full };
}

function isSeedAccountRecord(r) {
  return Boolean(r && typeof r.nick === 'string' &&
    Array.isArray(SEED_ACCOUNTS) &&
    SEED_ACCOUNTS.some(acc => acc && typeof acc.nick === 'string' &&
      acc.nick.toLowerCase() === r.nick.toLowerCase()));
}

function getAllApprovedUsers() {
  const byNick = new Map();
  for (const record of (DB.get('accessRequests', []) || [])) {
    if (!record || typeof record !== 'object' || record.status !== 'approved' ||
        typeof record.nick !== 'string') continue;
    const nick = record.nick.trim();
    if (!nick || isRevokedUser(nick)) continue;
    const key = portalNickKey(nick);
    const existing = byNick.get(key);
    if (existing && (Number(existing.time) || 0) >= (Number(record.time) || 0)) continue;
    byNick.set(key, { ...record, nick });
  }
  for (const section of ROLE_ROSTER_SECTIONS) {
    for (const person of (DB.get(section, []) || [])) {
      if (!person || typeof person !== 'object' || typeof person.nick !== 'string') continue;
      const nick = person.nick.trim();
      if (!nick || isRevokedUser(nick)) continue;
      const key = portalNickKey(nick);
      const rosterRole = ROLES.some(item => item.name === person.role)
        ? person.role
        : rosterSectionFallbackRole(section);
      const rosterVk = normalizeVkUrl(person.vk) || String(person.vk || '').trim();
      const rosterDiscord = normalizeDiscordContact(person.discord) || String(person.discord || '').trim();
      const existing = byNick.get(key);
      if (!existing) {
        byNick.set(key, {
          id: 'roster:' + section + ':' + (person.id !== undefined ? person.id : key),
          nick,
          role: rosterRole,
          vk: rosterVk,
          vk_url: rosterVk,
          discord: rosterDiscord,
          discord_id: rosterDiscord,
          fraction: String(person.fraction || '').trim(),
          status: 'approved',
          time: Number(person.time) || 0,
          rosterSection: section
        });
        continue;
      }
      if (!existing.role && rosterRole) existing.role = rosterRole;
      if (!existing.fraction && person.fraction) existing.fraction = String(person.fraction).trim();
      if (!(existing.vk_url || existing.vk) && rosterVk) {
        existing.vk_url = rosterVk;
        existing.vk = rosterVk;
      }
      if (!(existing.discord_id || existing.discord) && rosterDiscord) {
        existing.discord_id = rosterDiscord;
        existing.discord = rosterDiscord;
      }
    }
  }
  return Array.from(byNick.values())
    .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0));
}

async function findApprovedUserForAction(id) {
  const findById = () => (DB.get('accessRequests', []) || [])
    .find(x => x && String(x.id) === String(id) && x.status === 'approved');
  const direct = findById();
  if (direct) return direct;
  const merged = getAllApprovedUsers().find(r => String(r.id) === String(id));
  if (!merged) return null;
  await syncApprovedUsersToRoleLists();
  return findById() || (DB.get('accessRequests', []) || []).find(x =>
    x && x.status === 'approved' && typeof x.nick === 'string' &&
    portalNickKey(x.nick) === portalNickKey(merged.nick)) || null;
}

const R_ARROW_TOKEN_KEY = 'gosPortal_rArrowToken';
const R_ARROW_SERVER_ID_KEY = 'gosPortal_rArrowServerId';
const R_ARROW_DEFAULT_SERVER_ID = '30';
const R_ARROW_LEGACY_CONFIG_KEY = DB_CONFIG.storagePrefix + 'rArrowConfig';

function getRArrowToken() {
  try {
    return String(localStorage.getItem(R_ARROW_TOKEN_KEY) || '').trim();
  } catch (e) {
    console.error('[r-arrow] Не удалось прочитать API-токен из localStorage:', e);
    return '';
  }
}

function getRArrowConfig() {
  try {
    let serverId = localStorage.getItem(R_ARROW_SERVER_ID_KEY) || '';
    const legacyRaw = localStorage.getItem(R_ARROW_LEGACY_CONFIG_KEY);
    if (legacyRaw) {
      try {
        const legacyConfig = JSON.parse(legacyRaw);
        if (!serverId && legacyConfig && typeof legacyConfig.serverId === 'string') {
          serverId = legacyConfig.serverId;
        }
        if (legacyConfig && Object.prototype.hasOwnProperty.call(legacyConfig, 'apiToken')) {
          console.info('[r-arrow] Удалён токен из устаревшей настройки; сохраните ключ заново через интерфейс.');
        }
      } catch (e) {
        console.error('[r-arrow] Не удалось разобрать устаревшие настройки API:', e);
      }
      localStorage.removeItem(R_ARROW_LEGACY_CONFIG_KEY);
    }
    serverId = String(serverId || '').trim();
    // Старые версии автоматически сохраняли '1' как значение по умолчанию —
    // заменяем его на сервер Love (30), если пользователь не выбрал другой сервер.
    if (!serverId || serverId === '1') serverId = R_ARROW_DEFAULT_SERVER_ID;
    localStorage.setItem(R_ARROW_SERVER_ID_KEY, serverId);
    return { serverId, hasToken: Boolean(getRArrowToken()) };
  } catch (e) {
    console.error('[r-arrow] Не удалось прочитать настройки API из localStorage:', e);
    return { serverId: R_ARROW_DEFAULT_SERVER_ID, hasToken: Boolean(getRArrowToken()) };
  }
}

function getRArrowProxyHeaders() {
  const headers = { Accept: 'application/json' };
  const token = getRArrowToken();
  if (token) headers['X-R-Arrow-Token'] = token;
  return headers;
}

async function requestRArrow(action, params) {
  const proxyParams = new URLSearchParams({ action, ...params });
  try {
    const proxyResponse = await fetch('/.netlify/functions/r-arrow?' + proxyParams.toString(), {
      headers: getRArrowProxyHeaders(),
      cache: 'no-store'
    });
    if (proxyResponse.status !== 404 && proxyResponse.status !== 405) return proxyResponse;
    console.warn('[r-arrow] Netlify function is unavailable here; trying the direct API.');
  } catch (error) {
    console.warn('[r-arrow] Netlify function request failed; trying the direct API:', error);
  }

  const endpoint = action === 'check' ? '/access/check' : '/leaders/social';
  const headers = { Accept: 'application/json' };
  const token = getRArrowToken();
  if (token) headers.Authorization = 'Bearer ' + token;
  return fetch('https://r-arrow.ru/api/v1' + endpoint + '?' +
    new URLSearchParams(params).toString(), {
    headers,
    cache: 'no-store'
  });
}

async function checkRArrowAccess(nick) {
  const { serverId } = getRArrowConfig();
  if (!/^[1-9]\d*$/.test(serverId)) {
    console.error('[r-arrow] Некорректный server_id; access check skipped.');
    return null;
  }
  try {
    const response = await requestRArrow('check', { server_id: serverId, nick });
    const payload = await response.json();
    if (!response.ok) {
      console.error('[r-arrow] Access check failed (HTTP ' + response.status + '):', payload && payload.error);
      return null;
    }
    return payload && payload.data && typeof payload.data === 'object' ? payload.data : payload;
  } catch (e) {
    console.error('[r-arrow] Access check unavailable; application will stay pending:', e);
    return null;
  }
}

function normalizeVkUrl(value) {
  let text = String(value || '').trim();
  if (!text) return '';
  if (/^\d+$/.test(text)) return 'https://vk.com/id' + text;
  if (text.startsWith('@')) {
    text = 'https://vk.com/' + text.slice(1);
  } else if (/^http:\/\//i.test(text)) {
    return '';
  } else if (!/^https:\/\//i.test(text)) {
    if (/^(?:www\.)?vk\.(?:com|ru)(?:[/?#]|$)/i.test(text)) text = 'https://' + text;
    else return '';
  }
  try {
    const url = new URL(text);
    if (url.protocol !== 'https:' || url.username || url.password || url.port ||
        !['vk.ru', 'www.vk.ru', 'vk.com', 'www.vk.com'].includes(url.hostname.toLowerCase()) ||
        !url.pathname.split('/').some(Boolean)) return '';
    return url.href;
  } catch {
    return '';
  }
}

function normalizeDiscordContact(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  if (text.length > 100 || /[\u0000-\u001f\u007f]/.test(text)) return null;
  if (/^\d+$/.test(text)) return /^\d{17,20}$/.test(text) ? text : null;
  return /^[A-Za-z0-9._-]{2,32}(?:#[0-9]{4})?$/.test(text) ? text : null;
}

async function openUserContactsModal(id) {
  if (!hasPermission(state.user, 'can_edit_lists')) return toast('Нет прав редактировать списки.', 'err');
  const user = await findApprovedUserForAction(id);
  if (!user) return toast('Пользователь не найден', 'err');
  openModal(
    '<h3>Контакты пользователя</h3>' +
    '<p class="modal-sub">' + esc(user.nick) + '</p>' +
    '<form id="userContactsForm">' +
      '<label style="font-size:12px;color:var(--muted)">Discord ID</label>' +
      '<input type="text" id="userDiscordId" maxlength="100" value="' + esc(user.discord_id || '') + '" placeholder="Discord ID">' +
      '<label style="font-size:12px;color:var(--muted)">Ссылка ВКонтакте</label>' +
      '<input type="url" id="userVkUrl" maxlength="300" value="' + esc(user.vk_url || user.vk || '') + '" placeholder="https://vk.ru/id...">' +
      '<label style="font-size:12px;color:var(--muted)">Фракция</label>' +
      '<input type="text" id="userFraction" maxlength="100" value="' + esc(user.fraction || '') + '" placeholder="Фракция">' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
  );
  $('#cancelM')?.addEventListener('click', closeModal);
  $('#userContactsForm')?.addEventListener('submit', async e => {
    e.preventDefault();
    if (!hasPermission(state.user, 'can_edit_lists')) return toast('Нет прав редактировать списки.', 'err');
    const vkInput = $('#userVkUrl').value.trim();
    const vkUrl = normalizeVkUrl(vkInput);
    if (vkInput && !vkUrl) return toast('Укажите корректную HTTPS-ссылку vk.ru или vk.com.', 'err');
    const discord = clip($('#userDiscordId').value.trim(), 100);
    const contacts = {
      discord_id: discord,
      discord,
      vk_url: vkUrl,
      vk: vkUrl,
      fraction: clip($('#userFraction').value.trim(), 120)
    };
    const requests = DB.get('accessRequests', []);
    const target = requests.find(r => r && String(r.id) === String(user.id));
    if (target) Object.assign(target, contacts);
    if (await DB.set('accessRequests', requests) === false) return;
    const rosterSync = target ? await syncUserToRoleList(target) : { ok: true };
    closeModal();
    toast(rosterSync.ok ? 'Контакты сохранены' : 'Контакты сохранены, но список должностей обновился не полностью',
      rosterSync.ok ? 'ok' : 'err');
    render();
  });
}

function allUsersRowsHtml(list, canManage, canRevoke = canManage, canEditContacts = canManage) {
  const cols = canManage || canRevoke ? 7 : 6;
  if (!list.length) {
    return '<tr><td colspan="' + cols + '" style="text-align:center;color:var(--muted);padding:30px">Пользователи не найдены</td></tr>';
  }
  return list.map(r => {
    const meta = roleGroupInfo(r.role);
    const time = Number(r.time);
    const dateStr = Number.isFinite(time) && time > 0 ? new Date(time).toLocaleString('ru-RU') : '—';
    const discordId = String(r.discord_id || r.discord || '');
    const vkUrl = normalizeVkUrl(r.vk_url || r.vk);
    let actions = '';
    if (canManage || canRevoke) {
      if (isSeedAccountRecord(r)) {
        actions = '<td style="white-space:nowrap">' +
          (canEditContacts ? '<button type="button" class="btn btn-outline btn-sm contacts-edit-btn" data-id="' + esc(r.id) + '">Контакты</button> ' : '') +
          '<span class="badge violet" title="Служебный аккаунт создателя защищён от изменения роли и удаления">Защищённый аккаунт</span></td>';
      } else {
        actions = '<td style="white-space:nowrap"><div style="display:flex;gap:7px;flex-wrap:wrap">' +
          (canEditContacts
            ? '<button type="button" class="btn btn-outline btn-sm contacts-edit-btn" data-id="' + esc(r.id) + '">Контакты</button>'
            : '') +
          (canChangeApprovedUserRoles()
            ? '<button type="button" class="btn btn-outline btn-sm role-change-btn" data-id="' + esc(r.id) + '">Сменить роль</button>'
            : '') +
          (canRevoke ? '<button type="button" class="btn btn-danger btn-sm revoke-user-btn" data-id="' + esc(r.id) + '">Отозвать доступ</button>' : '') +
          '</div></td>';
      }
    }
    return '<tr data-user-id="' + esc(r.id) + '">' +
      '<td><div style="display:flex;align-items:center;gap:10px">' +
        '<div class="avatar" style="width:36px;height:36px;border-radius:10px;font-size:12px">' + esc(initials(r.nick)) + '</div>' +
        '<b style="font-family:Montserrat">' + esc(r.nick) + '</b></div></td>' +
      '<td><div style="font-weight:700;font-family:Montserrat;font-size:12.5px">' + esc(r.role) + '</div>' +
        '<span class="badge ' + meta.cls + '" style="margin-top:5px;padding:3px 9px;font-size:10.5px">' + esc(meta.group) + '</span></td>' +
      '<td>' + esc(r.fraction || '—') + '</td>' +
      '<td>' + (discordId
        ? '<button type="button" class="btn btn-outline btn-sm copy-discord-btn" data-discord-id="' + esc(discordId) + '" title="Скопировать Discord ID">' + esc(discordId) + '</button>'
        : '—') + '</td>' +
      '<td>' + (vkUrl
        ? '<a href="' + esc(vkUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(vkUrl) + '</a>'
        : 'Не указан') + '</td>' +
      '<td style="white-space:nowrap;color:var(--muted);font-size:12.5px">' + esc(dateStr) + '</td>' +
      actions + '</tr>';
  }).join('');
}

function paintAllUsers(root) {
  const tbody = root.querySelector('#allUsersBody');
  if (!tbody) return;
  const input = root.querySelector('#allUsersSearch');
  const query = (input ? input.value : '').trim().toLowerCase();
  const all = getAllApprovedUsers();
  const list = query ? all.filter(r => {
    const meta = roleGroupInfo(r.role);
    return [r.nick, r.role, meta.group, r.fraction, r.discord_id, r.discord, r.vk_url, r.vk]
      .some(v => String(v || '').toLowerCase().includes(query));
  }) : all;
  const canEditContacts = hasPermission(state.user, 'can_edit_lists');
  const canChangeRoles = canChangeApprovedUserRoles();
  const canRevoke = canRevokeOrDeleteUsers();
  const canManage = canEditContacts || canChangeRoles || canRevoke || hasPermission(state.user, 'can_add_delete');
  tbody.innerHTML = allUsersRowsHtml(list, canManage, canRevoke, canEditContacts);
  const count = root.querySelector('#allUsersCount');
  if (count) count.textContent = query
    ? 'Найдено: ' + list.length + ' из ' + all.length
    : 'Всего пользователей: ' + all.length;
  bindDiscordCopyButtons(tbody);
  if (!canManage) return;
  tbody.querySelectorAll('.contacts-edit-btn').forEach(btn => {
    btn.addEventListener('click', () => openUserContactsModal(btn.dataset.id));
  });
  tbody.querySelectorAll('.role-change-btn').forEach(btn => {
    btn.addEventListener('click', () => openRoleChangeModal(btn.dataset.id));
  });
  if (canRevoke) tbody.querySelectorAll('.revoke-user-btn').forEach(btn => {
    btn.addEventListener('click', () => revokeUserAccess(btn.dataset.id));
  });
}

function bindDiscordCopyButtons(root) {
  root.querySelectorAll('.copy-discord-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const discordId = btn.dataset.discordId || '';
      try {
        if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error('Clipboard API недоступен');
        await navigator.clipboard.writeText(discordId);
        toast('Discord скопирован', 'ok');
      } catch (e) {
        console.error('[Contacts] Не удалось скопировать Discord:', e);
        toast('Не удалось скопировать Discord. Выделите и скопируйте его вручную.', 'err');
      }
    });
  });
}

function renderAllUsers(root) {
  const canEditContacts = hasPermission(state.user, 'can_edit_lists');
  const canChangeRoles = canChangeApprovedUserRoles();
  const canRevoke = canRevokeOrDeleteUsers();
  const canManage = canEditContacts || canChangeRoles || canRevoke || hasPermission(state.user, 'can_add_delete');
  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.allUsers.title) + '</h2>' +
    '<p>Все одобренные пользователи портала. ' +
    (canManage
      ? canRevoke
        ? 'Вы можете менять роли и отзывать доступ — изменения сохраняются в Firebase.'
        : canEditContacts
          ? 'Вы можете работать с контактами — изменения сохраняются в Firebase.'
          : 'Вам доступны действия с пользователями согласно выданным правам.'
      : 'Просмотр списка пользователей.') +
    '</p></div>' +
    '<div class="ls-toolbar glass" style="flex-direction:row;align-items:center;flex-wrap:wrap;gap:12px">' +
      '<input type="text" id="allUsersSearch" placeholder="Поиск по нику или должности..." autocomplete="off" maxlength="100" style="flex:1;min-width:220px">' +
      '<span class="ls-count" id="allUsersCount"></span>' +
    '</div>' +
    '<div class="table-wrap"><table><thead><tr>' +
      '<th>Ник</th><th>Должность / группа</th><th>Фракция</th><th>Discord</th><th>ВКонтакте</th><th>Дата одобрения / регистрации</th>' +
      (canManage ? '<th>Действия</th>' : '') +
    '</tr></thead><tbody id="allUsersBody"></tbody></table></div>';
  const input = root.querySelector('#allUsersSearch');
  if (input) input.addEventListener('input', () => paintAllUsers(root));
  paintAllUsers(root);
}

async function openRoleChangeModal(id) {
  if (!canChangeApprovedUserRoles()) return toast('Нет прав на смену роли.', 'err');
  if (isPsCaAssistant()) {
    return toast('ПС ЦА не может менять или снимать роль существующего пользователя.', 'err');
  }
  const user = await findApprovedUserForAction(id);
  if (!user) return toast('Пользователь не найден', 'err');
  if (isSeedAccountRecord(user)) return toast('Роль защищённого аккаунта изменить нельзя', 'err');
  if (state.user && state.user.nick.toLowerCase() === user.nick.toLowerCase()) {
    return toast('Нельзя изменить роль собственного аккаунта', 'err');
  }
  const allowed = ROLES;
  if (!allowed.some(r => r.name === user.role)) return toast('Эту роль нельзя изменить через список', 'err');

  openModal(
    '<h3>Сменить роль</h3>' +
    '<p class="modal-sub">Пользователь: <b>' + esc(user.nick) + '</b></p>' +
    '<form id="allRoleForm">' +
      '<label style="font-size:12px;color:var(--muted)">Новая должность</label>' +
      '<select id="allRoleSelect">' + allowed.map(r =>
        '<option value="' + esc(r.name) + '"' + (r.name === user.role ? ' selected' : '') + '>' + esc(r.name) + ' — ' + esc(r.group) + '</option>'
      ).join('') + '</select>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
  );
  const cancel = $('#cancelM');
  if (cancel) cancel.addEventListener('click', closeModal);
  const form = $('#allRoleForm');
  if (!form) return;
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!canChangeApprovedUserRoles()) return toast('Нет прав на смену роли.', 'err');
    const newRole = $('#allRoleSelect')?.value || '';
    if (!allowed.some(r => r.name === newRole)) return toast('Выберите корректную должность', 'err');
    if (newRole === user.role) { closeModal(); return; }
    const latest = DB.get('accessRequests', []);
    const target = latest.find(x => x && String(x.id) === String(user.id));
    if (!target) return toast('Пользователь не найден', 'err');
    target.role = newRole;
    if (await DB.set('accessRequests', latest) === false) return;
    const rosterSynced = (await syncUserToRoleList(target)).ok;
    logAction('Изменил роль пользователя ' + user.nick + ': ' + user.role + ' → ' + newRole);
    if (!rosterSynced) logAction('Не удалось полностью обновить списки должностей для ' + target.nick);
    closeModal();
    toast(rosterSynced ? 'Роль пользователя обновлена' : 'Роль обновлена, но список должностей обновлён не полностью', rosterSynced ? 'ok' : 'err');
    render();
  });
}

async function revokeUserAccess(id) {
  if (!canRevokeOrDeleteUsers()) {
    return toast('У вас нет прав для отзыва доступа.', 'err');
  }
  const user = await findApprovedUserForAction(id);
  if (!user) return toast('Пользователь не найден', 'err');
  if (isSeedAccountRecord(user)) return toast('Доступ защищённого аккаунта отозвать нельзя', 'err');
  if (state.user && state.user.nick.trim().toLowerCase() === user.nick.trim().toLowerCase()) {
    return toast('Нельзя отозвать доступ у собственного аккаунта', 'err');
  }
  if (!await confirmModal('Отозвать доступ у ' + user.nick + '? Аккаунт будет удалён из всех списков и добавлен в исключения r-arrow.')) return;
  logAction('Отозвал доступ: ' + user.nick + ' (' + user.role + ')');
  const result = await removeUserEverywhere(user.nick);
  if (!result.ok) logAction('Не удалось полностью синхронизировать отзыв доступа ' + user.nick + ' с Firebase');
  toast(result.ok
    ? 'Доступ отозван, пользователь удалён из всех списков'
    : 'Пользователь удалён локально, но не все данные удалось сохранить в Firebase.',
  result.ok ? 'ok' : 'err');
}

/* ============================  ПОМОЩЬ МОДЕРАЦИИ (ПАНЕЛЬ)  ============================ */
function renderHelpDesk(root) {
  const items = (DB.get('helpRequests', []) || []).slice().sort((a, b) => b.time - a.time);
  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.helpDesk.title) + '</h2><p>Обращения пользователей с экрана входа.</p></div>' +
    (items.length ? items.map(h => {
      const isPasswordReset = h.type === 'password_reset';
      return '<div class="panel glass" data-id="' + esc(h.id) + '">' +
        '<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px">' +
        '<b style="font-family:Montserrat">' + esc(h.nick) + '</b>' +
        (isPasswordReset ? '<span class="badge violet">Восстановление пароля</span>' : '') +
        '<span class="status-pill ' + (h.status === 'open' ? 'pending' : 'approved') + '">' + (h.status === 'open' ? 'Открыт' : 'Отвечен') + '</span>' +
        '<span class="muted" style="font-size:11.5px">' + new Date(h.time).toLocaleString('ru-RU') + '</span></div>' +
        (isPasswordReset
          ? '<p style="font-size:13.5px;line-height:1.6;margin-bottom:12px">Discord для связи: <b>' + esc(h.discord || 'Не указан') + '</b></p>' +
            '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px"><button type="button" class="btn btn-primary btn-sm generate-reset-code">Сгенерировать код входа</button></div>'
          : '<p style="font-size:13.5px;line-height:1.6;margin-bottom:12px">' + esc(h.message) + '</p>') +
        (h.reply ? '<div style="font-size:13px;background:rgba(45,212,167,.08);border:1px solid rgba(45,212,167,.25);border-radius:10px;padding:10px 14px"><b style="color:var(--ok)">Ответ:</b> ' + esc(h.reply) + '</div>'
         : '<div style="display:flex;gap:8px"><input type="text" class="help-reply" maxlength="1000" placeholder="Ваш ответ..."><button class="btn btn-ok btn-sm send-reply">Ответить</button></div>') +
      '</div>';
    }).join('') : '<div class="panel glass empty-state">Обращений нет</div>');

  root.querySelectorAll('.panel[data-id]').forEach(panel => {
    const id = panel.dataset.id;
    panel.querySelector('.generate-reset-code')?.addEventListener('click', () => {
      generatePasswordResetCode(id);
    });
    panel.querySelector('.send-reply')?.addEventListener('click', () => {
      if (!hasFullAccess()) return;
      const text = clip(panel.querySelector('.help-reply').value.trim(), 1000);
      if (!text) return toast('Введите ответ', 'err');
      const list = DB.get('helpRequests', []);
      const h = list.find(x => String(x.id) === String(id));
      if (!h) return toast('Обращение не найдено', 'err');
      h.reply = text; h.status = 'answered'; DB.set('helpRequests', list);
      toast('Ответ отправлен', 'ok'); renderHelpDesk(root); updateNavBadges();
    });
  });
}

async function generatePasswordResetCode(helpRequestId) {
  if (!hasFullAccess()) return;
  if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
    return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
  }
  let result;
  try {
    result = await portalRequest('generate-reset-code', { requestId: helpRequestId });
  } catch (error) {
    return toast(error.message, 'err');
  }
  const code = result.code;
  const discord = normalizeDiscordContact(result.discord);
  if (!code || !discord) return toast('Сервер не вернул корректный код или контакт Discord.', 'err');

  openModal(
    '<h3>Одноразовый код входа</h3>' +
    '<p class="modal-sub">Передайте код игроку в Discord: <b>' + esc(discord) + '</b>. Код действует 30 минут и аннулирует предыдущий код этого ника.</p>' +
    '<input type="text" id="generatedPasswordResetCode" value="' + esc(code) + '" readonly aria-label="Одноразовый код">' +
    '<div class="modal-actions">' +
      '<button type="button" class="btn btn-outline" id="copyPasswordResetCode">Скопировать код</button>' +
      '<button type="button" class="btn btn-primary" id="closePasswordResetCode">Готово</button>' +
    '</div>'
  );
  $('#copyPasswordResetCode').addEventListener('click', async () => {
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error('Clipboard API недоступен');
      await navigator.clipboard.writeText(code);
      toast('Код скопирован', 'ok');
    } catch (error) {
      console.error('[PasswordRecovery] Не удалось скопировать одноразовый код:', error);
      const input = $('#generatedPasswordResetCode');
      input.select();
      toast('Не удалось скопировать автоматически. Код выделен для ручного копирования.', 'info');
    }
  });
  $('#closePasswordResetCode').addEventListener('click', closeModal);
}

/* ============================  НАСТРОЙКИ: РОЛИ И ПРАВА  ============================ */
function readRolePermissionsStore() {
  const stored = DB.get('rolePermissions', {});
  return isPlainObject(stored) ? { ...stored } : {};
}
function readUserPermissionsStore() {
  const stored = DB.get('userPermissions', {});
  return isPlainObject(stored) ? { ...stored } : {};
}
function userPermissionStateForNick(nick) {
  const key = portalNickKey(nick);
  const person = getAllApprovedUsers().find(u => portalNickKey(u.nick) === key);
  const roleState = currentRolePermissionMap(person ? person.role : '');
  const store = readUserPermissionsStore();
  const personal = store[key];
  if (isPlainObject(personal)) {
    for (const permKey of PERMISSION_KEYS) {
      if (typeof personal[permKey] === 'boolean') roleState[permKey] = personal[permKey];
    }
  }
  return roleState;
}
function permissionCheckboxHtml(className, perm, checked, disabled) {
  return '<label class="glass" style="display:flex;align-items:flex-start;gap:10px;padding:11px 12px;border-radius:12px;cursor:' +
    (disabled ? 'not-allowed;opacity:.72' : 'pointer') + '">' +
    '<input type="checkbox" class="' + className + '" data-perm-key="' + esc(perm.key) + '" style="width:auto;margin:3px 0 0"' +
    (checked ? ' checked' : '') + (disabled ? ' disabled' : '') + '>' +
    '<span style="line-height:1.4"><b style="font-size:13px">' + esc(perm.label) + '</b>' +
    '<br><small style="color:var(--muted);font-family:monospace">' + esc(perm.key) + '</small></span></label>';
}
function renderSettings(root) {
  if (!hasAccess('settings')) return;
  const activeTab = root.dataset.settingsTab === 'users' ? 'users' : 'roles';
  const selectedRole = ROLES.some(r => r.name === root.dataset.settingsRole)
    ? root.dataset.settingsRole
    : (ROLES.find(r => !FULL_ACCESS.includes(r.name)) || ROLES[0]).name;
  const rolePerms = currentRolePermissionMap(selectedRole);
  const roleIsFull = FULL_ACCESS.includes(selectedRole);
  const userStore = readUserPermissionsStore();
  const approvedUsers = getAllApprovedUsers();
  const userMap = new Map();
  approvedUsers.forEach(user => {
    if (user && typeof user.nick === 'string') userMap.set(portalNickKey(user.nick), user);
  });
  for (const key of Object.keys(userStore)) {
    if (!userMap.has(key)) userMap.set(key, { nick: key, role: 'Индивидуальные права' });
  }
  const userOptions = Array.from(userMap.values()).sort(compareRosterNicks);
  const selectedUserInput = String(root.dataset.settingsUser || '').trim();
  const selectedUserPerson = selectedUserInput
    ? approvedUsers.find(user => user && portalNickKey(user.nick) === portalNickKey(selectedUserInput))
    : null;
  const selectedUser = selectedUserPerson ? selectedUserPerson.nick : selectedUserInput;
  const selectedUserState = selectedUser ? userPermissionStateForNick(selectedUser)
    : Object.fromEntries(PERMISSION_KEYS.map(key => [key, false]));
  const specialKeys = Object.keys(userStore).filter(key => isPlainObject(userStore[key]));
  const specialRows = specialKeys.length
    ? specialKeys.map(key => {
      const flags = userStore[key];
      const enabledLabels = PERMISSION_DEFINITIONS
        .filter(perm => flags[perm.key] === true)
        .map(perm => perm.label);
      const person = approvedUsers.find(user => portalNickKey(user.nick) === key);
      const displayNick = person ? person.nick : key;
      return '<div class="glass" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px;border-radius:12px;margin-bottom:8px">' +
        '<div style="min-width:220px;flex:1"><b>' + esc(displayNick) + '</b>' +
          (person ? ' <span class="muted" style="font-size:12px">· ' + esc(person.role) + '</span>' : '') +
          '<div class="muted" style="font-size:12.5px;line-height:1.5;margin-top:4px">' +
            (enabledLabels.length ? esc(enabledLabels.join('; ')) : 'Все права отключены индивидуально') +
          '</div></div>' +
        '<div style="display:flex;gap:7px;flex-wrap:wrap">' +
          '<button type="button" class="btn btn-outline btn-sm" data-load-user-perm="' + esc(displayNick) + '">Открыть</button>' +
          '<button type="button" class="btn btn-danger btn-sm" data-reset-user-perm="' + esc(key) + '">Сбросить</button>' +
        '</div></div>';
    }).join('')
    : '<div class="muted" style="font-size:13px;padding:8px 0">Индивидуальные права пока никому не выданы.</div>';

  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.settings.title) + '</h2>' +
      '<p>Редактор ролей и индивидуальных прав. Изменения сохраняются в Firebase и сразу применяются к пользователям портала.</p></div>' +
    '<div class="panel glass">' +
      '<h3 style="margin-bottom:6px">Редактор ролей и индивидуальных прав</h3>' +
      '<p class="muted" style="font-size:13px;line-height:1.6">Базовые права задаются для должности, а индивидуальные права по нику имеют приоритет над правами роли. Роли FULL_ACCESS всегда имеют полный доступ.</p>' +
      '<div style="display:flex;gap:8px;flex-wrap:wrap;margin:14px 0">' +
        '<button type="button" class="btn btn-sm ' + (activeTab === 'roles' ? 'btn-primary' : 'btn-outline') + '" data-perm-tab="roles">Права по ролям</button>' +
        '<button type="button" class="btn btn-sm ' + (activeTab === 'users' ? 'btn-primary' : 'btn-outline') + '" data-perm-tab="users">Индивидуальные права по нику</button>' +
      '</div>' +
      (activeTab === 'roles'
        ? '<div>' +
            '<label style="font-size:12px;color:var(--muted)">Роль / должность</label>' +
            '<select id="rolePermRole">' + ROLES.map(role =>
              '<option value="' + esc(role.name) + '"' + (role.name === selectedRole ? ' selected' : '') + '>' +
                esc(role.name) + ' — ' + esc(role.group) + '</option>').join('') + '</select>' +
            '<p class="muted" style="font-size:12.5px;margin:8px 0 12px">' +
              (roleIsFull
                ? 'Эта роль входит в FULL_ACCESS: все права всегда включены и не могут быть ограничены.'
                : 'Отметьте базовые права роли. Индивидуальные права конкретного пользователя имеют приоритет.') +
            '</p>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-bottom:14px">' +
              PERMISSION_DEFINITIONS.map(perm => permissionCheckboxHtml(
                'role-perm-cb', perm, roleIsFull || rolePerms[perm.key], roleIsFull
              )).join('') +
            '</div>' +
            '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
              '<button type="button" class="btn btn-primary btn-sm" id="saveRolePerms"' + (roleIsFull ? ' disabled' : '') + '>Сохранить права роли</button>' +
              '<button type="button" class="btn btn-outline btn-sm" id="resetRolePerms"' + (roleIsFull ? ' disabled' : '') + '>Сбросить к базовым</button>' +
            '</div>' +
          '</div>'
        : '<div>' +
            '<label style="font-size:12px;color:var(--muted)">Пользователь из общего списка</label>' +
            '<select id="permUserSelect"><option value="">— выберите пользователя —</option>' + userOptions.map(user =>
              '<option value="' + esc(user.nick) + '"' + (portalNickKey(user.nick) === portalNickKey(selectedUser) ? ' selected' : '') + '>' +
                esc(user.nick) + ' — ' + esc(user.role || '') + '</option>').join('') + '</select>' +
            '<label style="font-size:12px;color:var(--muted);margin-top:10px">Или введите ник вручную</label>' +
            '<input type="text" id="permUserNick" maxlength="32" placeholder="Nick_Name" value="' + esc(selectedUser) + '" autocomplete="off">' +
            '<p id="permUserHint" class="muted" style="font-size:12.5px;margin:8px 0 12px">' +
              (selectedUser ? 'Показаны действующие права пользователя ' + esc(selectedUser) + ' (с учётом роли).' : 'Выберите пользователя или введите ник, чтобы настроить его индивидуальные права.') +
            '</p>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-bottom:14px">' +
              PERMISSION_DEFINITIONS.map(perm => permissionCheckboxHtml(
                'user-perm-cb', perm, selectedUserState[perm.key], !selectedUser
              )).join('') +
            '</div>' +
            '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px">' +
              '<button type="button" class="btn btn-primary btn-sm" id="saveUserPerms">Сохранить права</button>' +
              '<button type="button" class="btn btn-outline btn-sm" id="resetUserPerms">Сбросить индивидуальные права</button>' +
            '</div>' +
            '<h4 style="margin-bottom:10px">Пользователи с особыми правами</h4>' +
            '<div id="specialPermsList">' + specialRows + '</div>' +
          '</div>') +
    '</div>';

  root.querySelectorAll('[data-perm-tab]').forEach(button => {
    button.addEventListener('click', () => {
      root.dataset.settingsTab = button.dataset.permTab === 'users' ? 'users' : 'roles';
      renderSettings(root);
    });
  });

  if (activeTab === 'roles') {
    const roleSelect = root.querySelector('#rolePermRole');
    roleSelect?.addEventListener('change', () => {
      root.dataset.settingsRole = roleSelect.value;
      renderSettings(root);
    });
    root.querySelector('#saveRolePerms')?.addEventListener('click', async () => {
      if (!canManageRoles()) return toast('Нет прав управлять ролями и правами.', 'err');
      const role = roleSelect ? roleSelect.value : '';
      if (!ROLES.some(item => item.name === role)) return toast('Выберите корректную роль.', 'err');
      if (FULL_ACCESS.includes(role)) return toast('Роли FULL_ACCESS всегда имеют полный доступ.', 'info');
      const permissions = {};
      root.querySelectorAll('.role-perm-cb').forEach(cb => {
        permissions[cb.dataset.permKey] = Boolean(cb.checked);
      });
      const next = readRolePermissionsStore();
      next[role] = permissions;
      if (await DB.set('rolePermissions', next) === false) return;
      logAction('Обновил права роли: ' + role);
      toast('Права роли сохранены', 'ok');
      buildNav();
      render();
    });
    root.querySelector('#resetRolePerms')?.addEventListener('click', async () => {
      if (!canManageRoles()) return toast('Нет прав управлять ролями и правами.', 'err');
      const role = roleSelect ? roleSelect.value : '';
      if (!ROLES.some(item => item.name === role) || FULL_ACCESS.includes(role)) return;
      const next = readRolePermissionsStore();
      delete next[role];
      if (await DB.set('rolePermissions', next) === false) return;
      logAction('Сбросил права роли к базовым: ' + role);
      toast('Права роли сброшены к базовым', 'ok');
      buildNav();
      render();
    });
  } else {
    const userSelect = root.querySelector('#permUserSelect');
    const userNickInput = root.querySelector('#permUserNick');
    const hint = root.querySelector('#permUserHint');
    const fact = key => PERMISSION_DEFINITIONS.find(perm => perm.key === key)?.label || key;

    const updateUserCheckboxes = () => {
      const nick = userNickInput ? userNickInput.value.trim() : '';
      const stateForNick = nick ? userPermissionStateForNick(nick) : null;
      root.querySelectorAll('.user-perm-cb').forEach(cb => {
        cb.disabled = !nick;
        cb.checked = Boolean(stateForNick && stateForNick[cb.dataset.permKey]);
      });
      if (hint) {
        hint.textContent = nick
          ? 'Показаны действующие права пользователя ' + nick + ' (с учётом роли).'
          : 'Выберите пользователя или введите ник, чтобы настроить его индивидуальные права.';
      }
    };

    userSelect?.addEventListener('change', () => {
      if (!userNickInput) return;
      if (userSelect.value) userNickInput.value = userSelect.value;
      updateUserCheckboxes();
    });
    userNickInput?.addEventListener('input', updateUserCheckboxes);
    userNickInput?.addEventListener('change', updateUserCheckboxes);

    root.querySelector('#saveUserPerms')?.addEventListener('click', async () => {
      if (!canManageRoles()) return toast('Нет прав управлять ролями и правами.', 'err');
      const nick = clip(userNickInput ? userNickInput.value.trim() : '', 32);
      if (!NICK_PATTERN.test(nick)) return toast('Ник должен быть в формате Nick_Name, например Ivan_Petrov', 'err');
      const key = portalNickKey(nick);
      const permissions = {};
      root.querySelectorAll('.user-perm-cb').forEach(cb => {
        permissions[cb.dataset.permKey] = Boolean(cb.checked);
      });
      const next = readUserPermissionsStore();
      next[key] = permissions;
      if (await DB.set('userPermissions', next) === false) return;
      root.dataset.settingsUser = nick;
      logAction('Обновил индивидуальные права пользователя: ' + nick + ' (' +
        PERMISSION_DEFINITIONS.filter(perm => permissions[perm.key]).map(perm => fact(perm.key)).join('; ') + ')');
      toast('Индивидуальные права сохранены', 'ok');
      buildNav();
      render();
    });

    root.querySelector('#resetUserPerms')?.addEventListener('click', async () => {
      if (!canManageRoles()) return toast('Нет прав управлять ролями и правами.', 'err');
      const nick = clip(userNickInput ? userNickInput.value.trim() : '', 32);
      const key = portalNickKey(nick);
      if (!key) return toast('Укажите ник пользователя.', 'err');
      const next = readUserPermissionsStore();
      if (!Object.prototype.hasOwnProperty.call(next, key)) return toast('У пользователя нет индивидуальных прав.', 'info');
      delete next[key];
      if (await DB.set('userPermissions', next) === false) return;
      if (portalNickKey(root.dataset.settingsUser) === key) delete root.dataset.settingsUser;
      logAction('Сбросил индивидуальные права пользователя: ' + nick);
      toast('Индивидуальные права сброшены', 'ok');
      buildNav();
      render();
    });

    root.querySelectorAll('[data-load-user-perm]').forEach(button => {
      button.addEventListener('click', () => {
        root.dataset.settingsUser = button.dataset.loadUserPerm;
        renderSettings(root);
      });
    });
    root.querySelectorAll('[data-reset-user-perm]').forEach(button => {
      button.addEventListener('click', async () => {
        if (!canManageRoles()) return toast('Нет прав управлять ролями и правами.', 'err');
        const key = portalNickKey(button.dataset.resetUserPerm);
        if (!key) return;
        const next = readUserPermissionsStore();
        delete next[key];
        if (await DB.set('userPermissions', next) === false) return;
        if (portalNickKey(root.dataset.settingsUser) === key) delete root.dataset.settingsUser;
        logAction('Сбросил индивидуальные права пользователя: ' + (button.dataset.loadUserPerm || key));
        toast('Индивидуальные права сброшены', 'ok');
        buildNav();
        render();
      });
    });
  }
}

/* ============================  ЛОГИ ДЕЙСТВИЙ  ============================ */
function renderLogs(root) {
  const logs = DB.get('logs', []) || [];
  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.logs.title) + '</h2>' +
    '<p>Одобрение и отклонение заявок, изменения списков, графика и выговоров.</p></div>' +
    (logs.length
      ? '<div class="table-wrap"><table><thead><tr><th>Время</th><th>Nick_Name</th><th>Роль</th><th>Действие</th></tr></thead><tbody>' +
        logs.map(entry =>
          '<tr><td>' + esc(new Date(entry.time).toLocaleString('ru-RU')) + '</td>' +
          '<td>' + esc(entry.nick) + '</td>' +
          '<td>' + esc(entry.role) + '</td>' +
          '<td class="log-action">' + esc(entry.action) + '</td></tr>'
        ).join('') +
        '</tbody></table></div>'
      : '<div class="panel glass empty-state">Записей пока нет</div>');
}

/* ============================  СВЯЗЬ СО СЛЕДЯЩИМИ (ЧАТ)  ============================ */
function renderChat(root) {
  if (!state.user) return;
  const isAdmin = canEditAll();
  const isUser = !isAdmin; // Судья/Insp/Губернатор — создают тикеты
  const canWrite = canWriteContent();
  const tickets = (DB.get('chatTickets', []) || [])
    .filter(t => t && Array.isArray(t.messages) && (isAdmin || t.authorNick === state.user.nick))
    .slice().sort((a, b) => b.createdAt - a.createdAt);
  const active = tickets.find(t => t.id === state.currentTicket) || (isAdmin ? tickets[0] : null);

  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.chat.title) + '</h2>' +
    '<p>' + (isAdmin ? 'Обращения сотрудников и судей. Выберите тикет и ответьте.' : 'Напишите следящим — они ответят в этом окне.') + '</p></div>' +
    '<div class="chat-layout">' +
      '<div class="chat-list glass" id="ticketList">' +
        (isUser && canWrite ? '<button class="btn btn-primary btn-sm full-w" id="newTicket" style="margin-bottom:10px">+ Новое обращение</button>' : '') +
        (tickets.length ? tickets.map(t => {
          const unread = isUser ? t.messages.filter(m => m.from === 'admin' && !m.readByUser).length : 0;
          return '<div class="chat-ticket' + (active?.id === t.id ? ' active' : '') + '" data-id="' + esc(t.id) + '">' +
            (unread ? '<span class="t-unread">' + unread + '</span>' : '') +
            '<div class="t-name">' + esc(t.authorNick) + ' · ' + esc(t.authorRole) + '</div>' +
            '<div class="t-preview">' + esc(t.subject) + '</div></div>';
        }).join('') : '<div class="muted" style="font-size:12.5px;padding:10px">Обращений пока нет</div>') +
      '</div>' +
      '<div class="chat-window glass" id="chatWindow">' +
        (active ? renderChatWindow(active, isAdmin, canWrite) :
          '<div class="chat-empty">' + icon(NAV_ICONS.chat) + '<span>' +
            (!canWrite ? 'Отправка сообщений недоступна: нет права can_write' :
              isAdmin ? 'Выберите обращение слева' : 'Создайте новое обращение') +
          '</span></div>') +
      '</div>' +
    '</div>';

  $('#newTicket')?.addEventListener('click', newTicketModal);
  root.querySelectorAll('.chat-ticket').forEach(el =>
    el.addEventListener('click', () => { state.currentTicket = Number(el.dataset.id); renderChat(root); }));

  const input = $('#chatInput');
  if (input) {
    $('#sendMsg').addEventListener('click', sendChatMsg);
    input.addEventListener('keydown', e => { if (e.key === 'Enter') sendChatMsg(); });
    const msgs = $('#chatMsgs');
    msgs.scrollTop = msgs.scrollHeight;
    if (!isAdmin && active) {
      // Отмечаем прочитанными только сообщения этого тикета, не затрагивая остальные тикеты в БД
      const allTickets = DB.get('chatTickets', []);
      const mine = allTickets.find(t => t && t.id === active.id);
      let changed = false;
      if (mine && Array.isArray(mine.messages)) {
        mine.messages.forEach(m => {
          if (m && m.from === 'admin' && !m.readByUser) { m.readByUser = true; changed = true; }
        });
      }
      if (changed && canWrite) DB.set('chatTickets', allTickets);
    }
  }
}

function renderChatWindow(t, isAdmin, canWrite = true) {
  const myFrom = isAdmin ? 'admin' : 'user';
  return '<div class="chat-head">' + esc(t.authorNick) + ' · ' + esc(t.authorRole) +
    ' <span class="status-pill violet" style="margin-left:auto">' + esc(t.subject) + '</span></div>' +
    '<div class="chat-msgs" id="chatMsgs">' +
    (t.messages.length ? t.messages.map(m =>
      '<div class="msg ' + (m.from === myFrom ? 'mine' : 'theirs') + '">' +
      '<div class="msg-meta">' + esc(m.nick) + ' · ' + esc(m.role) + ' · ' + new Date(m.time).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) + '</div>' +
      esc(m.text) + '</div>'
    ).join('') : '<div class="muted" style="text-align:center">Сообщений нет</div>') + '</div>' +
    (canWrite
      ? '<div class="chat-input-row"><input type="text" id="chatInput" maxlength="1000" placeholder="Введите сообщение...">' +
        '<button class="btn btn-primary btn-sm" id="sendMsg">Отправить</button></div>'
      : '<div class="muted" style="padding:12px;text-align:center;font-size:13px">Отправка сообщений недоступна: нет права can_write.</div>');
}

function sendChatMsg() {
  if (!state.user || !canWriteContent()) return toast('Нет прав писать в чат.', 'err');
  const input = $('#chatInput');
  if (!input) return;
  const text = clip(input.value.trim(), 1000);
  if (!text) return;
  const tickets = DB.get('chatTickets', []);
  const t = tickets.find(x => x.id === state.currentTicket);
  if (!t || !Array.isArray(t.messages)) return;
  if (!hasFullAccess() && t.authorNick !== state.user.nick) return toast('Нет доступа к этому обращению', 'err');
  if (t.messages.length >= 500) return toast('Достигнут лимит сообщений в обращении (500)', 'err');
  if (!checkCooldown('chat')) return;
  t.messages.push({ from: canEditAll() ? 'admin' : 'user', nick: state.user.nick, role: state.user.role, text, time: Date.now() });
  DB.set('chatTickets', tickets);
  renderChat($('#mainContent'));
}

function newTicketModal() {
  if (!state.user || hasFullAccess()) return;
  if (!canWriteContent()) return toast('Нет прав писать в чат.', 'err');
  openModal(
    '<h3>Новое обращение к следящим</h3>' +
    '<form id="tForm"><input type="text" id="tSubject" maxlength="100" placeholder="Тема обращения" required>' +
    '<textarea id="tText" maxlength="1000" placeholder="Ваше сообщение..." required></textarea>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Создать</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#tForm').addEventListener('submit', e => {
    e.preventDefault();
    if (!state.user || hasFullAccess()) return;
    if (!canWriteContent()) return toast('Нет прав писать в чат.', 'err');
    const subject = clip($('#tSubject').value.trim(), 100);
    const text = clip($('#tText').value.trim(), 1000);
    if (!subject || !text) return toast('Заполните тему и сообщение', 'err');
    const tickets = DB.get('chatTickets', []);
    if (tickets.length >= 500) return toast('Достигнут лимит обращений (500)', 'err');
    if (!checkCooldown('chat')) return;
    const t = {
      id: nextId('tickets'), authorNick: state.user.nick, authorRole: state.user.role,
      subject, createdAt: Date.now(),
      messages: [{ from: 'user', nick: state.user.nick, role: state.user.role, text, time: Date.now() }]
    };
    tickets.push(t);
    DB.set('chatTickets', tickets);
    state.currentTicket = t.id;
    closeModal(); toast('Обращение создано', 'ok');
    renderChat($('#mainContent'));
  });
}

/* === ЕДИНАЯ СИНХРОНИЗАЦИЯ ВСЕХ ДАННЫХ С FIREBASE === */
function createCloudSync() {
  const POLL_INTERVAL_MS = 3000;
  const STALE_READ_GUARD_MS = 4000;
  const lastWriteTime = Object.create(null);
  const lastSeenJson = Object.create(null);
  const writeQueues = Object.create(null);
  const pendingWriteCounts = Object.create(null);
  let pollTimer = null;
  let isPolling = false;
  let started = false;
  let ready = false;
  let roleListsInitialized = false;
  let sessionToken = '';
  try {
    sessionToken = (localStorage.getItem('gosPortal_apiToken') || '').trim();
    if (!sessionToken) {
      const saved = JSON.parse(localStorage.getItem('gosPortal_session') || 'null');
      if (saved && typeof saved.token === 'string') sessionToken = saved.token.trim();
    }
  } catch (error) {
    console.error('[Portal API] Could not restore the session token:', error);
  }

  function setSessionToken(value) {
    sessionToken = typeof value === 'string' ? value.trim() : '';
    ready = false;
    try {
      if (sessionToken) {
        localStorage.setItem('gosPortal_apiToken', sessionToken);
        if (state.user) {
          const saved = JSON.parse(localStorage.getItem('gosPortal_session') || 'null');
          if (saved && typeof saved === 'object' && !Array.isArray(saved) &&
              saved.nick === state.user.nick) {
            saved.token = sessionToken;
            localStorage.setItem('gosPortal_session', JSON.stringify(saved));
          }
        }
      } else {
        localStorage.removeItem('gosPortal_apiToken');
      }
    } catch (error) {
      console.error('[Portal API] Could not persist the session token:', error);
    }
  }

  function expireSession() {
    if (state.user && lastLoginTime && Date.now() - lastLoginTime < LOGIN_SESSION_GRACE_MS) return false;
    const nick = state.user && state.user.nick;
    setSessionToken('');
    state.user = null;
    state.currentSection = 'dashboard';
    state.currentTicket = null;
    pendingSessionRestore = null;
    clearPendingLogin();
    try { localStorage.removeItem('gosPortal_session'); } catch {}
    closeModal();
    showScreen('authScreen');
    refreshLoginLocks();
    if (nick) toast('Сессия истекла или доступ отозван. Войдите снова.', 'err');
  }

  function restoreFirebaseArrays(value) {
    if (Array.isArray(value)) return value.map(restoreFirebaseArrays);
    if (!isPlainObject(value)) return value;
    const keys = Object.keys(value);
    if (keys.length && keys.every(key => /^(0|[1-9]\d*)$/.test(key))) {
      return keys.map(Number).sort((a, b) => a - b)
        .map(key => restoreFirebaseArrays(value[String(key)]))
        .filter(item => item !== null && item !== undefined);
    }
    return Object.fromEntries(keys.map(key => [key, restoreFirebaseArrays(value[key])]));
  }

  function normalizeCloudValue(key, value) {
    if (CLOUD_OBJECT_KEYS.includes(key)) {
      if (value === null || value === undefined) return { ok: true, value: {} };
      const restored = restoreFirebaseArrays(value);
      if (isPlainObject(restored)) return { ok: true, value: restored };
      console.error('[Firebase] Некорректный формат облачного раздела «' + key + '».');
      return { ok: false };
    }
    if (key === 'orgQuestionCategories' || key === 'lawsuitCategories') {
      const normalizeCategories = key === 'lawsuitCategories'
        ? normalizeLawsuitCategories
        : normalizeOrgQuestionCategories;
      if (value === null || value === undefined) {
        return {
          ok: true,
          value: normalizeCategories(DB.get(
            key,
            key === 'lawsuitCategories' ? deriveLawsuitCategories() : DEFAULT_ORG_QUESTION_CATEGORIES
          ))
        };
      }
      const restored = restoreFirebaseArrays(value);
      if (Array.isArray(restored)) {
        return { ok: true, value: normalizeCategories(restored) };
      }
      if (isPlainObject(restored) && Object.keys(restored).length === 0) {
        return { ok: true, value: [] };
      }
      console.error('[Firebase] Некорректный формат облачного раздела «' + key + '».');
      return { ok: false };
    }
    if (CLOUD_ARRAY_KEYS.includes(key)) {
      if (value === null || value === undefined) return { ok: true, value: [] };
      const restored = restoreFirebaseArrays(value);
      if (Array.isArray(restored)) return { ok: true, value: restored };
      if (isPlainObject(restored)) {
        return {
          ok: true,
          value: Object.entries(restored)
            .filter(([, item]) => item !== null && typeof item === 'object')
            .map(([id, item]) => item.id === undefined ? { ...item, id } : item)
        };
      }
      console.error('[Firebase] Некорректный формат облачного раздела «' + key + '».');
      return { ok: false };
    }
    if (key === 'announcements') {
      if (value === null || value === undefined) return { ok: true, value: '' };
      if (typeof value === 'string') return { ok: true, value };
      console.error('[Firebase] Некорректный формат облачного раздела «announcements».');
      return { ok: false };
    }
    if (key === 'nextIds') {
      if (value === null || value === undefined) return { ok: true, value: null };
      const restored = restoreFirebaseArrays(value);
      if (isPlainObject(restored)) return { ok: true, value: restored };
      console.error('[Firebase] Некорректный формат облачного раздела «nextIds».');
      return { ok: false };
    }
    return { ok: false };
  }

  function send(key, body) {
    const previous = writeQueues[key] || Promise.resolve(true);
    pendingWriteCounts[key] = (pendingWriteCounts[key] || 0) + 1;
    const request = previous.catch(() => false).then(async () => {
      try {
        await portalRequest('save', { key, value: JSON.parse(body) });
        lastSeenJson[key] = body;
        return true;
      } catch (e) {
        if (e.status === 401) expireSession();
        console.error('[Portal API] Не удалось сохранить раздел «' + key + '»:', e);
        toast(e.message || 'Изменения раздела «' + key + '» не сохранены.', 'err');
        return false;
      }
    });
    const queued = request.finally(() => {
      pendingWriteCounts[key] = Math.max(0, (pendingWriteCounts[key] || 1) - 1);
      if (writeQueues[key] === queued) delete writeQueues[key];
    });
    writeQueues[key] = queued;
    return queued;
  }

  function write(key, value) {
    if (!started || !CLOUD_KEYS.includes(key)) return Promise.resolve(true);
    if (!sessionToken) {
      toast('Войдите в портал, чтобы сохранять изменения.', 'err');
      return Promise.resolve(false);
    }
    if (!ready) {
      toast('Данные Firebase ещё загружаются. Изменения пока не сохранены.', 'info');
      return Promise.resolve(false);
    }
    let body;
    try {
      body = JSON.stringify(value);
    } catch (e) {
      console.error('[Firebase] Не удалось сериализовать раздел «' + key + '»:', e);
      toast('Не удалось подготовить раздел «' + key + '» для Firebase.', 'err');
      return Promise.resolve(false);
    }
    lastWriteTime[key] = Date.now();
    return send(key, body);
  }

  function protectReads(keys) {
    const protectedAt = Date.now();
    keys.forEach(key => {
      if (CLOUD_KEYS.includes(key)) lastWriteTime[key] = protectedAt;
    });
    return protectedAt;
  }

  async function pull() {
    if (isPolling) return false;
    if (!sessionToken) {
      ready = false;
      return false;
    }
    isPolling = true;
    const requestStartedAt = Date.now();
    let changed = false;
    let accessRequestsChanged = false;
    let rosterChanged = false;
    let orgQuestionCategoriesMissing = false;
    let lawsuitCategoriesMissing = false;
    try {
      const payload = await portalRequest('sync', {});
      const refreshedToken = responseSessionToken(payload);
      if (refreshedToken && refreshedToken !== sessionToken) {
        setSessionToken(refreshedToken);
      }
      const remote = payload.data;
      if (payload.pending === true) {
        const normalized = normalizeCloudValue('accessRequests', remote && remote.accessRequests);
        if (!normalized.ok) return false;
        const serialized = JSON.stringify(normalized.value);
        const localRaw = localStorage.getItem(DB_CONFIG.storagePrefix + 'accessRequests');
        if (localRaw !== serialized) writeLocalData('accessRequests', normalized.value);
        lastSeenJson.accessRequests = serialized;
        ready = true;
        checkPendingLogin();
        return true;
      }
      if (!isPlainObject(remote)) {
        console.error('[Portal API] Некорректный формат данных портала.');
        return false;
      }

      const data = remote;
      for (const key of CLOUD_KEYS) {
        const writtenAt = lastWriteTime[key] || 0;
        if (writtenAt > requestStartedAt || Date.now() - writtenAt < STALE_READ_GUARD_MS ||
            pendingWriteCounts[key]) continue;

        const cloudValue = Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null;
        if (cloudValue === null || cloudValue === undefined) {
          if (key === 'orgQuestionCategories') orgQuestionCategoriesMissing = true;
          if (key === 'lawsuitCategories') lawsuitCategoriesMissing = true;
        }
        const normalized = normalizeCloudValue(key, cloudValue);
        if (!normalized.ok) continue;
        const serialized = JSON.stringify(normalized.value);
        const localRaw = localStorage.getItem(DB_CONFIG.storagePrefix + key);
        const known = Object.prototype.hasOwnProperty.call(lastSeenJson, key)
          ? lastSeenJson[key]
          : localRaw;
        if (key === 'accessRequests' && (localRaw !== serialized || known !== serialized)) {
          accessRequestsChanged = true;
        }
        if (ROLE_ROSTER_SECTIONS.includes(key) && (localRaw !== serialized || known !== serialized)) {
          rosterChanged = true;
        }
        if (localRaw !== serialized) writeLocalData(key, normalized.value);
        if (known !== serialized) changed = true;
        lastSeenJson[key] = serialized;
      }

      ready = true;
      if (orgQuestionCategoriesMissing &&
          await DB.set('orgQuestionCategories', getOrgQuestionCategories()) === false) {
        console.error('[Firebase] Не удалось инициализировать категории вопросов в Firebase.');
      }
      if (lawsuitCategoriesMissing &&
          await DB.set('lawsuitCategories', getLawsuitCategories()) === false) {
        console.error('[Firebase] Не удалось инициализировать категории исков в Firebase.');
      }
      if (pendingSessionRestore) {
        const savedSession = pendingSessionRestore;
        pendingSessionRestore = null;
        enterApp(savedSession);
      }
      if (state.user && hasFullAccess()) {
        const revokedPrune = await pruneRevokedUsersFromPortal();
        if (revokedPrune.changed) {
          accessRequestsChanged = true;
          changed = true;
        }
        if (!revokedPrune.saved) {
          console.error('[Portal API] Не удалось удалить заблокированные аккаунты из списков.');
        }
        if (!roleListsInitialized || accessRequestsChanged || rosterChanged) {
          const synced = await syncApprovedUsersToRoleLists();
          if (synced) roleListsInitialized = true;
          else console.error('[Portal API] Не удалось синхронизировать списки должностей.');
        }
      }
      const pendingHandled = checkPendingLogin();
      const sessionValid = enforceCurrentSession();
      if (changed && state.user) {
        updateNavBadges();
        const active = document.activeElement;
        const isEditing = Boolean(active && typeof active.matches === 'function' &&
          active.matches('input, textarea, select'));
        if (!isEditing && !pendingHandled && sessionValid) render();
      }
      return true;
    } catch (e) {
      if (e.status === 401) {
        expireSession();
        return false;
      }
      console.error('[Portal API] Ошибка синхронизации данных:', e);
      return false;
    } finally {
      isPolling = false;
    }
  }

  function start() {
    if (started) return;
    started = true;
    pull();
    pollTimer = setInterval(pull, POLL_INTERVAL_MS);
  }

  return {
    write, pull, sync: pull, start, protectReads,
    getSessionToken: () => sessionToken,
    setSessionToken,
    isReady: () => ready
  };
}

/* ============================  СТАРТ  ============================ */
initializeProfileSettings();
$('#logoutBtn').addEventListener('click', logout);
$('#burger').addEventListener('click', () => {
  $('#sidebar').classList.toggle('open');
  $('#burger').classList.toggle('open');
});
CLOUD_SYNC = createCloudSync();
initAuthScreen();
CLOUD_SYNC.start();

