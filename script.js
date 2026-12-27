/* ============================================================================
   ГОС ПОРТАЛ — Arizona RP | script.js
   ============================================================================
   ХРАНЕНИЕ ДАННЫХ
   - Все рабочие разделы синхронизируются с Firebase Realtime Database:
       PUT /portalData/<section>.json — любое изменение раздела;
       GET /portalData.json — полная сверка каждые 3 секунды.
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

// Мастер-пароль Основателя не хранится в открытом виде: только PBKDF2-хэш и соль.
// Вход Основателя дополнительно защищён блокировкой после 5 неудачных попыток.
const FOUNDER_AUTH = Object.freeze({
  salt: '5f488f26d19aa87f1a943790435c4589',
  hash: '4d7e75ea2fd0c50e7beb8be120872c60537e39ad8bcc0e848bfea3ec18f6e5a0'
});

/* ВАЖНО О БЕЗОПАСНОСТИ ОБЛАКА:
   Портал работает с Realtime Database по REST API без Firebase Authentication,
   поэтому в правилах базы (Realtime Database → Rules) чтение и запись узла
   portalData должны быть разрешены (например, test mode). Это значит, что
   любой, кто знает URL базы, технически может читать и изменять данные,
   включая заявки и хэши паролей. Клиентская проверка ролей защищает только
   интерфейс. Для полноценной защиты нужны Firebase Auth + строгие Rules
   (или собственный backend / Cloud Functions), которые проверяют роль и
   владельца данных на сервере.
*/

/* =======================  КОНФИГУРАЦИЯ БАЗЫ ДАННЫХ  ======================= */
const DB_CONFIG = {
  // Префикс ключей localStorage: кэш данных, сессия и защита от перебора
  storagePrefix: 'gosPortal_'
};

const NICK_PATTERN = /^[A-Z][a-zA-Z]+_[A-Z][a-zA-Z]+$/;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // сессия действует 12 часов
const COOLDOWN_MS = 30_000;
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_HASH_ITERATIONS = 150_000; // PBKDF2-HMAC-SHA256, не менее 100 000 итераций
const PASSWORD_HASH_BITS = 256;
function hexToBytes(hex) {
  const clean = String(hex || '');
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean)) return null;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
const textHash = async (value, salt) => {
  // Соль хранится как 16 случайных байт в hex (32 символа)
  const saltBytes = hexToBytes(salt) || new TextEncoder().encode(String(salt));
  const keyMaterial = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(String(value)), 'PBKDF2', false, ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: PASSWORD_HASH_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    PASSWORD_HASH_BITS
  );
  return Array.from(new Uint8Array(derived), byte => byte.toString(16).padStart(2, '0')).join('');
};
function makeSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}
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
  { name: 'След. ЦА',             group: 'Высшая администрация / Следящие', full: true },
  { name: 'Губернатор',           group: 'Руководство',                     full: false },
  { name: 'Вице-губернатор',      group: 'Руководство',                     full: false },
  { name: 'Судья',                group: 'Судейская коллегия',              full: false },
  { name: 'Глава Insp',           group: 'Отдел инспекции',                 full: false },
  { name: 'Зам. Главы Insp',      group: 'Отдел инспекции',                 full: false },
  { name: 'Сотрудник отдела Insp',group: 'Отдел инспекции',                 full: false }
];

const FULL_ACCESS = ROLES.filter(r => r.full).map(r => r.name);
const GOVERNANCE_ROLES = ['Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp'];
const CHECK_REPORT_ROLES = [...FULL_ACCESS, 'Губернатор', 'Вице-губернатор', 'Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp'];

// Какой раздел какие роли видят
const SECTION_ACCESS = {
  lawsuits:    { title: 'Справочник по искам',  roles: [...FULL_ACCESS, 'Судья'],                              edit: true },
  checks:      { title: 'График проверок',      roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  checkReports:{ title: 'Отчётность по проверкам', roles: CHECK_REPORT_ROLES, edit: true },
  weeklyReports:{ title: 'Еженедельная отчётность', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES], edit: true },
  orgQuestions:{ title: 'Вопросы к проверкам организациям', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  judges:      { title: 'Список Судей',         roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья'], edit: true },
  insp:        { title: 'Список сотрудников Insp', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp'], edit: true },
  admins:      { title: 'Список Администрации', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья', 'Сотрудник отдела Insp'], edit: true },
  chat:        { title: 'Связь со следящими',   roles: ['Судья', ...GOVERNANCE_ROLES, 'Сотрудник отдела Insp', ...FULL_ACCESS], edit: true },
  accessReq:   { title: 'Заявки на доступ',     roles: FULL_ACCESS,                                            edit: true },
  strikeTasks: { title: 'Запрос задания на снятие выговора', roles: [...FULL_ACCESS, ...GOVERNANCE_ROLES, 'Судья'], edit: true },
  allUsers:    { title: 'Весь список',          roles: ROLES.map(r => r.name),                                 edit: true },
  helpDesk:    { title: 'Помощь модерации',     roles: FULL_ACCESS,                                            edit: true },
  logs:        { title: 'Логи действий',         roles: FULL_ACCESS,                                            edit: false }
};

const SIDEBAR_SECTION_ORDER = [
  'lawsuits', 'checks', 'checkReports', 'weeklyReports', 'orgQuestions',
  'judges', 'insp', 'admins', 'chat', 'accessReq', 'strikeTasks',
  'allUsers', 'helpDesk', 'logs'
];

const NAV_ICONS = {
  dashboard:  '<path d="M3 12l9-9 9 9"/><path d="M5 10v10h14V10"/>',
  lawsuits:   '<path d="M12 3v18"/><path d="M5 7l7-4 7 4v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10z"/>',
  checks:     '<path d="M8 2v4M16 2v4"/><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M3 10h18"/>',
  checkReports: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><path d="m9 10 2 2 4-4"/>',
  weeklyReports: '<path d="M3 4h18v17H3z"/><path d="M16 2v4M8 2v4M3 9h18M7 13h3M7 17h3M14 13h3"/>',
  orgQuestions: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2h6v2"/><path d="M9.5 10.5a2.5 2.5 0 0 1 5 .3c0 1.6-2.5 2-2.5 3.7"/><circle cx="12" cy="17.2" r="0.6" fill="currentColor"/>',
  judges:     '<path d="M12 3l2 5h5l-4 4 1.5 5.5L12 15l-4.5 2.5L9 12 5 8h5z"/>',
  insp:       '<circle cx="11" cy="7" r="4"/><path d="M4 21v-2a7 7 0 0 1 14 0v2"/><path d="M16 3l4 4M20 3l-4 4"/>',
  admins:     '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  chat:       '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  accessReq:  '<path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>',
  strikeTasks:'<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/>',
  allUsers:   '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3" cy="6" r="1"/><circle cx="3" cy="12" r="1"/><circle cx="3" cy="18" r="1"/>',
  helpDesk:   '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 0 1 5 .3c0 1.5-2.5 2-2.5 3.5"/><circle cx="12" cy="17" r="0.5" fill="currentColor"/>',
  logs:       '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>'
};

const WEEK_DAYS = ['Понедельник','Вторник','Среда','Четверг','Пятница','Суббота','Воскресенье'];
const CHECK_STATUSES = ['Запланирована','Проведяется','Проведена','Отменена'];

/* ============================  СЛОЙ ХРАНЕНИЯ  ============================ */
const CLOUD_KEYS = Object.freeze([
  'accessRequests', 'helpRequests', 'passwordResetCodes', 'lawsuits', 'checks', 'checkReports',
  'weeklyReports', 'orgQuestions',
  'judges', 'insp', 'admins', 'announcements', 'chatTickets', 'strikeTasks',
  'revokedUsers', 'logs', 'nextIds'
]);
const CLOUD_ROOT_URL = 'https://arizona-gos-portal-default-rtdb.firebaseio.com/portalData';
const CLOUD_ARRAY_KEYS = CLOUD_KEYS.filter(key => key !== 'announcements' && key !== 'nextIds');
const DB_ARRAY_KEYS = [...CLOUD_ARRAY_KEYS];
let CLOUD_SYNC = null;
function writeLocalData(key, value) {
  try {
    localStorage.setItem(DB_CONFIG.storagePrefix + key, JSON.stringify(value));
  } catch (e) {
    console.error('LocalStorage write failed:', e);
  }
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

const SEED = {
  accessRequests: [
    // Готовый аккаунт создателя: Samuel_Sung, роль «След. ЦА» (полный доступ).
    // Пароль не хранится в открытом виде: только PBKDF2-HMAC-SHA256, 150 000 итераций.
    { id: 3, nick: 'Samuel_Sung', role: 'След. ЦА', status: 'approved', time: Date.now() - 1800e3,
      passwordSalt: '41e2671d89a93a0edc188d3ddf2be19d',
      passwordHash: '5b47b54625d535615c2b489aa2a0183394332d1b1a0e08cad6fd93f8085d7328' }
  ],
  strikeTasks: [],
  helpRequests: [],
  passwordResetCodes: [],
  revokedUsers: [],
  checkReports: [],
  weeklyReports: [],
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
  nextIds: { access: 4, help: 2, lawsuits: 4, checks: 4, orgQuestions: 6, judges: 3, insp: 4, admins: 4, tickets: 2, logs: 1 }
};

function seedIfEmpty() {
  for (const key of Object.keys(SEED)) {
    const storageKey = DB_CONFIG.storagePrefix + key;
    if (localStorage.getItem(storageKey) === null) DB.set(key, SEED[key]);
  }
}

// Готовые аккаунты, которые должны существовать в любом браузере (в т.ч. после обновления с прежней версии).
// fullAccess: true сохраняет защищённый от удаления bootstrap-аккаунт Samuel_Sung.
const SEED_ACCOUNTS = [
  {
    nick: 'Samuel_Sung', role: 'След. ЦА', status: 'approved', fullAccess: true,
    passwordSalt: '41e2671d89a93a0edc188d3ddf2be19d',
    passwordHash: '5b47b54625d535615c2b489aa2a0183394332d1b1a0e08cad6fd93f8085d7328',
    // Фиксированное время: иначе при отсутствии аккаунта в облаке опрос каждые 3 секунды
    // добавлял бы его заново с новым time и без нужды перерисовывал экран.
    time: 1798267053240
  }
];

function ensureSeedAccounts() {
  const reqs = DB.get('accessRequests', []);
  if (!Array.isArray(reqs)) return false;
  let changed = false;
  for (const acc of SEED_ACCOUNTS) {
    const existing = reqs.find(r => r && typeof r.nick === 'string' && r.nick.toLowerCase() === acc.nick.toLowerCase());
    if (!existing) {
      // Постоянный id для стартового аккаунта, чтобы фоновый опрос не менял список без причины.
      const usedIds = new Set(reqs.map(r => r && r.id !== undefined && r.id !== null ? String(r.id) : ''));
      let seedId = 3;
      while (usedIds.has(String(seedId))) seedId++;
      reqs.push({
        id: seedId, nick: acc.nick, role: acc.role, status: acc.status,
        passwordSalt: acc.passwordSalt, passwordHash: acc.passwordHash, time: acc.time
      });
      changed = true;
    } else if (
      existing.status !== acc.status || existing.role !== acc.role ||
      existing.passwordSalt !== acc.passwordSalt || existing.passwordHash !== acc.passwordHash
    ) {
      existing.role = acc.role;
      existing.status = acc.status;
      existing.passwordSalt = acc.passwordSalt;
      existing.passwordHash = acc.passwordHash;
      changed = true;
    }
  }
  if (changed) DB.set('accessRequests', reqs);
  return changed;
}

seedIfEmpty();
ensureSeedAccounts();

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
const isHexString = (value, len) => typeof value === 'string' && value.length === len && /^[0-9a-f]+$/i.test(value);
const initials = nick => String(nick || '?').split('_')[0].slice(0, 2).toUpperCase();

// Проверяем объект пользователя из сессии: только известная роль и корректный ник.
// Служебный флаг test (старый служебный вход) больше не принимается.
function normalizeUser(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.test === true) return null;
  if (raw.exp !== undefined && (!Number.isFinite(Number(raw.exp)) || Number(raw.exp) <= Date.now())) return null;
  const nick = typeof raw.nick === 'string' ? raw.nick.trim() : '';
  const role = typeof raw.role === 'string' ? raw.role : '';
  const roleInfo = ROLES.find(r => r.name === role);
  if (!roleInfo || isRevokedUser(nick)) return null;
  const exp = Date.now() + SESSION_TTL_MS;
  // Сессия Основателя открывается мастер-паролем.
  if (raw.founder === true && nick === 'Founder' && role === 'Куратор ГОС') {
    return { nick: 'Founder', role, founder: true, exp };
  }
  if (!NICK_PATTERN.test(nick)) return null;
  // Сессия должна соответствовать одобренной заявке с тем же ником, ролью и корректным хэшем пароля
  const reqs = DB.get('accessRequests', []);
  if (!Array.isArray(reqs)) return null;
  const approved = reqs.find(r =>
    r && typeof r === 'object' && typeof r.nick === 'string' &&
    r.nick.toLowerCase() === nick.toLowerCase() && r.status === 'approved' && r.role === role &&
    isHexString(r.passwordSalt, 32) && isHexString(r.passwordHash, 64)
  );
  if (!approved) return null;
  return { nick: approved.nick, role: approved.role, exp };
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
  const cleanNick = String(nick || '').trim();
  const normalizedNick = cleanNick.toLowerCase();
  if (!normalizedNick) return { ok: false };

  const matchesNick = item => item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() === normalizedNick;
  const updates = {
    accessRequests: DB.get('accessRequests', []).filter(item => !matchesNick(item)),
    judges: DB.get('judges', []).filter(item => !matchesNick(item)),
    insp: DB.get('insp', []).filter(item => !matchesNick(item)),
    admins: DB.get('admins', []).filter(item => !matchesNick(item))
  };
  const revokedUsers = DB.get('revokedUsers', []);
  if (!revokedUsers.some(item =>
    typeof item === 'string' && item.trim().toLowerCase() === normalizedNick)) {
    revokedUsers.push(cleanNick);
  }

  const writes = [
    ...Object.entries(updates).map(([key, value]) => DB.set(key, value)),
    DB.set('revokedUsers', revokedUsers)
  ];
  render();
  const results = await Promise.all(writes);
  const ok = results.every(result => result !== false);
  if (!ok) console.error('[Access] Не удалось полностью удалить ' + cleanNick + ' из Firebase.');
  return { ok };
}

function icon(paths) {
  return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + paths + '</svg>';
}

/* ============================  ДОСТУП  ============================ */
const roleOf = nick => nick; // роль хранится в объекте пользователя
function hasAccess(section) { return state.user && SECTION_ACCESS[section].roles.includes(state.user.role); }
function canEditAll() { return state.user && FULL_ACCESS.includes(state.user.role); }
function hasFullAccess() { return Boolean(state.user && FULL_ACCESS.includes(state.user.role)); }
function canEditSection(sec) { return hasAccess(sec) && SECTION_ACCESS[sec].edit && canEditAll(); }
// Редактирование справочников доступно только полному доступу (Следящие, Основатель, seed-аккаунт создателя).
// Остальные роли, включая Губернатора и Вице-губернатора, работают в режиме просмотра и копирования.
function canEditLists() {
  return hasFullAccess();
}

/* ============================  ЗАЩИТА ОТ ПЕРЕБОРА ПАРОЛЕЙ  ============================ */
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_LOCK_MS = 5 * 60 * 1000;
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
    '<input type="password" id="founderPassword" maxlength="100" placeholder="Мастер-пароль" autocomplete="current-password" required>' +
    '<div id="founderModalErr" style="font-size:12.5px;color:#ff8fa3;min-height:18px;margin-top:4px"></div>' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary" id="founderSubmit">Войти</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#founderForm').addEventListener('submit', async e => {
    e.preventDefault();
    if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
      return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
    }
    const password = $('#founderPassword').value;
    const btn = $('#founderSubmit');
    const err = $('#founderModalErr');
    const remaining = getLoginLockRemaining(FOUNDER_GUARD_ID);
    if (remaining > 0) {
      closeModal(); refreshLoginLocks();
      return toast('Вход для Основателя заблокирован. Попробуйте через ' + formatLockTime(remaining), 'err');
    }
    if (!password || password.length > 100) {
      err.textContent = 'Введите мастер-пароль (до 100 символов).';
      return;
    }
    btn.disabled = true; btn.textContent = 'Проверка...';
    let ok = false;
    try {
      const hash = await textHash(password, FOUNDER_AUTH.salt);
      ok = hash === FOUNDER_AUTH.hash;
    } catch {
      btn.disabled = false; btn.textContent = 'Войти';
      err.textContent = 'Не удалось проверить пароль. Откройте сайт по HTTPS и обновите страницу.';
      return;
    }
    if (ok) {
      clearLoginGuard(FOUNDER_GUARD_ID);
      closeModal();
      enterApp({ nick: 'Founder', role: 'Куратор ГОС', founder: true });
      return toast('Вход Основателя выполнен: полный доступ', 'ok');
    }
    const guard = registerLoginFailure(FOUNDER_GUARD_ID, 'Founder', 'Основатель');
    refreshLoginLocks();
    if (guard.lockUntil > Date.now()) {
      closeModal();
      return toast('Вход для Основателя заблокирован на 5 минут', 'err');
    }
    btn.disabled = false; btn.textContent = 'Войти';
    err.textContent = 'Неверный мастер-пароль. Осталось попыток: ' + (LOGIN_MAX_ATTEMPTS - guard.attempts);
    $('#founderPassword').value = '';
    $('#founderPassword').focus();
  });
  setTimeout(() => $('#founderPassword')?.focus(), 0);
}

function initAuthScreen() {
  const sel = $('#applyRole');
  const groups = {};
  ROLES.filter(r => !r.full).forEach(r => { (groups[r.group] = groups[r.group] || []).push(r.name); });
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

  $('#applyForm').addEventListener('submit', async e => {
    e.preventDefault();
    if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
      return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
    }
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
    if (password.length < PASSWORD_MIN_LENGTH || password.length > 100) return toast('Пароль должен содержать от ' + PASSWORD_MIN_LENGTH + ' до 100 символов', 'err');
    if (!ROLES.some(r => !r.full && r.name === role)) return toast('Выберите должность из списка', 'err');
    const reqs = DB.get('accessRequests', []);
    if (reqs.length >= 500) return toast('Достигнут лимит заявок (500)', 'err');
    if (reqs.some(r => r && typeof r.nick === 'string' && r.nick.toLowerCase() === nick.toLowerCase() && r.status !== 'rejected'))
      return toast('Заявка с этим ником уже существует', 'err');
    if (!checkCooldown('access')) return;
    const passwordSalt = makeSalt();
    let passwordHash;
    try { passwordHash = await textHash(password, passwordSalt); }
    catch { return toast('Не удалось создать защищённый пароль. Откройте сайт по HTTPS и обновите страницу.', 'err'); }
    const accessCheck = await checkRArrowAccess(nick);
    const autoApproved = Boolean(accessCheck && accessCheck.has_access === true && accessCheck.disabled === false);
    const now = Date.now();
    const newReq = {
      id: now, nick, role, vk: cleanVkUrl, discord: cleanDiscord,
      passwordSalt, passwordHash, status: autoApproved ? 'approved' : 'pending', time: now
    };
    const latest = DB.get('accessRequests', []);
    latest.push(newReq);
    if (await DB.set('accessRequests', latest) === false) {
      // Разрешаем сразу повторить попытку, не дожидаясь 30-секундного кулдауна.
      localStorage.removeItem('gosPortal_cooldown_access');
      return;
    }
    if (autoApproved) {
      if (!(await clearRevokedUser(nick))) {
        const requests = DB.get('accessRequests', []);
        const savedRequest = requests.find(request => String(request.id) === String(newReq.id));
        if (savedRequest) {
          savedRequest.status = 'pending';
          await DB.set('accessRequests', requests);
        }
        console.error('[Access] Автоодобренная заявка сохранена, но не удалось снять блокировку ' + nick + '.');
        return toast('Заявка сохранена для ручной проверки, но не удалось снять блокировку.', 'err');
      }
      const rosterSynced = (await syncUserToRoleList(newReq)).ok;
      if (enterApp({ nick, role })) {
        toast(rosterSynced
          ? 'Доступ подтверждён через r-arrow. Добро пожаловать!'
          : 'Доступ подтверждён, но список должностей не удалось обновить.', rosterSynced ? 'ok' : 'err');
      } else {
        toast('Заявка одобрена, но автоматический вход не выполнен. Войдите с указанными ником и паролем.', 'err');
      }
      return;
    }
    // Сохраняем ожидание в localStorage: по нему фоновая проверка автоматически войдёт после одобрения.
    savePendingLogin({ nick, role });
    showPending({ nick, role });
    if (accessCheck === null) {
      toast('Автопроверка r-arrow недоступна; заявка отправлена на ручное рассмотрение.', 'info');
    }
  });

  $('#loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
      return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
    }
    const nick = clip($('#loginNick').value.trim(), 32);
    const password = $('#loginPassword').value;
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
    if (password.length > 100) {
      return failUserLogin(guardId, nick, 'Неверный ник или пароль.');
    }
    const reqs = DB.get('accessRequests', []).filter(r => r && typeof r === 'object' && typeof r.nick === 'string');
    const approved = reqs.find(r => r.nick.toLowerCase() === nick.toLowerCase() && r.status === 'approved');
    if (approved && isHexString(approved.passwordSalt, 32) && isHexString(approved.passwordHash, 64)) {
      let passwordHash;
      try { passwordHash = await textHash(password, approved.passwordSalt); }
      catch { return toast('Не удалось проверить пароль. Откройте сайт по HTTPS и обновите страницу.', 'err'); }
      if (passwordHash === approved.passwordHash.toLowerCase()) {
        clearLoginGuard(guardId);
        return enterApp({ nick: approved.nick, role: approved.role });
      }
      return failUserLogin(guardId, nick, 'Неверный ник или пароль.');
    }
    const pending = reqs.find(r => r.nick.toLowerCase() === nick.toLowerCase() && r.status === 'pending');
    if (pending && isHexString(pending.passwordSalt, 32) && isHexString(pending.passwordHash, 64)) {
      let passwordHash;
      try { passwordHash = await textHash(password, pending.passwordSalt); }
      catch { return toast('Не удалось проверить пароль. Откройте сайт по HTTPS и обновите страницу.', 'err'); }
      if (passwordHash === pending.passwordHash.toLowerCase()) {
        clearLoginGuard(guardId);
        return showPending({ nick: pending.nick, role: pending.role });
      }
      return failUserLogin(guardId, nick, 'Неверный ник или пароль.');
    }
    if (pending) return failUserLogin(guardId, nick, 'Неверный ник или пароль.');
    failUserLogin(guardId, nick, 'Неверный ник или пароль. Подайте заявку, если у вас ещё нет доступа.');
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
        '<label style="font-size:12px;color:var(--muted)">Одноразовый код</label>' +
        '<input type="text" id="passwordResetCode" maxlength="10" placeholder="GOS-492810" autocomplete="one-time-code" required>' +
        '<label style="font-size:12px;color:var(--muted)">Новый пароль (минимум 8 символов)</label>' +
        '<input type="password" id="passwordResetNewPassword" minlength="8" maxlength="100" autocomplete="new-password" required>' +
        '<div class="modal-actions"><button type="submit" class="btn btn-primary">Восстановить доступ и войти</button></div>' +
      '</form>' +
    '</div>'
  );

  $('#passwordResetRequestForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
      return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
    }
    const nick = clip($('#passwordResetNick').value.trim(), 32);
    const discordInput = $('#passwordResetDiscord').value.trim();
    const discord = normalizeDiscordContact(discordInput);
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    if (!discordInput || !discord) return toast('Укажите корректный Discord username или ID.', 'err');
    if (!checkCooldown('password_reset_' + nick.toLowerCase())) return;
    const requests = DB.get('helpRequests', []);
    if (requests.length >= 500) return toast('Достигнут лимит обращений (500)', 'err');
    const request = {
      id: nextId('help'),
      type: 'password_reset',
      nick,
      discord,
      message: 'Запрос восстановления пароля через Discord.',
      status: 'open',
      time: Date.now(),
      reply: ''
    };
    requests.push(request);
    if (await DB.set('helpRequests', requests) === false) {
      localStorage.removeItem('gosPortal_cooldown_password_reset_' + nick.toLowerCase());
      return;
    }
    recoveryNick = nick;
    $('#passwordResetRequestForm').classList.add('hidden');
    $('#passwordResetStep2').classList.remove('hidden');
    $('#passwordResetCode').focus();
  });

  $('#passwordResetCompleteForm').addEventListener('submit', async event => {
    event.preventDefault();
    const password = $('#passwordResetNewPassword').value;
    if (password.length < PASSWORD_MIN_LENGTH || password.length > 100) {
      return toast('Пароль должен содержать от ' + PASSWORD_MIN_LENGTH + ' до 100 символов.', 'err');
    }
    await completePasswordRecovery(
      recoveryNick,
      $('#passwordResetCode').value.trim().toUpperCase(),
      password
    );
  });
}

async function completePasswordRecovery(nick, code, newPassword) {
  if (!CLOUD_SYNC || !CLOUD_SYNC.isReady()) {
    return toast('Данные Firebase ещё загружаются. Попробуйте снова через несколько секунд.', 'info');
  }
  if (!NICK_PATTERN.test(nick) || !/^GOS-\d{6}$/.test(code)) {
    return toast('Проверьте Nick_Name и формат кода GOS-123456.', 'err');
  }
  const guardId = loginGuardId(nick);
  const remainingLock = getLoginLockRemaining(guardId);
  if (remainingLock > 0) {
    refreshLoginLocks();
    return toast('Слишком много попыток. Попробуйте через ' + formatLockTime(remainingLock), 'err');
  }
  if (isRevokedUser(nick)) {
    return toast('Для этого ника нет активного доступа. Обратитесь к следящему.', 'err');
  }

  const resetCodes = DB.get('passwordResetCodes', []);
  const resetRecord = resetCodes.find(item =>
    item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() === nick.toLowerCase());
  if (!resetRecord || !Number.isFinite(Number(resetRecord.expiresAt)) ||
      Number(resetRecord.expiresAt) <= Date.now() ||
      !isHexString(resetRecord.salt, 32) || !isHexString(resetRecord.codeHash, 64)) {
    return failUserLogin(guardId, nick, 'Код неверный или срок его действия истёк.');
  }
  let suppliedHash;
  try { suppliedHash = await textHash(code, resetRecord.salt); }
  catch {
    return toast('Не удалось проверить код. Откройте сайт по HTTPS и попробуйте снова.', 'err');
  }
  if (suppliedHash !== resetRecord.codeHash.toLowerCase()) {
    return failUserLogin(guardId, nick, 'Код неверный или срок его действия истёк.');
  }

  let latestRequests = DB.get('accessRequests', []);
  const account = latestRequests.find(item =>
    item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() === nick.toLowerCase() &&
    item.status === 'approved');
  if (!account || !ROLES.some(item => item.name === account.role) || isRevokedUser(nick)) {
    return toast('Для этого ника нет активного доступа. Обратитесь к следящему.', 'err');
  }

  const newSalt = makeSalt();
  let passwordHash;
  try { passwordHash = await textHash(newPassword, newSalt); }
  catch {
    return toast('Не удалось защитить новый пароль. Откройте сайт по HTTPS и попробуйте снова.', 'err');
  }

  const remainingCodes = resetCodes.filter(item => item !== resetRecord);
  if (await DB.set('passwordResetCodes', remainingCodes) === false) {
    return toast('Не удалось подтвердить одноразовый код в Firebase. Попробуйте снова.', 'err');
  }
  latestRequests = DB.get('accessRequests', []);
  const latestAccount = latestRequests.find(item =>
    item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() === nick.toLowerCase() &&
    item.status === 'approved');
  if (!latestAccount || !ROLES.some(item => item.name === latestAccount.role) || isRevokedUser(nick)) {
    if (await DB.set('passwordResetCodes', resetCodes) === false) {
      console.error('[PasswordRecovery] Не удалось восстановить код после изменения учётной записи.');
    }
    return toast('Доступ изменился во время восстановления. Обратитесь к следящему.', 'err');
  }
  latestAccount.passwordSalt = newSalt;
  latestAccount.passwordHash = passwordHash;
  if (await DB.set('accessRequests', latestRequests) === false) {
    if (await DB.set('passwordResetCodes', resetCodes) === false) {
      console.error('[PasswordRecovery] Не удалось восстановить код после ошибки сохранения пароля.');
    }
    return toast('Не удалось сохранить новый пароль в Firebase. Попробуйте снова.', 'err');
  }

  clearLoginGuard(guardId);
  closeModal();
  if (!enterApp({ nick: latestAccount.nick, role: latestAccount.role })) {
    return toast('Пароль изменён, но вход не выполнен. Войдите с новым паролем.', 'err');
  }
  toast('Доступ восстановлен. Вы вошли в портал.', 'ok');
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
  if (isRevokedUser(pending.nick)) return false;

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
    const ok = enterApp({ nick: mine.nick, role: mine.role, exp });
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
  if (state.user.founder === true && state.user.nick === 'Founder') return true;
  const reqs = DB.get('accessRequests', []);
  const valid = Array.isArray(reqs) && reqs.some(r =>
    r && typeof r === 'object' && typeof r.nick === 'string' &&
    r.nick.toLowerCase() === state.user.nick.toLowerCase() &&
    r.status === 'approved' && r.role === state.user.role &&
    isHexString(r.passwordSalt, 32) && isHexString(r.passwordHash, 64)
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

function enterApp(rawUser) {
  if (CLOUD_SYNC && !CLOUD_SYNC.isReady()) return false;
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

function logout() {
  localStorage.removeItem('gosPortal_session');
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
  $('#helpForm').addEventListener('submit', e => {
    e.preventDefault();
    const help = DB.get('helpRequests', []);
    const nick = clip($('#helpNick').value.trim(), 32);
    const message = clip($('#helpText').value.trim(), 1000);
    if (!NICK_PATTERN.test(nick)) return toast('Проверьте формат ника Nick_Name', 'err');
    if (!message) return toast('Опишите проблему', 'err');
    if (help.length >= 500) return toast('Достигнут лимит обращений (500)', 'err');
    if (!checkCooldown('help')) return;
    const newHelp = { id: nextId('help'), nick, message, status: 'open', time: Date.now(), reply: '' };
    help.push(newHelp);
    DB.set('helpRequests', help);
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
  const weeklyReports = DB.get('weeklyReports', []);
  const pendingCount = (Array.isArray(reqList) ? reqList : []).filter(r => r && r.status === 'pending').length;
  const helpCount = (Array.isArray(helpList) ? helpList : []).filter(h => h && h.status === 'open').length;
  const strikeTaskCount = (Array.isArray(strikeTasks) ? strikeTasks : []).filter(task =>
    task && (task.status === 'На рассмотрении' ||
      (task.status === 'Выполняется' && task.proofReviewStatus === 'pending'))
  ).length;
  const weeklyReportCount = (Array.isArray(weeklyReports) ? weeklyReports : [])
    .filter(report => report && report.status === 'На проверке').length;
  document.querySelectorAll('.nav-item').forEach(el => {
    el.querySelector('.nav-badge')?.remove();
    let count = 0;
    if (el.dataset.key === 'accessReq' && hasAccess('accessReq')) count = pendingCount;
    if (el.dataset.key === 'helpDesk' && hasAccess('helpDesk')) count = helpCount;
    if (el.dataset.key === 'strikeTasks' && hasFullAccess()) count = strikeTaskCount;
    if (el.dataset.key === 'weeklyReports' && hasFullAccess()) count = weeklyReportCount;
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
    weeklyReports: renderWeeklyReports, orgQuestions: renderOrgQuestions, judges: renderStaff,
    insp: renderStaff, admins: renderStaff, chat: renderChat,
    accessReq: renderAccessRequests, strikeTasks: renderStrikeTasks,
    allUsers: renderAllUsers, helpDesk: renderHelpDesk, logs: renderLogs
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
      '<p class="muted" style="font-size:13.5px;line-height:1.7">Скачайте JSON со всеми шаблонами, графиками, списками и заявками или загрузите ранее сохранённый файл. Импорт заменит текущие данные этих разделов.</p>' +
      '<div class="backup-actions">' +
        '<button class="btn btn-primary btn-sm" id="exportData" type="button">Экспорт данных (JSON)</button>' +
        '<button class="btn btn-outline btn-sm" id="importData" type="button">Импорт данных</button>' +
        '<input type="file" id="importFile" accept="application/json,.json" hidden>' +
      '</div></div>' : '') +
    '<div class="panel glass"><div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap">' +
    '<h3>Объявления следящих</h3>' +
    (editable ? '<button class="btn btn-primary btn-sm" id="editAnnounce">Редактировать</button>' : '') + '</div>' +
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
      if (!hasFullAccess()) return;
      e.preventDefault();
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
      const categories = key === 'lawsuits' ? LAWSUIT_CATEGORIES : ORG_QUESTION_CATEGORIES;
      item = {
        id,
        title: title.value.trim(),
        category: categories.includes(category.value) ? category.value : 'Прочее',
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
      if (!Number.isFinite(strikes)) return bad;
      item = {
        id, nick: nick.value, role: role.value, vk: vk.value, discord: discord.value,
        strikes: Math.min(3, Math.max(0, Math.floor(strikes)))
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
      // Хэши и соли переносим, только если это корректные hex-строки (обычный экспорт их не содержит)
      if (raw.passwordSalt !== undefined || raw.passwordHash !== undefined) {
        if (!isHexString(raw.passwordSalt, 32) || !isHexString(raw.passwordHash, 64)) return bad;
        item.passwordSalt = raw.passwordSalt.toLowerCase();
        item.passwordHash = raw.passwordHash.toLowerCase();
      }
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
  if (!hasFullAccess()) return;
  if (!file) return;
  if (file.size > BACKUP_MAX_FILE_BYTES) {
    return toast('Файл слишком большой. Максимальный размер резервной копии — 2 МБ.', 'err');
  }
  const reader = new FileReader();
  reader.onerror = () => toast('Не удалось прочитать файл. Нужен JSON-экспорт портала.', 'err');
  reader.onload = async () => {
    if (!hasFullAccess()) return;
    let parsed;
    try { parsed = JSON.parse(String(reader.result || '')); }
    catch { return toast('Не удалось прочитать файл. Нужен JSON-экспорт портала.', 'err'); }
    const checked = validateBackupPayload(parsed);
    if (!checked.ok) return toast(checked.error, 'err');
    const data = checked.data;
    if (!await confirmModal('Текущие шаблоны, графики, списки и заявки будут заменены данными из файла. Продолжить?')) return;
    BACKUP_KEYS.forEach(key => { if (data[key] !== undefined) DB.set(key, data[key]); });
    // Гарантируем наличие аккаунта создателя (Samuel_Sung, «След. ЦА») даже в старых резервных копиях
    ensureSeedAccounts();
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
const LAWSUIT_CATEGORIES = ['Окружной суд', 'Верховный суд', 'Прочее'];
const LAWSUIT_FILTERS = ['Все', ...LAWSUIT_CATEGORIES];
let lawsuitQuery = '';
let lawsuitCategory = 'Все';
const ICON_PENCIL = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg>';
const ICON_TRASH = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg>';

function renderLawsuits(root, _section, keepFocus) {
  const items = DB.get('lawsuits', []) || [];
  const editable = canEditAll();
  const q = lawsuitQuery.trim().toLowerCase();
  const filtered = items.filter(l => {
    if (lawsuitCategory !== 'Все' && (l.category || 'Прочее') !== lawsuitCategory) return false;
    if (!q) return true;
    return (l.title || '').toLowerCase().includes(q) || (l.body || '').toLowerCase().includes(q);
  });
  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(SECTION_ACCESS.lawsuits.title) + '</h2>' +
    '<p>Шаблоны судебных постановлений и ответов для форума. Нажмите на карточку, чтобы раскрыть полный текст.</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addLawsuit">+ Добавить шаблон</button></div>' : '') + '</div>' +
    '<div class="ls-toolbar glass">' +
      '<input type="search" id="lsSearch" maxlength="100" placeholder="Поиск по названию или тексту..." value="' + esc(lawsuitQuery) + '">' +
      '<div class="filter-row">' + LAWSUIT_FILTERS.map(c =>
        '<button type="button" class="filter-chip' + (c === lawsuitCategory ? ' active' : '') + '" data-cat="' + esc(c) + '">' + esc(c) + '</button>'
      ).join('') + '</div>' +
      '<div class="ls-count">Найдено: ' + filtered.length + ' из ' + items.length + '</div>' +
    '</div>' +
    (filtered.length ? filtered.map(l => {
      const preview = String(l.body || '').split('\n').slice(0, 2).join('\n');
      return '<div class="acc-item glass ls-card" data-id="' + esc(l.id) + '">' +
        '<div class="ls-head">' +
          '<div class="ls-head-info">' +
            '<span class="badge violet">' + esc(l.category || 'Прочее') + '</span>' +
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
  openModal(
    '<h3>' + (existing ? 'Редактировать шаблон' : 'Новый шаблон') + '</h3>' +
    '<p class="modal-sub">Вставляйте длинные тексты с форума — все отступы и переносы строк сохранятся.</p>' +
    '<form id="lsForm">' +
    '<input type="text" id="lsTitle" maxlength="100" placeholder="Название шаблона (например: Принятие иска)" value="' + esc(existing?.title || '') + '" required>' +
    '<label style="font-size:12px;color:var(--muted)">Категория</label>' +
    '<select id="lsCategory">' + LAWSUIT_CATEGORIES.map(c => '<option' + (c === (existing?.category || 'Прочее') ? ' selected' : '') + '>' + c + '</option>').join('') + '</select>' +
    '<textarea id="lsBody" class="ls-textarea" rows="14" maxlength="10000" placeholder="Полный текст постановления или ответа..." required>' + esc(existing?.body || '') + '</textarea>' +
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
    const body = clip($('#lsBody').value, 10000);
    const rawCategory = $('#lsCategory').value;
    if (!title || !body.trim()) return toast('Заполните название и текст шаблона', 'err');
    const data = {
      title, body,
      category: LAWSUIT_CATEGORIES.includes(rawCategory) ? rawCategory : 'Прочее'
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
const ORG_QUESTION_CATEGORIES = ['Полиция LS', 'Больница LS', 'Правительство', 'Прочее'];
const ORG_QUESTION_FILTERS = ['Все', ...ORG_QUESTION_CATEGORIES];
let orgQuestionQuery = '';
let orgQuestionCategory = 'Все';

function renderOrgQuestions(root, _section, keepFocus) {
  const items = DB.get('orgQuestions', []) || [];
  const editable = canEditAll();
  const q = orgQuestionQuery.trim().toLowerCase();
  const filtered = items.filter(item => {
    if (orgQuestionCategory !== 'Все' && (item.category || 'Прочее') !== orgQuestionCategory) return false;
    if (!q) return true;
    return (item.title || '').toLowerCase().includes(q) || (item.body || '').toLowerCase().includes(q);
  });
  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(SECTION_ACCESS.orgQuestions.title) + '</h2>' +
    '<p>Вопросы для проверок организаций: полиции, больницы и правительства. Нажмите на карточку, чтобы раскрыть полный текст.</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addOrgQuestion">+ Добавить вопрос</button></div>' : '') + '</div>' +
    '<div class="ls-toolbar glass">' +
      '<input type="search" id="oqSearch" maxlength="100" placeholder="Поиск по вопросам..." value="' + esc(orgQuestionQuery) + '">' +
      '<div class="filter-row">' + ORG_QUESTION_FILTERS.map(c =>
        '<button type="button" class="filter-chip' + (c === orgQuestionCategory ? ' active' : '') + '" data-cat="' + esc(c) + '">' + esc(c) + '</button>'
      ).join('') + '</div>' +
      '<div class="ls-count">Найдено: ' + filtered.length + ' из ' + items.length + '</div>' +
    '</div>' +
    (filtered.length ? filtered.map(item => {
      const preview = String(item.body || '').split('\n').slice(0, 2).join('\n');
      return '<div class="acc-item glass ls-card" data-id="' + esc(item.id) + '">' +
        '<div class="ls-head">' +
          '<div class="ls-head-info">' +
            '<span class="badge violet">' + esc(item.category || 'Прочее') + '</span>' +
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

function orgQuestionModal(existing) {
  if (!hasFullAccess()) return;
  openModal(
    '<h3>' + (existing ? 'Редактировать вопрос' : 'Новый вопрос') + '</h3>' +
    '<p class="modal-sub">Вопросы и памятки для проверок организаций — все отступы и переносы строк сохранятся.</p>' +
    '<form id="oqForm">' +
    '<input type="text" id="oqTitle" maxlength="100" placeholder="Название вопроса (например: Проверка Полиции LS)" value="' + esc(existing?.title || '') + '" required>' +
    '<label style="font-size:12px;color:var(--muted)">Категория</label>' +
    '<select id="oqCategory">' + ORG_QUESTION_CATEGORIES.map(c => '<option' + (c === (existing?.category || 'Прочее') ? ' selected' : '') + '>' + c + '</option>').join('') + '</select>' +
    '<textarea id="oqBody" class="ls-textarea" rows="14" maxlength="10000" placeholder="Список вопросов и пояснений..." required>' + esc(existing?.body || '') + '</textarea>' +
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
    const body = clip($('#oqBody').value, 10000);
    const rawCategory = $('#oqCategory').value;
    if (!title || !body.trim()) return toast('Заполните название и текст вопроса', 'err');
    const data = {
      title, body,
      category: ORG_QUESTION_CATEGORIES.includes(rawCategory) ? rawCategory : 'Прочее'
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
  const editable = canEditLists();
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
      day, fraction: clip($('#cFraction').value.trim(), 100),
      time: clip($('#cTime').value.trim(), 100), insp: clip($('#cInsp').value.trim(), 100), status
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
const WEEKLY_REPORT_STATUSES = ['На проверке', 'Проверено', 'На доработку'];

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
  return hasFullAccess() || Boolean(state.user && report &&
    typeof report.authorNick === 'string' &&
    report.authorNick.toLowerCase() === state.user.nick.toLowerCase());
}

function renderCheckReports(root) {
  if (!hasAccess('checkReports')) return;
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
            (!weekArchive ? '<button type="button" class="btn btn-primary btn-sm" id="addCheckReport">Добавить отчёт / проверку</button>' : '') +
            (hasFullAccess() ? '<button type="button" class="btn btn-outline btn-sm" id="closeCheckReportWeek"' +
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
                const actions = !weekArchive && canEditCheckReport(report)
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
    if (!hasFullAccess()) return;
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
      '<input type="text" id="checkReportOrganization" maxlength="150" value="' + esc(values.organization || '') + '" placeholder="Название любой организации" required>' +
      '<label style="font-size:12px;color:var(--muted)">Проверяющий</label>' +
      '<input type="text" id="checkReportInspector" maxlength="100" value="' + esc(values.inspector || state.user.nick) + '" required>' +
      '<label style="font-size:12px;color:var(--muted)">Оценка</label>' +
      '<select id="checkReportScore">' + REPORT_SCORES.map(score =>
        '<option value="' + score + '"' + (isReportScore(values.score) && Number(values.score) === score ? ' selected' : '') + '>' + score + '/5</option>').join('') + '</select>' +
      '<label style="font-size:12px;color:var(--muted)">Ссылка на доказательства / фрапс (HTTPS)</label>' +
      '<input type="text" id="checkReportEvidence" maxlength="1000" value="' + esc(values.evidence || '') + '" placeholder="https://..." >' +
      '<label style="font-size:12px;color:var(--muted)">Комментарий</label>' +
      '<textarea id="checkReportComment" maxlength="2000" placeholder="Комментарий к проверке...">' + esc(values.comment || '') + '</textarea>' +
      '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
      '<button type="submit" class="btn btn-primary">Сохранить отчёт</button></div></form>'
  );
  $('#cancelM')?.addEventListener('click', closeModal);
  $('#checkReportForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasAccess('checkReports') || (existing && !canEditCheckReport(existing))) return;
    if (getCurrentWeekPeriod().start !== period.start) {
      return toast('Неделя изменилась. Откройте форму заново для текущего периода.', 'err');
    }
    const latest = DB.get('checkReports', []);
    if (latest.some(item => item && item.kind === 'archive' && item.weekStart === period.start)) {
      return toast('Эта неделя уже закрыта для новых отчётов.', 'err');
    }
    const day = $('#checkReportDay').value;
    const organization = clip($('#checkReportOrganization').value.trim(), 150);
    const inspector = clip($('#checkReportInspector').value.trim(), 100);
    const score = Number($('#checkReportScore').value);
    const evidenceInput = clip($('#checkReportEvidence').value.trim(), 1000);
    const evidence = evidenceInput ? normalizeHttpsUrl(evidenceInput) : '';
    const comment = clip($('#checkReportComment').value.trim(), 2000);
    if (!WEEK_DAYS.includes(day) || !organization || !inspector ||
        !Number.isInteger(score) || !REPORT_SCORES.includes(score)) {
      return toast('Заполните организацию, проверяющего и корректную оценку.', 'err');
    }
    if (evidenceInput && !evidence) return toast('Ссылка на доказательства должна начинаться с https://.', 'err');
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

function renderWeeklyReports(root) {
  if (!hasAccess('weeklyReports')) return;
  const isModerator = hasFullAccess();
  const leaders = getAllApprovedUsers().filter(user => GOVERNANCE_ROLES.includes(user.role));
  if (!isModerator && state.user && !leaders.some(user =>
    user.nick.toLowerCase() === state.user.nick.toLowerCase())) {
    leaders.push({ nick: state.user.nick, role: state.user.role });
  }
  leaders.sort((a, b) => a.nick.localeCompare(b.nick, 'ru'));
  let selectedNick = isModerator ? (root.dataset.weeklyReportsNick || '') : state.user.nick;
  if (!leaders.some(user => user.nick.toLowerCase() === selectedNick.toLowerCase())) {
    selectedNick = leaders.length ? leaders[0].nick : '';
  }
  root.dataset.weeklyReportsNick = selectedNick;
  const selectedLeader = leaders.find(user => user.nick.toLowerCase() === selectedNick.toLowerCase());
  const allReports = DB.get('weeklyReports', []);
  const reports = (Array.isArray(allReports) ? allReports : [])
    .filter(report => report && typeof report.leaderNick === 'string' &&
      report.leaderNick.toLowerCase() === selectedNick.toLowerCase())
    .sort((a, b) => (Number(b.submittedAt) || 0) - (Number(a.submittedAt) || 0));
  const period = getCurrentWeekPeriod();
  const currentReport = reports.find(report => report.weekStart === period.start);
  const visibleLeaders = isModerator
    ? leaders
    : leaders.filter(leader => leader.nick.toLowerCase() === state.user.nick.toLowerCase());
  const tabs = visibleLeaders.map(leader =>
    '<button type="button" class="btn ' +
      (leader.nick.toLowerCase() === selectedNick.toLowerCase() ? 'btn-primary' : 'btn-outline') +
      '" data-weekly-leader="' + esc(leader.nick) + '">' + esc(leader.nick) + ' · ' + esc(leader.role) + '</button>'
  ).join('');
  const formHtml = !isModerator && selectedLeader &&
    (!currentReport || currentReport.status === 'На доработку')
    ? renderWeeklyReportForm(currentReport, period)
    : (!isModerator && currentReport && currentReport.status === 'На проверке'
      ? '<div class="panel glass">Отчёт за эту неделю отправлен и ожидает проверки.</div>'
      : '');

  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.weeklyReports.title) + '</h2>' +
      '<p>Еженедельные отчёты руководителей и их проверка следящими.</p></div>' +
    '<div class="ls-toolbar glass" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">' +
      (tabs || '<span class="muted">Нет одобренных руководителей.</span>') + '</div>' +
    (selectedLeader ? '<h3 style="margin-bottom:12px">' + esc(selectedLeader.nick) + ' · ' + esc(selectedLeader.role) + '</h3>' : '') +
    formHtml +
    (reports.length ? reports.map(report => renderWeeklyReportCard(report, isModerator)).join('') :
      '<div class="panel glass empty-state">Еженедельных отчётов пока нет.</div>');

  root.querySelectorAll('[data-weekly-leader]').forEach(button => {
    button.addEventListener('click', () => {
      if (!hasFullAccess()) return;
      root.dataset.weeklyReportsNick = button.dataset.weeklyLeader;
      renderWeeklyReports(root);
    });
  });
  bindWeeklyReportForm(root, currentReport, period);
  root.querySelectorAll('.weekly-review-form').forEach(form => {
    form.querySelectorAll('[data-review-status]').forEach(button => {
      button.addEventListener('click', async () => {
        if (!hasFullAccess()) return;
        const status = button.dataset.reviewStatus;
        if (!['Проверено', 'На доработку'].includes(status)) return;
        const scoreValue = form.querySelector('.weekly-review-score').value;
        if (!/^[0-5]$/.test(scoreValue)) {
          return toast('Выставьте оценку от 0/5 до 5/5.', 'err');
        }
        const score = Number(scoreValue);
        const latest = DB.get('weeklyReports', []);
        const target = latest.find(report =>
          report && String(report.id) === String(form.dataset.reportId));
        if (!target) return toast('Отчёт не найден или уже изменён.', 'err');
        target.score = score;
        target.reviewerComment = clip(form.querySelector('.weekly-review-comment').value.trim(), 2000);
        target.status = status;
        target.reviewedBy = state.user.nick;
        target.reviewedAt = Date.now();
        target.updatedAt = Date.now();
        if (await DB.set('weeklyReports', latest) === false) return;
        logAction(status + ' еженедельный отчёт ' + target.leaderNick);
        toast(status === 'Проверено' ? 'Отчёт проверен.' : 'Отчёт отправлен на доработку.', 'ok');
        renderWeeklyReports(root);
        updateNavBadges();
      });
    });
  });
}

function renderWeeklyReportForm(existing, period) {
  const links = Array.isArray(existing?.evidenceLinks) ? existing.evidenceLinks.join('\n') : '';
  return '<form id="weeklyReportForm" class="panel glass" data-week-start="' + esc(period.start) + '" style="margin-bottom:14px">' +
    '<h3 style="margin-bottom:10px">' + (existing ? 'Отправить отчёт на доработку повторно' : 'Новый отчёт за неделю') + '</h3>' +
    '<label style="font-size:12px;color:var(--muted)">Период недели</label>' +
    '<input type="text" value="' + esc(formatReportDate(period.start) + ' — ' + formatReportDate(period.end)) + '" readonly>' +
    '<label style="font-size:12px;color:var(--muted)">Проделанная работа по пунктам</label>' +
    '<textarea class="weekly-report-work" maxlength="5000" placeholder="1. ...&#10;2. ..." required>' + esc(existing?.work || '') + '</textarea>' +
    '<label style="font-size:12px;color:var(--muted)">Ссылки на доказательства (HTTPS, по одной на строку)</label>' +
    '<textarea class="weekly-report-evidence" maxlength="3000" placeholder="https://..." required>' + esc(links) + '</textarea>' +
    '<button type="submit" class="btn btn-primary">' + (existing ? 'Отправить повторно' : 'Отправить еженедельный отчёт') + '</button></form>';
}

function renderWeeklyReportCard(report, isModerator) {
  const status = WEEKLY_REPORT_STATUSES.includes(report.status) ? report.status : 'На проверке';
  const badgeClass = status === 'Проверено' ? 'approved' : status === 'На доработку' ? 'rejected' : 'pending';
  const period = report.weekLabel || (formatReportDate(report.weekStart) + ' — ' + formatReportDate(report.weekEnd));
  return '<article class="panel glass" style="margin-bottom:12px">' +
    '<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">' +
      '<b>' + esc(period) + '</b><span class="status-pill ' + badgeClass + '">' + esc(status) + '</span>' +
      (isReportScore(report.score) ? '<span>Оценка: <b>' + esc(report.score) + '/5</b></span>' : '') +
    '</div>' +
    '<p style="white-space:pre-wrap;margin-top:10px"><b>Проделанная работа:</b><br>' + esc(report.work || '') + '</p>' +
    '<p style="margin-top:8px"><b>Доказательства:</b> ' + reportLinksHtml(report.evidenceLinks) + '</p>' +
    (report.reviewerComment ? '<p style="white-space:pre-wrap;margin-top:8px"><b>Комментарий следящего:</b> ' + esc(report.reviewerComment) + '</p>' : '') +
    (report.reviewedBy ? '<p class="muted" style="margin-top:6px">Проверил: ' + esc(report.reviewedBy) + '</p>' : '') +
    (isModerator ? '<form class="weekly-review-form" data-report-id="' + esc(report.id) + '" style="margin-top:12px">' +
      '<label style="font-size:12px;color:var(--muted)">Оценка</label>' +
      '<select class="weekly-review-score"><option value="" disabled' +
        (isReportScore(report.score) ? '' : ' selected') + '>Выберите балл</option>' +
        REPORT_SCORES.map(score => '<option value="' + score + '"' +
          (isReportScore(report.score) && Number(report.score) === score ? ' selected' : '') + '>' + score + '/5</option>').join('') +
      '</select>' +
      '<label style="font-size:12px;color:var(--muted)">Комментарий следящего</label>' +
      '<textarea class="weekly-review-comment" maxlength="2000" placeholder="Комментарий или рекомендации...">' +
        esc(report.reviewerComment || '') + '</textarea>' +
      '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
        '<button type="button" class="btn btn-ok btn-sm" data-review-status="Проверено">Проверено</button>' +
        '<button type="button" class="btn btn-outline btn-sm" data-review-status="На доработку">На доработку</button>' +
      '</div></form>' : '') +
    '</article>';
}

function bindWeeklyReportForm(root, existing, period) {
  const form = root.querySelector('#weeklyReportForm');
  if (!form) return;
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!state.user || hasFullAccess() || !hasAccess('weeklyReports') ||
        state.user.nick.toLowerCase() !== root.dataset.weeklyReportsNick.toLowerCase()) return;
    const currentPeriod = getCurrentWeekPeriod();
    if (form.dataset.weekStart !== currentPeriod.start || period.start !== currentPeriod.start) {
      return toast('Неделя изменилась. Обновите форму и отправьте отчёт за текущий период.', 'err');
    }
    const work = clip(form.querySelector('.weekly-report-work').value.trim(), 5000);
    const evidenceLinks = normalizeHttpsLinks(form.querySelector('.weekly-report-evidence').value);
    if (!work) return toast('Опишите проделанную работу.', 'err');
    if (!evidenceLinks) return toast('Укажите от 1 до 10 корректных HTTPS-ссылок, по одной на строку.', 'err');
    const cooldownKey = 'weeklyReport_' + state.user.nick.toLowerCase() + '_' + period.start;
    if (!checkCooldown(cooldownKey)) return;
    const latest = DB.get('weeklyReports', []);
    let target = existing
      ? latest.find(report => report && String(report.id) === String(existing.id))
      : null;
    const now = Date.now();
    if (target) {
      if (target.status !== 'На доработку' ||
          String(target.leaderNick || '').toLowerCase() !== state.user.nick.toLowerCase()) {
        return toast('Этот отчёт уже отправлен или недоступен для повторной отправки.', 'err');
      }
      Object.assign(target, {
        work, evidenceLinks, status: 'На проверке', score: null,
        reviewerComment: '', reviewedBy: '', reviewedAt: null, updatedAt: now, submittedAt: now
      });
    } else {
      if (latest.length >= 5000) return toast('Достигнут лимит еженедельных отчётов.', 'err');
      target = {
        id: reportId('weekly-report'),
        leaderNick: state.user.nick,
        leaderRole: state.user.role,
        weekStart: period.start,
        weekEnd: period.end,
        weekLabel: period.label,
        work, evidenceLinks,
        status: 'На проверке',
        score: null,
        reviewerComment: '',
        submittedAt: now,
        updatedAt: now
      };
      latest.push(target);
    }
    if (await DB.set('weeklyReports', latest) === false) {
      localStorage.removeItem('gosPortal_cooldown_' + cooldownKey);
      return;
    }
    logAction('Отправил еженедельный отчёт: ' + state.user.nick + ' (' + period.label + ')');
    toast('Еженедельный отчёт отправлен на проверку.', 'ok');
    renderWeeklyReports(root);
    updateNavBadges();
  });
}

/* ============================  СПИСКИ ПЕРСОНАЛА  ============================ */
const STAFF_CONFIG = {
  judges: { title: 'Список Судей', sub: 'Судейская коллегия портала.' },
  insp:   { title: 'Список сотрудников Insp', sub: 'Отдел инспекции.' },
  admins: { title: 'Список Администрации', sub: 'Высшая администрация и следящие.' }
};

const ROLE_ROSTER_SECTIONS = ['judges', 'insp', 'admins'];

function rosterSectionForRole(role) {
  if (role === 'Судья') return 'judges';
  if (['Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp'].includes(role)) return 'insp';
  if (FULL_ACCESS.includes(role)) return 'admins';
  return null;
}

async function syncUserToRoleList(userObj, persist = true) {
  if (!userObj || userObj.status !== 'approved' ||
      typeof userObj.nick !== 'string' || !userObj.nick.trim()) {
    return { ok: true, changed: false, sections: [] };
  }

  const normalizedNick = userObj.nick.trim().toLowerCase();
  if (isRevokedUser(normalizedNick)) {
    return { ok: false, changed: false, sections: [] };
  }
  const previousLists = Object.fromEntries(ROLE_ROSTER_SECTIONS.map(section =>
    [section, DB.get(section, [])]));
  const previousCards = ROLE_ROSTER_SECTIONS
    .flatMap(section => previousLists[section].filter(person =>
      person && typeof person.nick === 'string' && person.nick.toLowerCase() === normalizedNick));
  const previous = previousCards.find(person => person.vk || person.discord) || previousCards[0];
  const updatedLists = Object.fromEntries(ROLE_ROSTER_SECTIONS.map(section =>
    [section, previousLists[section].filter(person =>
      !person || typeof person.nick !== 'string' || person.nick.toLowerCase() !== normalizedNick)]));
  const section = rosterSectionForRole(userObj.role);

  if (section) {
    const discord = userObj.discord_id || userObj.discord ||
      (previousCards.find(person => person.discord) || {}).discord || '';
    const vk = userObj.vk_url || userObj.vk ||
      (previousCards.find(person => person.vk) || {}).vk || '';
    updatedLists[section].push({
      ...(previous || {}),
      id: previous && previous.id !== undefined ? previous.id : nextId(section, persist),
      nick: userObj.nick,
      role: userObj.role,
      vk: clip(String(vk), 100),
      discord: clip(String(discord), 100),
      strikes: Math.min(3, Math.max(0, Math.floor(Number(previous && previous.strikes) || 0)))
    });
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
  const approved = Array.isArray(users) ? users.filter(user =>
    user && user.status === 'approved' && !isRevokedUser(user.nick)) : [];
  for (const user of approved) {
    const result = await syncUserToRoleList(user, false);
    if (!result.ok) return false;
    result.sections.forEach(section => changedSections.add(section));
  }
  const writes = Array.from(changedSections, section => DB.set(section, DB.get(section, [])));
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
  const roleOptions = hasFullAccess() ? ROLES.map(r => r.name)
    : section === 'judges' ? ['Судья']
    : section === 'insp' ? ['Глава Insp', 'Зам. Главы Insp', 'Сотрудник отдела Insp']
    : FULL_ACCESS.concat(['Губернатор', 'Вице-губернатор']);

  root.innerHTML =
    '<div class="page-head" style="display:flex;flex-wrap:wrap;gap:10px"><div><h2>' + esc(cfg.title) + '</h2><p>' + esc(cfg.sub) + '</p></div>' +
    (editable ? '<div class="actions"><button class="btn btn-primary btn-sm" id="addPerson">+ Добавить запись</button></div>' : '') + '</div>' +
    '<div class="person-grid">' +
    (people.length ? people.map(p =>
      '<div class="person-card glass" data-id="' + esc(p.id) + '">' +
        '<div class="person-top"><div class="avatar">' + esc(initials(p.nick)) + '</div>' +
        '<div><div class="person-name">' + esc(p.nick) + '</div><div class="person-role">' + esc(p.role) + '</div></div></div>' +
        '<div class="person-meta">' +
          '<span>' + icon(NAV_ICONS.chat) + ' VK: ' + esc(p.vk || 'Не указан') + '</span>' +
          '<span>' + icon(NAV_ICONS.chat) + ' Discord: ' + esc(p.discord || '—') + '</span>' +
          '<span>Выговоры: <b class="strikes ' + (Number(p.strikes) >= 2 ? 'high' : Number(p.strikes) === 1 ? 'mid' : 'low') + '">' + esc(p.strikes || 0) + '/3</b></span>' +
        '</div>' +
        (editable ? '<div class="person-actions">' +
          '<span class="status-pill ' + ((p.strikes || 0) >= 3 ? 'rejected' : (p.strikes || 0) >= 1 ? 'pending' : 'approved') + '">' + ((p.strikes || 0) >= 3 ? 'Уволен' : 'Активен') + '</span>' +
          '<button class="btn btn-icon edit-p" title="Редактировать">' + '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg></button>' +
          '<button class="btn btn-icon danger del-p" title="Удалить">' + '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg></button>' +
        '</div>' : '') + '</div>'
    ).join('') : '<div class="panel glass empty-state" style="grid-column:1/-1">Список пуст</div>') + '</div>';

  if (!editable) return;
  $('#addPerson').addEventListener('click', () => personModal(section, roleOptions, null));
  root.querySelectorAll('.person-card').forEach(card => {
    const id = Number(card.dataset.id);
    card.querySelector('.edit-p')?.addEventListener('click', () => {
      personModal(section, roleOptions, DB.get(section).find(x => x.id === id));
    });
    card.querySelector('.del-p')?.addEventListener('click', async () => {
      if (!hasFullAccess()) return;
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
  if (!hasFullAccess()) return;
  openModal(
    '<h3>' + (existing ? 'Редактировать сотрудника' : 'Новый сотрудник') + '</h3>' +
    '<form id="pForm">' +
    '<input type="text" id="pNick" maxlength="32" placeholder="Nick_Name" value="' + esc(existing?.nick || '') + '" required>' +
    '<select id="pRole">' + roleOptions.map(r => '<option' + (r === existing?.role ? ' selected' : '') + '>' + esc(r) + '</option>').join('') + '</select>' +
    '<input type="text" id="pVk" maxlength="100" placeholder="ВК (vk.com/...)" value="' + esc(existing?.vk || '') + '">' +
    '<input type="text" id="pDiscord" maxlength="100" placeholder="Discord (nick#0000)" value="' + esc(existing?.discord || '') + '">' +
    '<label style="font-size:12px;color:var(--muted)">Выговоры (0–3)</label>' +
    '<input type="number" id="pStrikes" min="0" max="3" value="' + (existing?.strikes || 0) + '">' +
    '<div class="modal-actions"><button type="button" class="btn btn-outline" id="cancelM">Отмена</button>' +
    '<button type="submit" class="btn btn-primary">Сохранить</button></div></form>'
  );
  $('#cancelM').addEventListener('click', closeModal);
  $('#pForm').addEventListener('submit', async e => {
    if (!hasFullAccess()) return;
    e.preventDefault();
    const list = DB.get(section, []);
    const nick = clip($('#pNick').value.trim(), 32);
    const role = $('#pRole').value;
    if (!NICK_PATTERN.test(nick)) return toast('Ник должен быть в формате Nick_Name, например Ivan_Petrov', 'err');
    if (!roleOptions.includes(role)) return toast('Некорректная роль', 'err');
    const data = {
      nick, role,
      vk: clip($('#pVk').value.trim(), 100), discord: clip($('#pDiscord').value.trim(), 100),
      strikes: Math.min(3, Math.max(0, Math.floor(Number($('#pStrikes').value) || 0)))
    };
    if (existing) {
      const target = list.find(x => x.id === existing.id);
      if (target) {
        const prevStrikes = target.strikes || 0;
        Object.assign(target, data);
        if (prevStrikes !== data.strikes) {
          logAction('Изменил выговоры у ' + data.nick + ': ' + prevStrikes + '/3 → ' + data.strikes + '/3');
        }
      }
    } else {
      if (list.length >= 500) return toast('Достигнут лимит записей списка (500)', 'err');
      list.push({ id: nextId(section), ...data });
      logAction('Добавил запись в список «' + STAFF_CONFIG[section].title + '»: ' + data.nick);
    }
    if (await DB.set(section, list) === false) return;
    closeModal(); toast('Сохранено', 'ok');
    renderStaff($('#mainContent'), section);
  });
}

/* ============================  ЗАЯВКИ НА ДОСТУП  ============================ */
function renderAccessRequests(root) {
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
        (r.status === 'pending' && hasFullAccess()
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
        (r.status === 'pending' ? '<div class="request-actions">' +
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
  if (!hasFullAccess() || !['approved', 'rejected'].includes(status)) return;
  const reqs = DB.get('accessRequests', []);
  const r = reqs.find(x => String(x.id) === String(id));
  if (!r) return toast('Заявка не найдена', 'err');
  const approvedRole = role === undefined ? r.role : role;
  if (status === 'approved') {
    if (!ROLES.some(x => x.name === approvedRole)) return toast('Выберите корректную должность', 'err');
    if (!isHexString(r.passwordSalt, 32) || !isHexString(r.passwordHash, 64)) {
      return toast('У заявки нет корректного пароля. Отклоните её — пользователь сможет подать заявку заново.', 'err');
    }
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
  const rosterSynced = status === 'approved'
    ? (await syncUserToRoleList(target)).ok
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

async function removeOneStrikeFromStaff(nick) {
  const normalizedNick = String(nick || '').toLowerCase();
  for (const section of ['judges', 'admins']) {
    const people = DB.get(section, []);
    const person = people.find(item =>
      item && typeof item.nick === 'string' &&
      item.nick.toLowerCase() === normalizedNick &&
      Number(item.strikes) > 0
    );
    if (!person) continue;
    const previous = Math.max(0, Math.floor(Number(person.strikes) || 0));
    person.strikes = Math.max(0, previous - 1);
    if (await DB.set(section, people) === false) {
      return { section, previous, remaining: person.strikes, saved: false };
    }
    return { section, previous, remaining: person.strikes, saved: true };
  }
  return null;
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
      '<p>Запросите задание для снятия одного выговора и отправьте доказательства выполнения.</p></div>' +
    '<form id="strikeTaskCreateForm" class="panel glass" style="margin-bottom:14px">' +
      '<h3 style="margin-bottom:10px">Новый запрос</h3>' +
      '<label style="font-size:12px;color:var(--muted)">Причина запроса</label>' +
      '<textarea id="strikeTaskReason" maxlength="1000" placeholder="Опишите причину снятия выговора..." required></textarea>' +
      '<label style="font-size:12px;color:var(--muted)">Текущее количество выговоров</label>' +
      '<input type="number" id="strikeTaskCurrentStrikes" min="1" max="3" step="1" value="1" required>' +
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
          '<button type="button" class="btn btn-ok btn-sm strike-approve-proof">Подтвердить выполнение</button>' +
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
        '<p><b>Текущие выговоры:</b> ' + escapeHTML(task.currentStrikes) + '/3</p>' +
        '<p><b>Комментарий:</b> ' + escapeHTML(task.comment || '—') + '</p>' +
        (task.task ? '<div style="margin-top:10px"><b>Задание:</b><p style="white-space:pre-wrap">' + escapeHTML(task.task) + '</p></div>' : '') +
        (proofUrl ? '<p style="margin-top:8px"><b>Доказательства:</b> <a href="' + escapeHTML(proofUrl) + '" target="_blank" rel="noopener noreferrer">Открыть ссылку</a></p>' : '') +
        (proofReviewPending ? '<p class="muted" style="margin-top:6px">Доказательства ожидают проверки.</p>' : '') +
        (task.proofReviewStatus === 'rejected' && task.reviewComment
          ? '<p style="margin-top:8px;color:#ff9aa8"><b>Комментарий следящего:</b> ' + escapeHTML(task.reviewComment) + '</p>' : '') +
        controls + '</article>';
    }).join('') : '<div class="panel glass empty-state">Запросов нет</div>');

  root.querySelector('#strikeTaskFilter')?.addEventListener('change', () => renderStrikeTasks(root));
  root.querySelector('#strikeTaskCreateForm')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (!hasAccess('strikeTasks') || !state.user) return;
    const reason = clip(root.querySelector('#strikeTaskReason').value.trim(), 1000);
    const currentStrikes = Number(root.querySelector('#strikeTaskCurrentStrikes').value);
    const comment = clip(root.querySelector('#strikeTaskComment').value.trim(), 1000);
    if (!reason || !comment) return toast('Укажите причину и комментарий.', 'err');
    if (!Number.isInteger(currentStrikes) || currentStrikes < 1 || currentStrikes > 3) {
      return toast('Количество выговоров должно быть от 1 до 3.', 'err');
    }
    if (!checkCooldown('strikeTask_' + state.user.nick.toLowerCase())) return;
    const now = Date.now();
    const task = {
      id: newStrikeTaskId(),
      authorNick: state.user.nick,
      authorRole: state.user.role,
      reason,
      currentStrikes,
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
    logAction('Создал запрос задания на снятие выговора: ' + task.authorNick);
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
      logAction('Выдал задание по запросу на снятие выговора: ' + saved.authorNick);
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
      if (!hasFullAccess()) return;
      const current = DB.get('strikeTasks', []).find(item => String(item.id) === String(id));
      if (!current || current.status !== 'Выполняется' || current.proofReviewStatus !== 'pending') {
        return toast('Доказательства уже обработаны.', 'err');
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
      const deduction = await removeOneStrikeFromStaff(saved.authorNick);
      if (deduction?.saved) {
        logAction('Снял один выговор у ' + saved.authorNick + ' (' + deduction.section + '): ' +
          deduction.previous + ' → ' + deduction.remaining);
      } else if (deduction) {
        logAction('Подтвердил выполнение задания ' + saved.authorNick +
          ', но Firebase не сохранил снятие выговора из списка «' + deduction.section + '»');
      } else {
        logAction('Подтвердил выполнение задания по запросу ' + saved.authorNick + '; сотрудник не найден в списках Судей/Администрации');
      }
      toast(deduction?.saved
        ? 'Выполнение подтверждено, один выговор снят.'
        : deduction
          ? 'Задание подтверждено, но выговор не сохранён в Firebase. Повторите изменение списка вручную.'
          : 'Выполнение подтверждено; запись сотрудника с выговорами в списках не найдена.',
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
      logAction('Удалил закрытый запрос на снятие выговора: ' + current.authorNick);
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
    SEED_ACCOUNTS.some(acc => acc.nick.toLowerCase() === r.nick.toLowerCase()));
}

function getAllApprovedUsers() {
  return (DB.get('accessRequests', []) || [])
    .filter(r => r && typeof r === 'object' && r.status === 'approved' &&
      typeof r.nick === 'string' && !isRevokedUser(r.nick))
    .slice()
    .sort((a, b) => (Number(b.time) || 0) - (Number(a.time) || 0));
}

const R_ARROW_TOKEN_KEY = 'gosPortal_rArrowToken';
const R_ARROW_SERVER_ID_KEY = 'gosPortal_rArrowServerId';
const R_ARROW_LEGACY_CONFIG_KEY = DB_CONFIG.storagePrefix + 'rArrowConfig';
let lastAutoRArrowSyncServer = '';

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
    serverId = String(serverId || '1');
    localStorage.setItem(R_ARROW_SERVER_ID_KEY, serverId);
    return { serverId, hasToken: Boolean(getRArrowToken()) };
  } catch (e) {
    console.error('[r-arrow] Не удалось прочитать настройки API из localStorage:', e);
    return { serverId: '1', hasToken: Boolean(getRArrowToken()) };
  }
}

function saveRArrowConfig(config) {
  try {
    const token = String(config.apiToken || '').trim();
    if (/[\r\n]/.test(token)) {
      toast('API-ключ содержит недопустимые символы переноса строки.', 'err');
      return false;
    }
    if (token) localStorage.setItem(R_ARROW_TOKEN_KEY, token);
    localStorage.setItem(R_ARROW_SERVER_ID_KEY, String(config.serverId));
    return true;
  } catch (e) {
    console.error('[r-arrow] Не удалось сохранить настройки API в localStorage:', e);
    toast('Не удалось сохранить настройки r-arrow в localStorage этого браузера.', 'err');
    return false;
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

function openUserContactsModal(id) {
  if (!hasFullAccess()) return;
  const user = getAllApprovedUsers().find(r => String(r.id) === String(id));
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
    if (!hasFullAccess()) return;
    const vkInput = $('#userVkUrl').value.trim();
    const vkUrl = normalizeVkUrl(vkInput);
    if (vkInput && !vkUrl) return toast('Укажите корректную HTTPS-ссылку vk.ru или vk.com.', 'err');
    const contacts = {
      discord_id: clip($('#userDiscordId').value.trim(), 100),
      vk_url: vkUrl,
      vk: vkUrl,
      fraction: clip($('#userFraction').value.trim(), 100)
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

function allUsersRowsHtml(list, canManage) {
  const cols = canManage ? 7 : 6;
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
    if (canManage) {
      if (isSeedAccountRecord(r)) {
        actions = '<td style="white-space:nowrap"><button type="button" class="btn btn-outline btn-sm contacts-edit-btn" data-id="' + esc(r.id) + '">Контакты</button> ' +
          '<span class="badge violet" title="Служебный аккаунт создателя защищён от изменения роли и удаления">Защищённый аккаунт</span></td>';
      } else {
        actions = '<td style="white-space:nowrap"><div style="display:flex;gap:7px;flex-wrap:wrap">' +
          '<button type="button" class="btn btn-outline btn-sm contacts-edit-btn" data-id="' + esc(r.id) + '">Контакты</button>' +
          '<button type="button" class="btn btn-outline btn-sm role-change-btn" data-id="' + esc(r.id) + '">Сменить роль</button>' +
          '<button type="button" class="btn btn-danger btn-sm revoke-user-btn" data-id="' + esc(r.id) + '">Отозвать доступ</button>' +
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
  const canManage = hasFullAccess();
  tbody.innerHTML = allUsersRowsHtml(list, canManage);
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
  tbody.querySelectorAll('.revoke-user-btn').forEach(btn => {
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
  const canManage = hasFullAccess();
  const rArrowConfig = canManage ? getRArrowConfig() : null;
  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.allUsers.title) + '</h2>' +
    '<p>Все одобренные пользователи портала. ' +
    (canManage ? 'Вы можете менять роли и отзывать доступ — изменения сохраняются в Firebase.' : 'Просмотр списка пользователей.') +
    '</p></div>' +
    (canManage ? '<div class="panel glass" style="margin-bottom:14px">' +
      '<h3 style="margin-bottom:8px">Синхронизация r-arrow</h3>' +
      '<p class="muted" style="font-size:12.5px;margin-bottom:12px">Ключ сохраняется в localStorage этого браузера. Если R_ARROW_TOKEN задан в Netlify, серверный ключ имеет приоритет. Не используйте общий компьютер.</p>' +
      '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:end">' +
        '<label style="display:grid;gap:5px;font-size:12px;color:var(--muted)">Server ID' +
          '<input type="number" id="rArrowServerId" min="1" step="1" value="' + esc(rArrowConfig.serverId) + '" style="min-width:100px"></label>' +
        '<label style="display:grid;gap:5px;font-size:12px;color:var(--muted)">API-ключ r-arrow' +
          '<input type="password" id="rArrowToken" maxlength="2048" autocomplete="new-password" placeholder="' +
            (rArrowConfig.hasToken ? 'Ключ сохранён; пустое поле оставит его без изменений' : 'Введите API-ключ') +
            '" style="min-width:220px"></label>' +
        '<button type="button" class="btn btn-outline" id="saveRArrowConfig">Сохранить ключ</button>' +
        '<button type="button" class="btn btn-primary" id="syncRArrow">Синхронизировать с r-arrow</button>' +
      '</div></div>' : '') +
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
  if (canManage) {
    $('#saveRArrowConfig')?.addEventListener('click', () => {
      if (!hasFullAccess()) return;
      const serverId = $('#rArrowServerId')?.value.trim() || '';
      if (!/^[1-9]\d*$/.test(serverId)) return toast('Server ID должен быть положительным целым числом.', 'err');
      const tokenInput = $('#rArrowToken');
      const token = tokenInput?.value.trim() || '';
      const hadSavedToken = Boolean(getRArrowToken());
      if (!saveRArrowConfig({ serverId, apiToken: token })) return;
      if (tokenInput) {
        tokenInput.value = '';
        tokenInput.placeholder = 'Ключ сохранён; пустое поле оставит его без изменений';
      }
      toast(token
        ? 'API-ключ и Server ID сохранены в localStorage этого браузера.'
        : hadSavedToken
          ? 'Server ID сохранён; ранее сохранённый ключ не изменён.'
          : 'Server ID сохранён; API-ключ должен быть настроен в Netlify или сохранён здесь.',
        token || hadSavedToken ? 'ok' : 'info');
    });
    $('#syncRArrow')?.addEventListener('click', () => syncRArrowSocial(root));
    if (rArrowConfig.serverId) {
      if (rArrowConfig.serverId !== lastAutoRArrowSyncServer) {
        lastAutoRArrowSyncServer = rArrowConfig.serverId;
        syncRArrowSocial(root, true);
      }
    }
  }
}

async function syncRArrowSocial(root, silent = false) {
  if (!hasFullAccess()) return;
  const serverId = root.querySelector('#rArrowServerId')?.value.trim() || '';
  if (!/^[1-9]\d*$/.test(serverId)) {
    if (!silent) toast('Server ID должен быть положительным целым числом.', 'err');
    return;
  }
  const button = root.querySelector('#syncRArrow');
  if (button) { button.disabled = true; button.textContent = 'Синхронизация...'; }
  try {
    const response = await requestRArrow('social', { server_id: serverId, per_page: '100' });
    const payload = await response.json();
    if (!response.ok) {
      console.error('[r-arrow] Proxy/API returned HTTP ' + response.status + ':', payload && payload.error);
      if (!silent) toast('Ошибка синхронизации r-arrow: ' + (payload && payload.error || 'HTTP ' + response.status), 'err');
      return;
    }
    const leaders = [
      payload,
      payload && payload.data,
      payload && payload.leaders,
      payload && payload.results,
      payload && payload.data && payload.data.leaders,
      payload && payload.data && payload.data.results
    ].find(Array.isArray);
    if (!leaders) {
      console.error('[r-arrow] Неожиданный формат ответа leaders/social:', payload);
      if (!silent) toast('Не удалось прочитать список руководителей из ответа r-arrow.', 'err');
      return;
    }

    const portalUsers = getAllApprovedUsers();
    const usersByNick = new Map(portalUsers.map(user => [user.nick.trim().toLowerCase(), user]));
    const revokedNicks = new Set((DB.get('revokedUsers', []) || [])
      .filter(nick => typeof nick === 'string')
      .map(nick => nick.trim().toLowerCase()));
    const updatedUsers = new Set();
    const discordUpdatedUsers = new Set();
    const vkUpdatedUsers = new Set();
    let failed = 0;
    for (const leader of leaders) {
      if (!leader || typeof leader !== 'object' ||
          leader.active === false || leader.is_active === false || leader.disabled === true) continue;
      const nickname = typeof leader.nickname === 'string' ? leader.nickname.trim().toLowerCase() : '';
      if (!nickname || revokedNicks.has(nickname)) continue;
      const user = usersByNick.get(nickname);
      if (!user) continue;

      const contacts = {};
      if (leader.discord_id !== undefined && leader.discord_id !== null) {
        contacts.discord_id = clip(String(leader.discord_id).trim(), 100);
      }
      if (leader.vk_url !== undefined && leader.vk_url !== null) {
        const vkUrl = normalizeVkUrl(leader.vk_url);
        if (vkUrl) contacts.vk_url = vkUrl;
        else if (String(leader.vk_url).trim()) {
          console.warn('[r-arrow] Пропущена некорректная VK-ссылка для пользователя ' + user.nick);
        }
      }
      const fractionValue = leader.fraction || leader.faction || leader.fraction_name || leader.faction_name;
      const fraction = fractionValue && typeof fractionValue === 'object'
        ? (fractionValue.name || fractionValue.title)
        : fractionValue;
      if (fraction !== undefined && fraction !== null) {
        contacts.fraction = clip(String(fraction).trim(), 100);
      }
      const changedFields = Object.keys(contacts)
        .filter(key => String(user[key] || '') !== String(contacts[key] || ''));
      if (!changedFields.length) continue;
      const latest = DB.get('accessRequests', []);
      const target = latest.find(item => item && String(item.id) === String(user.id));
      if (!target) continue;
      Object.assign(target, contacts);
      if (await DB.set('accessRequests', latest) === false) { failed++; continue; }
      const userId = String(user.id);
      updatedUsers.add(userId);
      if (changedFields.includes('discord_id')) discordUpdatedUsers.add(userId);
      if (changedFields.includes('vk_url')) vkUpdatedUsers.add(userId);
    }
    if (updatedUsers.size && !(await syncApprovedUsersToRoleLists())) failed++;
    if (root.isConnected && root.querySelector('#allUsersBody')) paintAllUsers(root);
    const summary = 'Получено руководителей: ' + leaders.length +
      '. Обновлены контакты у ' + updatedUsers.size + ' участников (Discord: ' +
      discordUpdatedUsers.size + ', ВКонтакте: ' + vkUpdatedUsers.size + ')' +
      (failed ? '; ошибок сохранения: ' + failed + '.' : '.');
    if (failed) {
      console.error('[r-arrow] ' + summary);
      toast(summary + ' Проверьте доступность Firebase.', 'err');
    } else if (!silent) {
      toast(summary, 'ok');
    }
  } catch (e) {
    console.error('[r-arrow] API is unavailable (possibly blocked by CORS); contacts can be entered manually with «Контакты».', e);
    if (!silent) toast('Не удалось обратиться к r-arrow API (возможна блокировка CORS). Контакты можно внести вручную.', 'err');
  } finally {
    if (button && root.querySelector('#syncRArrow') === button) {
      button.disabled = false;
      button.textContent = 'Синхронизировать с r-arrow';
    }
  }
}

function openRoleChangeModal(id) {
  if (!hasFullAccess()) return;
  const reqs = DB.get('accessRequests', []);
  const user = reqs.find(x => x && String(x.id) === String(id) && x.status === 'approved');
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
    if (!hasFullAccess()) return;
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
  if (!hasFullAccess()) return;
  const reqs = DB.get('accessRequests', []);
  const user = reqs.find(x => x && String(x.id) === String(id) && x.status === 'approved');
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
    ? 'Доступ пользователя ' + user.nick + ' отозван и удалён из всех списков'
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
  const request = (DB.get('helpRequests', []) || []).find(item =>
    String(item.id) === String(helpRequestId) && item.type === 'password_reset');
  if (!request || !NICK_PATTERN.test(String(request.nick || ''))) {
    return toast('Запрос восстановления не найден или содержит некорректный ник.', 'err');
  }
  const discord = normalizeDiscordContact(request.discord);
  if (!discord) return toast('В запросе не указан корректный Discord для связи.', 'err');
  if (isRevokedUser(request.nick)) {
    return toast('У пользователя отозван доступ. Сначала рассмотрите его новую заявку.', 'err');
  }
  const account = (DB.get('accessRequests', []) || []).find(item =>
    item && typeof item.nick === 'string' &&
    item.nick.trim().toLowerCase() === request.nick.trim().toLowerCase() &&
    item.status === 'approved' && ROLES.some(role => role.name === item.role));
  if (!account) return toast('Одобренный аккаунт с таким ником не найден.', 'err');

  let code;
  try {
    const random = new Uint32Array(1);
    crypto.getRandomValues(random);
    code = 'GOS-' + String(random[0] % 1000000).padStart(6, '0');
  } catch {
    return toast('Не удалось безопасно сгенерировать код. Откройте сайт по HTTPS.', 'err');
  }
  let salt;
  let codeHash;
  try {
    salt = makeSalt();
    codeHash = await textHash(code, salt);
  } catch {
    return toast('Не удалось защитить одноразовый код.', 'err');
  }

  const previousCodes = DB.get('passwordResetCodes', []);
  const now = Date.now();
  const normalizedNick = request.nick.trim().toLowerCase();
  const nextCodes = previousCodes.filter(item =>
    !item || typeof item.nick !== 'string' ||
    (item.nick.trim().toLowerCase() !== normalizedNick && Number(item.expiresAt) > now));
  nextCodes.push({
    id: now,
    requestId: request.id,
    nick: request.nick,
    salt,
    codeHash,
    createdAt: now,
    expiresAt: now + 30 * 60 * 1000
  });
  if (await DB.set('passwordResetCodes', nextCodes) === false) {
    if (await DB.set('passwordResetCodes', previousCodes) === false) {
      console.error('[PasswordRecovery] Не удалось восстановить прежние коды после ошибки сохранения.');
    }
    return toast('Не удалось сохранить код в Firebase. Попробуйте снова.', 'err');
  }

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
  const tickets = (DB.get('chatTickets', []) || [])
    .filter(t => t && Array.isArray(t.messages) && (isAdmin || t.authorNick === state.user.nick))
    .slice().sort((a, b) => b.createdAt - a.createdAt);
  const active = tickets.find(t => t.id === state.currentTicket) || (isAdmin ? tickets[0] : null);

  root.innerHTML =
    '<div class="page-head"><h2>' + esc(SECTION_ACCESS.chat.title) + '</h2>' +
    '<p>' + (isAdmin ? 'Обращения сотрудников и судей. Выберите тикет и ответьте.' : 'Напишите следящим — они ответят в этом окне.') + '</p></div>' +
    '<div class="chat-layout">' +
      '<div class="chat-list glass" id="ticketList">' +
        (isUser ? '<button class="btn btn-primary btn-sm full-w" id="newTicket" style="margin-bottom:10px">+ Новое обращение</button>' : '') +
        (tickets.length ? tickets.map(t => {
          const unread = isUser ? t.messages.filter(m => m.from === 'admin' && !m.readByUser).length : 0;
          return '<div class="chat-ticket' + (active?.id === t.id ? ' active' : '') + '" data-id="' + esc(t.id) + '">' +
            (unread ? '<span class="t-unread">' + unread + '</span>' : '') +
            '<div class="t-name">' + esc(t.authorNick) + ' · ' + esc(t.authorRole) + '</div>' +
            '<div class="t-preview">' + esc(t.subject) + '</div></div>';
        }).join('') : '<div class="muted" style="font-size:12.5px;padding:10px">Обращений пока нет</div>') +
      '</div>' +
      '<div class="chat-window glass" id="chatWindow">' +
        (active ? renderChatWindow(active, isAdmin) :
          '<div class="chat-empty">' + icon(NAV_ICONS.chat) + '<span>' + (isAdmin ? 'Выберите обращение слева' : 'Создайте новое обращение') + '</span></div>') +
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
      if (changed) DB.set('chatTickets', allTickets);
    }
  }
}

function renderChatWindow(t, isAdmin) {
  const myFrom = isAdmin ? 'admin' : 'user';
  return '<div class="chat-head">' + esc(t.authorNick) + ' · ' + esc(t.authorRole) +
    ' <span class="status-pill violet" style="margin-left:auto">' + esc(t.subject) + '</span></div>' +
    '<div class="chat-msgs" id="chatMsgs">' +
    (t.messages.length ? t.messages.map(m =>
      '<div class="msg ' + (m.from === myFrom ? 'mine' : 'theirs') + '">' +
      '<div class="msg-meta">' + esc(m.nick) + ' · ' + esc(m.role) + ' · ' + new Date(m.time).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) + '</div>' +
      esc(m.text) + '</div>'
    ).join('') : '<div class="muted" style="text-align:center">Сообщений нет</div>') + '</div>' +
    '<div class="chat-input-row"><input type="text" id="chatInput" maxlength="1000" placeholder="Введите сообщение...">' +
    '<button class="btn btn-primary btn-sm" id="sendMsg">Отправить</button></div>';
}

function sendChatMsg() {
  const input = $('#chatInput');
  const text = clip(input.value.trim(), 1000);
  if (!text) return;
  if (!state.user) return;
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
  const STALE_READ_GUARD_MS = 2000;
  const lastWriteTime = Object.create(null);
  const lastSeenJson = Object.create(null);
  const writeQueues = Object.create(null);
  const pendingWriteCounts = Object.create(null);
  let pollTimer = null;
  let isPolling = false;
  let started = false;
  let ready = false;
  let roleListsInitialized = false;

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
        const response = await fetch(CLOUD_ROOT_URL + '/' + encodeURIComponent(key) + '.json', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body
        });
        if (!response.ok) {
          console.error('[Firebase] Не удалось сохранить раздел «' + key + '»: HTTP ' + response.status);
          toast('Не удалось сохранить раздел «' + key + '» в Firebase.', 'err');
          return false;
        }
        lastSeenJson[key] = body;
        return true;
      } catch (e) {
        console.error('[Firebase] Ошибка сети при сохранении раздела «' + key + '»:', e);
        toast('Не удалось связаться с Firebase. Изменения раздела «' + key + '» не сохранены.', 'err');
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

  async function pull() {
    if (isPolling) return;
    isPolling = true;
    const requestStartedAt = Date.now();
    let changed = false;
    let accessRequestsChanged = false;
    try {
      const response = await fetch(CLOUD_ROOT_URL + '.json?t=' + requestStartedAt, { cache: 'no-store' });
      if (!response.ok) {
        console.error('[Firebase] Ошибка получения portalData: HTTP ' + response.status);
        return;
      }
      const remote = await response.json();
      if (remote !== null && !isPlainObject(remote)) {
        console.error('[Firebase] Некорректный формат корня portalData.');
        return;
      }

      const data = remote || {};
      for (const key of CLOUD_KEYS) {
        const writtenAt = lastWriteTime[key] || 0;
        if (writtenAt > requestStartedAt || Date.now() - writtenAt < STALE_READ_GUARD_MS ||
            pendingWriteCounts[key]) continue;

        const cloudValue = Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null;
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
        if (localRaw !== serialized) writeLocalData(key, normalized.value);
        if (known !== serialized) changed = true;
        lastSeenJson[key] = serialized;
      }

      ready = true;
      const revokedPrune = await pruneRevokedUsersFromPortal();
      if (revokedPrune.changed) {
        accessRequestsChanged = true;
        changed = true;
      }
      if (!revokedPrune.saved) {
        console.error('[Firebase] Не удалось удалить заблокированные аккаунты из accessRequests.');
      }
      const seedAccountsChanged = ensureSeedAccounts();
      changed = seedAccountsChanged || changed;
      if (!roleListsInitialized || accessRequestsChanged || seedAccountsChanged) {
        const synced = await syncApprovedUsersToRoleLists();
        if (synced) roleListsInitialized = true;
        else console.error('[Firebase] Не удалось полностью синхронизировать пользователей со списками должностей.');
      }
      if (pendingSessionRestore) {
        const savedSession = pendingSessionRestore;
        pendingSessionRestore = null;
        enterApp(savedSession);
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
    } catch (e) {
      console.error('[Firebase] Ошибка синхронизации portalData:', e);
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

  return { write, pull, start, isReady: () => ready };
}

/* ============================  СТАРТ  ============================ */
$('#logoutBtn').addEventListener('click', logout);
$('#burger').addEventListener('click', () => {
  $('#sidebar').classList.toggle('open');
  $('#burger').classList.toggle('open');
});
getRArrowConfig();
CLOUD_SYNC = createCloudSync();
initAuthScreen();
CLOUD_SYNC.start();

