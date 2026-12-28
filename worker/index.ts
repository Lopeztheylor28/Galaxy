import crypto from 'node:crypto';
import mysql, { type Connection, type ResultSetHeader } from 'mysql2/promise';

interface HyperdriveBinding {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
}

interface AssetsFetcher {
  fetch(request: Request): Promise<Response>;
}

export interface Env {
  ASSETS: AssetsFetcher;
  HYPERDRIVE?: HyperdriveBinding;
  ADMIN_USERNAME?: string;
  ADMIN_PASSWORD?: string;
  SESSION_SECRET?: string;
  ADVANCEDBAN_TABLE_PREFIX?: string;
  // Optional fallback for direct local wrangler dev without Hyperdrive
  ADVANCEDBAN_DB_HOST?: string;
  ADVANCEDBAN_DB_PORT?: string;
  ADVANCEDBAN_DB_USER?: string;
  ADVANCEDBAN_DB_PASSWORD?: string;
  ADVANCEDBAN_DB_NAME?: string;
  ADVANCEDBAN_DB_SSL?: string;
  // Optional Discord Webhook secret for instant security alerts
  DISCORD_WEBHOOK_URL?: string;
}

type StatusFilter = 'all' | 'active' | 'history';
type TypeFilter = 'all' | 'ban' | 'mute' | 'warning' | 'kick';
type UserRole = 'owner' | 'senior' | 'mod' | 'staff';
type StaffRole = 'senior' | 'mod' | 'staff';
type AuditCategory = 'sanction' | 'edit' | 'unban' | 'team' | 'security';

const MAX_MOD_BAN_MS = 30 * 24 * 3600 * 1000;

function normalizeStaffRole(raw: unknown): StaffRole {
  if (raw === 'senior') return 'senior';
  if (raw === 'mod') return 'mod';
  return 'staff';
}

function normalizeUserRole(raw: unknown): UserRole {
  if (raw === 'owner') return 'owner';
  return normalizeStaffRole(raw);
}

function roleLabelEs(role: UserRole): string {
  if (role === 'owner') return 'Dueño';
  if (role === 'senior') return 'Encargado';
  if (role === 'mod') return 'Moderador';
  return 'Staff';
}

function isModRestrictedBan(kind: string, durationMs: number): boolean {
  return kind === 'ban' && (durationMs === -1 || durationMs > MAX_MOD_BAN_MS);
}

interface PunishmentRow {
  id: number | string;
  name: string;
  reason: string;
  operator: string;
  punishmentType: string;
  start: number | string;
  end: number | string;
  source?: 'active' | 'history';
  calculation?: string | null;
}

interface StaffUserRow {
  id: number;
  username: string;
  password_salt: string;
  password_hash: string;
  role: StaffRole;
  active: number;
  created_at: number;
  last_login_at: number | null;
  session_version?: number;
  last_ip?: string | null;
  last_country?: string | null;
  last_seen_at?: number | null;
}

interface InviteRow {
  id: number;
  token_hash: string;
  label: string;
  target_role: StaffRole;
  created_by: string;
  created_at: number;
  expires_at: number;
  max_uses: number;
  uses_count: number;
  revoked: number;
}

interface AuditLogRow {
  id: number | string;
  created_at: number | string;
  actor_username: string;
  actor_role: string;
  action: string;
  category: string;
  target_name: string;
  target_id: string | null;
  summary: string;
  details_json: string | null;
}

interface AuthSessionPayload {
  sub: string;
  jti: string;
  exp: number;
  role: UserRole;
  src: 'env' | 'db';
  uid?: number;
  sv?: number;
}

const TOKEN_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_JSON_BYTES = 100 * 1024;

const TYPE_MAP: Record<Exclude<TypeFilter, 'all'>, string[]> = {
  ban: ['BAN', 'TEMP_BAN', 'IP_BAN', 'TEMP_IP_BAN'],
  mute: ['MUTE', 'TEMP_MUTE'],
  warning: ['WARNING', 'TEMP_WARNING'],
  kick: ['KICK'],
};

const BASE_HEADERS: Record<string, string> = {
  'X-Robots-Tag': 'noindex, nofollow',
  'Cache-Control': 'no-store',
};

// Best-effort per-isolate login throttling (complements Cloudflare WAF/Rate Limiting rules)
const loginAttempts = new Map<string, { count: number; lockUntil: number }>();
let schemaReady = false;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...BASE_HEADERS,
    },
  });
}

function hashPassword(password: string, existingSalt?: string): { salt: string; hash: string } {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  try {
    const bufA = Buffer.from(a, 'hex');
    const bufB = Buffer.from(b, 'hex');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a).digest();
  const digestB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function isValidUsername(name: string): boolean {
  return name.length >= 3 && name.length <= 32 && /^[a-zA-Z0-9_.-]+$/.test(name);
}

function getSessionSecret(env: Env): string | null {
  const secret = (env.SESSION_SECRET || '').trim();
  return secret.length >= 16 ? secret : null;
}

function getEnvAdmin(env: Env): { username: string; password: string } | null {
  const username = (env.ADMIN_USERNAME || '').trim();
  const password = env.ADMIN_PASSWORD || '';
  if (username && password) return { username, password };
  return null;
}

function signSessionToken(payload: AuthSessionPayload, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySessionToken(token: string, secret: string): AuthSessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  if (!timingSafeStringEqual(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as AuthSessionPayload;
    if (
      typeof parsed.sub !== 'string' ||
      typeof parsed.jti !== 'string' ||
      typeof parsed.exp !== 'number' ||
      (parsed.role !== 'owner' &&
        parsed.role !== 'senior' &&
        parsed.role !== 'mod' &&
        parsed.role !== 'staff') ||
      (parsed.src !== 'env' && parsed.src !== 'db')
    ) {
      return null;
    }
    if (parsed.exp <= Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function extractBearerToken(request: Request): string | null {
  const header = request.headers.get('authorization');
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function getClientKey(request: Request): string {
  return (
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0].trim() ||
    'unknown'
  );
}

function getClientCountry(request: Request): string | null {
  const raw = (request.headers.get('cf-ipcountry') || '').trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(raw) && raw !== 'XX' && raw !== 'T1') return raw;
  return null;
}

function maskIp(ip: string): string {
  const clean = ip.trim();
  if (!clean || clean === 'unknown') return 'Desconocida';
  if (clean.includes('.')) {
    const parts = clean.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (clean.includes(':')) {
    const parts = clean.split(':').filter(Boolean);
    return `${parts.slice(0, 2).join(':')}:*:*`;
  }
  return 'Oculta';
}

function getIpPrefix(ip: string): string {
  const clean = ip.trim();
  if (clean.includes('.')) {
    const parts = clean.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}`;
  }
  if (clean.includes(':')) {
    return clean.split(':').filter(Boolean).slice(0, 2).join(':');
  }
  return clean;
}

async function sendDiscordAlert(
  env: Env,
  payload: {
    title: string;
    description: string;
    color?: number;
    fields?: Array<{ name: string; value: string; inline?: boolean }>;
  }
): Promise<void> {
  const rawUrl = (env.DISCORD_WEBHOOK_URL || '').trim();
  if (
    !rawUrl ||
    (!rawUrl.startsWith('https://discord.com/api/webhooks/') &&
      !rawUrl.startsWith('https://discordapp.com/api/webhooks/'))
  ) {
    return;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    await fetch(rawUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        username: 'GalaxyMC Seguridad',
        embeds: [
          {
            title: payload.title.slice(0, 200),
            description: payload.description.slice(0, 1000),
            color: payload.color ?? 0xa855f7,
            fields: (payload.fields || []).slice(0, 8).map((f) => ({
              name: f.name.slice(0, 100),
              value: f.value.slice(0, 300),
              inline: Boolean(f.inline),
            })),
            timestamp: new Date().toISOString(),
            footer: { text: 'Galaxy Network · Panel de sanciones' },
          },
        ],
      }),
    });
    clearTimeout(timer);
  } catch {
    // Non-blocking: never break auth/admin actions if Discord is unreachable
  }
}

function checkRateLimit(key: string): { allowed: boolean; waitSeconds: number } {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry) return { allowed: true, waitSeconds: 0 };
  if (entry.lockUntil > now) {
    return { allowed: false, waitSeconds: Math.ceil((entry.lockUntil - now) / 1000) };
  }
  if (entry.lockUntil !== 0 && entry.lockUntil <= now) {
    loginAttempts.delete(key);
  }
  return { allowed: true, waitSeconds: 0 };
}

function recordFailedAttempt(key: string): void {
  const now = Date.now();
  const current = loginAttempts.get(key) || { count: 0, lockUntil: 0 };
  current.count += 1;
  if (current.count >= 5) {
    current.lockUntil = now + 60_000;
    current.count = 0;
  }
  loginAttempts.set(key, current);
}

function clearAttempts(key: string): void {
  loginAttempts.delete(key);
}

function getTableNames(env: Env) {
  const rawPrefix = (env.ADVANCEDBAN_TABLE_PREFIX || '').trim();
  const tablePrefix = /^[a-zA-Z0-9_]*$/.test(rawPrefix) ? rawPrefix : '';
  return {
    activeTable: `${tablePrefix}Punishments`,
    historyTable: `${tablePrefix}PunishmentHistory`,
  };
}

function hasDbConfig(env: Env): boolean {
  if (env.HYPERDRIVE) return true;
  return Boolean(
    (env.ADVANCEDBAN_DB_HOST || '').trim() &&
      (env.ADVANCEDBAN_DB_USER || '').trim() &&
      (env.ADVANCEDBAN_DB_NAME || '').trim()
  );
}

async function openDb(env: Env): Promise<Connection | null> {
  if (env.HYPERDRIVE) {
    return mysql.createConnection({
      host: env.HYPERDRIVE.host,
      port: env.HYPERDRIVE.port,
      user: env.HYPERDRIVE.user,
      password: env.HYPERDRIVE.password,
      database: env.HYPERDRIVE.database,
      disableEval: true,
    });
  }

  const host = (env.ADVANCEDBAN_DB_HOST || '').trim();
  const user = (env.ADVANCEDBAN_DB_USER || '').trim();
  const database = (env.ADVANCEDBAN_DB_NAME || '').trim();
  if (!host || !user || !database) return null;

  const rawPort = Number(env.ADVANCEDBAN_DB_PORT || '3306');
  const port = Number.isFinite(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 3306;
  const sslEnabled = String(env.ADVANCEDBAN_DB_SSL || '').toLowerCase() === 'true';

  return mysql.createConnection({
    host,
    port,
    user,
    password: env.ADVANCEDBAN_DB_PASSWORD || '',
    database,
    disableEval: true,
    ...(sslEnabled ? { ssl: { rejectUnauthorized: true } } : {}),
  });
}

async function withDb<T>(env: Env, fn: (conn: Connection) => Promise<T>): Promise<T | null> {
  if (!hasDbConfig(env)) return null;
  const conn = await openDb(env);
  if (!conn) return null;
  try {
    return await fn(conn);
  } finally {
    try {
      await conn.end();
    } catch {
      // Ignore close errors
    }
  }
}

async function ensureTables(conn: Connection): Promise<void> {
  if (schemaReady) return;

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_users\` (
      \`id\` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      \`username\` VARCHAR(32) NOT NULL,
      \`password_salt\` VARCHAR(64) NOT NULL,
      \`password_hash\` VARCHAR(128) NOT NULL,
      \`role\` VARCHAR(16) NOT NULL DEFAULT 'staff',
      \`active\` TINYINT(1) NOT NULL DEFAULT 1,
      \`created_at\` BIGINT NOT NULL,
      \`last_login_at\` BIGINT NULL,
      PRIMARY KEY (\`id\`),
      UNIQUE KEY \`uniq_panel_username\` (\`username\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_invites\` (
      \`id\` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      \`token_hash\` VARCHAR(64) NOT NULL,
      \`label\` VARCHAR(64) NOT NULL DEFAULT '',
      \`target_role\` VARCHAR(16) NOT NULL DEFAULT 'staff',
      \`created_by\` VARCHAR(32) NOT NULL,
      \`created_at\` BIGINT NOT NULL,
      \`expires_at\` BIGINT NOT NULL,
      \`max_uses\` INT UNSIGNED NOT NULL DEFAULT 1,
      \`uses_count\` INT UNSIGNED NOT NULL DEFAULT 0,
      \`revoked\` TINYINT(1) NOT NULL DEFAULT 0,
      PRIMARY KEY (\`id\`),
      UNIQUE KEY \`uniq_invite_token_hash\` (\`token_hash\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  try {
    const [colRows] = await conn.query(
      `SHOW COLUMNS FROM \`panel_invites\` LIKE 'target_role'`
    );
    if (Array.isArray(colRows) && colRows.length === 0) {
      await conn.query(
        `ALTER TABLE \`panel_invites\` ADD COLUMN \`target_role\` VARCHAR(16) NOT NULL DEFAULT 'staff' AFTER \`label\``
      );
    }
  } catch {
    // Ignore if ALTER is unavailable
  }

  // Backward-compatible security columns for panel_users
  for (const col of [
    {
      name: 'session_version',
      sql: `ALTER TABLE \`panel_users\` ADD COLUMN \`session_version\` INT UNSIGNED NOT NULL DEFAULT 1`,
    },
    {
      name: 'last_ip',
      sql: `ALTER TABLE \`panel_users\` ADD COLUMN \`last_ip\` VARCHAR(64) NULL`,
    },
    {
      name: 'last_country',
      sql: `ALTER TABLE \`panel_users\` ADD COLUMN \`last_country\` VARCHAR(8) NULL`,
    },
    {
      name: 'last_seen_at',
      sql: `ALTER TABLE \`panel_users\` ADD COLUMN \`last_seen_at\` BIGINT NULL`,
    },
  ]) {
    try {
      const [colRows] = await conn.query(`SHOW COLUMNS FROM \`panel_users\` LIKE ?`, [col.name]);
      if (Array.isArray(colRows) && colRows.length === 0) {
        await conn.query(col.sql);
      }
    } catch {
      // Ignore if ALTER is unavailable
    }
  }

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_audit_logs\` (
      \`id\` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
      \`created_at\` BIGINT NOT NULL,
      \`actor_username\` VARCHAR(64) NOT NULL,
      \`actor_role\` VARCHAR(16) NOT NULL,
      \`action\` VARCHAR(40) NOT NULL,
      \`category\` VARCHAR(24) NOT NULL,
      \`target_name\` VARCHAR(64) NOT NULL,
      \`target_id\` VARCHAR(64) NULL,
      \`summary\` VARCHAR(255) NOT NULL,
      \`details_json\` TEXT NULL,
      PRIMARY KEY (\`id\`),
      KEY \`idx_audit_created\` (\`created_at\`),
      KEY \`idx_audit_actor\` (\`actor_username\`),
      KEY \`idx_audit_category\` (\`category\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_revoked_tokens\` (
      \`jti\` VARCHAR(64) NOT NULL,
      \`expires_at\` BIGINT NOT NULL,
      PRIMARY KEY (\`jti\`),
      KEY \`idx_revoked_exp\` (\`expires_at\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_active_sessions\` (
      \`account_key\` VARCHAR(64) NOT NULL,
      \`active_jti\` VARCHAR(64) NOT NULL,
      \`updated_at\` BIGINT NOT NULL,
      PRIMARY KEY (\`account_key\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_announcements\` (
      \`id\` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
      \`created_at\` BIGINT NOT NULL,
      \`author_username\` VARCHAR(64) NOT NULL,
      \`author_role\` VARCHAR(16) NOT NULL,
      \`title\` VARCHAR(120) NOT NULL,
      \`message\` TEXT NOT NULL,
      \`target_role\` VARCHAR(16) NOT NULL DEFAULT 'all',
      \`priority\` VARCHAR(16) NOT NULL DEFAULT 'normal',
      \`pinned\` TINYINT(1) NOT NULL DEFAULT 0,
      PRIMARY KEY (\`id\`),
      KEY \`idx_ann_created\` (\`created_at\`),
      KEY \`idx_ann_target\` (\`target_role\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_announcement_reads\` (
      \`announcement_id\` BIGINT UNSIGNED NOT NULL,
      \`account_key\` VARCHAR(64) NOT NULL,
      \`read_at\` BIGINT NOT NULL,
      PRIMARY KEY (\`announcement_id\`, \`account_key\`),
      KEY \`idx_ann_read_account\` (\`account_key\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS \`panel_sanction_requests\` (
      \`id\` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
      \`created_at\` BIGINT NOT NULL,
      \`requester_username\` VARCHAR(64) NOT NULL,
      \`requester_role\` VARCHAR(16) NOT NULL,
      \`requester_account_key\` VARCHAR(64) NOT NULL,
      \`target_name\` VARCHAR(32) NOT NULL,
      \`kind\` VARCHAR(16) NOT NULL,
      \`duration_ms\` BIGINT NOT NULL,
      \`reason\` VARCHAR(220) NOT NULL,
      \`evidence\` VARCHAR(300) NULL,
      \`status\` VARCHAR(16) NOT NULL DEFAULT 'pending',
      \`reviewed_by\` VARCHAR(64) NULL,
      \`reviewed_role\` VARCHAR(16) NULL,
      \`reviewed_at\` BIGINT NULL,
      \`review_note\` VARCHAR(220) NULL,
      \`applied_punishment_id\` VARCHAR(64) NULL,
      PRIMARY KEY (\`id\`),
      KEY \`idx_req_status_created\` (\`status\`, \`created_at\`),
      KEY \`idx_req_account_created\` (\`requester_account_key\`, \`created_at\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  schemaReady = true;
}

function getAccountKey(sub: string, src: 'env' | 'setup' | 'db', uid?: number): string {
  if (src === 'db' && typeof uid === 'number') {
    return `db:${uid}`;
  }
  return `owner:${sub.toLowerCase().slice(0, 56)}`;
}

function escapeLike(term: string): string {
  return term.replace(/[\\%_]/g, '\\$&');
}

function safeTimestamp(value: number | string | null | undefined): number {
  const num = Number(value);
  return Number.isFinite(num) ? num : -1;
}

function sanitizeRow(row: PunishmentRow) {
  const isIpType = row.punishmentType === 'IP_BAN' || row.punishmentType === 'TEMP_IP_BAN';
  const rawName = String(row.name || 'Desconocido');
  const isRawIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(rawName) || rawName.includes(':');
  const displayName = isIpType && isRawIp ? 'Cuenta protegida (IP)' : rawName;

  const endMs = safeTimestamp(row.end);
  const startMs = safeTimestamp(row.start);
  const isActive = row.source === 'active' && (endMs === -1 || endMs > Date.now());

  const rawReason = String(row.reason || '').trim();
  const cleanReason =
    !rawReason || rawReason.toLowerCase() === 'none' ? 'Sin motivo' : rawReason;

  return {
    id: row.id,
    name: displayName,
    reason: cleanReason,
    operator: String(row.operator || 'Consola'),
    punishmentType: String(row.punishmentType || 'BAN').toUpperCase(),
    start: startMs,
    end: endMs,
    active: isActive,
  };
}

function describePunishmentType(type: string): string {
  switch (type.toUpperCase()) {
    case 'BAN':
      return 'Baneo permanente';
    case 'TEMP_BAN':
      return 'Baneo temporal';
    case 'IP_BAN':
      return 'Baneo IP permanente';
    case 'TEMP_IP_BAN':
      return 'Baneo IP temporal';
    case 'MUTE':
      return 'Mute permanente';
    case 'TEMP_MUTE':
      return 'Mute temporal';
    case 'WARNING':
      return 'Advertencia permanente';
    case 'TEMP_WARNING':
      return 'Advertencia temporal';
    case 'KICK':
      return 'Expulsión (Kick)';
    default:
      return type;
  }
}

function computeOfflineUuid(name: string): string {
  const digest = crypto.createHash('md5').update(`OfflinePlayer:${name}`).digest();
  digest[6] = (digest[6] & 0x0f) | 0x30;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  return digest.toString('hex');
}

function parseDurationMs(durationValue: unknown): number {
  if (durationValue === 'permanent' || durationValue === -1 || durationValue === '-1') {
    return -1;
  }
  const num = Number(durationValue);
  if (!Number.isFinite(num) || num <= 0) return -1;
  return Math.min(Math.floor(num), 10 * 365 * 24 * 3600 * 1000);
}

function formatCalculationLabel(durationMs: number): string {
  if (durationMs === -1) return 'none';
  const totalMinutes = Math.round(durationMs / 60000);
  if (totalMinutes < 60) return `${totalMinutes}m`;
  const totalHours = Math.round(totalMinutes / 60);
  if (totalHours < 48) return `${totalHours}h`;
  return `${Math.round(totalHours / 24)}d`;
}

function parseStatus(value: string | null): StatusFilter {
  if (value === 'active' || value === 'history') return value;
  return 'all';
}

function parseType(value: string | null): TypeFilter {
  if (value === 'ban' || value === 'mute' || value === 'warning' || value === 'kick') {
    return value;
  }
  return 'all';
}

function emptyPunishmentsResponse(configured: boolean, message?: string) {
  return {
    configured,
    connected: false,
    message: message || '',
    items: [],
    total: 0,
    page: 1,
    limit: 15,
    counts: { total: 0, active: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0 },
  };
}

async function logAuditEvent(
  conn: Connection,
  entry: {
    actorUsername: string;
    actorRole: UserRole;
    action: string;
    category: AuditCategory;
    targetName: string;
    targetId?: string | number | null;
    summary: string;
    details?: Record<string, string | number | boolean | null>;
  }
): Promise<void> {
  const detailsJson = entry.details ? JSON.stringify(entry.details).slice(0, 4000) : null;
  await conn.query(
    `INSERT INTO \`panel_audit_logs\`
       (created_at, actor_username, actor_role, action, category, target_name, target_id, summary, details_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      Date.now(),
      entry.actorUsername.slice(0, 64),
      entry.actorRole,
      entry.action.slice(0, 40),
      entry.category,
      entry.targetName.slice(0, 64),
      entry.targetId !== undefined && entry.targetId !== null
        ? String(entry.targetId).slice(0, 64)
        : null,
      entry.summary.slice(0, 255),
      detailsJson,
    ]
  );
}

async function readJsonBody(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const contentLength = Number(request.headers.get('content-length') || '0');
    if (contentLength > MAX_JSON_BYTES) return null;
    const raw = await request.text();
    if (!raw || raw.length > MAX_JSON_BYTES) return null;
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

async function authenticate(
  request: Request,
  env: Env
): Promise<{ admin: AuthSessionPayload } | { error: Response }> {
  const secret = getSessionSecret(env);
  if (!secret) {
    return {
      error: jsonResponse(
        { error: 'Configura el secreto SESSION_SECRET (mínimo 16 caracteres) en Cloudflare.' },
        503
      ),
    };
  }

  const token = extractBearerToken(request);
  if (!token) {
    return { error: jsonResponse({ error: 'Debes iniciar sesión.' }, 401) };
  }

  const payload = verifySessionToken(token, secret);
  if (!payload) {
    return {
      error: jsonResponse({ error: 'Sesión inválida o expirada. Inicia sesión nuevamente.' }, 401),
    };
  }

  // Check persistent revoked tokens and refresh DB user status/role when DB is configured
  if (hasDbConfig(env)) {
    try {
      const check = await withDb(env, async (conn) => {
        await ensureTables(conn);
        const [revRows] = await conn.query(
          `SELECT jti FROM \`panel_revoked_tokens\` WHERE jti = ? LIMIT 1`,
          [payload.jti]
        );
        if (Array.isArray(revRows) && revRows.length > 0) {
          return { ok: false as const, message: 'Sesión cerrada. Inicia sesión nuevamente.' };
        }
        const accountKey = getAccountKey(payload.sub, payload.src, payload.uid);
        const [activeRows] = await conn.query(
          `SELECT active_jti FROM \`panel_active_sessions\` WHERE account_key = ? LIMIT 1`,
          [accountKey]
        );
        const activeRow = Array.isArray(activeRows)
          ? (activeRows[0] as { active_jti?: string } | undefined)
          : undefined;
        if (activeRow?.active_jti && activeRow.active_jti !== payload.jti) {
          return {
            ok: false as const,
            message: 'Se inició sesión en otro dispositivo. Tu sesión anterior fue cerrada por seguridad.',
          };
        }
        if (payload.src === 'db' && typeof payload.uid === 'number') {
          const [uRows] = await conn.query(
            `SELECT id, active, role, session_version FROM \`panel_users\` WHERE id = ? LIMIT 1`,
            [payload.uid]
          );
          const row = Array.isArray(uRows)
            ? (uRows[0] as
                | { id: number; active: number; role: string; session_version?: number }
                | undefined)
            : undefined;
          if (!row || Number(row.active) !== 1) {
            return { ok: false as const, message: 'Tu cuenta fue desactivada o eliminada.' };
          }
          const dbSv = Number(row.session_version || 1);
          const tokenSv = Number(payload.sv || 1);
          if (tokenSv !== dbSv) {
            return {
              ok: false as const,
              message: 'Tu sesión fue cerrada por seguridad. Inicia sesión nuevamente.',
            };
          }
          payload.role = normalizeStaffRole(row.role);
        }
        return { ok: true as const };
      });
      if (check && !check.ok) {
        return { error: jsonResponse({ error: check.message }, 401) };
      }
    } catch {
      return {
        error: jsonResponse({ error: 'No se pudo validar tu sesión en este momento.' }, 503),
      };
    }
  }

  return { admin: payload };
}

function isOwner(admin: AuthSessionPayload): boolean {
  return admin.role === 'owner';
}

function isSupervisor(admin: AuthSessionPayload): boolean {
  return admin.role === 'owner' || admin.role === 'senior';
}

function isModerator(admin: AuthSessionPayload): boolean {
  return admin.role === 'owner' || admin.role === 'senior' || admin.role === 'mod';
}

async function handleApi(request: Request, env: Env, url: URL): Promise<Response> {
  const { pathname, searchParams } = url;
  const method = request.method.toUpperCase();

  // Public auth state
  if (pathname === '/api/auth/state' && method === 'GET') {
    const hasOwner = Boolean(getEnvAdmin(env));
    return jsonResponse({
      needsSetup: false,
      source: hasOwner ? 'env' : 'none',
    });
  }

  // Validate invite link
  if (pathname === '/api/auth/invite' && method === 'GET') {
    const rawToken = (searchParams.get('token') || '').trim();
    if (!rawToken || rawToken.length < 16 || rawToken.length > 128) {
      return jsonResponse({ valid: false, error: 'El enlace de invitación no es válido.' }, 404);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse(
        { valid: false, error: 'La base de datos de cuentas no está disponible.' },
        503
      );
    }
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const tokenHash = hashToken(rawToken);
          const [rows] = await conn.query(
            `SELECT id, label, target_role, expires_at, max_uses, uses_count, revoked
             FROM \`panel_invites\` WHERE token_hash = ? LIMIT 1`,
            [tokenHash]
          );
          const invite = Array.isArray(rows) ? (rows[0] as InviteRow | undefined) : undefined;
          if (
            !invite ||
            Number(invite.revoked) === 1 ||
            Number(invite.expires_at) <= Date.now() ||
            Number(invite.uses_count) >= Number(invite.max_uses)
          ) {
            return jsonResponse(
              {
                valid: false,
                error:
                  'Este enlace de invitación ya fue utilizado, revocado o expiró. Inicia sesión con tu cuenta.',
              },
              410
            );
          }
          return jsonResponse({
            valid: true,
            label: invite.label || 'Equipo de Galaxy Network',
            targetRole: normalizeStaffRole(invite.target_role),
            expiresAt: Number(invite.expires_at),
          });
        })) || jsonResponse({ valid: false, error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse(
        { valid: false, error: 'No se pudo validar el enlace de invitación.' },
        503
      );
    }
  }

  // Register staff/senior account via invite link
  if (pathname === '/api/auth/register' && method === 'POST') {
    const secret = getSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: 'SESSION_SECRET no está configurado en Cloudflare.' }, 503);
    }
    const clientKey = `reg:${getClientKey(request)}`;
    const limit = checkRateLimit(clientKey);
    if (!limit.allowed) {
      return jsonResponse(
        { error: `Demasiados intentos. Espera ${limit.waitSeconds} segundos.` },
        429
      );
    }

    const body = await readJsonBody(request);
    const rawToken = typeof body?.token === 'string' ? body.token.trim() : '';
    const rawUser = typeof body?.username === 'string' ? body.username.trim() : '';
    const rawPass = typeof body?.password === 'string' ? body.password : '';

    if (!rawToken || rawToken.length < 16) {
      return jsonResponse(
        { error: 'Necesitas un enlace de invitación válido para registrarte.' },
        403
      );
    }
    if (!isValidUsername(rawUser)) {
      return jsonResponse(
        {
          error:
            'El usuario debe tener entre 3 y 32 caracteres (letras, números, punto o guiones).',
        },
        400
      );
    }
    if (rawPass.length < 8 || rawPass.length > 128) {
      return jsonResponse({ error: 'La contraseña debe tener al menos 8 caracteres.' }, 400);
    }

    const envAdmin = getEnvAdmin(env);
    if (envAdmin && rawUser.toLowerCase() === envAdmin.username.toLowerCase()) {
      return jsonResponse({ error: 'Ese nombre de usuario ya está en uso.' }, 409);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const tokenHash = hashToken(rawToken);
          await conn.beginTransaction();
          try {
            const [inviteRows] = await conn.query(
              `SELECT id, target_role, expires_at, max_uses, uses_count, revoked
               FROM \`panel_invites\` WHERE token_hash = ? LIMIT 1 FOR UPDATE`,
              [tokenHash]
            );
            const invite = Array.isArray(inviteRows)
              ? (inviteRows[0] as InviteRow | undefined)
              : undefined;
            if (
              !invite ||
              Number(invite.revoked) === 1 ||
              Number(invite.expires_at) <= Date.now() ||
              Number(invite.uses_count) >= Number(invite.max_uses)
            ) {
              await conn.rollback();
              recordFailedAttempt(clientKey);
              return jsonResponse(
                {
                  error:
                    'Este enlace de invitación ya fue usado o expiró. Inicia sesión con tu cuenta.',
                },
                410
              );
            }

            const [existingRows] = await conn.query(
              `SELECT id FROM \`panel_users\` WHERE LOWER(username) = LOWER(?) LIMIT 1`,
              [rawUser]
            );
            if (Array.isArray(existingRows) && existingRows.length > 0) {
              await conn.rollback();
              return jsonResponse({ error: 'Ese nombre de usuario ya está registrado.' }, 409);
            }

            const assignedRole: StaffRole = normalizeStaffRole(invite.target_role);
            const now = Date.now();
            const { salt, hash } = hashPassword(rawPass);
            const [insertResult] = await conn.query(
              `INSERT INTO \`panel_users\` (username, password_salt, password_hash, role, active, created_at, last_login_at)
               VALUES (?, ?, ?, ?, 1, ?, ?)`,
              [rawUser, salt, hash, assignedRole, now, now]
            );

            await conn.query(
              `UPDATE \`panel_invites\` SET uses_count = uses_count + 1 WHERE id = ?`,
              [invite.id]
            );

            const uid = Number((insertResult as ResultSetHeader).insertId);
            await logAuditEvent(conn, {
              actorUsername: rawUser,
              actorRole: assignedRole,
              action: 'auth.register',
              category: 'team',
              targetName: rawUser,
              targetId: uid,
              summary: `Se registró mediante enlace de invitación con rango ${roleLabelEs(assignedRole)}`,
              details: {
                rango: roleLabelEs(assignedRole),
                invitacionId: invite.id,
              },
            });

            const newJti = crypto.randomUUID();
            const nowReg = Date.now();
            await conn.query(
              `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
               VALUES (?, ?, ?)
               ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
              [getAccountKey(rawUser, 'db', uid), newJti, nowReg]
            );

            await conn.commit();
            clearAttempts(clientKey);

            const exp = nowReg + TOKEN_TTL_MS;
            const token = signSessionToken(
              {
                sub: rawUser,
                jti: newJti,
                exp,
                role: assignedRole,
                src: 'db',
                uid,
                sv: 1,
              },
              secret
            );
            return jsonResponse(
              { token, username: rawUser, role: assignedRole, source: 'db', expiresAt: exp },
              201
            );
          } catch (err) {
            await conn.rollback();
            throw err;
          }
        })) || jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo completar el registro. Intenta de nuevo.' }, 500);
    }
  }

  // Login (owner from Worker secrets + staff/senior from MySQL)
  if (pathname === '/api/auth/login' && method === 'POST') {
    const secret = getSessionSecret(env);
    if (!secret) {
      return jsonResponse(
        { error: 'Configura SESSION_SECRET, ADMIN_USERNAME y ADMIN_PASSWORD en Cloudflare.' },
        503
      );
    }

    const clientKey = getClientKey(request);
    const limit = checkRateLimit(clientKey);
    if (!limit.allowed) {
      return jsonResponse(
        {
          error: `Demasiados intentos fallidos. Espera ${limit.waitSeconds} segundos para volver a intentar.`,
        },
        429
      );
    }

    const body = await readJsonBody(request);
    const rawUser = typeof body?.username === 'string' ? body.username.trim() : '';
    const rawPass = typeof body?.password === 'string' ? body.password : '';
    if (!rawUser || !rawPass) {
      return jsonResponse({ error: 'Introduce tu usuario y contraseña.' }, 400);
    }

    const envAdmin = getEnvAdmin(env);
    if (envAdmin && timingSafeStringEqual(rawUser, envAdmin.username)) {
      if (!timingSafeStringEqual(rawPass, envAdmin.password)) {
        recordFailedAttempt(clientKey);
        return jsonResponse({ error: 'Usuario o contraseña incorrectos.' }, 401);
      }
      clearAttempts(clientKey);
      const ownerJti = crypto.randomUUID();
      const nowOwnerMs = Date.now();
      if (hasDbConfig(env)) {
        try {
          await withDb(env, async (conn) => {
            await ensureTables(conn);
            await conn.query(
              `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
               VALUES (?, ?, ?)
               ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
              [getAccountKey(envAdmin.username, 'env'), ownerJti, nowOwnerMs]
            );
          });
        } catch {
          // Best-effort single-session enforcement if DB temporarily unreachable
        }
      }
      const exp = nowOwnerMs + TOKEN_TTL_MS;
      const token = signSessionToken(
        { sub: envAdmin.username, jti: ownerJti, exp, role: 'owner', src: 'env' },
        secret
      );
      return jsonResponse({
        token,
        username: envAdmin.username,
        role: 'owner',
        source: 'env',
        expiresAt: exp,
      });
    }

    if (hasDbConfig(env)) {
      try {
        const res = await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT id, username, password_salt, password_hash, role, active, last_login_at, session_version, last_ip, last_country
             FROM \`panel_users\` WHERE LOWER(username) = LOWER(?) LIMIT 1`,
            [rawUser]
          );
          const staff = Array.isArray(rows) ? (rows[0] as StaffUserRow | undefined) : undefined;
          if (!staff) return null;

          const candidate = hashPassword(rawPass, staff.password_salt).hash;
          if (!timingSafeHexEqual(candidate, staff.password_hash)) {
            recordFailedAttempt(clientKey);
            return jsonResponse({ error: 'Usuario o contraseña incorrectos.' }, 401);
          }
          if (Number(staff.active) !== 1) {
            return jsonResponse(
              { error: 'Tu cuenta está suspendida. Contacta al dueño de Galaxy Network.' },
              403
            );
          }

          const currentCountry = getClientCountry(request);
          const currentMaskedIp = maskIp(clientKey);
          const prevCountry = staff.last_country || null;
          const prevMaskedIp = staff.last_ip || null;
          const hasPriorLogin = Boolean(staff.last_login_at);
          const countryChanged = Boolean(
            hasPriorLogin && prevCountry && currentCountry && prevCountry !== currentCountry
          );
          const ipPrefixChanged = Boolean(
            hasPriorLogin &&
              prevMaskedIp &&
              currentMaskedIp !== 'Desconocida' &&
              prevMaskedIp !== currentMaskedIp &&
              (!prevCountry || !currentCountry || getIpPrefix(prevMaskedIp) !== getIpPrefix(currentMaskedIp))
          );

          const resolvedRole: StaffRole = normalizeStaffRole(staff.role);
          const nowLoginMs = Date.now();
          const nextSv = Number(staff.session_version || 1) + 1;
          await conn.query(
            `UPDATE \`panel_users\` SET last_login_at = ?, last_seen_at = ?, last_ip = ?, last_country = ?, session_version = ? WHERE id = ?`,
            [nowLoginMs, nowLoginMs, currentMaskedIp, currentCountry, nextSv, staff.id]
          );

          if (countryChanged || ipPrefixChanged) {
            const prevLoc = [prevCountry, prevMaskedIp].filter(Boolean).join(' · ') || 'Desconocida';
            const nextLoc = [currentCountry, currentMaskedIp].filter(Boolean).join(' · ') || 'Desconocida';
            await logAuditEvent(conn, {
              actorUsername: staff.username,
              actorRole: resolvedRole,
              action: 'security.new_location',
              category: 'security',
              targetName: staff.username,
              targetId: staff.id,
              summary: countryChanged
                ? `Inicio de sesión desde un país distinto (${prevLoc} → ${nextLoc})`
                : `Inicio de sesión desde una red distinta (${prevLoc} → ${nextLoc})`,
              details: {
                ubicacionAnterior: prevLoc,
                ubicacionNueva: nextLoc,
                rango: roleLabelEs(resolvedRole),
              },
            });
            await sendDiscordAlert(env, {
              title: countryChanged
                ? '⚠️ Inicio de sesión desde otro país'
                : '⚠️ Inicio de sesión desde otra red',
              description: `La cuenta **${staff.username}** (${roleLabelEs(resolvedRole)}) inició sesión desde una ubicación distinta a la habitual.`,
              color: countryChanged ? 0xef4444 : 0xf59e0b,
              fields: [
                { name: 'Ubicación anterior', value: prevLoc, inline: true },
                { name: 'Ubicación nueva', value: nextLoc, inline: true },
                {
                  name: 'Acción recomendada',
                  value: 'Si no reconoces este acceso, pulsa **Revocar sesiones** o **Suspender** en Equipo.',
                  inline: false,
                },
              ],
            });
          }

          clearAttempts(clientKey);
          const newJti = crypto.randomUUID();
          await conn.query(
            `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
             VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
            [getAccountKey(staff.username, 'db', staff.id), newJti, nowLoginMs]
          );
          const exp = nowLoginMs + TOKEN_TTL_MS;
          const token = signSessionToken(
            {
              sub: staff.username,
              jti: newJti,
              exp,
              role: resolvedRole,
              src: 'db',
              uid: staff.id,
              sv: nextSv,
            },
            secret
          );
          return jsonResponse({
            token,
            username: staff.username,
            role: resolvedRole,
            source: 'db',
            expiresAt: exp,
          });
        });
        if (res) return res;
      } catch {
        // Fall through to generic invalid credentials error
      }
    }

    recordFailedAttempt(clientKey);
    return jsonResponse({ error: 'Usuario o contraseña incorrectos.' }, 401);
  }

  // All remaining routes require authentication
  const auth = await authenticate(request, env);
  if ('error' in auth) return auth.error;
  const admin = auth.admin;

  if (pathname === '/api/auth/me' && method === 'GET') {
    return jsonResponse({ username: admin.sub, role: admin.role, source: admin.src });
  }

  if (pathname === '/api/auth/heartbeat' && method === 'POST') {
    const now = Date.now();
    let unreadAnnouncements = 0;
    let pendingRequests = 0;
    if (hasDbConfig(env)) {
      try {
        await withDb(env, async (conn) => {
          await ensureTables(conn);
          if (admin.src === 'db' && typeof admin.uid === 'number') {
            await conn.query(
              `UPDATE \`panel_users\` SET last_seen_at = ? WHERE id = ?`,
              [now, admin.uid]
            );
          }
          const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
          const roleClause = isSupervisor(admin)
            ? '1=1'
            : admin.role === 'mod'
              ? `a.target_role IN ('all', 'mod')`
              : `a.target_role IN ('all', 'staff')`;
          const [unreadRows] = await conn.query(
            `SELECT COUNT(*) AS cnt
             FROM \`panel_announcements\` a
             LEFT JOIN \`panel_announcement_reads\` r
               ON r.announcement_id = a.id AND r.account_key = ?
             WHERE (${roleClause}) AND r.announcement_id IS NULL`,
            [accountKey]
          );
          if (Array.isArray(unreadRows) && unreadRows.length > 0) {
            unreadAnnouncements = Number((unreadRows[0] as { cnt?: number }).cnt || 0);
          }

          if (isModerator(admin)) {
            const [reqRows] = await conn.query(
              `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending'`
            );
            if (Array.isArray(reqRows) && reqRows.length > 0) {
              pendingRequests = Number((reqRows[0] as { cnt?: number }).cnt || 0);
            }
          } else {
            const [reqRows] = await conn.query(
              `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending' AND requester_account_key = ?`,
              [accountKey]
            );
            if (Array.isArray(reqRows) && reqRows.length > 0) {
              pendingRequests = Number((reqRows[0] as { cnt?: number }).cnt || 0);
            }
          }
        });
      } catch {
        // Non-blocking presence/badge update
      }
    }
    return jsonResponse({
      ok: true,
      serverTime: now,
      unreadAnnouncements,
      pendingRequests,
    });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    if (hasDbConfig(env)) {
      try {
        await withDb(env, async (conn) => {
          await ensureTables(conn);
          await conn.query(
            `DELETE FROM \`panel_revoked_tokens\` WHERE expires_at <= ?`,
            [Date.now()]
          );
          await conn.query(
            `INSERT IGNORE INTO \`panel_revoked_tokens\` (jti, expires_at) VALUES (?, ?)`,
            [admin.jti, admin.exp]
          );
          await conn.query(
            `DELETE FROM \`panel_active_sessions\` WHERE account_key = ? AND active_jti = ?`,
            [getAccountKey(admin.sub, admin.src, admin.uid), admin.jti]
          );
          if (admin.src === 'db' && typeof admin.uid === 'number') {
            await conn.query(
              `UPDATE \`panel_users\` SET last_seen_at = 0 WHERE id = ?`,
              [admin.uid]
            );
          }
        });
      } catch {
        // Best-effort revocation
      }
    }
    return jsonResponse({ ok: true });
  }

  if (pathname === '/api/auth/password' && method === 'POST') {
    const body = await readJsonBody(request);
    const currentPass = typeof body?.currentPassword === 'string' ? body.currentPassword : '';
    const nextPass = typeof body?.newPassword === 'string' ? body.newPassword : '';
    if (!currentPass || nextPass.length < 8 || nextPass.length > 128) {
      return jsonResponse(
        {
          error:
            'Introduce tu contraseña actual y una nueva contraseña de al menos 8 caracteres.',
        },
        400
      );
    }
    if (admin.src === 'env') {
      return jsonResponse(
        {
          error:
            'Tu cuenta principal viene de ADMIN_USERNAME / ADMIN_PASSWORD en Cloudflare Secrets. Cámbiala allí.',
        },
        400
      );
    }
    if (!hasDbConfig(env) || typeof admin.uid !== 'number') {
      return jsonResponse({ error: 'No se pudo conectar con la base de datos.' }, 503);
    }
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT id, password_salt, password_hash FROM \`panel_users\` WHERE id = ? LIMIT 1`,
            [admin.uid]
          );
          const staff = Array.isArray(rows) ? (rows[0] as StaffUserRow | undefined) : undefined;
          if (!staff) return jsonResponse({ error: 'Cuenta no encontrada.' }, 404);
          const candidate = hashPassword(currentPass, staff.password_salt).hash;
          if (!timingSafeHexEqual(candidate, staff.password_hash)) {
            return jsonResponse({ error: 'La contraseña actual no coincide.' }, 403);
          }
          const { salt, hash } = hashPassword(nextPass);
          await conn.query(
            `UPDATE \`panel_users\` SET password_salt = ?, password_hash = ? WHERE id = ?`,
            [salt, hash, staff.id]
          );
          return jsonResponse({ ok: true, message: 'Tu contraseña se actualizó correctamente.' });
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo actualizar la contraseña.' }, 500);
    }
  }

  // Team management (owner-only)
  if (pathname === '/api/team' && method === 'GET') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'Configura Hyperdrive/MySQL para gestionar cuentas.' }, 503);
    }
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [userRows] = await conn.query(
            `SELECT id, username, role, active, created_at, last_login_at, last_seen_at, session_version, last_ip, last_country
             FROM \`panel_users\` ORDER BY created_at DESC`
          );
          const [inviteRows] = await conn.query(
            `SELECT id, label, target_role, created_by, created_at, expires_at, max_uses, uses_count, revoked
             FROM \`panel_invites\` ORDER BY created_at DESC LIMIT 50`
          );
          const nowPresenceMs = Date.now();
          return jsonResponse({
            users: (Array.isArray(userRows) ? userRows : []).map((u) => {
              const row = u as StaffUserRow;
              const lastSeenAt = row.last_seen_at ? Number(row.last_seen_at) : null;
              const online = Boolean(
                Number(row.active) === 1 && lastSeenAt && lastSeenAt > 0 && nowPresenceMs - lastSeenAt < 120_000
              );
              return {
                id: row.id,
                username: row.username,
                role: normalizeStaffRole(row.role),
                active: Number(row.active) === 1,
                createdAt: Number(row.created_at),
                lastLoginAt: row.last_login_at ? Number(row.last_login_at) : null,
                lastSeenAt: lastSeenAt && lastSeenAt > 0 ? lastSeenAt : null,
                online,
                lastIp: row.last_ip || null,
                lastCountry: row.last_country || null,
                sessionVersion: Number(row.session_version || 1),
              };
            }),
            invites: (Array.isArray(inviteRows) ? inviteRows : []).map((inv) => {
              const row = inv as InviteRow;
              return {
                id: row.id,
                label: row.label,
                targetRole: normalizeStaffRole(row.target_role),
                createdBy: row.created_by,
                createdAt: Number(row.created_at),
                expiresAt: Number(row.expires_at),
                maxUses: Number(row.max_uses),
                usesCount: Number(row.uses_count),
                revoked: Number(row.revoked) === 1,
              };
            }),
          });
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse(
        { error: 'No se pudieron crear o leer las tablas del equipo en MySQL.' },
        503
      );
    }
  }

  if (pathname === '/api/team/invites' && method === 'POST') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'Configura Hyperdrive/MySQL para crear invitaciones.' }, 503);
    }
    const body = await readJsonBody(request);
    const label = typeof body?.label === 'string' ? body.label.trim().slice(0, 64) : '';
    const targetRole: StaffRole = normalizeStaffRole(body?.targetRole);
    const rawHours = Number(body?.expiresInHours);
    const expiresInHours =
      Number.isFinite(rawHours) && rawHours >= 1 ? Math.min(Math.floor(rawHours), 720) : 72;
    const rawMaxUses = Number(body?.maxUses);
    const maxUses =
      Number.isFinite(rawMaxUses) && rawMaxUses >= 1 ? Math.min(Math.floor(rawMaxUses), 50) : 1;

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const rawToken = crypto.randomBytes(24).toString('base64url');
          const tokenHash = hashToken(rawToken);
          const now = Date.now();
          const expiresAt = now + expiresInHours * 3600 * 1000;
          const inviteLabel = label || `Invitación de ${roleLabelEs(targetRole)}`;

          const [result] = await conn.query(
            `INSERT INTO \`panel_invites\` (token_hash, label, target_role, created_by, created_at, expires_at, max_uses, uses_count, revoked)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)`,
            [tokenHash, inviteLabel, targetRole, admin.sub, now, expiresAt, maxUses]
          );
          const inviteId = Number((result as ResultSetHeader).insertId);
          await logAuditEvent(conn, {
            actorUsername: admin.sub,
            actorRole: admin.role,
            action: 'team.invite_create',
            category: 'team',
            targetName: inviteLabel,
            targetId: inviteId,
            summary: `Creó enlace de invitación para ${roleLabelEs(targetRole)} (${maxUses} uso${maxUses === 1 ? '' : 's'})`,
            details: {
              rango: roleLabelEs(targetRole),
              expiraHoras: expiresInHours,
              usosMaximos: maxUses,
            },
          });
          return jsonResponse(
            { id: inviteId, token: rawToken, label: inviteLabel, targetRole, expiresAt, maxUses },
            201
          );
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo generar el enlace de invitación.' }, 500);
    }
  }

  const inviteMatch = pathname.match(/^\/api\/team\/invites\/(\d+)$/);
  if (inviteMatch && method === 'DELETE') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    const id = Number(inviteMatch[1]);
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Invitación no válida.' }, 400);
    }
    try {
      await withDb(env, async (conn) => {
        await ensureTables(conn);
        const [invRows] = await conn.query(
          `SELECT label FROM \`panel_invites\` WHERE id = ? LIMIT 1`,
          [id]
        );
        const invLabel =
          Array.isArray(invRows) && invRows.length > 0
            ? String((invRows[0] as { label?: string }).label || `Invitación #${id}`)
            : `Invitación #${id}`;
        await conn.query(`UPDATE \`panel_invites\` SET revoked = 1 WHERE id = ?`, [id]);
        await logAuditEvent(conn, {
          actorUsername: admin.sub,
          actorRole: admin.role,
          action: 'team.invite_revoke',
          category: 'team',
          targetName: invLabel,
          targetId: id,
          summary: `Revocó enlace de invitación "${invLabel}"`,
        });
      });
      return jsonResponse({ ok: true });
    } catch {
      return jsonResponse({ error: 'No se pudo revocar la invitación.' }, 500);
    }
  }

  const userMatch = pathname.match(/^\/api\/team\/users\/(\d+)$/);
  if (userMatch && method === 'PATCH') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    const id = Number(userMatch[1]);
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Solicitud no válida.' }, 400);
    }
    const body = await readJsonBody(request);
    const sets: string[] = [];
    const params: Array<string | number> = [];
    if (typeof body?.active === 'boolean') {
      sets.push('active = ?');
      params.push(body.active ? 1 : 0);
    }
    const requestedRole =
      body?.role === 'senior' || body?.role === 'mod' || body?.role === 'staff'
        ? (body.role as StaffRole)
        : null;
    if (requestedRole) {
      sets.push('role = ?');
      params.push(requestedRole);
    }
    if (sets.length === 0) {
      return jsonResponse({ error: 'No hay cambios válidos para aplicar.' }, 400);
    }
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [uRows] = await conn.query(
            `SELECT username, role, active FROM \`panel_users\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const prevUser = Array.isArray(uRows)
            ? (uRows[0] as { username: string; role: string; active: number } | undefined)
            : undefined;
          if (!prevUser) return jsonResponse({ error: 'Usuario no encontrado.' }, 404);

          await conn.query(`UPDATE \`panel_users\` SET ${sets.join(', ')} WHERE id = ?`, [
            ...params,
            id,
          ]);
          const prevRole = normalizeStaffRole(prevUser.role);
          const changes: string[] = [];
          if (typeof body?.active === 'boolean' && (body.active ? 1 : 0) !== Number(prevUser.active)) {
            changes.push(body.active ? 'reactivó la cuenta' : 'suspendió la cuenta');
          }
          if (requestedRole && requestedRole !== prevRole) {
            changes.push(`cambió el rango a ${roleLabelEs(requestedRole)}`);
          }
          await logAuditEvent(conn, {
            actorUsername: admin.sub,
            actorRole: admin.role,
            action: 'team.user_update',
            category: 'team',
            targetName: prevUser.username,
            targetId: id,
            summary:
              changes.length > 0
                ? `Actualizó a ${prevUser.username}: ${changes.join(' y ')}`
                : `Actualizó la cuenta de ${prevUser.username}`,
            details: {
              rangoAnterior: roleLabelEs(prevRole),
              rangoNuevo: roleLabelEs(requestedRole || prevRole),
              estadoNuevo:
                typeof body?.active === 'boolean'
                  ? body.active
                    ? 'Activa'
                    : 'Suspendida'
                  : Number(prevUser.active) === 1
                    ? 'Activa'
                    : 'Suspendida',
            },
          });
          return jsonResponse({ ok: true });
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo actualizar el usuario.' }, 500);
    }
  }

  if (userMatch && method === 'DELETE') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    const id = Number(userMatch[1]);
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Usuario no válido.' }, 400);
    }
    try {
      await withDb(env, async (conn) => {
        await ensureTables(conn);
        const [uRows] = await conn.query(
          `SELECT username, role FROM \`panel_users\` WHERE id = ? LIMIT 1`,
          [id]
        );
        const prevUser = Array.isArray(uRows)
          ? (uRows[0] as { username: string; role: string } | undefined)
          : undefined;
        await conn.query(`DELETE FROM \`panel_users\` WHERE id = ?`, [id]);
        if (prevUser) {
          await logAuditEvent(conn, {
            actorUsername: admin.sub,
            actorRole: admin.role,
            action: 'team.user_delete',
            category: 'team',
            targetName: prevUser.username,
            targetId: id,
            summary: `Eliminó la cuenta de ${prevUser.username} (${roleLabelEs(normalizeStaffRole(prevUser.role))})`,
            details: { rango: roleLabelEs(normalizeStaffRole(prevUser.role)) },
          });
        }
      });
      return jsonResponse({ ok: true });
    } catch {
      return jsonResponse({ error: 'No se pudo eliminar el usuario.' }, 500);
    }
  }

  // Owner-only: Panic button / instant session revocation for a staff user
  const revokeSessionsMatch = pathname.match(/^\/api\/team\/users\/(\d+)\/revoke-sessions$/);
  if (revokeSessionsMatch && method === 'POST') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    const id = Number(revokeSessionsMatch[1]);
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Usuario no válido.' }, 400);
    }
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [uRows] = await conn.query(
            `SELECT username, role, session_version FROM \`panel_users\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const userRow = Array.isArray(uRows)
            ? (uRows[0] as { username: string; role: string; session_version?: number } | undefined)
            : undefined;
          if (!userRow) return jsonResponse({ error: 'Usuario no encontrado.' }, 404);

          await conn.query(
            `UPDATE \`panel_users\` SET session_version = COALESCE(session_version, 1) + 1 WHERE id = ?`,
            [id]
          );
          await logAuditEvent(conn, {
            actorUsername: admin.sub,
            actorRole: admin.role,
            action: 'security.revoke_sessions',
            category: 'security',
            targetName: userRow.username,
            targetId: id,
            summary: `Revocó al instante todas las sesiones activas de ${userRow.username}`,
            details: {
              rango: roleLabelEs(normalizeStaffRole(userRow.role)),
            },
          });
          await sendDiscordAlert(env, {
            title: '🛑 Sesiones revocadas',
            description: `**${admin.sub}** cerró al instante todas las sesiones activas de **${userRow.username}**.`,
            color: 0xa855f7,
          });
          return jsonResponse({
            ok: true,
            message: `Todas las sesiones activas de ${userRow.username} fueron cerradas.`,
          });
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudieron revocar las sesiones.' }, 500);
    }
  }

  // AdvancedBan status check (owner-only)
  if (pathname === '/api/punishments/status' && method === 'GET') {
    if (!isOwner(admin)) {
      return jsonResponse({ error: 'Solo el dueño principal puede realizar esta acción.' }, 403);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({
        configured: false,
        connected: false,
        message: 'La conexión Hyperdrive/MySQL de AdvancedBan aún no está configurada.',
      });
    }
    try {
      const { activeTable } = getTableNames(env);
      await withDb(env, async (conn) => {
        await conn.query(`SELECT 1 FROM \`${activeTable}\` LIMIT 1`);
      });
      return jsonResponse({
        configured: true,
        connected: true,
        message: 'Conectado a la base de datos de AdvancedBan vía Hyperdrive.',
      });
    } catch (err) {
      const e = err as { code?: unknown; errno?: unknown; message?: unknown } | null;
      const code =
        typeof e?.code === 'string'
          ? e.code
          : typeof e?.errno === 'number'
            ? String(e.errno)
            : 'UNKNOWN';
      const rawMsg = typeof e?.message === 'string' ? e.message : '';
      let message =
        'No se pudo leer la tabla de AdvancedBan. Verifica la configuración de Hyperdrive y acceso remoto MySQL.';

      if (code === 'ER_NO_SUCH_TABLE' || code === '1146') {
        let foundHint = '';
        try {
          const tables = await withDb(env, async (conn) => {
            const [rows] = await conn.query('SHOW TABLES');
            if (!Array.isArray(rows)) return [];
            return rows
              .map((r) => Object.values(r as Record<string, unknown>)[0])
              .filter((v): v is string => typeof v === 'string')
              .slice(0, 12);
          });
          if (tables && tables.length > 0) {
            foundHint = ` Tablas encontradas: ${tables.join(', ')}.`;
          } else {
            foundHint = ' La base de datos no tiene ninguna tabla todavía.';
          }
        } catch {
          // Ignore secondary diagnostic failure
        }
        message = `La tabla "${getTableNames(env).activeTable}" no existe en esa base de datos.${foundHint}`;
      } else if (code === 'ER_ACCESS_DENIED_ERROR' || code === '1045') {
        message = 'MySQL rechazó el usuario o contraseña configurados en Hyperdrive.';
      } else if (code === 'ER_BAD_DB_ERROR' || code === '1049') {
        message = 'El nombre de la base de datos en Hyperdrive no existe en el servidor MySQL.';
      } else if (
        code === 'ECONNREFUSED' ||
        code === 'ETIMEDOUT' ||
        code === 'ENOTFOUND' ||
        /timeout|refused|connect/i.test(rawMsg)
      ) {
        message =
          'Hyperdrive no pudo conectarse al servidor MySQL (revisa host, puerto 3306 y acceso remoto).';
      } else if (/tls|ssl|cert/i.test(rawMsg)) {
        message =
          'Error de TLS/SSL entre Hyperdrive y MySQL. Revisa el modo SSL en la configuración de Hyperdrive.';
      } else if (rawMsg) {
        const safeSnippet = rawMsg
          .replace(/(password|pwd)=[^&\s;]*/gi, '$1=***')
          .replace(/mysql:\/\/[^\s]+/gi, 'mysql://***')
          .slice(0, 140);
        message = `Error de conexión (${code}): ${safeSnippet}`;
      } else {
        message = `No se pudo leer la tabla de AdvancedBan (código: ${code}).`;
      }

      return jsonResponse(
        {
          configured: true,
          connected: false,
          errorCode: code,
          message,
        },
        503
      );
    }
  }

  // List punishments (authenticated)
  if (pathname === '/api/punishments' && method === 'GET') {
    if (!hasDbConfig(env)) {
      return jsonResponse(
        emptyPunishmentsResponse(
          false,
          'Configura Hyperdrive con tu base de datos MySQL de AdvancedBan en Cloudflare.'
        )
      );
    }

    const rawQ = (searchParams.get('q') || '').trim().slice(0, 64);
    const status = parseStatus(searchParams.get('status'));
    const type = parseType(searchParams.get('type'));
    const rawPage = Number(searchParams.get('page'));
    const rawLimit = Number(searchParams.get('limit'));
    const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.min(Math.floor(rawPage), 1000) : 1;
    const limit =
      Number.isFinite(rawLimit) && rawLimit >= 5 ? Math.min(Math.floor(rawLimit), 50) : 15;
    const offset = (page - 1) * limit;

    const { activeTable, historyTable } = getTableNames(env);
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (status === 'active') {
      clauses.push(`source = 'active'`);
      clauses.push(`(end = -1 OR end > ?)`);
      params.push(Date.now());
    } else if (status === 'history') {
      clauses.push(`(source = 'history' OR (end <> -1 AND end <= ?))`);
      params.push(Date.now());
    }
    if (type !== 'all') {
      const types = TYPE_MAP[type];
      clauses.push(`UPPER(punishmentType) IN (${types.map(() => '?').join(', ')})`);
      params.push(...types);
    }
    if (rawQ) {
      const pattern = `%${escapeLike(rawQ)}%`;
      clauses.push(
        `(name LIKE ? ESCAPE '\\\\' OR reason LIKE ? ESCAPE '\\\\' OR operator LIKE ? ESCAPE '\\\\')`
      );
      params.push(pattern, pattern, pattern);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const unionSql = `
      SELECT p.id, p.name, p.reason, p.operator, p.punishmentType, p.start, p.end, 'active' AS source
      FROM \`${activeTable}\` p
      UNION ALL
      SELECT h.id, h.name, h.reason, h.operator, h.punishmentType, h.start, h.end, 'history' AS source
      FROM \`${historyTable}\` h
      WHERE NOT EXISTS (
        SELECT 1 FROM \`${activeTable}\` p
        WHERE p.name = h.name
          AND p.punishmentType = h.punishmentType
          AND p.start = h.start
      )
    `;

    try {
      return (
        (await withDb(env, async (conn) => {
          const [rowsResult] = await conn.query(
            `SELECT id, name, reason, operator, punishmentType, start, end, source
             FROM (${unionSql}) AS ab ${whereSql} ORDER BY start DESC LIMIT ? OFFSET ?`,
            [...params, limit, offset]
          );
          const [countResult] = await conn.query(
            `SELECT COUNT(*) AS total FROM (${unionSql}) AS ab ${whereSql}`,
            params
          );
          const [statsResult] = await conn.query(
            `SELECT
               COUNT(*) AS total,
               SUM(CASE WHEN source = 'active' AND (end = -1 OR end > ?) THEN 1 ELSE 0 END) AS active,
               SUM(CASE WHEN UPPER(punishmentType) IN ('BAN','TEMP_BAN','IP_BAN','TEMP_IP_BAN') THEN 1 ELSE 0 END) AS bans,
               SUM(CASE WHEN UPPER(punishmentType) IN ('MUTE','TEMP_MUTE') THEN 1 ELSE 0 END) AS mutes,
               SUM(CASE WHEN UPPER(punishmentType) IN ('WARNING','TEMP_WARNING') THEN 1 ELSE 0 END) AS warnings,
               SUM(CASE WHEN UPPER(punishmentType) = 'KICK' THEN 1 ELSE 0 END) AS kicks
             FROM (${unionSql}) AS ab`,
            [Date.now()]
          );

          const rawRows = Array.isArray(rowsResult) ? (rowsResult as PunishmentRow[]) : [];
          const totalRow = Array.isArray(countResult)
            ? (countResult[0] as { total?: number })
            : undefined;
          const statsRow = Array.isArray(statsResult)
            ? (statsResult[0] as Record<string, number | string | null>)
            : undefined;

          return jsonResponse({
            configured: true,
            connected: true,
            message: 'Datos cargados en vivo desde AdvancedBan.',
            items: rawRows.map(sanitizeRow),
            total: Number(totalRow?.total || 0),
            page,
            limit,
            counts: {
              total: Number(statsRow?.total || 0),
              active: Number(statsRow?.active || 0),
              bans: Number(statsRow?.bans || 0),
              mutes: Number(statsRow?.mutes || 0),
              warnings: Number(statsRow?.warnings || 0),
              kicks: Number(statsRow?.kicks || 0),
            },
          });
        })) || jsonResponse(emptyPunishmentsResponse(false))
      );
    } catch {
      return jsonResponse(
        emptyPunishmentsResponse(
          true,
          'No se pudieron consultar las sanciones en MySQL. Revisa la conexión de Hyperdrive.'
        ),
        503
      );
    }
  }

  // Create punishment (owner & senior)
  if (pathname === '/api/punishments' && method === 'POST') {
    if (!isModerator(admin)) {
      return jsonResponse(
        { error: 'Solo el dueño o los rangos superiores pueden aplicar o quitar sanciones.' },
        403
      );
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }

    const body = await readJsonBody(request);
    const rawName = typeof body?.name === 'string' ? body.name.trim() : '';
    const rawKind = typeof body?.kind === 'string' ? body.kind.toLowerCase() : '';
    const rawReason = typeof body?.reason === 'string' ? body.reason.trim().slice(0, 200) : '';
    const durationMs = parseDurationMs(body?.durationMs);

    if (!/^[a-zA-Z0-9_]{3,16}$/.test(rawName)) {
      return jsonResponse(
        {
          error:
            'Introduce un nick de Minecraft válido (3 a 16 caracteres, letras, números o guion bajo).',
        },
        400
      );
    }

    let punishmentType: string;
    let isInstantKick = false;
    if (rawKind === 'ban') punishmentType = durationMs === -1 ? 'BAN' : 'TEMP_BAN';
    else if (rawKind === 'mute') punishmentType = durationMs === -1 ? 'MUTE' : 'TEMP_MUTE';
    else if (rawKind === 'warning')
      punishmentType = durationMs === -1 ? 'WARNING' : 'TEMP_WARNING';
    else if (rawKind === 'kick') {
      punishmentType = 'KICK';
      isInstantKick = true;
    } else {
      return jsonResponse({ error: 'Tipo de sanción no válido.' }, 400);
    }

    if (!isSupervisor(admin) && isModRestrictedBan(rawKind, durationMs)) {
      return jsonResponse(
        {
          error:
            'Los moderadores pueden aplicar mutes, advertencias, expulsiones y baneos temporales de hasta 30 días. Los baneos permanentes o mayores requieren Encargado o Dueño.',
        },
        403
      );
    }

    const now = Date.now();
    const endMs = isInstantKick ? now : durationMs === -1 ? -1 : now + durationMs;
    const reasonValue = rawReason || 'none';
    const operator = admin.sub;
    const calculation = isInstantKick ? 'none' : formatCalculationLabel(durationMs);
    const { activeTable, historyTable } = getTableNames(env);

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          let uuid = computeOfflineUuid(rawName);
          const [uuidRows] = await conn.query(
            `SELECT uuid FROM \`${historyTable}\` WHERE LOWER(name) = LOWER(?) AND uuid IS NOT NULL AND uuid <> '' ORDER BY start DESC LIMIT 1`,
            [rawName]
          );
          if (Array.isArray(uuidRows) && uuidRows.length > 0) {
            const found = (uuidRows[0] as { uuid?: string }).uuid;
            if (found && found.trim()) uuid = found.trim();
          }

          await conn.beginTransaction();
          try {
            let createdId: number | string = 0;
            if (!isInstantKick) {
              if (rawKind === 'ban') {
                await conn.query(
                  `DELETE FROM \`${activeTable}\` WHERE LOWER(name) = LOWER(?) AND UPPER(punishmentType) IN ('BAN','TEMP_BAN')`,
                  [rawName]
                );
              } else if (rawKind === 'mute') {
                await conn.query(
                  `DELETE FROM \`${activeTable}\` WHERE LOWER(name) = LOWER(?) AND UPPER(punishmentType) IN ('MUTE','TEMP_MUTE')`,
                  [rawName]
                );
              }
              const [insertActive] = await conn.query(
                `INSERT INTO \`${activeTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
                [rawName, uuid, reasonValue, operator, punishmentType, now, endMs, calculation]
              );
              createdId = Number((insertActive as ResultSetHeader).insertId);
            }

            const [insertHistory] = await conn.query(
              `INSERT INTO \`${historyTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
              [rawName, uuid, reasonValue, operator, punishmentType, now, endMs, calculation]
            );
            if (!createdId) createdId = Number((insertHistory as ResultSetHeader).insertId);

            const cleanReason = rawReason || 'Sin motivo';
            const durationLabel = isInstantKick
              ? 'Instantánea'
              : durationMs === -1
                ? 'Permanente'
                : calculation;
            await logAuditEvent(conn, {
              actorUsername: operator,
              actorRole: admin.role,
              action: 'punishment.create',
              category: 'sanction',
              targetName: rawName,
              targetId: createdId,
              summary: `${describePunishmentType(punishmentType)} (${durationLabel}) — ${cleanReason}`,
              details: { tipo: punishmentType, duracion: durationLabel, motivo: cleanReason },
            });

            await conn.commit();
            return jsonResponse(
              {
                ok: true,
                item: sanitizeRow({
                  id: createdId,
                  name: rawName,
                  reason: reasonValue,
                  operator,
                  punishmentType,
                  start: now,
                  end: endMs,
                  source: isInstantKick ? 'history' : 'active',
                }),
              },
              201
            );
          } catch (err) {
            await conn.rollback();
            throw err;
          }
        })) || jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503)
      );
    } catch {
      return jsonResponse(
        {
          error:
            'No se pudo guardar la sanción en MySQL. Verifica que el usuario tenga permisos INSERT, UPDATE y DELETE.',
        },
        503
      );
    }
  }

  // Edit or remove punishment (owner & senior)
  const punishmentMatch = pathname.match(/^\/api\/punishments\/(\d+)$/);
  if (punishmentMatch && method === 'PATCH') {
    if (!isSupervisor(admin)) {
      return jsonResponse(
        { error: 'Solo los encargados o el dueño pueden editar sanciones existentes.' },
        403
      );
    }
    const id = Number(punishmentMatch[1]);
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Sanción no válida.' }, 400);
    }
    const body = await readJsonBody(request);
    const { activeTable, historyTable } = getTableNames(env);

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT id, name, reason, operator, punishmentType, start, end, calculation
             FROM \`${activeTable}\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const existing = Array.isArray(rows) ? (rows[0] as PunishmentRow | undefined) : undefined;
          if (!existing) {
            return jsonResponse({ error: 'Solo se pueden editar sanciones que estén activas.' }, 404);
          }

          const prevType = String(existing.punishmentType || 'BAN').toUpperCase();
          const prevReasonRaw = String(existing.reason || '').trim();
          const prevReasonClean =
            !prevReasonRaw || prevReasonRaw.toLowerCase() === 'none' ? 'Sin motivo' : prevReasonRaw;
          const prevDuration =
            safeTimestamp(existing.end) === -1
              ? 'Permanente'
              : String(existing.calculation || 'Temporal');

          const nextReason =
            typeof body?.reason === 'string'
              ? body.reason.trim().slice(0, 200) || 'none'
              : String(existing.reason || 'none');
          const nextReasonClean = nextReason.toLowerCase() === 'none' ? 'Sin motivo' : nextReason;

          let nextEnd = safeTimestamp(existing.end);
          let nextType = prevType;
          let nextCalc = String(existing.calculation || 'none');

          if (body?.durationMs !== undefined) {
            const durationMs = parseDurationMs(body.durationMs);
            nextEnd = durationMs === -1 ? -1 : Date.now() + durationMs;
            nextCalc = formatCalculationLabel(durationMs);

            if (nextType === 'BAN' || nextType === 'TEMP_BAN') {
              nextType = durationMs === -1 ? 'BAN' : 'TEMP_BAN';
            } else if (nextType === 'MUTE' || nextType === 'TEMP_MUTE') {
              nextType = durationMs === -1 ? 'MUTE' : 'TEMP_MUTE';
            } else if (nextType === 'WARNING' || nextType === 'TEMP_WARNING') {
              nextType = durationMs === -1 ? 'WARNING' : 'TEMP_WARNING';
            } else if (nextType === 'IP_BAN' || nextType === 'TEMP_IP_BAN') {
              nextType = durationMs === -1 ? 'IP_BAN' : 'TEMP_IP_BAN';
            }
          }
          const nextDuration =
            nextEnd === -1 ? 'Permanente' : nextCalc === 'none' ? 'Temporal' : nextCalc;

          await conn.beginTransaction();
          try {
            await conn.query(
              `UPDATE \`${activeTable}\` SET reason = ?, end = ?, punishmentType = ?, calculation = ? WHERE id = ?`,
              [nextReason, nextEnd, nextType, nextCalc, id]
            );
            await conn.query(
              `UPDATE \`${historyTable}\` SET reason = ?, end = ?, punishmentType = ?, calculation = ?
               WHERE name = ? AND start = ? AND UPPER(punishmentType) = ?`,
              [nextReason, nextEnd, nextType, nextCalc, existing.name, safeTimestamp(existing.start), prevType]
            );
            await logAuditEvent(conn, {
              actorUsername: admin.sub,
              actorRole: admin.role,
              action: 'punishment.update',
              category: 'edit',
              targetName: String(existing.name || 'Desconocido'),
              targetId: id,
              summary: `Editó ${describePunishmentType(nextType)}: ${prevDuration} → ${nextDuration} · ${nextReasonClean}`,
              details: {
                tipoAnterior: prevType,
                tipoNuevo: nextType,
                duracionAnterior: prevDuration,
                duracionNueva: nextDuration,
                motivoAnterior: prevReasonClean,
                motivoNuevo: nextReasonClean,
              },
            });
            await conn.commit();
            return jsonResponse({
              ok: true,
              item: sanitizeRow({
                ...existing,
                reason: nextReason,
                end: nextEnd,
                punishmentType: nextType,
                source: 'active',
              }),
            });
          } catch (err) {
            await conn.rollback();
            throw err;
          }
        })) || jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo actualizar la sanción en MySQL.' }, 503);
    }
  }

  if (punishmentMatch && method === 'DELETE') {
    if (!isSupervisor(admin)) {
      return jsonResponse(
        { error: 'Solo los encargados o el dueño pueden retirar o desbanear sanciones.' },
        403
      );
    }
    const id = Number(punishmentMatch[1]);
    const scope = searchParams.get('scope') === 'history' ? 'history' : 'active';
    if (!hasDbConfig(env) || !Number.isInteger(id) || id <= 0) {
      return jsonResponse({ error: 'Sanción no válida.' }, 400);
    }
    const { activeTable, historyTable } = getTableNames(env);

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);

          if (scope === 'history') {
            await conn.beginTransaction();
            try {
              const [histRows] = await conn.query(
                `SELECT id, name, punishmentType, reason FROM \`${historyTable}\` WHERE id = ? LIMIT 1`,
                [id]
              );
              const histExisting = Array.isArray(histRows)
                ? (histRows[0] as PunishmentRow | undefined)
                : undefined;
              if (
                !histExisting ||
                (!isOwner(admin) && String(histExisting.punishmentType || '').toUpperCase() !== 'KICK')
              ) {
                await conn.rollback();
                return jsonResponse(
                  { error: 'Registro no encontrado en el historial o no permitido.' },
                  404
                );
              }
              await conn.query(`DELETE FROM \`${historyTable}\` WHERE id = ?`, [id]);
              const histType = String(histExisting.punishmentType || '').toUpperCase();
              const histReason = String(histExisting.reason || '').trim();
              const histReasonClean =
                !histReason || histReason.toLowerCase() === 'none' ? 'Sin motivo' : histReason;
              await logAuditEvent(conn, {
                actorUsername: admin.sub,
                actorRole: admin.role,
                action: histType === 'KICK' ? 'punishment.delete_kick' : 'punishment.delete_history',
                category: 'unban',
                targetName: String(histExisting.name || 'Desconocido'),
                targetId: id,
                summary:
                  histType === 'KICK'
                    ? `Eliminó expulsión (kick) del historial — ${histReasonClean}`
                    : `Eliminó ${describePunishmentType(histType)} del historial — ${histReasonClean}`,
                details: { tipo: histType, motivo: histReasonClean },
              });
              await conn.commit();
              return jsonResponse({ ok: true, message: 'Registro eliminado del historial.' });
            } catch (err) {
              await conn.rollback();
              throw err;
            }
          }

          const [rows] = await conn.query(
            `SELECT id, name, punishmentType, reason, operator, start FROM \`${activeTable}\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const existing = Array.isArray(rows) ? (rows[0] as PunishmentRow | undefined) : undefined;
          if (!existing) {
            return jsonResponse({ error: 'La sanción ya no está activa.' }, 404);
          }

          const pType = String(existing.punishmentType || '').toUpperCase();
          const rawReason = String(existing.reason || '').trim();
          const cleanReason =
            !rawReason || rawReason.toLowerCase() === 'none' ? 'Sin motivo' : rawReason;
          const actionVerb = pType.includes('MUTE')
            ? 'Quitó mute'
            : pType.includes('WARN')
              ? 'Quitó advertencia'
              : 'Desbaneó';

          await conn.beginTransaction();
          try {
            await conn.query(`DELETE FROM \`${activeTable}\` WHERE id = ?`, [id]);
            await conn.query(
              `UPDATE \`${historyTable}\` SET end = ?
               WHERE name = ? AND start = ? AND UPPER(punishmentType) = ?`,
              [Date.now(), existing.name, safeTimestamp(existing.start), pType]
            );
            await logAuditEvent(conn, {
              actorUsername: admin.sub,
              actorRole: admin.role,
              action: 'punishment.lift',
              category: 'unban',
              targetName: String(existing.name || 'Desconocido'),
              targetId: id,
              summary: `${actionVerb} (era ${describePunishmentType(pType)}) — ${cleanReason}`,
              details: {
                tipo: pType,
                aplicadaPor: String(existing.operator || 'Consola'),
                motivoOriginal: cleanReason,
              },
            });
            await conn.commit();
            return jsonResponse({ ok: true, message: 'Sanción retirada correctamente.' });
          } catch (err) {
            await conn.rollback();
            throw err;
          }
        })) || jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo retirar la sanción en MySQL.' }, 503);
    }
  }

  // Owner & senior (Encargado): Staff Ranking & Punishment Metrics
  if (pathname === '/api/metrics' && method === 'GET') {
    if (!isSupervisor(admin)) {
      return jsonResponse(
        { error: 'Solo los encargados o el dueño pueden ver las métricas.' },
        403
      );
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({
        configured: false,
        connected: false,
        message: 'Configura Hyperdrive/MySQL para consultar las métricas.',
        range: '30d',
        summary: { total: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0, activeOperators: 0 },
        ranking: [],
        daily: [],
        hourly: Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 })),
        topReasons: [],
      });
    }

    const rawRange = searchParams.get('range');
    const range: '7d' | '30d' | 'all' =
      rawRange === '7d' || rawRange === 'all' ? rawRange : '30d';
    const sinceMs =
      range === '7d'
        ? Date.now() - 7 * 24 * 3600 * 1000
        : range === '30d'
          ? Date.now() - 30 * 24 * 3600 * 1000
          : 0;
    const { activeTable, historyTable } = getTableNames(env);
    const unionSql = `
      SELECT p.id, p.name, p.reason, p.operator, p.punishmentType, p.start, p.end, 'active' AS source
      FROM \`${activeTable}\` p
      UNION ALL
      SELECT h.id, h.name, h.reason, h.operator, h.punishmentType, h.start, h.end, 'history' AS source
      FROM \`${historyTable}\` h
      WHERE NOT EXISTS (
        SELECT 1 FROM \`${activeTable}\` p
        WHERE p.name = h.name
          AND p.punishmentType = h.punishmentType
          AND p.start = h.start
      )
    `;

    try {
      return (
        (await withDb(env, async (conn) => {
          const whereRange = sinceMs > 0 ? 'WHERE start >= ?' : '';
          const rangeParams = sinceMs > 0 ? [sinceMs] : [];

          const [rowsResult] = await conn.query(
            `SELECT operator, punishmentType, reason, start
             FROM (${unionSql}) AS ab ${whereRange}
             ORDER BY start DESC LIMIT 5000`,
            rangeParams
          );
          const rows = Array.isArray(rowsResult)
            ? (rowsResult as Array<{
                operator: string;
                punishmentType: string;
                reason: string;
                start: number | string;
              }>)
            : [];

          let bans = 0;
          let mutes = 0;
          let warnings = 0;
          let kicks = 0;

          const opMap = new Map<
            string,
            { operator: string; total: number; bans: number; mutes: number; warnings: number; kicks: number }
          >();
          const dayMap = new Map<string, number>();
          const hourlyCounts = Array.from({ length: 24 }, () => 0);
          const reasonMap = new Map<string, number>();

          for (const r of rows) {
            const op = String(r.operator || 'Consola').trim() || 'Consola';
            const type = String(r.punishmentType || 'BAN').toUpperCase();
            const isMute = type.includes('MUTE');
            const isWarn = type.includes('WARN');
            const isKick = type === 'KICK';

            if (isMute) mutes += 1;
            else if (isWarn) warnings += 1;
            else if (isKick) kicks += 1;
            else bans += 1;

            const current = opMap.get(op) || {
              operator: op,
              total: 0,
              bans: 0,
              mutes: 0,
              warnings: 0,
              kicks: 0,
            };
            current.total += 1;
            if (isMute) current.mutes += 1;
            else if (isWarn) current.warnings += 1;
            else if (isKick) current.kicks += 1;
            else current.bans += 1;
            opMap.set(op, current);

            const startMs = safeTimestamp(r.start);
            if (startMs > 0) {
              const dt = new Date(startMs);
              const dayKey = dt.toISOString().slice(0, 10);
              dayMap.set(dayKey, (dayMap.get(dayKey) || 0) + 1);
              hourlyCounts[dt.getUTCHours()] += 1;
            }

            const rawReason = String(r.reason || '').trim();
            if (rawReason && rawReason.toLowerCase() !== 'none') {
              const normalized = rawReason.slice(0, 60);
              reasonMap.set(normalized, (reasonMap.get(normalized) || 0) + 1);
            }
          }

          const daysCount = range === '7d' ? 7 : 14;
          const daily: Array<{ date: string; label: string; count: number }> = [];
          const nowDate = new Date();
          for (let i = daysCount - 1; i >= 0; i -= 1) {
            const d = new Date(
              Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), nowDate.getUTCDate() - i)
            );
            const key = d.toISOString().slice(0, 10);
            daily.push({
              date: key,
              label: d.toLocaleDateString('es-ES', { day: '2-digit', month: 'short', timeZone: 'UTC' }),
              count: dayMap.get(key) || 0,
            });
          }

          const ranking = Array.from(opMap.values())
            .sort((a, b) => b.total - a.total)
            .slice(0, 12);

          const topReasons = Array.from(reasonMap.entries())
            .map(([reason, count]) => ({ reason, count }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 6);

          return jsonResponse({
            configured: true,
            connected: true,
            range,
            summary: {
              total: rows.length,
              bans,
              mutes,
              warnings,
              kicks,
              activeOperators: opMap.size,
            },
            ranking,
            daily,
            hourly: hourlyCounts.map((count, hour) => ({ hour, count })),
            topReasons,
          });
        })) ||
        jsonResponse({
          configured: false,
          connected: false,
          range,
          summary: { total: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0, activeOperators: 0 },
          ranking: [],
          daily: [],
          hourly: Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 })),
          topReasons: [],
        })
      );
    } catch {
      return jsonResponse(
        {
          configured: true,
          connected: false,
          message: 'No se pudieron calcular las métricas en MySQL.',
          range,
          summary: { total: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0, activeOperators: 0 },
          ranking: [],
          daily: [],
          hourly: Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 })),
          topReasons: [],
        },
        503
      );
    }
  }

  // Authenticated: Player full history dossier & privacy-safe UUID-based alts detection
  const playerMatch = pathname.match(/^\/api\/players\/([a-zA-Z0-9_]{3,16})$/);
  if (playerMatch && method === 'GET') {
    const playerName = playerMatch[1];
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }
    const { activeTable, historyTable } = getTableNames(env);
    const unionSql = `
      SELECT p.id, p.name, p.uuid, p.reason, p.operator, p.punishmentType, p.start, p.end, 'active' AS source
      FROM \`${activeTable}\` p
      UNION ALL
      SELECT h.id, h.name, h.uuid, h.reason, h.operator, h.punishmentType, h.start, h.end, 'history' AS source
      FROM \`${historyTable}\` h
      WHERE NOT EXISTS (
        SELECT 1 FROM \`${activeTable}\` p
        WHERE p.name = h.name
          AND p.punishmentType = h.punishmentType
          AND p.start = h.start
      )
    `;

    try {
      return (
        (await withDb(env, async (conn) => {
          const [rowsResult] = await conn.query(
            `SELECT id, name, uuid, reason, operator, punishmentType, start, end, source
             FROM (${unionSql}) AS ab
             WHERE LOWER(name) = LOWER(?)
             ORDER BY start DESC
             LIMIT 200`,
            [playerName]
          );
          const rawRows = Array.isArray(rowsResult)
            ? (rowsResult as Array<PunishmentRow & { uuid?: string | null }>)
            : [];
          const items = rawRows.map(sanitizeRow);

          let uuid: string | null = null;
          for (const r of rawRows) {
            if (r.uuid && String(r.uuid).trim() && String(r.uuid).trim().toLowerCase() !== 'none') {
              uuid = String(r.uuid).trim();
              break;
            }
          }

          // Privacy-safe alts detection: match only by shared UUID (never expose raw IPs)
          let alts: Array<{ name: string; count: number }> = [];
          if (uuid && !uuid.includes('.') && !uuid.includes(':')) {
            const [altRows] = await conn.query(
              `SELECT name, COUNT(*) AS cnt
               FROM (${unionSql}) AS ab
               WHERE uuid = ? AND LOWER(name) <> LOWER(?)
               GROUP BY name
               ORDER BY cnt DESC
               LIMIT 10`,
              [uuid, playerName]
            );
            if (Array.isArray(altRows)) {
              alts = (altRows as Array<{ name: string; cnt: number }>)
                .map((a) => ({ name: String(a.name || '').trim(), count: Number(a.cnt || 0) }))
                .filter((a) => a.name && !/^\d{1,3}(\.\d{1,3}){3}$/.test(a.name));
            }
          }

          const counts = { total: 0, active: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0 };
          for (const item of items) {
            counts.total += 1;
            if (item.active) counts.active += 1;
            const upper = item.punishmentType.toUpperCase();
            if (upper.includes('MUTE')) counts.mutes += 1;
            else if (upper.includes('WARN')) counts.warnings += 1;
            else if (upper === 'KICK') counts.kicks += 1;
            else counts.bans += 1;
          }

          return jsonResponse({
            name: items[0]?.name || playerName,
            uuid,
            counts,
            history: items,
            alts,
          });
        })) || jsonResponse({ error: 'Sin base de datos configurada.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo cargar la ficha del jugador.' }, 503);
    }
  }

  // Supervisor (owner & senior) read-only Audit Log query
  if (pathname === '/api/audit-logs' && method === 'GET') {
    if (!isSupervisor(admin)) {
      return jsonResponse(
        { error: 'Solo los encargados o el dueño pueden consultar la auditoría.' },
        403
      );
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({
        configured: false,
        connected: false,
        message: 'Configura Hyperdrive/MySQL para consultar el registro de auditoría.',
        items: [],
        total: 0,
        page: 1,
        limit: 20,
        counts: { total: 0, sanctions: 0, edits: 0, unbans: 0, team: 0, security: 0 },
      });
    }

    const rawQ = (searchParams.get('q') || '').trim().slice(0, 64);
    const rawCategory = searchParams.get('category') || 'all';
    const rawRole = searchParams.get('role') || 'all';
    const rawPage = Number(searchParams.get('page'));
    const rawLimit = Number(searchParams.get('limit'));
    const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.min(Math.floor(rawPage), 1000) : 1;
    const limit =
      Number.isFinite(rawLimit) && rawLimit >= 5 ? Math.min(Math.floor(rawLimit), 50) : 20;
    const offset = (page - 1) * limit;

    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (
      rawCategory === 'sanction' ||
      rawCategory === 'edit' ||
      rawCategory === 'unban' ||
      rawCategory === 'team' ||
      rawCategory === 'security'
    ) {
      clauses.push('category = ?');
      params.push(rawCategory);
    }
    if (rawRole === 'owner' || rawRole === 'senior' || rawRole === 'mod' || rawRole === 'staff') {
      clauses.push('actor_role = ?');
      params.push(rawRole);
    }
    if (rawQ) {
      const pattern = `%${escapeLike(rawQ)}%`;
      clauses.push(
        `(actor_username LIKE ? ESCAPE '\\\\' OR target_name LIKE ? ESCAPE '\\\\' OR summary LIKE ? ESCAPE '\\\\')`
      );
      params.push(pattern, pattern, pattern);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';

    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rowsResult] = await conn.query(
            `SELECT id, created_at, actor_username, actor_role, action, category, target_name, target_id, summary, details_json
             FROM \`panel_audit_logs\` ${whereSql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
            [...params, limit, offset]
          );
          const [countResult] = await conn.query(
            `SELECT COUNT(*) AS total FROM \`panel_audit_logs\` ${whereSql}`,
            params
          );
          const [statsResult] = await conn.query(
            `SELECT
               COUNT(*) AS total,
               SUM(CASE WHEN category = 'sanction' THEN 1 ELSE 0 END) AS sanctions,
               SUM(CASE WHEN category = 'edit' THEN 1 ELSE 0 END) AS edits,
               SUM(CASE WHEN category = 'unban' THEN 1 ELSE 0 END) AS unbans,
               SUM(CASE WHEN category = 'team' THEN 1 ELSE 0 END) AS team,
               SUM(CASE WHEN category = 'security' THEN 1 ELSE 0 END) AS security
             FROM \`panel_audit_logs\``
          );

          const rawRows = Array.isArray(rowsResult) ? (rowsResult as AuditLogRow[]) : [];
          const totalRow = Array.isArray(countResult)
            ? (countResult[0] as { total?: number })
            : undefined;
          const statsRow = Array.isArray(statsResult)
            ? (statsResult[0] as Record<string, number | string | null>)
            : undefined;

          return jsonResponse({
            configured: true,
            connected: true,
            message: 'Registro de auditoría cargado.',
            items: rawRows.map((row) => {
              let details: Record<string, string | number | boolean | null> | null = null;
              if (row.details_json) {
                try {
                  const parsed = JSON.parse(row.details_json);
                  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    details = parsed as Record<string, string | number | boolean | null>;
                  }
                } catch {
                  details = null;
                }
              }
              return {
                id: row.id,
                createdAt: Number(row.created_at),
                actorUsername: row.actor_username,
                actorRole: normalizeUserRole(row.actor_role),
                action: row.action,
                category: row.category,
                targetName: row.target_name,
                targetId: row.target_id,
                summary: row.summary,
                details,
              };
            }),
            total: Number(totalRow?.total || 0),
            page,
            limit,
            counts: {
              total: Number(statsRow?.total || 0),
              sanctions: Number(statsRow?.sanctions || 0),
              edits: Number(statsRow?.edits || 0),
              unbans: Number(statsRow?.unbans || 0),
              team: Number(statsRow?.team || 0),
              security: Number(statsRow?.security || 0),
            },
          });
        })) ||
        jsonResponse({
          configured: false,
          connected: false,
          message: 'Configura Hyperdrive/MySQL para consultar el registro de auditoría.',
          items: [],
          total: 0,
          page: 1,
          limit: 20,
          counts: { total: 0, sanctions: 0, edits: 0, unbans: 0, team: 0, security: 0 },
        })
      );
    } catch {
      return jsonResponse(
        {
          configured: true,
          connected: false,
          message: 'No se pudo consultar el registro de auditoría en MySQL.',
          items: [],
          total: 0,
          page: 1,
          limit: 20,
          counts: { total: 0, sanctions: 0, edits: 0, unbans: 0, team: 0, security: 0 },
        },
        503
      );
    }
  }

  // Internal announcements
  if (pathname === '/api/announcements' && method === 'GET') {
    if (!hasDbConfig(env)) {
      return jsonResponse({ configured: false, connected: false, items: [], unreadCount: 0 });
    }
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    const roleClause = isSupervisor(admin)
      ? '1=1'
      : admin.role === 'mod'
        ? `a.target_role IN ('all', 'mod')`
        : `a.target_role IN ('all', 'staff')`;
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rowsResult] = await conn.query(
            `SELECT a.id, a.created_at, a.author_username, a.author_role, a.title, a.message,
                    a.target_role, a.priority, a.pinned,
                    CASE WHEN r.account_key IS NULL THEN 0 ELSE 1 END AS is_read,
                    (SELECT COUNT(*) FROM \`panel_announcement_reads\` rc WHERE rc.announcement_id = a.id) AS read_count
             FROM \`panel_announcements\` a
             LEFT JOIN \`panel_announcement_reads\` r
               ON r.announcement_id = a.id AND r.account_key = ?
             WHERE ${roleClause}
             ORDER BY a.pinned DESC, a.created_at DESC
             LIMIT 100`,
            [accountKey]
          );
          const rawRows = Array.isArray(rowsResult)
            ? (rowsResult as Array<Record<string, unknown>>)
            : [];
          const items = rawRows.map((row) => ({
            id: Number(row.id),
            createdAt: Number(row.created_at),
            authorUsername: String(row.author_username || ''),
            authorRole: normalizeUserRole(row.author_role),
            title: String(row.title || ''),
            message: String(row.message || ''),
            targetRole:
              row.target_role === 'senior' ||
              row.target_role === 'mod' ||
              row.target_role === 'staff'
                ? row.target_role
                : 'all',
            priority:
              row.priority === 'urgent' || row.priority === 'important'
                ? row.priority
                : 'normal',
            pinned: Boolean(Number(row.pinned || 0)),
            isRead: Boolean(Number(row.is_read || 0)),
            readCount: isSupervisor(admin) ? Number(row.read_count || 0) : undefined,
          }));
          const unreadCount = items.reduce((acc, item) => acc + (item.isRead ? 0 : 1), 0);
          return jsonResponse({
            configured: true,
            connected: true,
            items,
            unreadCount,
          });
        })) || jsonResponse({ configured: false, connected: false, items: [], unreadCount: 0 })
      );
    } catch {
      return jsonResponse(
        { configured: true, connected: false, items: [], unreadCount: 0, error: 'No se pudieron cargar los anuncios.' },
        503
      );
    }
  }

  if (pathname === '/api/announcements' && method === 'POST') {
    if (!isSupervisor(admin)) {
      return jsonResponse({ error: 'Solo el dueño o los encargados pueden publicar anuncios.' }, 403);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }
    const body = await readJsonBody(request);
    const title = typeof body?.title === 'string' ? body.title.trim().slice(0, 120) : '';
    const message = typeof body?.message === 'string' ? body.message.trim().slice(0, 2000) : '';
    const targetRole =
      body?.targetRole === 'senior' || body?.targetRole === 'mod' || body?.targetRole === 'staff'
        ? body.targetRole
        : 'all';
    const priority =
      body?.priority === 'urgent' || body?.priority === 'important' ? body.priority : 'normal';
    const pinned = Boolean(body?.pinned);

    if (title.length < 2 || message.length < 2) {
      return jsonResponse({ error: 'Escribe un título y un mensaje para el anuncio.' }, 400);
    }

    const now = Date.now();
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    try {
      const response = await withDb(env, async (conn) => {
        await ensureTables(conn);
        const [insertRes] = await conn.query(
          `INSERT INTO \`panel_announcements\`
             (created_at, author_username, author_role, title, message, target_role, priority, pinned)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [now, admin.sub, admin.role, title, message, targetRole, priority, pinned ? 1 : 0]
        );
        const newId = Number((insertRes as ResultSetHeader).insertId);
        await conn.query(
          `INSERT IGNORE INTO \`panel_announcement_reads\` (announcement_id, account_key, read_at)
           VALUES (?, ?, ?)`,
          [newId, accountKey, now]
        );
        const targetLabel =
          targetRole === 'senior'
            ? 'Encargados'
            : targetRole === 'mod'
              ? 'Moderadores'
              : targetRole === 'staff'
                ? 'Staff'
                : 'Todo el equipo';
        await logAuditEvent(conn, {
          actorUsername: admin.sub,
          actorRole: admin.role,
          action: 'announcement.create',
          category: 'team',
          targetName: targetLabel,
          targetId: String(newId),
          summary: `Anuncio publicado: ${title}`,
          details: { prioridad: priority, audiencia: targetLabel, fijado: pinned ? 'Sí' : 'No' },
        });
        return jsonResponse({ ok: true, id: newId }, 201);
      });
      await sendDiscordAlert(env, {
        title: `📢 ${title}`,
        description: message,
        color: priority === 'urgent' ? 0xef4444 : priority === 'important' ? 0xf59e0b : 0xa855f7,
        fields: [
          { name: 'Publicado por', value: admin.sub, inline: true },
          {
            name: 'Dirigido a',
            value:
              targetRole === 'senior'
                ? 'Encargados'
                : targetRole === 'mod'
                  ? 'Moderadores'
                  : targetRole === 'staff'
                    ? 'Staff'
                    : 'Todos',
            inline: true,
          },
        ],
      });
      return response || jsonResponse({ error: 'Base de datos no disponible.' }, 503);
    } catch {
      return jsonResponse({ error: 'No se pudo publicar el anuncio.' }, 500);
    }
  }

  if (pathname === '/api/announcements/read-all' && method === 'POST') {
    if (!hasDbConfig(env)) return jsonResponse({ ok: true });
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    const roleClause = isSupervisor(admin)
      ? '1=1'
      : admin.role === 'mod'
        ? `target_role IN ('all', 'mod')`
        : `target_role IN ('all', 'staff')`;
    try {
      await withDb(env, async (conn) => {
        await ensureTables(conn);
        await conn.query(
          `INSERT IGNORE INTO \`panel_announcement_reads\` (announcement_id, account_key, read_at)
           SELECT id, ?, ? FROM \`panel_announcements\` WHERE ${roleClause}`,
          [accountKey, Date.now()]
        );
      });
      return jsonResponse({ ok: true });
    } catch {
      return jsonResponse({ error: 'No se pudieron marcar los anuncios.' }, 500);
    }
  }

  const annReadMatch = pathname.match(/^\/api\/announcements\/(\d+)\/read$/);
  if (annReadMatch && method === 'POST') {
    const id = Number(annReadMatch[1]);
    if (!Number.isInteger(id) || id <= 0) return jsonResponse({ error: 'ID inválido.' }, 400);
    if (!hasDbConfig(env)) return jsonResponse({ ok: true });
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    try {
      await withDb(env, async (conn) => {
        await ensureTables(conn);
        await conn.query(
          `INSERT IGNORE INTO \`panel_announcement_reads\` (announcement_id, account_key, read_at)
           VALUES (?, ?, ?)`,
          [id, accountKey, Date.now()]
        );
      });
      return jsonResponse({ ok: true });
    } catch {
      return jsonResponse({ error: 'No se pudo marcar como leído.' }, 500);
    }
  }

  const annDeleteMatch = pathname.match(/^\/api\/announcements\/(\d+)$/);
  if (annDeleteMatch && method === 'DELETE') {
    if (!isSupervisor(admin)) {
      return jsonResponse({ error: 'Solo el dueño o los encargados pueden eliminar anuncios.' }, 403);
    }
    const id = Number(annDeleteMatch[1]);
    if (!Number.isInteger(id) || id <= 0) return jsonResponse({ error: 'ID inválido.' }, 400);
    if (!hasDbConfig(env)) return jsonResponse({ error: 'Base de datos no disponible.' }, 503);
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT id, title, author_username FROM \`panel_announcements\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const row = Array.isArray(rows)
            ? (rows[0] as { id?: number; title?: string; author_username?: string } | undefined)
            : undefined;
          if (!row) return jsonResponse({ error: 'Anuncio no encontrado.' }, 404);
          if (!isOwner(admin) && row.author_username !== admin.sub) {
            return jsonResponse({ error: 'Solo el dueño o el autor puede eliminar este anuncio.' }, 403);
          }
          await conn.query(`DELETE FROM \`panel_announcement_reads\` WHERE announcement_id = ?`, [id]);
          await conn.query(`DELETE FROM \`panel_announcements\` WHERE id = ?`, [id]);
          await logAuditEvent(conn, {
            actorUsername: admin.sub,
            actorRole: admin.role,
            action: 'announcement.delete',
            category: 'team',
            targetName: String(row.title || `#${id}`),
            targetId: String(id),
            summary: `Anuncio eliminado: ${String(row.title || `#${id}`)}`,
          });
          return jsonResponse({ ok: true });
        })) || jsonResponse({ error: 'Base de datos no disponible.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo eliminar el anuncio.' }, 500);
    }
  }

  // Staff sanction requests (pending review queue for senior/owner)
  if (pathname === '/api/sanction-requests' && method === 'GET') {
    if (!hasDbConfig(env)) {
      return jsonResponse({ configured: false, connected: false, items: [], pendingCount: 0 });
    }
    const statusParam = searchParams.get('status') || 'all';
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (!isModerator(admin)) {
      clauses.push('requester_account_key = ?');
      params.push(accountKey);
    }
    if (statusParam === 'pending' || statusParam === 'approved' || statusParam === 'rejected') {
      clauses.push('status = ?');
      params.push(statusParam);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rowsResult] = await conn.query(
            `SELECT * FROM \`panel_sanction_requests\` ${whereSql} ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 100`,
            params
          );
          const [pendingRows] = await conn.query(
            isModerator(admin)
              ? `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending'`
              : `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending' AND requester_account_key = ?`,
            isModerator(admin) ? [] : [accountKey]
          );
          const rawRows = Array.isArray(rowsResult)
            ? (rowsResult as Array<Record<string, unknown>>)
            : [];
          const pendingCount = Array.isArray(pendingRows)
            ? Number((pendingRows[0] as { cnt?: number }).cnt || 0)
            : 0;

          return jsonResponse({
            configured: true,
            connected: true,
            pendingCount,
            items: rawRows.map((r) => ({
              id: Number(r.id),
              createdAt: Number(r.created_at),
              requesterUsername: String(r.requester_username || ''),
              requesterRole: normalizeUserRole(r.requester_role),
              targetName: String(r.target_name || ''),
              kind: String(r.kind || 'ban') as 'ban' | 'mute' | 'warning' | 'kick',
              durationMs: Number(r.duration_ms),
              reason: String(r.reason || 'Sin motivo'),
              evidence: r.evidence ? String(r.evidence) : null,
              status: String(r.status || 'pending') as 'pending' | 'approved' | 'rejected',
              reviewedBy: r.reviewed_by ? String(r.reviewed_by) : null,
              reviewedRole:
                r.reviewed_role === 'owner' ||
                r.reviewed_role === 'senior' ||
                r.reviewed_role === 'mod'
                  ? r.reviewed_role
                  : null,
              reviewedAt: r.reviewed_at ? Number(r.reviewed_at) : null,
              reviewNote: r.review_note ? String(r.review_note) : null,
              appliedPunishmentId: r.applied_punishment_id ? String(r.applied_punishment_id) : null,
            })),
          });
        })) || jsonResponse({ configured: false, connected: false, items: [], pendingCount: 0 })
      );
    } catch {
      return jsonResponse(
        { configured: true, connected: false, items: [], pendingCount: 0, error: 'No se pudieron cargar las solicitudes.' },
        503
      );
    }
  }

  if (pathname === '/api/sanction-requests' && method === 'POST') {
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }
    const body = await readJsonBody(request);
    const rawName = typeof body?.name === 'string' ? body.name.trim() : '';
    const rawKind = typeof body?.kind === 'string' ? body.kind.toLowerCase() : '';
    const rawReason = typeof body?.reason === 'string' ? body.reason.trim().slice(0, 200) : '';
    const rawEvidence = typeof body?.evidence === 'string' ? body.evidence.trim().slice(0, 300) : '';

    if (!/^[a-zA-Z0-9_]{3,16}$/.test(rawName)) {
      return jsonResponse(
        { error: 'Introduce un nick de Minecraft válido (3 a 16 caracteres, letras, números o guion bajo).' },
        400
      );
    }
    if (rawKind !== 'ban' && rawKind !== 'mute' && rawKind !== 'warning' && rawKind !== 'kick') {
      return jsonResponse({ error: 'Tipo de sanción no válido.' }, 400);
    }
    const durationMs = rawKind === 'kick' ? 0 : parseDurationMs(body?.durationMs);
    const cleanReason = rawReason || 'Sin motivo';
    const now = Date.now();
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    const durationLabel =
      rawKind === 'kick'
        ? 'Instantánea'
        : durationMs === -1
          ? 'Permanente'
          : formatCalculationLabel(durationMs);

    try {
      const response = await withDb(env, async (conn) => {
        await ensureTables(conn);
        const [insertRes] = await conn.query(
          `INSERT INTO \`panel_sanction_requests\`
             (created_at, requester_username, requester_role, requester_account_key, target_name, kind, duration_ms, reason, evidence, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
          [
            now,
            admin.sub,
            admin.role,
            accountKey,
            rawName,
            rawKind,
            durationMs,
            cleanReason,
            rawEvidence || null,
          ]
        );
        const newId = Number((insertRes as ResultSetHeader).insertId);
        await logAuditEvent(conn, {
          actorUsername: admin.sub,
          actorRole: admin.role,
          action: 'request.create',
          category: 'sanction',
          targetName: rawName,
          targetId: String(newId),
          summary: `Solicitud de ${rawKind} (${durationLabel}) para ${rawName}`,
          details: {
            tipo: rawKind.toUpperCase(),
            duracion: durationLabel,
            motivo: cleanReason,
            pruebas: rawEvidence || 'No adjuntadas',
          },
        });
        return jsonResponse({ ok: true, id: newId }, 201);
      });
      await sendDiscordAlert(env, {
        title: `Nueva solicitud de sanción: ${rawName}`,
        description: `**${admin.sub}** solicitó un **${rawKind.toUpperCase()}** (${durationLabel}) pendiente de revisión.`,
        color: 0x38bdf8,
        fields: [
          { name: 'Motivo', value: cleanReason, inline: false },
          ...(rawEvidence ? [{ name: 'Pruebas', value: rawEvidence, inline: false }] : []),
        ],
      });
      return response || jsonResponse({ error: 'Base de datos no disponible.' }, 503);
    } catch {
      return jsonResponse({ error: 'No se pudo enviar la solicitud de sanción.' }, 500);
    }
  }

  const reqReviewMatch = pathname.match(/^\/api\/sanction-requests\/(\d+)\/review$/);
  if (reqReviewMatch && method === 'POST') {
    if (!isModerator(admin)) {
      return jsonResponse({ error: 'Solo el dueño o los encargados pueden aprobar o rechazar solicitudes.' }, 403);
    }
    if (!hasDbConfig(env)) {
      return jsonResponse({ error: 'La base de datos MySQL no está configurada.' }, 503);
    }
    const id = Number(reqReviewMatch[1]);
    if (!Number.isInteger(id) || id <= 0) return jsonResponse({ error: 'ID inválido.' }, 400);
    const body = await readJsonBody(request);
    const decision = body?.decision === 'approve' ? 'approve' : body?.decision === 'reject' ? 'reject' : '';
    const reviewNote = typeof body?.reviewNote === 'string' ? body.reviewNote.trim().slice(0, 220) : '';
    if (!decision) {
      return jsonResponse({ error: 'Decisión inválida.' }, 400);
    }

    const { activeTable, historyTable } = getTableNames(env);
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT * FROM \`panel_sanction_requests\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const reqRow = Array.isArray(rows)
            ? (rows[0] as Record<string, unknown> | undefined)
            : undefined;
          if (!reqRow) return jsonResponse({ error: 'Solicitud no encontrada.' }, 404);
          if (reqRow.status !== 'pending') {
            return jsonResponse({ error: 'Esta solicitud ya fue revisada.' }, 409);
          }

          const now = Date.now();
          const targetName = String(reqRow.target_name || '');
          const rawKind = String(reqRow.kind || 'ban').toLowerCase();
          const durationMs = Number(reqRow.duration_ms);
          const cleanReason = String(reqRow.reason || 'Sin motivo');
          const reasonValue = cleanReason === 'Sin motivo' ? 'none' : cleanReason;
          const requesterUsername = String(reqRow.requester_username || admin.sub);

          if (
            decision === 'approve' &&
            !isSupervisor(admin) &&
            isModRestrictedBan(rawKind, durationMs)
          ) {
            return jsonResponse(
              {
                error:
                  'Los moderadores no pueden aprobar baneos permanentes ni mayores a 30 días. Derívalo a un Encargado o Dueño.',
              },
              403
            );
          }

          if (decision === 'reject') {
            const [upd] = await conn.query(
              `UPDATE \`panel_sanction_requests\`
               SET status = 'rejected', reviewed_by = ?, reviewed_role = ?, reviewed_at = ?, review_note = ?
               WHERE id = ? AND status = 'pending'`,
              [admin.sub, admin.role, now, reviewNote || null, id]
            );
            if ((upd as ResultSetHeader).affectedRows === 0) {
              return jsonResponse({ error: 'Esta solicitud ya fue revisada.' }, 409);
            }
            await logAuditEvent(conn, {
              actorUsername: admin.sub,
              actorRole: admin.role,
              action: 'request.reject',
              category: 'sanction',
              targetName,
              targetId: String(id),
              summary: `Solicitud de ${requesterUsername} rechazada (${rawKind})`,
              details: {
                solicitadaPor: requesterUsername,
                motivo: cleanReason,
                notaRevision: reviewNote || 'Sin nota',
              },
            });
            return jsonResponse({ ok: true, status: 'rejected' });
          }

          // Approve: apply the sanction in AdvancedBan atomically
          let punishmentType: string;
          let isInstantKick = false;
          if (rawKind === 'ban') punishmentType = durationMs === -1 ? 'BAN' : 'TEMP_BAN';
          else if (rawKind === 'mute') punishmentType = durationMs === -1 ? 'MUTE' : 'TEMP_MUTE';
          else if (rawKind === 'warning')
            punishmentType = durationMs === -1 ? 'WARNING' : 'TEMP_WARNING';
          else {
            punishmentType = 'KICK';
            isInstantKick = true;
          }

          const endMs = isInstantKick ? now : durationMs === -1 ? -1 : now + durationMs;
          const calculation = isInstantKick ? 'none' : formatCalculationLabel(durationMs);

          let uuid = computeOfflineUuid(targetName);
          const [uuidRows] = await conn.query(
            `SELECT uuid FROM \`${historyTable}\` WHERE LOWER(name) = LOWER(?) AND uuid IS NOT NULL AND uuid <> '' ORDER BY start DESC LIMIT 1`,
            [targetName]
          );
          if (Array.isArray(uuidRows) && uuidRows.length > 0) {
            const found = (uuidRows[0] as { uuid?: string }).uuid;
            if (found && found.trim()) uuid = found.trim();
          }

          await conn.beginTransaction();
          try {
            const [claimRes] = await conn.query(
              `UPDATE \`panel_sanction_requests\`
               SET status = 'approved', reviewed_by = ?, reviewed_role = ?, reviewed_at = ?, review_note = ?
               WHERE id = ? AND status = 'pending'`,
              [admin.sub, admin.role, now, reviewNote || null, id]
            );
            if ((claimRes as ResultSetHeader).affectedRows === 0) {
              await conn.rollback();
              return jsonResponse({ error: 'Esta solicitud ya fue revisada.' }, 409);
            }

            let createdId: number | string = 0;
            if (!isInstantKick) {
              if (rawKind === 'ban') {
                await conn.query(
                  `DELETE FROM \`${activeTable}\` WHERE LOWER(name) = LOWER(?) AND UPPER(punishmentType) IN ('BAN','TEMP_BAN')`,
                  [targetName]
                );
              } else if (rawKind === 'mute') {
                await conn.query(
                  `DELETE FROM \`${activeTable}\` WHERE LOWER(name) = LOWER(?) AND UPPER(punishmentType) IN ('MUTE','TEMP_MUTE')`,
                  [targetName]
                );
              }
              const [insertActive] = await conn.query(
                `INSERT INTO \`${activeTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
                [targetName, uuid, reasonValue, requesterUsername, punishmentType, now, endMs, calculation]
              );
              createdId = Number((insertActive as ResultSetHeader).insertId);
            }
            const [insertHistory] = await conn.query(
              `INSERT INTO \`${historyTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
              [targetName, uuid, reasonValue, requesterUsername, punishmentType, now, endMs, calculation]
            );
            if (!createdId) createdId = Number((insertHistory as ResultSetHeader).insertId);

            await conn.query(
              `UPDATE \`panel_sanction_requests\` SET applied_punishment_id = ? WHERE id = ?`,
              [String(createdId), id]
            );

            await logAuditEvent(conn, {
              actorUsername: admin.sub,
              actorRole: admin.role,
              action: 'request.approve',
              category: 'sanction',
              targetName,
              targetId: String(createdId),
              summary: `${describePunishmentType(punishmentType)} aprobado para ${targetName} (solicitó ${requesterUsername})`,
              details: {
                solicitadaPor: requesterUsername,
                aprobadaPor: admin.sub,
                tipo: describePunishmentType(punishmentType),
                duracion: isInstantKick ? 'Instantánea' : durationMs === -1 ? 'Permanente' : calculation,
                motivo: cleanReason,
                notaRevision: reviewNote || 'Sin nota',
              },
            });
            await conn.commit();
            return jsonResponse({ ok: true, status: 'approved', appliedPunishmentId: String(createdId) });
          } catch (txErr) {
            await conn.rollback();
            throw txErr;
          }
        })) || jsonResponse({ error: 'Base de datos no disponible.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo procesar la revisión de la solicitud.' }, 500);
    }
  }

  const reqDeleteMatch = pathname.match(/^\/api\/sanction-requests\/(\d+)$/);
  if (reqDeleteMatch && method === 'DELETE') {
    const id = Number(reqDeleteMatch[1]);
    if (!Number.isInteger(id) || id <= 0) return jsonResponse({ error: 'ID inválido.' }, 400);
    if (!hasDbConfig(env)) return jsonResponse({ error: 'Base de datos no disponible.' }, 503);
    const accountKey = getAccountKey(admin.sub, admin.src, admin.uid);
    try {
      return (
        (await withDb(env, async (conn) => {
          await ensureTables(conn);
          const [rows] = await conn.query(
            `SELECT id, requester_account_key, status FROM \`panel_sanction_requests\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const row = Array.isArray(rows)
            ? (rows[0] as { id?: number; requester_account_key?: string; status?: string } | undefined)
            : undefined;
          if (!row) return jsonResponse({ error: 'Solicitud no encontrada.' }, 404);
          if (row.status !== 'pending') {
            return jsonResponse({ error: 'Solo puedes cancelar solicitudes pendientes.' }, 409);
          }
          if (!isOwner(admin) && row.requester_account_key !== accountKey) {
            return jsonResponse({ error: 'No puedes cancelar la solicitud de otro staff.' }, 403);
          }
          await conn.query(`DELETE FROM \`panel_sanction_requests\` WHERE id = ?`, [id]);
          return jsonResponse({ ok: true });
        })) || jsonResponse({ error: 'Base de datos no disponible.' }, 503)
      );
    } catch {
      return jsonResponse({ error: 'No se pudo cancelar la solicitud.' }, 500);
    }
  }

  return jsonResponse({ error: 'Ruta de API no encontrada.' }, 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env, url);
    }

    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);
    headers.set('X-Robots-Tag', 'noindex, nofollow');
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  },
};
