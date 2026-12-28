import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import mysql from 'mysql2/promise';
import { createServer as createViteServer } from 'vite';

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

function isSupervisorRole(role: UserRole | undefined): boolean {
  return role === 'owner' || role === 'senior';
}

function isModeratorRole(role: UserRole | undefined): boolean {
  return role === 'owner' || role === 'senior' || role === 'mod';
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

interface PunishmentRow {
  id: number | string;
  name: string;
  reason: string;
  operator: string;
  punishmentType: string;
  start: number | string;
  end: number | string;
  source: 'active' | 'history';
}

interface NormalizedPunishment {
  id: number | string;
  name: string;
  reason: string;
  operator: string;
  punishmentType: string;
  start: number;
  end: number;
  active: boolean;
}

interface StoredAdminCredential {
  username: string;
  salt: string;
  hash: string;
  createdAt: number;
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

interface AuthSessionPayload {
  sub: string;
  jti: string;
  exp: number;
  role: UserRole;
  src: 'env' | 'setup' | 'db';
  uid?: number;
  sv?: number;
}

interface AuthedRequest extends Request {
  admin?: AuthSessionPayload;
}

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const TOKEN_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const AUTH_DIR = path.resolve(process.cwd(), '.data');
const AUTH_FILE = path.join(AUTH_DIR, 'admin-auth.json');

const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const revokedTokens = new Map<string, number>();
const loginAttempts = new Map<string, { count: number; lockUntil: number }>();

const TYPE_MAP: Record<Exclude<TypeFilter, 'all'>, string[]> = {
  ban: ['BAN', 'TEMP_BAN', 'IP_BAN', 'TEMP_IP_BAN'],
  mute: ['MUTE', 'TEMP_MUTE'],
  warning: ['WARNING', 'TEMP_WARNING'],
  kick: ['KICK'],
};

let pool: mysql.Pool | null = null;
let poolKey = '';
let staffSchemaReadyKey = '';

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

function getEnvAdmin(): { username: string; password: string } | null {
  const username = (process.env.ADMIN_USERNAME || '').trim();
  const password = process.env.ADMIN_PASSWORD || '';
  if (username && password) {
    return { username, password };
  }
  return null;
}

function readStoredAdmin(): StoredAdminCredential | null {
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const raw = fs.readFileSync(AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAdminCredential>;
    if (
      typeof parsed.username === 'string' &&
      typeof parsed.salt === 'string' &&
      typeof parsed.hash === 'string'
    ) {
      return {
        username: parsed.username,
        salt: parsed.salt,
        hash: parsed.hash,
        createdAt: Number(parsed.createdAt) || Date.now(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredAdmin(cred: StoredAdminCredential): void {
  fs.mkdirSync(AUTH_DIR, { recursive: true });
  const tempPath = `${AUTH_FILE}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(cred, null, 2), { mode: 0o600 });
  fs.renameSync(tempPath, AUTH_FILE);
}

function getAuthMode(): 'env' | 'setup' | 'none' {
  if (getEnvAdmin()) return 'env';
  if (readStoredAdmin()) return 'setup';
  return 'none';
}

function signSessionToken(payload: AuthSessionPayload): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function pruneRevokedTokens() {
  const now = Date.now();
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp <= now) revokedTokens.delete(jti);
  }
}

function verifySessionToken(token: string): AuthSessionPayload | null {
  pruneRevokedTokens();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');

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
      (parsed.src !== 'env' && parsed.src !== 'setup' && parsed.src !== 'db')
    ) {
      return null;
    }
    if (parsed.exp <= Date.now()) return null;
    if (revokedTokens.has(parsed.jti)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function getClientKey(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function getClientCountry(req: Request): string | null {
  const raw = req.headers['cf-ipcountry'];
  const code = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  if (/^[A-Z]{2}$/.test(code) && code !== 'XX' && code !== 'T1') return code;
  return null;
}

function maskIp(ip: string): string {
  const clean = ip.trim();
  if (!clean || clean === 'unknown') return 'desconocida';
  if (clean.includes(':')) {
    const parts = clean.split(':').filter(Boolean);
    return `${parts.slice(0, 2).join(':')}:*:*`;
  }
  const parts = clean.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  return clean.slice(0, 12);
}

function getIpPrefix(ip: string): string {
  const clean = ip.trim();
  if (clean.includes(':')) {
    return clean.split(':').filter(Boolean).slice(0, 2).join(':');
  }
  const parts = clean.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}`;
  }
  return clean;
}

async function sendDiscordAlert(
  title: string,
  description: string,
  fields: Array<{ name: string; value: string; inline?: boolean }>,
  color = 0xa855f7
): Promise<void> {
  const webhookUrl = (process.env.DISCORD_WEBHOOK_URL || '').trim();
  if (
    !webhookUrl ||
    (!webhookUrl.startsWith('https://discord.com/api/webhooks/') &&
      !webhookUrl.startsWith('https://discordapp.com/api/webhooks/'))
  ) {
    return;
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        embeds: [
          {
            title: title.slice(0, 120),
            description: description.slice(0, 500),
            color,
            fields: fields.slice(0, 6).map((f) => ({
              name: f.name.slice(0, 64),
              value: f.value.slice(0, 256) || '—',
              inline: Boolean(f.inline),
            })),
            timestamp: new Date().toISOString(),
            footer: { text: 'Galaxy Network · Seguridad del panel' },
          },
        ],
      }),
      signal: controller.signal,
    });
  } catch {
    // Non-blocking alert
  } finally {
    clearTimeout(timeout);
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

function getDbConfig() {
  const host = (process.env.ADVANCEDBAN_DB_HOST || '').trim();
  const user = (process.env.ADVANCEDBAN_DB_USER || '').trim();
  const password = process.env.ADVANCEDBAN_DB_PASSWORD || '';
  const database = (process.env.ADVANCEDBAN_DB_NAME || '').trim();
  const rawPort = Number(process.env.ADVANCEDBAN_DB_PORT || '3306');
  const port = Number.isFinite(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 3306;
  const sslEnabled = String(process.env.ADVANCEDBAN_DB_SSL || '').toLowerCase() === 'true';
  const rawPrefix = (process.env.ADVANCEDBAN_TABLE_PREFIX || '').trim();
  const tablePrefix = /^[a-zA-Z0-9_]*$/.test(rawPrefix) ? rawPrefix : '';

  const configured = Boolean(host && user && database);
  return { configured, host, port, user, password, database, sslEnabled, tablePrefix };
}

function getPool(): mysql.Pool | null {
  const cfg = getDbConfig();
  if (!cfg.configured) return null;

  const nextKey = `${cfg.host}:${cfg.port}/${cfg.database}:${cfg.user}:${cfg.sslEnabled}`;
  if (!pool || poolKey !== nextKey) {
    pool = mysql.createPool({
      host: cfg.host,
      port: cfg.port,
      user: cfg.user,
      password: cfg.password,
      database: cfg.database,
      waitForConnections: true,
      connectionLimit: 5,
      connectTimeout: 7000,
      ...(cfg.sslEnabled ? { ssl: { rejectUnauthorized: true } } : {}),
    });
    poolKey = nextKey;
    staffSchemaReadyKey = '';
  }
  return pool;
}

async function ensureStaffTables(db: mysql.Pool): Promise<void> {
  if (staffSchemaReadyKey === poolKey && staffSchemaReadyKey !== '') return;

  await db.query(`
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

  await db.query(`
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

  // Backward-compatible migration if panel_invites already existed without target_role
  try {
    const [colRows] = await db.query(
      `SHOW COLUMNS FROM \`panel_invites\` LIKE 'target_role'`
    );
    if (Array.isArray(colRows) && colRows.length === 0) {
      await db.query(
        `ALTER TABLE \`panel_invites\` ADD COLUMN \`target_role\` VARCHAR(16) NOT NULL DEFAULT 'staff' AFTER \`label\``
      );
    }
  } catch {
    // Ignore if ALTER is unavailable
  }

  // Backward-compatible migrations for session revocation & masked location tracking
  try {
    const [svRows] = await db.query(`SHOW COLUMNS FROM \`panel_users\` LIKE 'session_version'`);
    if (Array.isArray(svRows) && svRows.length === 0) {
      await db.query(
        `ALTER TABLE \`panel_users\` ADD COLUMN \`session_version\` INT UNSIGNED NOT NULL DEFAULT 1`
      );
    }
    const [ipRows] = await db.query(`SHOW COLUMNS FROM \`panel_users\` LIKE 'last_ip'`);
    if (Array.isArray(ipRows) && ipRows.length === 0) {
      await db.query(`ALTER TABLE \`panel_users\` ADD COLUMN \`last_ip\` VARCHAR(64) NULL`);
    }
    const [countryRows] = await db.query(`SHOW COLUMNS FROM \`panel_users\` LIKE 'last_country'`);
    if (Array.isArray(countryRows) && countryRows.length === 0) {
      await db.query(`ALTER TABLE \`panel_users\` ADD COLUMN \`last_country\` VARCHAR(8) NULL`);
    }
    const [seenRows] = await db.query(`SHOW COLUMNS FROM \`panel_users\` LIKE 'last_seen_at'`);
    if (Array.isArray(seenRows) && seenRows.length === 0) {
      await db.query(`ALTER TABLE \`panel_users\` ADD COLUMN \`last_seen_at\` BIGINT NULL`);
    }
  } catch {
    // Ignore if ALTER is unavailable
  }

  await db.query(`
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

  await db.query(`
    CREATE TABLE IF NOT EXISTS \`panel_active_sessions\` (
      \`account_key\` VARCHAR(64) NOT NULL,
      \`active_jti\` VARCHAR(64) NOT NULL,
      \`updated_at\` BIGINT NOT NULL,
      PRIMARY KEY (\`account_key\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await db.query(`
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

  await db.query(`
    CREATE TABLE IF NOT EXISTS \`panel_announcement_reads\` (
      \`announcement_id\` BIGINT UNSIGNED NOT NULL,
      \`account_key\` VARCHAR(64) NOT NULL,
      \`read_at\` BIGINT NOT NULL,
      PRIMARY KEY (\`announcement_id\`, \`account_key\`),
      KEY \`idx_ann_read_account\` (\`account_key\`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  await db.query(`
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

  staffSchemaReadyKey = poolKey;
}

function getAccountKey(sub: string, src: 'env' | 'setup' | 'db', uid?: number): string {
  if (src === 'db' && typeof uid === 'number') {
    return `db:${uid}`;
  }
  return `owner:${sub.toLowerCase().slice(0, 56)}`;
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

async function logAuditEvent(
  executor: mysql.Pool | mysql.PoolConnection,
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
  await executor.query(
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
      entry.targetId !== undefined && entry.targetId !== null ? String(entry.targetId).slice(0, 64) : null,
      entry.summary.slice(0, 255),
      detailsJson,
    ]
  );
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Debes iniciar sesión.' });
    return;
  }
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Sesión inválida o expirada. Inicia sesión nuevamente.' });
    return;
  }

  // Enforce single active device session & immediately revoke suspended DB users
  const dbForAuth = getPool();
  if (dbForAuth) {
    try {
      await ensureStaffTables(dbForAuth);
      const accountKey = getAccountKey(payload.sub, payload.src, payload.uid);
      const [activeRows] = await dbForAuth.query(
        `SELECT active_jti FROM \`panel_active_sessions\` WHERE account_key = ? LIMIT 1`,
        [accountKey]
      );
      const activeRow = Array.isArray(activeRows)
        ? (activeRows[0] as { active_jti?: string } | undefined)
        : undefined;
      if (activeRow?.active_jti && activeRow.active_jti !== payload.jti) {
        res.status(401).json({
          error: 'Se inició sesión en otro dispositivo. Tu sesión anterior fue cerrada por seguridad.',
        });
        return;
      }
      if (payload.src === 'db' && typeof payload.uid === 'number') {
        const [rows] = await dbForAuth.query(
          `SELECT id, active, role, session_version FROM \`panel_users\` WHERE id = ? LIMIT 1`,
          [payload.uid]
        );
        const row = Array.isArray(rows)
          ? (rows[0] as { id: number; active: number; role: string; session_version?: number } | undefined)
          : undefined;
        if (!row || Number(row.active) !== 1) {
          res.status(401).json({ error: 'Tu cuenta fue desactivada o eliminada.' });
          return;
        }
        const currentSv = Number(row.session_version || 1);
        const tokenSv = typeof payload.sv === 'number' ? payload.sv : 1;
        if (tokenSv !== currentSv) {
          res.status(401).json({
            error: 'Tu sesión fue cerrada por seguridad. Inicia sesión nuevamente.',
          });
          return;
        }
        payload.role = normalizeStaffRole(row.role);
      }
    } catch {
      res.status(503).json({ error: 'No se pudo validar tu sesión en este momento.' });
      return;
    }
  }

  req.admin = payload;
  next();
}

function requireOwner(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.admin || req.admin.role !== 'owner') {
    res.status(403).json({ error: 'Solo el dueño principal puede realizar esta acción.' });
    return;
  }
  next();
}

function requireSupervisor(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.admin || !isSupervisorRole(req.admin.role)) {
    res.status(403).json({
      error: 'Solo un Encargado o el Dueño pueden realizar esta acción.',
    });
    return;
  }
  next();
}

function requireModerator(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.admin || !isModeratorRole(req.admin.role)) {
    res.status(403).json({
      error: 'Solo el Dueño, Encargados o Moderadores pueden realizar esta acción.',
    });
    return;
  }
  next();
}

function computeOfflineUuid(name: string): string {
  // Standard Minecraft offline-mode UUID v3 (32 lowercase hex chars without dashes)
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
  // Cap custom duration at 10 years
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

function getTableNames() {
  const { tablePrefix } = getDbConfig();
  return {
    activeTable: `${tablePrefix}Punishments`,
    historyTable: `${tablePrefix}PunishmentHistory`,
  };
}

function escapeLike(term: string): string {
  return term.replace(/[\\%_]/g, '\\$&');
}

function safeTimestamp(value: number | string | null | undefined): number {
  const num = Number(value);
  return Number.isFinite(num) ? num : -1;
}

function sanitizeRow(row: PunishmentRow): NormalizedPunishment {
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

function parseStatus(value: unknown): StatusFilter {
  if (value === 'active' || value === 'history') return value;
  return 'all';
}

function parseType(value: unknown): TypeFilter {
  if (value === 'ban' || value === 'mute' || value === 'warning' || value === 'kick') {
    return value;
  }
  return 'all';
}

function emptyResponse(configured: boolean, message?: string) {
  return {
    configured,
    connected: false,
    message: message || '',
    items: [],
    total: 0,
    page: 1,
    limit: 15,
    counts: {
      total: 0,
      active: 0,
      bans: 0,
      mutes: 0,
      warnings: 0,
      kicks: 0,
    },
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '100kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Public auth state check
  app.get('/api/auth/state', (_req, res) => {
    const mode = getAuthMode();
    res.json({
      needsSetup: mode === 'none',
      source: mode,
    });
  });

  // Validate an invite link token before showing the staff registration form
  app.get('/api/auth/invite', async (req, res) => {
    const rawToken = typeof req.query.token === 'string' ? req.query.token.trim() : '';
    if (!rawToken || rawToken.length < 16 || rawToken.length > 128) {
      res.status(404).json({ valid: false, error: 'El enlace de invitación no es válido.' });
      return;
    }

    const db = getPool();
    if (!db) {
      res.status(503).json({
        valid: false,
        error: 'La base de datos de cuentas no está disponible.',
      });
      return;
    }

    try {
      await ensureStaffTables(db);
      const tokenHash = hashToken(rawToken);
      const [rows] = await db.query(
        `SELECT id, label, target_role, expires_at, max_uses, uses_count, revoked
         FROM \`panel_invites\`
         WHERE token_hash = ? LIMIT 1`,
        [tokenHash]
      );
      const invite = Array.isArray(rows) ? (rows[0] as InviteRow | undefined) : undefined;
      if (
        !invite ||
        Number(invite.revoked) === 1 ||
        Number(invite.expires_at) <= Date.now() ||
        Number(invite.uses_count) >= Number(invite.max_uses)
      ) {
        res.status(410).json({
          valid: false,
          error: 'Este enlace de invitación ya fue utilizado, revocado o expiró. Inicia sesión con tu cuenta.',
        });
        return;
      }

      res.json({
        valid: true,
        label: invite.label || 'Equipo de Galaxy Network',
        targetRole: normalizeStaffRole(invite.target_role),
        expiresAt: Number(invite.expires_at),
      });
    } catch {
      res.status(503).json({
        valid: false,
        error: 'No se pudo validar el enlace de invitación.',
      });
    }
  });

  // Register a new staff account using a valid invite link token
  app.post('/api/auth/register', async (req, res) => {
    const clientKey = `reg:${getClientKey(req)}`;
    const limit = checkRateLimit(clientKey);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Demasiados intentos. Espera ${limit.waitSeconds} segundos.`,
      });
      return;
    }

    const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPass = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!rawToken || rawToken.length < 16) {
      res.status(403).json({ error: 'Necesitas un enlace de invitación válido para registrarte.' });
      return;
    }
    if (!isValidUsername(rawUser)) {
      res.status(400).json({
        error: 'El usuario debe tener entre 3 y 32 caracteres (letras, números, punto o guiones).',
      });
      return;
    }
    if (rawPass.length < 8 || rawPass.length > 128) {
      res.status(400).json({ error: 'La contraseña debe tener al menos 8 caracteres.' });
      return;
    }

    // Reserve owner username so staff cannot spoof it
    const envAdmin = getEnvAdmin();
    const storedOwner = readStoredAdmin();
    if (
      (envAdmin && rawUser.toLowerCase() === envAdmin.username.toLowerCase()) ||
      (storedOwner && rawUser.toLowerCase() === storedOwner.username.toLowerCase())
    ) {
      res.status(409).json({ error: 'Ese nombre de usuario ya está en uso.' });
      return;
    }

    const db = getPool();
    if (!db) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const tokenHash = hashToken(rawToken);
      const conn = await db.getConnection();
      try {
        await conn.beginTransaction();

        const [inviteRows] = await conn.query(
          `SELECT id, target_role, expires_at, max_uses, uses_count, revoked
           FROM \`panel_invites\`
           WHERE token_hash = ? LIMIT 1 FOR UPDATE`,
          [tokenHash]
        );
        const invite = Array.isArray(inviteRows) ? (inviteRows[0] as InviteRow | undefined) : undefined;
        if (
          !invite ||
          Number(invite.revoked) === 1 ||
          Number(invite.expires_at) <= Date.now() ||
          Number(invite.uses_count) >= Number(invite.max_uses)
        ) {
          await conn.rollback();
          recordFailedAttempt(clientKey);
          res.status(410).json({
            error: 'Este enlace de invitación ya fue usado o expiró. Inicia sesión con tu cuenta.',
          });
          return;
        }

        const [existingRows] = await conn.query(
          `SELECT id FROM \`panel_users\` WHERE LOWER(username) = LOWER(?) LIMIT 1`,
          [rawUser]
        );
        if (Array.isArray(existingRows) && existingRows.length > 0) {
          await conn.rollback();
          res.status(409).json({ error: 'Ese nombre de usuario ya está registrado.' });
          return;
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

        const uid = Number((insertResult as mysql.ResultSetHeader).insertId);
        const assignedLabel = roleLabelEs(assignedRole);
        await logAuditEvent(conn, {
          actorUsername: rawUser,
          actorRole: assignedRole,
          action: 'auth.register',
          category: 'team',
          targetName: rawUser,
          targetId: uid,
          summary: `Se registró mediante enlace de invitación con rango ${assignedLabel}`,
          details: {
            rango: assignedLabel,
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
        const token = signSessionToken({
          sub: rawUser,
          jti: newJti,
          exp,
          role: assignedRole,
          src: 'db',
          uid,
          sv: 1,
        });

        res.status(201).json({
          token,
          username: rawUser,
          role: assignedRole,
          source: 'db',
          expiresAt: exp,
        });
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }
    } catch {
      res.status(500).json({ error: 'No se pudo completar el registro. Intenta de nuevo.' });
    }
  });

  // One-time initial owner setup (when ADMIN_USERNAME/PASSWORD env vars are not set)
  app.post('/api/auth/setup', (req, res) => {
    if (getAuthMode() !== 'none') {
      res.status(409).json({
        error: 'El administrador ya está configurado. Inicia sesión con tus credenciales.',
      });
      return;
    }

    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPass = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!isValidUsername(rawUser)) {
      res.status(400).json({
        error: 'El usuario debe tener entre 3 y 32 caracteres (letras, números, punto o guiones).',
      });
      return;
    }
    if (rawPass.length < 8 || rawPass.length > 128) {
      res.status(400).json({ error: 'La contraseña debe tener al menos 8 caracteres.' });
      return;
    }

    const { salt, hash } = hashPassword(rawPass);
    writeStoredAdmin({
      username: rawUser,
      salt,
      hash,
      createdAt: Date.now(),
    });

    const exp = Date.now() + TOKEN_TTL_MS;
    const token = signSessionToken({
      sub: rawUser,
      jti: crypto.randomUUID(),
      exp,
      role: 'owner',
      src: 'setup',
    });

    res.status(201).json({
      token,
      username: rawUser,
      role: 'owner',
      source: 'setup',
      expiresAt: exp,
    });
  });

  app.post('/api/auth/login', async (req, res) => {
    const clientKey = getClientKey(req);
    const limit = checkRateLimit(clientKey);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Demasiados intentos fallidos. Espera ${limit.waitSeconds} segundos para volver a intentar.`,
      });
      return;
    }

    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPass = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!rawUser || !rawPass) {
      res.status(400).json({ error: 'Introduce tu usuario y contraseña.' });
      return;
    }

    // 1. Check Owner env credentials
    const envAdmin = getEnvAdmin();
    if (envAdmin && timingSafeStringEqual(rawUser, envAdmin.username)) {
      const passOk = timingSafeStringEqual(rawPass, envAdmin.password);
      if (!passOk) {
        recordFailedAttempt(clientKey);
        res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
        return;
      }
      clearAttempts(clientKey);
      const ownerJti = crypto.randomUUID();
      const nowOwnerMs = Date.now();
      const ownerDb = getPool();
      if (ownerDb) {
        try {
          await ensureStaffTables(ownerDb);
          await ownerDb.query(
            `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
             VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
            [getAccountKey(envAdmin.username, 'env'), ownerJti, nowOwnerMs]
          );
        } catch {
          // Best-effort single-session enforcement
        }
      }
      const exp = nowOwnerMs + TOKEN_TTL_MS;
      const token = signSessionToken({
        sub: envAdmin.username,
        jti: ownerJti,
        exp,
        role: 'owner',
        src: 'env',
      });
      res.json({ token, username: envAdmin.username, role: 'owner', source: 'env', expiresAt: exp });
      return;
    }

    // 2. Check one-time setup owner (only if env admin not set)
    if (!envAdmin) {
      const stored = readStoredAdmin();
      if (stored && timingSafeStringEqual(rawUser, stored.username)) {
        const candidate = hashPassword(rawPass, stored.salt).hash;
        if (!timingSafeHexEqual(candidate, stored.hash)) {
          recordFailedAttempt(clientKey);
          res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
          return;
        }
        clearAttempts(clientKey);
        const setupJti = crypto.randomUUID();
        const nowSetupMs = Date.now();
        const setupDb = getPool();
        if (setupDb) {
          try {
            await ensureStaffTables(setupDb);
            await setupDb.query(
              `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
               VALUES (?, ?, ?)
               ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
              [getAccountKey(stored.username, 'setup'), setupJti, nowSetupMs]
            );
          } catch {
            // Best-effort single-session enforcement
          }
        }
        const exp = nowSetupMs + TOKEN_TTL_MS;
        const token = signSessionToken({
          sub: stored.username,
          jti: setupJti,
          exp,
          role: 'owner',
          src: 'setup',
        });
        res.json({ token, username: stored.username, role: 'owner', source: 'setup', expiresAt: exp });
        return;
      }
    }

    // 3. Check individual staff accounts stored in MySQL (panel_users)
    const db = getPool();
    if (db) {
      try {
        await ensureStaffTables(db);
        const [rows] = await db.query(
          `SELECT id, username, password_salt, password_hash, role, active, session_version, last_ip, last_country
           FROM \`panel_users\`
           WHERE LOWER(username) = LOWER(?) LIMIT 1`,
          [rawUser]
        );
        const staff = Array.isArray(rows) ? (rows[0] as StaffUserRow | undefined) : undefined;
        if (staff) {
          const candidate = hashPassword(rawPass, staff.password_salt).hash;
          const passOk = timingSafeHexEqual(candidate, staff.password_hash);
          if (!passOk) {
            recordFailedAttempt(clientKey);
            res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
            return;
          }
          if (Number(staff.active) !== 1) {
            res.status(403).json({
              error: 'Tu cuenta está suspendida. Contacta al dueño de Galaxy Network.',
            });
            return;
          }

          const currentCountry = getClientCountry(req);
          const maskedCurrentIp = maskIp(clientKey);
          const prevCountry = staff.last_country || null;
          const prevIp = staff.last_ip || null;
          const changedCountry =
            Boolean(prevCountry && currentCountry && prevCountry !== currentCountry);
          const changedNetwork = Boolean(
            prevIp && maskedCurrentIp !== 'desconocida' && getIpPrefix(prevIp) !== getIpPrefix(maskedCurrentIp)
          );

          const nowLoginMs = Date.now();
          const nextSv = Number(staff.session_version || 1) + 1;
          await db.query(
            `UPDATE \`panel_users\` SET last_login_at = ?, last_seen_at = ?, last_ip = ?, last_country = ?, session_version = ? WHERE id = ?`,
            [nowLoginMs, nowLoginMs, maskedCurrentIp, currentCountry, nextSv, staff.id]
          );

          if (changedCountry || changedNetwork) {
            const resolvedRoleForLog: StaffRole = normalizeStaffRole(staff.role);
            const prevLoc = `${prevCountry || 'N/D'} (${prevIp || 'N/D'})`;
            const nextLoc = `${currentCountry || 'N/D'} (${maskedCurrentIp})`;
            try {
              await logAuditEvent(db, {
                actorUsername: staff.username,
                actorRole: resolvedRoleForLog,
                action: 'security.new_location',
                category: 'security',
                targetName: staff.username,
                targetId: staff.id,
                summary: `Inicio de sesión desde ubicación distinta: ${prevLoc} → ${nextLoc}`,
                details: {
                  ubicacionAnterior: prevLoc,
                  ubicacionNueva: nextLoc,
                  paisAnterior: prevCountry,
                  paisNuevo: currentCountry,
                },
              });
            } catch {
              // Ignore audit write error on login
            }
            await sendDiscordAlert(
              '⚠️ Alerta de acceso desde nueva ubicación',
              `La cuenta de staff **${staff.username}** inició sesión desde un país o red diferente al habitual.`,
              [
                { name: 'Usuario', value: staff.username, inline: true },
                { name: 'Rango', value: roleLabelEs(resolvedRoleForLog), inline: true },
                { name: 'Ubicación anterior', value: prevLoc, inline: false },
                { name: 'Nueva ubicación', value: nextLoc, inline: false },
              ],
              0xf59e0b
            );
          }

          clearAttempts(clientKey);
          const resolvedRole: StaffRole = normalizeStaffRole(staff.role);
          const newJti = crypto.randomUUID();
          await db.query(
            `INSERT INTO \`panel_active_sessions\` (account_key, active_jti, updated_at)
             VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE active_jti = VALUES(active_jti), updated_at = VALUES(updated_at)`,
            [getAccountKey(staff.username, 'db', staff.id), newJti, nowLoginMs]
          );
          const exp = nowLoginMs + TOKEN_TTL_MS;
          const token = signSessionToken({
            sub: staff.username,
            jti: newJti,
            exp,
            role: resolvedRole,
            src: 'db',
            uid: staff.id,
            sv: nextSv,
          });
          res.json({
            token,
            username: staff.username,
            role: resolvedRole,
            source: 'db',
            expiresAt: exp,
          });
          return;
        }
      } catch {
        // Fall through to generic invalid credential response
      }
    }

    recordFailedAttempt(clientKey);
    res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({
      username: req.admin?.sub || '',
      role: req.admin?.role || 'staff',
      source: req.admin?.src || 'db',
    });
  });

  app.post('/api/auth/heartbeat', requireAuth, async (req: AuthedRequest, res) => {
    const now = Date.now();
    let unreadAnnouncements = 0;
    let pendingRequests = 0;
    const db = getPool();
    if (db && req.admin) {
      try {
        await ensureStaffTables(db);
        if (req.admin.src === 'db' && typeof req.admin.uid === 'number') {
          await db.query(`UPDATE \`panel_users\` SET last_seen_at = ? WHERE id = ?`, [
            now,
            req.admin.uid,
          ]);
        }
        const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
        const roleClause = isSupervisorRole(req.admin.role)
          ? '1=1'
          : req.admin.role === 'mod'
            ? `a.target_role IN ('all', 'mod')`
            : `a.target_role IN ('all', 'staff')`;
        const [unreadRows] = await db.query(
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

        const isMod = isModeratorRole(req.admin.role);
        const [reqRows] = await db.query(
          isMod
            ? `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending'`
            : `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending' AND requester_account_key = ?`,
          isMod ? [] : [accountKey]
        );
        if (Array.isArray(reqRows) && reqRows.length > 0) {
          pendingRequests = Number((reqRows[0] as { cnt?: number }).cnt || 0);
        }
      } catch {
        // Non-blocking presence/badge update
      }
    }
    res.json({ ok: true, serverTime: now, unreadAnnouncements, pendingRequests });
  });

  app.post('/api/auth/logout', requireAuth, async (req: AuthedRequest, res) => {
    if (req.admin) {
      revokedTokens.set(req.admin.jti, req.admin.exp);
      const db = getPool();
      if (db) {
        try {
          await ensureStaffTables(db);
          await db.query(
            `DELETE FROM \`panel_active_sessions\` WHERE account_key = ? AND active_jti = ?`,
            [getAccountKey(req.admin.sub, req.admin.src, req.admin.uid), req.admin.jti]
          );
          if (req.admin.src === 'db' && typeof req.admin.uid === 'number') {
            await db.query(`UPDATE \`panel_users\` SET last_seen_at = 0 WHERE id = ?`, [
              req.admin.uid,
            ]);
          }
        } catch {
          // Non-blocking logout reset
        }
      }
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/password', requireAuth, async (req: AuthedRequest, res) => {
    const admin = req.admin;
    if (!admin) {
      res.status(401).json({ error: 'No autenticado.' });
      return;
    }

    const currentPass = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const nextPass = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!currentPass || nextPass.length < 8 || nextPass.length > 128) {
      res.status(400).json({
        error: 'Introduce tu contraseña actual y una nueva contraseña de al menos 8 caracteres.',
      });
      return;
    }

    if (admin.src === 'env') {
      res.status(400).json({
        error: 'Tu cuenta principal viene de ADMIN_USERNAME / ADMIN_PASSWORD en Railway. Cámbiala allí.',
      });
      return;
    }

    if (admin.src === 'setup') {
      const stored = readStoredAdmin();
      if (!stored) {
        res.status(404).json({ error: 'No se encontró una cuenta configurable.' });
        return;
      }
      const candidate = hashPassword(currentPass, stored.salt).hash;
      if (!timingSafeHexEqual(candidate, stored.hash)) {
        res.status(403).json({ error: 'La contraseña actual no coincide.' });
        return;
      }
      const { salt, hash } = hashPassword(nextPass);
      writeStoredAdmin({ ...stored, salt, hash });
      res.json({ ok: true, message: 'Contraseña actualizada correctamente.' });
      return;
    }

    // Staff DB password update
    const db = getPool();
    if (!db || typeof admin.uid !== 'number') {
      res.status(503).json({ error: 'No se pudo conectar con la base de datos.' });
      return;
    }
    try {
      await ensureStaffTables(db);
      const [rows] = await db.query(
        `SELECT id, password_salt, password_hash FROM \`panel_users\` WHERE id = ? LIMIT 1`,
        [admin.uid]
      );
      const staff = Array.isArray(rows) ? (rows[0] as StaffUserRow | undefined) : undefined;
      if (!staff) {
        res.status(404).json({ error: 'Cuenta no encontrada.' });
        return;
      }
      const candidate = hashPassword(currentPass, staff.password_salt).hash;
      if (!timingSafeHexEqual(candidate, staff.password_hash)) {
        res.status(403).json({ error: 'La contraseña actual no coincide.' });
        return;
      }
      const { salt, hash } = hashPassword(nextPass);
      await db.query(
        `UPDATE \`panel_users\` SET password_salt = ?, password_hash = ? WHERE id = ?`,
        [salt, hash, staff.id]
      );
      res.json({ ok: true, message: 'Tu contraseña se actualizó correctamente.' });
    } catch {
      res.status(500).json({ error: 'No se pudo actualizar la contraseña.' });
    }
  });

  // Owner-only: Team management (staff accounts & invite links)
  app.get('/api/team', requireAuth, requireOwner, async (_req, res) => {
    const db = getPool();
    if (!db) {
      res.status(503).json({ error: 'Configura MySQL para gestionar cuentas del equipo.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const [userRows] = await db.query(
        `SELECT id, username, role, active, created_at, last_login_at, last_seen_at, session_version, last_ip, last_country
         FROM \`panel_users\`
         ORDER BY created_at DESC`
      );
      const [inviteRows] = await db.query(
        `SELECT id, label, target_role, created_by, created_at, expires_at, max_uses, uses_count, revoked
         FROM \`panel_invites\`
         ORDER BY created_at DESC
         LIMIT 50`
      );

      const nowPresenceMs = Date.now();
      res.json({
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
            sessionVersion: Number(row.session_version || 1),
            lastIp: row.last_ip || null,
            lastCountry: row.last_country || null,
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
    } catch {
      res.status(503).json({
        error: 'No se pudieron crear o leer las tablas del equipo en MySQL.',
      });
    }
  });

  app.post('/api/team/invites', requireAuth, requireOwner, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db) {
      res.status(503).json({ error: 'Configura MySQL para crear invitaciones.' });
      return;
    }

    const label =
      typeof req.body?.label === 'string' ? req.body.label.trim().slice(0, 64) : '';
    const targetRole: StaffRole = normalizeStaffRole(req.body?.targetRole);
    const targetRoleLabel = roleLabelEs(targetRole);
    const rawHours = Number(req.body?.expiresInHours);
    const expiresInHours =
      Number.isFinite(rawHours) && rawHours >= 1 ? Math.min(Math.floor(rawHours), 720) : 72;
    const rawMaxUses = Number(req.body?.maxUses);
    const maxUses =
      Number.isFinite(rawMaxUses) && rawMaxUses >= 1 ? Math.min(Math.floor(rawMaxUses), 50) : 1;

    try {
      await ensureStaffTables(db);
      const rawToken = crypto.randomBytes(24).toString('base64url');
      const tokenHash = hashToken(rawToken);
      const now = Date.now();
      const expiresAt = now + expiresInHours * 3600 * 1000;

      const inviteLabel =
        label ||
        (targetRole === 'senior'
          ? 'Encargado'
          : targetRole === 'mod'
            ? 'Moderador'
            : 'Invitación de staff');
      const [result] = await db.query(
        `INSERT INTO \`panel_invites\` (token_hash, label, target_role, created_by, created_at, expires_at, max_uses, uses_count, revoked)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)`,
        [
          tokenHash,
          inviteLabel,
          targetRole,
          req.admin?.sub || 'owner',
          now,
          expiresAt,
          maxUses,
        ]
      );

      const inviteId = Number((result as mysql.ResultSetHeader).insertId);
      await logAuditEvent(db, {
        actorUsername: req.admin?.sub || 'owner',
        actorRole: req.admin?.role || 'owner',
        action: 'team.invite_create',
        category: 'team',
        targetName: inviteLabel,
        targetId: inviteId,
        summary: `Creó enlace de invitación para ${targetRoleLabel} (${maxUses} uso${maxUses === 1 ? '' : 's'})`,
        details: {
          rango: targetRoleLabel,
          expiraHoras: expiresInHours,
          usosMaximos: maxUses,
        },
      });

      res.status(201).json({
        id: inviteId,
        token: rawToken,
        label: inviteLabel,
        targetRole,
        expiresAt,
        maxUses,
      });
    } catch {
      res.status(500).json({ error: 'No se pudo generar el enlace de invitación.' });
    }
  });

  app.delete('/api/team/invites/:id', requireAuth, requireOwner, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invitación no válida.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const [invRows] = await db.query(`SELECT label FROM \`panel_invites\` WHERE id = ? LIMIT 1`, [id]);
      const invLabel =
        Array.isArray(invRows) && invRows.length > 0
          ? String((invRows[0] as { label?: string }).label || `Invitación #${id}`)
          : `Invitación #${id}`;
      await db.query(`UPDATE \`panel_invites\` SET revoked = 1 WHERE id = ?`, [id]);
      await logAuditEvent(db, {
        actorUsername: req.admin?.sub || 'owner',
        actorRole: req.admin?.role || 'owner',
        action: 'team.invite_revoke',
        category: 'team',
        targetName: invLabel,
        targetId: id,
        summary: `Revocó enlace de invitación "${invLabel}"`,
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo revocar la invitación.' });
    }
  });

  app.patch('/api/team/users/:id', requireAuth, requireOwner, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Solicitud no válida.' });
      return;
    }

    const sets: string[] = [];
    const params: Array<string | number> = [];

    if (typeof req.body?.active === 'boolean') {
      sets.push('active = ?');
      params.push(req.body.active ? 1 : 0);
    }
    const requestedRole: StaffRole | null =
      req.body?.role === 'senior' || req.body?.role === 'mod' || req.body?.role === 'staff'
        ? req.body.role
        : null;
    if (requestedRole) {
      sets.push('role = ?');
      params.push(requestedRole);
    }

    if (sets.length === 0) {
      res.status(400).json({ error: 'No hay cambios válidos para aplicar.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const [uRows] = await db.query(
        `SELECT username, role, active FROM \`panel_users\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const prevUser = Array.isArray(uRows)
        ? (uRows[0] as { username: string; role: string; active: number } | undefined)
        : undefined;
      if (!prevUser) {
        res.status(404).json({ error: 'Usuario no encontrado.' });
        return;
      }

      await db.query(`UPDATE \`panel_users\` SET ${sets.join(', ')} WHERE id = ?`, [...params, id]);

      const prevRoleNorm = normalizeStaffRole(prevUser.role);
      const changes: string[] = [];
      if (typeof req.body?.active === 'boolean' && (req.body.active ? 1 : 0) !== Number(prevUser.active)) {
        changes.push(req.body.active ? 'reactivó la cuenta' : 'suspendió la cuenta');
      }
      if (requestedRole && requestedRole !== prevRoleNorm) {
        changes.push(`cambió el rango a ${roleLabelEs(requestedRole)}`);
      }

      await logAuditEvent(db, {
        actorUsername: req.admin?.sub || 'owner',
        actorRole: req.admin?.role || 'owner',
        action: 'team.user_update',
        category: 'team',
        targetName: prevUser.username,
        targetId: id,
        summary: changes.length > 0 ? `Actualizó a ${prevUser.username}: ${changes.join(' y ')}` : `Actualizó la cuenta de ${prevUser.username}`,
        details: {
          rangoAnterior: roleLabelEs(prevRoleNorm),
          rangoNuevo: roleLabelEs(requestedRole || prevRoleNorm),
          estadoNuevo:
            typeof req.body?.active === 'boolean'
              ? req.body.active
                ? 'Activa'
                : 'Suspendida'
              : Number(prevUser.active) === 1
                ? 'Activa'
                : 'Suspendida',
        },
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo actualizar el usuario.' });
    }
  });

  app.delete('/api/team/users/:id', requireAuth, requireOwner, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Usuario no válido.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const [uRows] = await db.query(
        `SELECT username, role FROM \`panel_users\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const prevUser = Array.isArray(uRows)
        ? (uRows[0] as { username: string; role: string } | undefined)
        : undefined;
      await db.query(`DELETE FROM \`panel_users\` WHERE id = ?`, [id]);
      if (prevUser) {
        const deletedRoleLabel = roleLabelEs(normalizeStaffRole(prevUser.role));
        await logAuditEvent(db, {
          actorUsername: req.admin?.sub || 'owner',
          actorRole: req.admin?.role || 'owner',
          action: 'team.user_delete',
          category: 'team',
          targetName: prevUser.username,
          targetId: id,
          summary: `Eliminó la cuenta de ${prevUser.username} (${deletedRoleLabel})`,
          details: {
            rango: deletedRoleLabel,
          },
        });
      }
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo eliminar el usuario.' });
    }
  });

  // Owner-only: Panic button to revoke all active sessions of a staff member
  app.post('/api/team/users/:id/revoke-sessions', requireAuth, requireOwner, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Usuario no válido.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      const [uRows] = await db.query(
        `SELECT username, role FROM \`panel_users\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const targetUser = Array.isArray(uRows)
        ? (uRows[0] as { username: string; role: string } | undefined)
        : undefined;
      if (!targetUser) {
        res.status(404).json({ error: 'Usuario no encontrado.' });
        return;
      }

      await db.query(
        `UPDATE \`panel_users\` SET session_version = session_version + 1 WHERE id = ?`,
        [id]
      );
      await logAuditEvent(db, {
        actorUsername: req.admin?.sub || 'owner',
        actorRole: req.admin?.role || 'owner',
        action: 'security.revoke_sessions',
        category: 'security',
        targetName: targetUser.username,
        targetId: id,
        summary: `Cerró todas las sesiones activas de ${targetUser.username} (botón de pánico)`,
        details: {
          rango: roleLabelEs(normalizeStaffRole(targetUser.role)),
        },
      });
      await sendDiscordAlert(
        '🔒 Sesiones revocadas manualmente',
        `**${req.admin?.sub || 'owner'}** cerró todas las sesiones activas de **${targetUser.username}**.`,
        [
          { name: 'Ejecutado por', value: req.admin?.sub || 'owner', inline: true },
          { name: 'Cuenta afectada', value: targetUser.username, inline: true },
        ],
        0xef4444
      );
      res.json({ ok: true, message: `Sesiones de ${targetUser.username} cerradas al instante.` });
    } catch {
      res.status(500).json({ error: 'No se pudieron revocar las sesiones.' });
    }
  });

  // Owner-only AdvancedBan status check
  app.get('/api/punishments/status', requireAuth, requireOwner, async (_req, res) => {
    const cfg = getDbConfig();
    if (!cfg.configured) {
      res.json({
        configured: false,
        connected: false,
        message: 'La conexión MySQL de AdvancedBan aún no está configurada.',
      });
      return;
    }

    const db = getPool();
    if (!db) {
      res.json({
        configured: false,
        connected: false,
        message: 'La conexión MySQL de AdvancedBan aún no está configurada.',
      });
      return;
    }

    try {
      const { activeTable } = getTableNames();
      await db.query(`SELECT 1 FROM \`${activeTable}\` LIMIT 1`);
      res.json({
        configured: true,
        connected: true,
        message: 'Conectado a la base de datos de AdvancedBan.',
      });
    } catch {
      res.status(503).json({
        configured: true,
        connected: false,
        message:
          'No se pudo leer la tabla de AdvancedBan. Verifica credenciales, puerto y acceso remoto MySQL.',
      });
    }
  });

  // Authenticated punishments query (owner + active staff)
  app.get('/api/punishments', requireAuth, async (req, res) => {
    const cfg = getDbConfig();
    if (!cfg.configured) {
      res.json(
        emptyResponse(
          false,
          'Configura las variables de entorno de MySQL para consultar las sanciones en vivo desde AdvancedBan.'
        )
      );
      return;
    }

    const db = getPool();
    if (!db) {
      res.json(emptyResponse(false));
      return;
    }

    const rawQ = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 64) : '';
    const status = parseStatus(req.query.status);
    const type = parseType(req.query.type);
    const rawPage = Number(req.query.page);
    const rawLimit = Number(req.query.limit);
    const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.min(Math.floor(rawPage), 1000) : 1;
    const limit =
      Number.isFinite(rawLimit) && rawLimit >= 5 ? Math.min(Math.floor(rawLimit), 50) : 15;
    const offset = (page - 1) * limit;

    const { activeTable, historyTable } = getTableNames();

    const buildFilter = () => {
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

      return {
        whereSql: clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '',
        params,
      };
    };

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
      const { whereSql, params } = buildFilter();

      const [rowsResult] = await db.query(
        `SELECT id, name, reason, operator, punishmentType, start, end, source
         FROM (${unionSql}) AS ab
         ${whereSql}
         ORDER BY start DESC
         LIMIT ? OFFSET ?`,
        [...params, limit, offset]
      );

      const [countResult] = await db.query(
        `SELECT COUNT(*) AS total
         FROM (${unionSql}) AS ab
         ${whereSql}`,
        params
      );

      const nowMs = Date.now();
      const [statsResult] = await db.query(
        `SELECT
           COUNT(*) AS total,
           SUM(CASE WHEN source = 'active' AND (end = -1 OR end > ?) THEN 1 ELSE 0 END) AS active,
           SUM(CASE WHEN UPPER(punishmentType) IN ('BAN','TEMP_BAN','IP_BAN','TEMP_IP_BAN') THEN 1 ELSE 0 END) AS bans,
           SUM(CASE WHEN UPPER(punishmentType) IN ('MUTE','TEMP_MUTE') THEN 1 ELSE 0 END) AS mutes,
           SUM(CASE WHEN UPPER(punishmentType) IN ('WARNING','TEMP_WARNING') THEN 1 ELSE 0 END) AS warnings,
           SUM(CASE WHEN UPPER(punishmentType) = 'KICK' THEN 1 ELSE 0 END) AS kicks
         FROM (${unionSql}) AS ab`,
        [nowMs]
      );

      const rawRows = Array.isArray(rowsResult) ? (rowsResult as PunishmentRow[]) : [];
      const totalRow = Array.isArray(countResult) ? (countResult[0] as { total?: number }) : undefined;
      const statsRow = Array.isArray(statsResult)
        ? (statsResult[0] as Record<string, number | string | null>)
        : undefined;

      res.json({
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
    } catch {
      res.status(503).json(
        emptyResponse(
          true,
          'No se pudieron consultar las sanciones en MySQL. Comprueba que AdvancedBan tenga MySQL activo y que las tablas Punishments y PunishmentHistory existan.'
        )
      );
    }
  });

  // Owner & senior (Encargado) only: Create a new punishment in AdvancedBan
  app.post('/api/punishments', requireAuth, requireModerator, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }

    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rawKind = typeof req.body?.kind === 'string' ? req.body.kind.toLowerCase() : '';
    const rawReason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 200) : '';
    const durationMs = parseDurationMs(req.body?.durationMs);

    if (!/^[a-zA-Z0-9_]{3,16}$/.test(rawName)) {
      res.status(400).json({
        error: 'Introduce un nick de Minecraft válido (3 a 16 caracteres, letras, números o guion bajo).',
      });
      return;
    }

    let punishmentType: string;
    let isInstantKick = false;
    if (rawKind === 'ban') {
      punishmentType = durationMs === -1 ? 'BAN' : 'TEMP_BAN';
    } else if (rawKind === 'mute') {
      punishmentType = durationMs === -1 ? 'MUTE' : 'TEMP_MUTE';
    } else if (rawKind === 'warning') {
      punishmentType = durationMs === -1 ? 'WARNING' : 'TEMP_WARNING';
    } else if (rawKind === 'kick') {
      punishmentType = 'KICK';
      isInstantKick = true;
    } else {
      res.status(400).json({ error: 'Tipo de sanción no válido.' });
      return;
    }

    if (req.admin?.role === 'mod' && isModRestrictedBan(rawKind, durationMs)) {
      res.status(403).json({
        error: 'Los Moderadores solo pueden aplicar baneos temporales de hasta 30 días. Los baneos permanentes o mayores requieren un Encargado o Dueño.',
      });
      return;
    }

    const now = Date.now();
    const endMs = isInstantKick ? now : durationMs === -1 ? -1 : now + durationMs;
    const reasonValue = rawReason || 'none';
    const operator = req.admin?.sub || 'ADMIN';
    const calculation = isInstantKick ? 'none' : formatCalculationLabel(durationMs);

    const { activeTable, historyTable } = getTableNames();

    try {
      await ensureStaffTables(db);
      // Reuse existing player UUID from AdvancedBan tables when available
      let uuid = computeOfflineUuid(rawName);
      const [uuidRows] = await db.query(
        `SELECT uuid FROM \`${historyTable}\` WHERE LOWER(name) = LOWER(?) AND uuid IS NOT NULL AND uuid <> '' ORDER BY start DESC LIMIT 1`,
        [rawName]
      );
      if (Array.isArray(uuidRows) && uuidRows.length > 0) {
        const found = (uuidRows[0] as { uuid?: string }).uuid;
        if (found && found.trim()) uuid = found.trim();
      }

      const conn = await db.getConnection();
      try {
        await conn.beginTransaction();

        let createdId: number | string = 0;

        if (!isInstantKick) {
          // If the player already has an active punishment of the same family, remove old one first to avoid conflict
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
          createdId = Number((insertActive as mysql.ResultSetHeader).insertId);
        }

        const [insertHistory] = await conn.query(
          `INSERT INTO \`${historyTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [rawName, uuid, reasonValue, operator, punishmentType, now, endMs, calculation]
        );
        if (!createdId) {
          createdId = Number((insertHistory as mysql.ResultSetHeader).insertId);
        }

        const cleanReason = rawReason || 'Sin motivo';
        const durationLabel = isInstantKick
          ? 'Instantánea'
          : durationMs === -1
            ? 'Permanente'
            : calculation;

        await logAuditEvent(conn, {
          actorUsername: operator,
          actorRole: req.admin?.role || 'senior',
          action: 'punishment.create',
          category: 'sanction',
          targetName: rawName,
          targetId: createdId,
          summary: `${describePunishmentType(punishmentType)} (${durationLabel}) — ${cleanReason}`,
          details: {
            tipo: punishmentType,
            duracion: durationLabel,
            motivo: cleanReason,
          },
        });

        await conn.commit();

        res.status(201).json({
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
        });
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }
    } catch {
      res.status(503).json({
        error:
          'No se pudo guardar la sanción en MySQL. Verifica que el usuario de la base de datos tenga permisos de escritura (INSERT, UPDATE, DELETE).',
      });
    }
  });

  // Owner & senior (Encargado) only: Update duration (temp <-> permanent) or reason of an active punishment
  app.patch('/api/punishments/:id', requireAuth, requireSupervisor, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Sanción no válida.' });
      return;
    }

    const { activeTable, historyTable } = getTableNames();

    try {
      await ensureStaffTables(db);
      const [rows] = await db.query(
        `SELECT id, name, reason, operator, punishmentType, start, end, calculation
         FROM \`${activeTable}\`
         WHERE id = ? LIMIT 1`,
        [id]
      );
      const existing = Array.isArray(rows)
        ? (rows[0] as (PunishmentRow & { calculation?: string | null }) | undefined)
        : undefined;
      if (!existing) {
        res.status(404).json({ error: 'Solo se pueden editar sanciones que estén activas.' });
        return;
      }

      const prevType = String(existing.punishmentType || 'BAN').toUpperCase();
      const prevReasonRaw = String(existing.reason || '').trim();
      const prevReasonClean = !prevReasonRaw || prevReasonRaw.toLowerCase() === 'none' ? 'Sin motivo' : prevReasonRaw;
      const prevDuration = safeTimestamp(existing.end) === -1 ? 'Permanente' : String(existing.calculation || 'Temporal');

      const nextReason =
        typeof req.body?.reason === 'string'
          ? req.body.reason.trim().slice(0, 200) || 'none'
          : String(existing.reason || 'none');
      const nextReasonClean = nextReason.toLowerCase() === 'none' ? 'Sin motivo' : nextReason;

      let nextEnd = safeTimestamp(existing.end);
      let nextType = prevType;
      let nextCalc = String(existing.calculation || 'none');

      if (req.body?.durationMs !== undefined) {
        const durationMs = parseDurationMs(req.body.durationMs);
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

      const nextDuration = nextEnd === -1 ? 'Permanente' : nextCalc === 'none' ? 'Temporal' : nextCalc;

      const conn = await db.getConnection();
      try {
        await conn.beginTransaction();

        await conn.query(
          `UPDATE \`${activeTable}\`
           SET reason = ?, end = ?, punishmentType = ?, calculation = ?
           WHERE id = ?`,
          [nextReason, nextEnd, nextType, nextCalc, id]
        );

        await conn.query(
          `UPDATE \`${historyTable}\`
           SET reason = ?, end = ?, punishmentType = ?, calculation = ?
           WHERE name = ? AND start = ? AND UPPER(punishmentType) = ?`,
          [
            nextReason,
            nextEnd,
            nextType,
            nextCalc,
            existing.name,
            safeTimestamp(existing.start),
            prevType,
          ]
        );

        await logAuditEvent(conn, {
          actorUsername: req.admin?.sub || 'ADMIN',
          actorRole: req.admin?.role || 'senior',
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
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }

      res.json({
        ok: true,
        item: sanitizeRow({
          ...existing,
          reason: nextReason,
          end: nextEnd,
          punishmentType: nextType,
          source: 'active',
        }),
      });
    } catch {
      res.status(503).json({
        error: 'No se pudo actualizar la sanción en MySQL.',
      });
    }
  });

  // Owner & senior (Encargado) only: Lift active punishment (unban/unmute/unwarn) or remove kick from history
  app.delete('/api/punishments/:id', requireAuth, requireSupervisor, async (req: AuthedRequest, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    const scope = req.query.scope === 'history' ? 'history' : 'active';
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Sanción no válida.' });
      return;
    }

    const { activeTable, historyTable } = getTableNames();

    try {
      await ensureStaffTables(db);

      if (scope === 'history') {
        const isOwner = req.admin?.role === 'owner';
        const conn = await db.getConnection();
        try {
          await conn.beginTransaction();
          const [histRows] = await conn.query(
            `SELECT id, name, punishmentType, reason FROM \`${historyTable}\` WHERE id = ? LIMIT 1`,
            [id]
          );
          const histExisting = Array.isArray(histRows)
            ? (histRows[0] as PunishmentRow | undefined)
            : undefined;
          if (!histExisting || (!isOwner && String(histExisting.punishmentType || '').toUpperCase() !== 'KICK')) {
            await conn.rollback();
            res.status(404).json({ error: 'Registro no encontrado en el historial o no permitido.' });
            return;
          }

          await conn.query(`DELETE FROM \`${historyTable}\` WHERE id = ?`, [id]);

          const histType = String(histExisting.punishmentType || '').toUpperCase();
          const histReason = String(histExisting.reason || '').trim();
          const histReasonClean = !histReason || histReason.toLowerCase() === 'none' ? 'Sin motivo' : histReason;
          await logAuditEvent(conn, {
            actorUsername: req.admin?.sub || 'ADMIN',
            actorRole: req.admin?.role || 'senior',
            action: histType === 'KICK' ? 'punishment.delete_kick' : 'punishment.delete_history',
            category: 'unban',
            targetName: String(histExisting.name || 'Desconocido'),
            targetId: id,
            summary:
              histType === 'KICK'
                ? `Eliminó expulsión (kick) del historial — ${histReasonClean}`
                : `Eliminó ${describePunishmentType(histType)} del historial — ${histReasonClean}`,
            details: {
              tipo: histType,
              motivo: histReasonClean,
            },
          });

          await conn.commit();
        } catch (err) {
          await conn.rollback();
          throw err;
        } finally {
          conn.release();
        }
        res.json({ ok: true, message: 'Registro eliminado del historial.' });
        return;
      }

      const [rows] = await db.query(
        `SELECT id, name, punishmentType, reason, operator, start FROM \`${activeTable}\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const existing = Array.isArray(rows) ? (rows[0] as PunishmentRow | undefined) : undefined;
      if (!existing) {
        res.status(404).json({ error: 'La sanción ya no está activa.' });
        return;
      }

      const pType = String(existing.punishmentType || '').toUpperCase();
      const rawReason = String(existing.reason || '').trim();
      const cleanReason = !rawReason || rawReason.toLowerCase() === 'none' ? 'Sin motivo' : rawReason;
      const actionVerb = pType.includes('MUTE')
        ? 'Quitó mute'
        : pType.includes('WARN')
          ? 'Quitó advertencia'
          : 'Desbaneó';

      const conn = await db.getConnection();
      try {
        await conn.beginTransaction();
        await conn.query(`DELETE FROM \`${activeTable}\` WHERE id = ?`, [id]);
        await conn.query(
          `UPDATE \`${historyTable}\`
           SET end = ?
           WHERE name = ? AND start = ? AND UPPER(punishmentType) = ?`,
          [
            Date.now(),
            existing.name,
            safeTimestamp(existing.start),
            pType,
          ]
        );
        await logAuditEvent(conn, {
          actorUsername: req.admin?.sub || 'ADMIN',
          actorRole: req.admin?.role || 'senior',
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
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }

      res.json({ ok: true, message: 'Sanción retirada correctamente.' });
    } catch {
      res.status(503).json({
        error: 'No se pudo retirar la sanción en MySQL.',
      });
    }
  });

  // Supervisor-only (owner & senior): Staff ranking & moderation activity metrics
  app.get('/api/metrics', requireAuth, requireSupervisor, async (req, res) => {
    const rawRange = typeof req.query.range === 'string' ? req.query.range : '30d';
    const range: '7d' | '30d' | 'all' =
      rawRange === '7d' || rawRange === 'all' ? rawRange : '30d';
    const db = getPool();
    if (!db) {
      res.json({
        configured: false,
        connected: false,
        range,
        summary: { total: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0, activeOperators: 0 },
        ranking: [],
        daily: [],
        hourly: Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 })),
        topReasons: [],
      });
      return;
    }

    const { activeTable, historyTable } = getTableNames();
    const nowMs = Date.now();
    const cutoffMs =
      range === '7d'
        ? nowMs - 7 * 24 * 3600 * 1000
        : range === '30d'
          ? nowMs - 30 * 24 * 3600 * 1000
          : 0;

    const unionSql = `
      SELECT p.operator, p.punishmentType, p.reason, p.start
      FROM \`${activeTable}\` p
      UNION ALL
      SELECT h.operator, h.punishmentType, h.reason, h.start
      FROM \`${historyTable}\` h
      WHERE NOT EXISTS (
        SELECT 1 FROM \`${activeTable}\` p
        WHERE p.name = h.name
          AND p.punishmentType = h.punishmentType
          AND p.start = h.start
      )
    `;

    try {
      const [rowsResult] = await db.query(
        cutoffMs > 0
          ? `SELECT operator, punishmentType, reason, start FROM (${unionSql}) AS ab WHERE start >= ? LIMIT 10000`
          : `SELECT operator, punishmentType, reason, start FROM (${unionSql}) AS ab LIMIT 10000`,
        cutoffMs > 0 ? [cutoffMs] : []
      );
      const rows = Array.isArray(rowsResult)
        ? (rowsResult as Array<{ operator: string; punishmentType: string; reason: string; start: number | string }>)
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

      res.json({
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
        ranking: Array.from(opMap.values()).sort((a, b) => b.total - a.total).slice(0, 12),
        daily,
        hourly: hourlyCounts.map((count, hour) => ({ hour, count })),
        topReasons: Array.from(reasonMap.entries())
          .map(([reason, count]) => ({ reason, count }))
          .sort((a, b) => b.count - a.count)
          .slice(0, 6),
      });
    } catch {
      res.status(503).json({
        configured: true,
        connected: false,
        message: 'No se pudieron calcular las métricas en MySQL.',
        range,
        summary: { total: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0, activeOperators: 0 },
        ranking: [],
        daily: [],
        hourly: Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 })),
        topReasons: [],
      });
    }
  });

  // Authenticated: Player full history dossier & privacy-safe UUID-based alts detection
  app.get('/api/players/:name', requireAuth, async (req, res) => {
    const playerName = String(req.params.name || '').trim();
    if (!/^[a-zA-Z0-9_]{3,16}$/.test(playerName)) {
      res.status(400).json({ error: 'Nombre de jugador no válido.' });
      return;
    }
    const db = getPool();
    if (!db) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }
    const { activeTable, historyTable } = getTableNames();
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
      const [rowsResult] = await db.query(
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

      let alts: Array<{ name: string; count: number }> = [];
      if (uuid && !uuid.includes('.') && !uuid.includes(':')) {
        const [altRows] = await db.query(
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

      res.json({
        name: items[0]?.name || playerName,
        uuid,
        counts,
        history: items,
        alts,
      });
    } catch {
      res.status(503).json({ error: 'No se pudo cargar la ficha del jugador.' });
    }
  });

  // Supervisor-only (owner & senior): Read-only Audit Log query
  app.get('/api/audit-logs', requireAuth, requireSupervisor, async (req, res) => {
    const db = getPool();
    if (!db) {
      res.json({
        configured: false,
        connected: false,
        message: 'Configura MySQL para consultar el registro de auditoría.',
        items: [],
        total: 0,
        page: 1,
        limit: 20,
        counts: { total: 0, sanctions: 0, edits: 0, unbans: 0, team: 0, security: 0 },
      });
      return;
    }

    const rawQ = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 64) : '';
    const rawCategory = typeof req.query.category === 'string' ? req.query.category : 'all';
    const rawRole = typeof req.query.role === 'string' ? req.query.role : 'all';
    const rawPage = Number(req.query.page);
    const rawLimit = Number(req.query.limit);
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
      await ensureStaffTables(db);

      const [rowsResult] = await db.query(
        `SELECT id, created_at, actor_username, actor_role, action, category, target_name, target_id, summary, details_json
         FROM \`panel_audit_logs\`
         ${whereSql}
         ORDER BY created_at DESC, id DESC
         LIMIT ? OFFSET ?`,
        [...params, limit, offset]
      );

      const [countResult] = await db.query(
        `SELECT COUNT(*) AS total FROM \`panel_audit_logs\` ${whereSql}`,
        params
      );

      const [statsResult] = await db.query(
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
      const totalRow = Array.isArray(countResult) ? (countResult[0] as { total?: number }) : undefined;
      const statsRow = Array.isArray(statsResult)
        ? (statsResult[0] as Record<string, number | string | null>)
        : undefined;

      res.json({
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
    } catch {
      res.status(503).json({
        configured: true,
        connected: false,
        message: 'No se pudo consultar el registro de auditoría en MySQL.',
        items: [],
        total: 0,
        page: 1,
        limit: 20,
        counts: { total: 0, sanctions: 0, edits: 0, unbans: 0, team: 0, security: 0 },
      });
    }
  });

  // Internal announcements
  app.get('/api/announcements', requireAuth, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db || !req.admin) {
      res.json({ configured: false, connected: false, items: [], unreadCount: 0 });
      return;
    }
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    const isSup = isSupervisorRole(req.admin.role);
    const roleClause = isSup
      ? '1=1'
      : req.admin.role === 'mod'
        ? `a.target_role IN ('all', 'mod')`
        : `a.target_role IN ('all', 'staff')`;
    try {
      await ensureStaffTables(db);
      const [rowsResult] = await db.query(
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
          row.target_role === 'senior' || row.target_role === 'mod' || row.target_role === 'staff'
            ? row.target_role
            : 'all',
        priority:
          row.priority === 'urgent' || row.priority === 'important' ? row.priority : 'normal',
        pinned: Boolean(Number(row.pinned || 0)),
        isRead: Boolean(Number(row.is_read || 0)),
        readCount: isSup ? Number(row.read_count || 0) : undefined,
      }));
      const unreadCount = items.reduce((acc, item) => acc + (item.isRead ? 0 : 1), 0);
      res.json({ configured: true, connected: true, items, unreadCount });
    } catch {
      res.status(503).json({
        configured: true,
        connected: false,
        items: [],
        unreadCount: 0,
        error: 'No se pudieron cargar los anuncios.',
      });
    }
  });

  app.post('/api/announcements', requireAuth, requireSupervisor, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db || !req.admin) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }
    const title = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 120) : '';
    const message = typeof req.body?.message === 'string' ? req.body.message.trim().slice(0, 2000) : '';
    const targetRole =
      req.body?.targetRole === 'senior' ||
      req.body?.targetRole === 'mod' ||
      req.body?.targetRole === 'staff'
        ? req.body.targetRole
        : 'all';
    const priority =
      req.body?.priority === 'urgent' || req.body?.priority === 'important'
        ? req.body.priority
        : 'normal';
    const pinned = Boolean(req.body?.pinned);

    if (title.length < 2 || message.length < 2) {
      res.status(400).json({ error: 'Escribe un título y un mensaje para el anuncio.' });
      return;
    }
    const now = Date.now();
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    try {
      await ensureStaffTables(db);
      const [insertRes] = await db.query(
        `INSERT INTO \`panel_announcements\`
           (created_at, author_username, author_role, title, message, target_role, priority, pinned)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [now, req.admin.sub, req.admin.role, title, message, targetRole, priority, pinned ? 1 : 0]
      );
      const newId = Number((insertRes as mysql.ResultSetHeader).insertId);
      await db.query(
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
      await logAuditEvent(db, {
        actorUsername: req.admin.sub,
        actorRole: req.admin.role,
        action: 'announcement.create',
        category: 'team',
        targetName: targetLabel,
        targetId: String(newId),
        summary: `Anuncio publicado: ${title}`,
        details: { prioridad: priority, audiencia: targetLabel, fijado: pinned ? 'Sí' : 'No' },
      });
      await sendDiscordAlert(
        `📢 ${title}`,
        message,
        [
          { name: 'Publicado por', value: req.admin.sub, inline: true },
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
        priority === 'urgent' ? 0xef4444 : priority === 'important' ? 0xf59e0b : 0xa855f7
      );
      res.status(201).json({ ok: true, id: newId });
    } catch {
      res.status(500).json({ error: 'No se pudo publicar el anuncio.' });
    }
  });

  app.post('/api/announcements/read-all', requireAuth, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db || !req.admin) {
      res.json({ ok: true });
      return;
    }
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    const roleClause = isSupervisorRole(req.admin.role)
      ? '1=1'
      : req.admin.role === 'mod'
        ? `target_role IN ('all', 'mod')`
        : `target_role IN ('all', 'staff')`;
    try {
      await ensureStaffTables(db);
      await db.query(
        `INSERT IGNORE INTO \`panel_announcement_reads\` (announcement_id, account_key, read_at)
         SELECT id, ?, ? FROM \`panel_announcements\` WHERE ${roleClause}`,
        [accountKey, Date.now()]
      );
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudieron marcar los anuncios.' });
    }
  });

  app.post('/api/announcements/:id/read', requireAuth, async (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'ID inválido.' });
      return;
    }
    const db = getPool();
    if (!db || !req.admin) {
      res.json({ ok: true });
      return;
    }
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    try {
      await ensureStaffTables(db);
      await db.query(
        `INSERT IGNORE INTO \`panel_announcement_reads\` (announcement_id, account_key, read_at)
         VALUES (?, ?, ?)`,
        [id, accountKey, Date.now()]
      );
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo marcar como leído.' });
    }
  });

  app.delete('/api/announcements/:id', requireAuth, requireSupervisor, async (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'ID inválido.' });
      return;
    }
    const db = getPool();
    if (!db || !req.admin) {
      res.status(503).json({ error: 'Base de datos no disponible.' });
      return;
    }
    try {
      await ensureStaffTables(db);
      const [rows] = await db.query(
        `SELECT id, title, author_username FROM \`panel_announcements\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const row = Array.isArray(rows)
        ? (rows[0] as { id?: number; title?: string; author_username?: string } | undefined)
        : undefined;
      if (!row) {
        res.status(404).json({ error: 'Anuncio no encontrado.' });
        return;
      }
      if (req.admin.role !== 'owner' && row.author_username !== req.admin.sub) {
        res.status(403).json({ error: 'Solo el dueño o el autor puede eliminar este anuncio.' });
        return;
      }
      await db.query(`DELETE FROM \`panel_announcement_reads\` WHERE announcement_id = ?`, [id]);
      await db.query(`DELETE FROM \`panel_announcements\` WHERE id = ?`, [id]);
      await logAuditEvent(db, {
        actorUsername: req.admin.sub,
        actorRole: req.admin.role,
        action: 'announcement.delete',
        category: 'team',
        targetName: String(row.title || `#${id}`),
        targetId: String(id),
        summary: `Anuncio eliminado: ${String(row.title || `#${id}`)}`,
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo eliminar el anuncio.' });
    }
  });

  // Staff sanction requests (pending review queue for senior/owner)
  app.get('/api/sanction-requests', requireAuth, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db || !req.admin) {
      res.json({ configured: false, connected: false, items: [], pendingCount: 0 });
      return;
    }
    const statusParam = typeof req.query.status === 'string' ? req.query.status : 'all';
    const isMod = isModeratorRole(req.admin.role);
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (!isMod) {
      clauses.push('requester_account_key = ?');
      params.push(accountKey);
    }
    if (statusParam === 'pending' || statusParam === 'approved' || statusParam === 'rejected') {
      clauses.push('status = ?');
      params.push(statusParam);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    try {
      await ensureStaffTables(db);
      const [rowsResult] = await db.query(
        `SELECT * FROM \`panel_sanction_requests\` ${whereSql} ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 100`,
        params
      );
      const [pendingRows] = await db.query(
        isMod
          ? `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending'`
          : `SELECT COUNT(*) AS cnt FROM \`panel_sanction_requests\` WHERE status = 'pending' AND requester_account_key = ?`,
        isMod ? [] : [accountKey]
      );
      const rawRows = Array.isArray(rowsResult)
        ? (rowsResult as Array<Record<string, unknown>>)
        : [];
      const pendingCount = Array.isArray(pendingRows)
        ? Number((pendingRows[0] as { cnt?: number }).cnt || 0)
        : 0;
      res.json({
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
            r.reviewed_role === 'owner' || r.reviewed_role === 'senior' || r.reviewed_role === 'mod'
              ? r.reviewed_role
              : null,
          reviewedAt: r.reviewed_at ? Number(r.reviewed_at) : null,
          reviewNote: r.review_note ? String(r.review_note) : null,
          appliedPunishmentId: r.applied_punishment_id ? String(r.applied_punishment_id) : null,
        })),
      });
    } catch {
      res.status(503).json({
        configured: true,
        connected: false,
        items: [],
        pendingCount: 0,
        error: 'No se pudieron cargar las solicitudes.',
      });
    }
  });

  app.post('/api/sanction-requests', requireAuth, async (req: AuthedRequest, res) => {
    const db = getPool();
    if (!db || !req.admin) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rawKind = typeof req.body?.kind === 'string' ? req.body.kind.toLowerCase() : '';
    const rawReason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 200) : '';
    const rawEvidence = typeof req.body?.evidence === 'string' ? req.body.evidence.trim().slice(0, 300) : '';

    if (!/^[a-zA-Z0-9_]{3,16}$/.test(rawName)) {
      res.status(400).json({
        error: 'Introduce un nick de Minecraft válido (3 a 16 caracteres, letras, números o guion bajo).',
      });
      return;
    }
    if (rawKind !== 'ban' && rawKind !== 'mute' && rawKind !== 'warning' && rawKind !== 'kick') {
      res.status(400).json({ error: 'Tipo de sanción no válido.' });
      return;
    }
    const durationMs = rawKind === 'kick' ? 0 : parseDurationMs(req.body?.durationMs);
    const cleanReason = rawReason || 'Sin motivo';
    const now = Date.now();
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    const durationLabel =
      rawKind === 'kick'
        ? 'Instantánea'
        : durationMs === -1
          ? 'Permanente'
          : formatCalculationLabel(durationMs);

    try {
      await ensureStaffTables(db);
      const [insertRes] = await db.query(
        `INSERT INTO \`panel_sanction_requests\`
           (created_at, requester_username, requester_role, requester_account_key, target_name, kind, duration_ms, reason, evidence, status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
        [
          now,
          req.admin.sub,
          req.admin.role,
          accountKey,
          rawName,
          rawKind,
          durationMs,
          cleanReason,
          rawEvidence || null,
        ]
      );
      const newId = Number((insertRes as mysql.ResultSetHeader).insertId);
      await logAuditEvent(db, {
        actorUsername: req.admin.sub,
        actorRole: req.admin.role,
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
      await sendDiscordAlert(
        `Nueva solicitud de sanción: ${rawName}`,
        `**${req.admin.sub}** solicitó un **${rawKind.toUpperCase()}** (${durationLabel}) pendiente de revisión.`,
        [
          { name: 'Motivo', value: cleanReason, inline: false },
          ...(rawEvidence ? [{ name: 'Pruebas', value: rawEvidence, inline: false }] : []),
        ],
        0x38bdf8
      );
      res.status(201).json({ ok: true, id: newId });
    } catch {
      res.status(500).json({ error: 'No se pudo enviar la solicitud de sanción.' });
    }
  });

  app.post('/api/sanction-requests/:id/review', requireAuth, requireModerator, async (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'ID inválido.' });
      return;
    }
    const db = getPool();
    if (!db || !req.admin) {
      res.status(503).json({ error: 'La base de datos MySQL no está configurada.' });
      return;
    }
    const decision =
      req.body?.decision === 'approve'
        ? 'approve'
        : req.body?.decision === 'reject'
          ? 'reject'
          : '';
    const reviewNote = typeof req.body?.reviewNote === 'string' ? req.body.reviewNote.trim().slice(0, 220) : '';
    if (!decision) {
      res.status(400).json({ error: 'Decisión inválida.' });
      return;
    }

    const { activeTable, historyTable } = getTableNames();
    let conn: mysql.PoolConnection | null = null;
    try {
      await ensureStaffTables(db);
      const [rows] = await db.query(
        `SELECT * FROM \`panel_sanction_requests\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const reqRow = Array.isArray(rows)
        ? (rows[0] as Record<string, unknown> | undefined)
        : undefined;
      if (!reqRow) {
        res.status(404).json({ error: 'Solicitud no encontrada.' });
        return;
      }
      if (reqRow.status !== 'pending') {
        res.status(409).json({ error: 'Esta solicitud ya fue revisada.' });
        return;
      }

      const now = Date.now();
      const targetName = String(reqRow.target_name || '');
      const rawKind = String(reqRow.kind || 'ban').toLowerCase();
      const durationMs = Number(reqRow.duration_ms);
      const cleanReason = String(reqRow.reason || 'Sin motivo');
      const reasonValue = cleanReason === 'Sin motivo' ? 'none' : cleanReason;
      const requesterUsername = String(reqRow.requester_username || req.admin.sub);

      if (decision === 'reject') {
        const [upd] = await db.query(
          `UPDATE \`panel_sanction_requests\`
           SET status = 'rejected', reviewed_by = ?, reviewed_role = ?, reviewed_at = ?, review_note = ?
           WHERE id = ? AND status = 'pending'`,
          [req.admin.sub, req.admin.role, now, reviewNote || null, id]
        );
        if ((upd as mysql.ResultSetHeader).affectedRows === 0) {
          res.status(409).json({ error: 'Esta solicitud ya fue revisada.' });
          return;
        }
        await logAuditEvent(db, {
          actorUsername: req.admin.sub,
          actorRole: req.admin.role,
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
        res.json({ ok: true, status: 'rejected' });
        return;
      }

      if (req.admin.role === 'mod' && isModRestrictedBan(rawKind, durationMs)) {
        res.status(403).json({
          error:
            'Esta solicitud pide un baneo permanente o mayor a 30 días. Solo un Encargado o el Dueño puede aprobarla.',
        });
        return;
      }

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
      const [uuidRows] = await db.query(
        `SELECT uuid FROM \`${historyTable}\` WHERE LOWER(name) = LOWER(?) AND uuid IS NOT NULL AND uuid <> '' ORDER BY start DESC LIMIT 1`,
        [targetName]
      );
      if (Array.isArray(uuidRows) && uuidRows.length > 0) {
        const found = (uuidRows[0] as { uuid?: string }).uuid;
        if (found && found.trim()) uuid = found.trim();
      }

      conn = await db.getConnection();
      await conn.beginTransaction();
      const [claimRes] = await conn.query(
        `UPDATE \`panel_sanction_requests\`
         SET status = 'approved', reviewed_by = ?, reviewed_role = ?, reviewed_at = ?, review_note = ?
         WHERE id = ? AND status = 'pending'`,
        [req.admin.sub, req.admin.role, now, reviewNote || null, id]
      );
      if ((claimRes as mysql.ResultSetHeader).affectedRows === 0) {
        await conn.rollback();
        res.status(409).json({ error: 'Esta solicitud ya fue revisada.' });
        return;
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
        createdId = Number((insertActive as mysql.ResultSetHeader).insertId);
      }
      const [insertHistory] = await conn.query(
        `INSERT INTO \`${historyTable}\` (name, uuid, reason, operator, punishmentType, start, end, calculation)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [targetName, uuid, reasonValue, requesterUsername, punishmentType, now, endMs, calculation]
      );
      if (!createdId) createdId = Number((insertHistory as mysql.ResultSetHeader).insertId);

      await conn.query(
        `UPDATE \`panel_sanction_requests\` SET applied_punishment_id = ? WHERE id = ?`,
        [String(createdId), id]
      );

      await logAuditEvent(conn, {
        actorUsername: req.admin.sub,
        actorRole: req.admin.role,
        action: 'request.approve',
        category: 'sanction',
        targetName,
        targetId: String(createdId),
        summary: `${describePunishmentType(punishmentType)} aprobado para ${targetName} (solicitó ${requesterUsername})`,
        details: {
          solicitadaPor: requesterUsername,
          aprobadaPor: req.admin.sub,
          tipo: describePunishmentType(punishmentType),
          duracion: isInstantKick ? 'Instantánea' : durationMs === -1 ? 'Permanente' : calculation,
          motivo: cleanReason,
          notaRevision: reviewNote || 'Sin nota',
        },
      });
      await conn.commit();
      res.json({ ok: true, status: 'approved', appliedPunishmentId: String(createdId) });
    } catch {
      if (conn) await conn.rollback().catch(() => {});
      res.status(500).json({ error: 'No se pudo procesar la revisión de la solicitud.' });
    } finally {
      if (conn) conn.release();
    }
  });

  app.delete('/api/sanction-requests/:id', requireAuth, async (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'ID inválido.' });
      return;
    }
    const db = getPool();
    if (!db || !req.admin) {
      res.status(503).json({ error: 'Base de datos no disponible.' });
      return;
    }
    const accountKey = getAccountKey(req.admin.sub, req.admin.src, req.admin.uid);
    try {
      await ensureStaffTables(db);
      const [rows] = await db.query(
        `SELECT id, requester_account_key, status FROM \`panel_sanction_requests\` WHERE id = ? LIMIT 1`,
        [id]
      );
      const row = Array.isArray(rows)
        ? (rows[0] as { id?: number; requester_account_key?: string; status?: string } | undefined)
        : undefined;
      if (!row) {
        res.status(404).json({ error: 'Solicitud no encontrada.' });
        return;
      }
      if (row.status !== 'pending') {
        res.status(409).json({ error: 'Solo puedes cancelar solicitudes pendientes.' });
        return;
      }
      if (req.admin.role !== 'owner' && row.requester_account_key !== accountKey) {
        res.status(403).json({ error: 'No puedes cancelar la solicitud de otro staff.' });
        return;
      }
      await db.query(`DELETE FROM \`panel_sanction_requests\` WHERE id = ?`, [id]);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo cancelar la solicitud.' });
    }
  });

  if (IS_PROD) {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.use((_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Galaxy Network private sanctions panel running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
