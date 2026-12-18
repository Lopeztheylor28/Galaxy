import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import mysql from 'mysql2/promise';
import { createServer as createViteServer } from 'vite';

type StatusFilter = 'all' | 'active' | 'history';
type TypeFilter = 'all' | 'ban' | 'mute' | 'warning' | 'kick';
type UserRole = 'owner' | 'staff';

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
  role: 'staff';
  active: number;
  created_at: number;
  last_login_at: number | null;
}

interface InviteRow {
  id: number;
  token_hash: string;
  label: string;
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
      (parsed.role !== 'owner' && parsed.role !== 'staff') ||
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

  staffSchemaReadyKey = poolKey;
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

  // Immediately revoke access for suspended/deleted DB staff accounts
  if (payload.src === 'db' && typeof payload.uid === 'number') {
    const db = getPool();
    if (db) {
      try {
        await ensureStaffTables(db);
        const [rows] = await db.query(
          `SELECT id, active FROM \`panel_users\` WHERE id = ? LIMIT 1`,
          [payload.uid]
        );
        const row = Array.isArray(rows) ? (rows[0] as { id: number; active: number } | undefined) : undefined;
        if (!row || Number(row.active) !== 1) {
          res.status(401).json({ error: 'Tu cuenta fue desactivada o eliminada.' });
          return;
        }
      } catch {
        res.status(503).json({ error: 'No se pudo validar tu sesión en este momento.' });
        return;
      }
    }
  }

  req.admin = payload;
  next();
}

function requireOwner(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.admin || req.admin.role !== 'owner') {
    res.status(403).json({ error: 'Solo el administrador principal puede realizar esta acción.' });
    return;
  }
  next();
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
        `SELECT id, label, expires_at, max_uses, uses_count, revoked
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
          `SELECT id, expires_at, max_uses, uses_count, revoked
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

        const now = Date.now();
        const { salt, hash } = hashPassword(rawPass);
        const [insertResult] = await conn.query(
          `INSERT INTO \`panel_users\` (username, password_salt, password_hash, role, active, created_at, last_login_at)
           VALUES (?, ?, ?, 'staff', 1, ?, ?)`,
          [rawUser, salt, hash, now, now]
        );

        await conn.query(
          `UPDATE \`panel_invites\` SET uses_count = uses_count + 1 WHERE id = ?`,
          [invite.id]
        );

        await conn.commit();
        clearAttempts(clientKey);

        const uid = Number((insertResult as mysql.ResultSetHeader).insertId);
        const exp = Date.now() + TOKEN_TTL_MS;
        const token = signSessionToken({
          sub: rawUser,
          jti: crypto.randomUUID(),
          exp,
          role: 'staff',
          src: 'db',
          uid,
        });

        res.status(201).json({
          token,
          username: rawUser,
          role: 'staff',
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
      const exp = Date.now() + TOKEN_TTL_MS;
      const token = signSessionToken({
        sub: envAdmin.username,
        jti: crypto.randomUUID(),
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
        const exp = Date.now() + TOKEN_TTL_MS;
        const token = signSessionToken({
          sub: stored.username,
          jti: crypto.randomUUID(),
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
          `SELECT id, username, password_salt, password_hash, role, active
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
          await db.query(`UPDATE \`panel_users\` SET last_login_at = ? WHERE id = ?`, [
            Date.now(),
            staff.id,
          ]);
          clearAttempts(clientKey);
          const exp = Date.now() + TOKEN_TTL_MS;
          const token = signSessionToken({
            sub: staff.username,
            jti: crypto.randomUUID(),
            exp,
            role: 'staff',
            src: 'db',
            uid: staff.id,
          });
          res.json({
            token,
            username: staff.username,
            role: 'staff',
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

  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    if (req.admin) {
      revokedTokens.set(req.admin.jti, req.admin.exp);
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
        `SELECT id, username, role, active, created_at, last_login_at
         FROM \`panel_users\`
         ORDER BY created_at DESC`
      );
      const [inviteRows] = await db.query(
        `SELECT id, label, created_by, created_at, expires_at, max_uses, uses_count, revoked
         FROM \`panel_invites\`
         ORDER BY created_at DESC
         LIMIT 50`
      );

      res.json({
        users: (Array.isArray(userRows) ? userRows : []).map((u) => {
          const row = u as StaffUserRow;
          return {
            id: row.id,
            username: row.username,
            role: row.role,
            active: Number(row.active) === 1,
            createdAt: Number(row.created_at),
            lastLoginAt: row.last_login_at ? Number(row.last_login_at) : null,
          };
        }),
        invites: (Array.isArray(inviteRows) ? inviteRows : []).map((inv) => {
          const row = inv as InviteRow;
          return {
            id: row.id,
            label: row.label,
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

      const [result] = await db.query(
        `INSERT INTO \`panel_invites\` (token_hash, label, created_by, created_at, expires_at, max_uses, uses_count, revoked)
         VALUES (?, ?, ?, ?, ?, ?, 0, 0)`,
        [tokenHash, label || 'Invitación de staff', req.admin?.sub || 'owner', now, expiresAt, maxUses]
      );

      res.status(201).json({
        id: Number((result as mysql.ResultSetHeader).insertId),
        token: rawToken,
        label: label || 'Invitación de staff',
        expiresAt,
        maxUses,
      });
    } catch {
      res.status(500).json({ error: 'No se pudo generar el enlace de invitación.' });
    }
  });

  app.delete('/api/team/invites/:id', requireAuth, requireOwner, async (req, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invitación no válida.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      await db.query(`UPDATE \`panel_invites\` SET revoked = 1 WHERE id = ?`, [id]);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo revocar la invitación.' });
    }
  });

  app.patch('/api/team/users/:id', requireAuth, requireOwner, async (req, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    const active = req.body?.active;
    if (!db || !Number.isInteger(id) || id <= 0 || typeof active !== 'boolean') {
      res.status(400).json({ error: 'Solicitud no válida.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      await db.query(`UPDATE \`panel_users\` SET active = ? WHERE id = ?`, [active ? 1 : 0, id]);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo actualizar el estado del usuario.' });
    }
  });

  app.delete('/api/team/users/:id', requireAuth, requireOwner, async (req, res) => {
    const db = getPool();
    const id = Number(req.params.id);
    if (!db || !Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Usuario no válido.' });
      return;
    }

    try {
      await ensureStaffTables(db);
      await db.query(`DELETE FROM \`panel_users\` WHERE id = ?`, [id]);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'No se pudo eliminar el usuario.' });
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
