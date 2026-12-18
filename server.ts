import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import mysql from 'mysql2/promise';
import { createServer as createViteServer } from 'vite';

type StatusFilter = 'all' | 'active' | 'history';
type TypeFilter = 'all' | 'ban' | 'mute' | 'warning' | 'kick';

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

interface AuthSessionPayload {
  sub: string;
  jti: string;
  exp: number;
  src: 'env' | 'setup';
}

interface AuthedRequest extends Request {
  admin?: AuthSessionPayload;
}

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const TOKEN_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const AUTH_DIR = path.resolve(process.cwd(), '.data');
const AUTH_FILE = path.join(AUTH_DIR, 'admin-auth.json');

// Session signing key from env or in-memory random bytes fallback
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const revokedTokens = new Map<string, number>(); // jti -> expiresAt
const loginAttempts = new Map<string, { count: number; lockUntil: number }>();

const TYPE_MAP: Record<Exclude<TypeFilter, 'all'>, string[]> = {
  ban: ['BAN', 'TEMP_BAN', 'IP_BAN', 'TEMP_IP_BAN'],
  mute: ['MUTE', 'TEMP_MUTE'],
  warning: ['WARNING', 'TEMP_WARNING'],
  kick: ['KICK'],
};

let pool: mysql.Pool | null = null;
let poolKey = '';

function hashPassword(password: string, existingSalt?: string): { salt: string; hash: string } {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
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
      (parsed.src !== 'env' && parsed.src !== 'setup')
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

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Debes iniciar sesión como administrador.' });
    return;
  }
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Sesión inválida o expirada. Inicia sesión nuevamente.' });
    return;
  }
  req.admin = payload;
  next();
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
      connectionLimit: 4,
      connectTimeout: 7000,
      ...(cfg.sslEnabled ? { ssl: { rejectUnauthorized: true } } : {}),
    });
    poolKey = nextKey;
  }
  return pool;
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

  // Discourage search engine indexing on this private panel
  app.use((_req, res, next) => {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Public auth state check (never leaks credentials)
  app.get('/api/auth/state', (_req, res) => {
    const mode = getAuthMode();
    res.json({
      needsSetup: mode === 'none',
      source: mode,
    });
  });

  // One-time initial admin claim (locks immediately after first claim or when env vars exist)
  app.post('/api/auth/setup', (req, res) => {
    if (getAuthMode() !== 'none') {
      res.status(409).json({
        error: 'El administrador ya está configurado. Inicia sesión con tus credenciales.',
      });
      return;
    }

    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPass = typeof req.body?.password === 'string' ? req.body.password : '';

    if (rawUser.length < 3 || rawUser.length > 32 || !/^[a-zA-Z0-9_.-]+$/.test(rawUser)) {
      res.status(400).json({
        error: 'El usuario debe tener entre 3 y 32 caracteres (letras, números, punto, guion o guion bajo).',
      });
      return;
    }
    if (rawPass.length < 8 || rawPass.length > 128) {
      res.status(400).json({
        error: 'La contraseña debe tener al menos 8 caracteres.',
      });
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
      src: 'setup',
    });

    res.status(201).json({
      token,
      username: rawUser,
      source: 'setup',
      expiresAt: exp,
    });
  });

  app.post('/api/auth/login', (req, res) => {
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

    const envAdmin = getEnvAdmin();
    if (envAdmin) {
      const userOk = timingSafeStringEqual(rawUser, envAdmin.username);
      const passOk = timingSafeStringEqual(rawPass, envAdmin.password);
      if (!userOk || !passOk) {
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
        src: 'env',
      });
      res.json({ token, username: envAdmin.username, source: 'env', expiresAt: exp });
      return;
    }

    const stored = readStoredAdmin();
    if (!stored) {
      res.status(409).json({ error: 'Crea primero la cuenta de administrador.' });
      return;
    }

    const userOk = timingSafeStringEqual(rawUser, stored.username);
    const candidate = hashPassword(rawPass, stored.salt).hash;
    const passOk = timingSafeHexEqual(candidate, stored.hash);

    if (!userOk || !passOk) {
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
      src: 'setup',
    });
    res.json({ token, username: stored.username, source: 'setup', expiresAt: exp });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({
      username: req.admin?.sub || '',
      source: req.admin?.src || 'setup',
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    if (req.admin) {
      revokedTokens.set(req.admin.jti, req.admin.exp);
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/password', requireAuth, (req: AuthedRequest, res) => {
    if (getEnvAdmin()) {
      res.status(400).json({
        error: 'Las credenciales vienen de variables de entorno (ADMIN_USERNAME / ADMIN_PASSWORD). Actualízalas en Ajustes → Secrets.',
      });
      return;
    }

    const stored = readStoredAdmin();
    if (!stored) {
      res.status(404).json({ error: 'No se encontró una cuenta configurable.' });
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

    const candidate = hashPassword(currentPass, stored.salt).hash;
    if (!timingSafeHexEqual(candidate, stored.hash)) {
      res.status(401).json({ error: 'La contraseña actual no coincide.' });
      return;
    }

    const { salt, hash } = hashPassword(nextPass);
    writeStoredAdmin({
      ...stored,
      salt,
      hash,
    });

    res.json({ ok: true, message: 'Contraseña actualizada correctamente.' });
  });

  // Protected AdvancedBan status endpoint
  app.get('/api/punishments/status', requireAuth, async (_req, res) => {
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
        message: 'Conectado en modo solo lectura a la base de datos de AdvancedBan.',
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

  // Protected AdvancedBan punishments query endpoint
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
