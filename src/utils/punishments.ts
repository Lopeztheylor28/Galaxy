export type PunishmentStatusFilter = 'all' | 'active' | 'history';
export type PunishmentTypeFilter = 'all' | 'ban' | 'mute' | 'warning' | 'kick';

export interface PunishmentRecord {
  id: number | string;
  name: string;
  reason: string;
  operator: string;
  punishmentType: string;
  start: number;
  end: number;
  active: boolean;
}

export interface PunishmentCounts {
  total: number;
  active: number;
  bans: number;
  mutes: number;
  warnings: number;
  kicks: number;
}

export function getTypeCategory(punishmentType: string): Exclude<PunishmentTypeFilter, 'all'> {
  const upper = punishmentType.toUpperCase();
  if (upper.includes('MUTE')) return 'mute';
  if (upper.includes('WARN')) return 'warning';
  if (upper === 'KICK') return 'kick';
  return 'ban';
}

export function formatPunishmentType(punishmentType: string): string {
  switch (punishmentType.toUpperCase()) {
    case 'BAN':
      return 'Baneo';
    case 'TEMP_BAN':
      return 'Baneo temp.';
    case 'IP_BAN':
      return 'Baneo IP';
    case 'TEMP_IP_BAN':
      return 'Baneo IP temp.';
    case 'MUTE':
      return 'Mute';
    case 'TEMP_MUTE':
      return 'Mute temp.';
    case 'WARNING':
      return 'Advertencia';
    case 'TEMP_WARNING':
      return 'Advertencia temp.';
    case 'KICK':
      return 'Expulsión';
    default:
      return punishmentType;
  }
}

export function formatDateTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  return new Date(ms).toLocaleString('es-ES', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatDuration(start: number, end: number, punishmentType: string): string {
  if (punishmentType.toUpperCase() === 'KICK') return 'Instantánea';
  if (end === -1 || !Number.isFinite(end)) return 'Permanente';
  if (!Number.isFinite(start) || start <= 0 || end <= start) return 'Temporal';

  const diffMin = Math.round((end - start) / 60000);
  if (diffMin < 60) return `${diffMin} min`;
  const diffHours = Math.round(diffMin / 60);
  if (diffHours < 48) return `${diffHours} h`;
  const diffDays = Math.round(diffHours / 24);
  if (diffDays < 60) return `${diffDays} días`;
  const diffMonths = Math.round(diffDays / 30);
  return `${diffMonths} meses`;
}

export function formatRemaining(end: number, active: boolean): string {
  if (!active) return 'Finalizada';
  if (end === -1) return 'Permanente';
  const remainingMs = end - Date.now();
  if (remainingMs <= 0) return 'Expirada';
  const mins = Math.floor(remainingMs / 60000);
  if (mins < 60) return `Restan ${Math.max(1, mins)} min`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `Restan ${hours} h`;
  const days = Math.floor(hours / 24);
  return `Restan ${days} días`;
}

export function computeCounts(records: PunishmentRecord[]): PunishmentCounts {
  return records.reduce<PunishmentCounts>(
    (acc, item) => {
      acc.total += 1;
      if (item.active) acc.active += 1;
      const cat = getTypeCategory(item.punishmentType);
      if (cat === 'ban') acc.bans += 1;
      else if (cat === 'mute') acc.mutes += 1;
      else if (cat === 'warning') acc.warnings += 1;
      else if (cat === 'kick') acc.kicks += 1;
      return acc;
    },
    { total: 0, active: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0 }
  );
}

function normalizeImportedRow(raw: Record<string, unknown>, fallbackIdx: number): PunishmentRecord | null {
  const nameRaw = raw.name ?? raw.player ?? raw.usuario;
  if (!nameRaw || typeof nameRaw !== 'string') return null;

  const pType = String(raw.punishmentType ?? raw.type ?? raw.tipo ?? 'BAN').toUpperCase();
  const isIpType = pType === 'IP_BAN' || pType === 'TEMP_IP_BAN';
  const isRawIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(nameRaw.trim()) || nameRaw.includes(':');
  const displayName = isIpType && isRawIp ? 'Cuenta protegida (IP)' : nameRaw.trim();

  const startNum = Number(raw.start ?? raw.inicio ?? 0);
  const endNum = raw.end === undefined || raw.end === null || raw.end === '' ? -1 : Number(raw.end);
  const safeStart = Number.isFinite(startNum) ? startNum : 0;
  const safeEnd = Number.isFinite(endNum) ? endNum : -1;
  const isActive =
    typeof raw.active === 'boolean'
      ? raw.active
      : safeEnd === -1 || safeEnd > Date.now();

  const rawReason = String(raw.reason ?? raw.motivo ?? '').trim();
  const cleanReason =
    !rawReason || rawReason.toLowerCase() === 'none' ? 'Sin motivo' : rawReason;

  return {
    id: (raw.id as number | string) ?? fallbackIdx + 1,
    name: displayName,
    reason: cleanReason,
    operator: String(raw.operator ?? raw.staff ?? 'Consola'),
    punishmentType: pType,
    start: safeStart,
    end: safeEnd,
    active: isActive,
  };
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function parseAdvancedBanExport(fileName: string, content: string): PunishmentRecord[] {
  const lower = fileName.toLowerCase();

  if (lower.endsWith('.json')) {
    const parsed = JSON.parse(content) as unknown;
    let rows: Record<string, unknown>[] = [];

    if (Array.isArray(parsed)) {
      // Support phpMyAdmin JSON export format where table rows live inside an entry with type === 'table'
      const tableEntry = parsed.find(
        (entry) =>
          entry &&
          typeof entry === 'object' &&
          'type' in entry &&
          (entry as { type?: unknown }).type === 'table' &&
          Array.isArray((entry as { data?: unknown }).data)
      ) as { data: Record<string, unknown>[] } | undefined;

      rows = tableEntry ? tableEntry.data : (parsed as Record<string, unknown>[]);
    }

    return rows
      .map((row, idx) => normalizeImportedRow(row, idx))
      .filter((item): item is PunishmentRecord => item !== null)
      .sort((a, b) => b.start - a.start);
  }

  // CSV parsing
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];

  const headers = splitCsvLine(lines[0]).map((h) => h.replace(/^"|"$/g, '').trim());
  const rows: PunishmentRecord[] = [];

  for (let i = 1; i < lines.length; i += 1) {
    const cols = splitCsvLine(lines[i]);
    const record: Record<string, unknown> = {};
    headers.forEach((header, idx) => {
      record[header] = cols[idx] ?? '';
    });
    const normalized = normalizeImportedRow(record, i - 1);
    if (normalized) rows.push(normalized);
  }

  return rows.sort((a, b) => b.start - a.start);
}

function escapeCsvCell(value: string | number | boolean): string {
  const text = String(value);
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  if (/[",\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportPunishmentsCsv(records: PunishmentRecord[]): void {
  const header = ['id', 'name', 'punishmentType', 'reason', 'operator', 'start', 'end', 'active'];
  const lines = [
    header.join(','),
    ...records.map((r) =>
      [r.id, r.name, r.punishmentType, r.reason, r.operator, r.start, r.end, r.active]
        .map(escapeCsvCell)
        .join(',')
    ),
  ];

  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'galaxy-network-sanciones.csv';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export type AuditCategoryFilter = 'all' | 'sanction' | 'edit' | 'unban' | 'team' | 'security';
export type AuditRoleFilter = 'all' | 'owner' | 'senior' | 'mod' | 'staff';

export interface AuditLogRecord {
  id: number | string;
  createdAt: number;
  actorUsername: string;
  actorRole: 'owner' | 'senior' | 'mod' | 'staff';
  action: string;
  category: 'sanction' | 'edit' | 'unban' | 'team' | 'security';
  targetName: string;
  targetId: string | null;
  summary: string;
  details: Record<string, string | number | boolean | null> | null;
}

export interface AuditLogCounts {
  total: number;
  sanctions: number;
  edits: number;
  unbans: number;
  team: number;
  security: number;
}

export function formatAuditAction(action: string): string {
  switch (action) {
    case 'punishment.create':
      return 'Nueva sanción';
    case 'punishment.update':
      return 'Sanción editada';
    case 'punishment.lift':
      return 'Sanción retirada';
    case 'punishment.delete_kick':
      return 'Kick eliminado';
    case 'punishment.delete_history':
      return 'Historial eliminado';
    case 'request.create':
      return 'Solicitud enviada';
    case 'request.approve':
      return 'Solicitud aprobada';
    case 'request.reject':
      return 'Solicitud rechazada';
    case 'announcement.create':
      return 'Anuncio publicado';
    case 'announcement.delete':
      return 'Anuncio eliminado';
    case 'team.invite_create':
      return 'Invitación creada';
    case 'team.invite_revoke':
      return 'Invitación revocada';
    case 'team.user_update':
      return 'Cuenta actualizada';
    case 'team.user_delete':
      return 'Cuenta eliminada';
    case 'auth.register':
      return 'Registro de cuenta';
    case 'security.new_location':
      return 'Acceso desde nueva ubicación';
    case 'security.revoke_sessions':
      return 'Sesiones revocadas';
    default:
      return action;
  }
}

export type PanelRole = 'owner' | 'senior' | 'mod' | 'staff';

export function formatRoleLabel(role: PanelRole): string {
  if (role === 'owner') return 'Dueño';
  if (role === 'senior') return 'Encargado';
  if (role === 'mod') return 'Moderador';
  return 'Staff';
}

export function getRoleTextClass(role: PanelRole): string {
  if (role === 'owner') return 'text-amber-300';
  if (role === 'senior') return 'text-[#D8B4FE]';
  if (role === 'mod') return 'text-emerald-300';
  return 'text-[#7DD3FC]';
}

export function getRoleDotClass(role: PanelRole): string {
  if (role === 'owner') return 'bg-amber-400';
  if (role === 'senior') return 'bg-purple-400';
  if (role === 'mod') return 'bg-emerald-400';
  return 'bg-sky-400';
}

export function getRoleBadgeClass(role: PanelRole): string {
  if (role === 'owner') {
    return 'bg-amber-500/12 text-amber-200 border border-amber-400/35';
  }
  if (role === 'senior') {
    return 'bg-purple-500/15 text-[#E9D5FF] border border-purple-400/35';
  }
  if (role === 'mod') {
    return 'bg-emerald-500/12 text-emerald-200 border border-emerald-400/35';
  }
  return 'bg-sky-500/12 text-[#BAE6FD] border border-sky-400/35';
}

export const MAX_MOD_BAN_MS = 30 * 24 * 3600 * 1000;

export function isModRestrictedBan(kind: string, durationMs: number): boolean {
  return kind === 'ban' && (durationMs === -1 || durationMs > MAX_MOD_BAN_MS);
}

export interface AnnouncementItem {
  id: number;
  createdAt: number;
  authorUsername: string;
  authorRole: PanelRole;
  title: string;
  message: string;
  targetRole: 'all' | 'senior' | 'mod' | 'staff';
  priority: 'normal' | 'important' | 'urgent';
  pinned: boolean;
  isRead: boolean;
  readCount?: number;
}

export interface SanctionRequestItem {
  id: number;
  createdAt: number;
  requesterUsername: string;
  requesterRole: PanelRole;
  targetName: string;
  kind: 'ban' | 'mute' | 'warning' | 'kick';
  durationMs: number;
  reason: string;
  evidence: string | null;
  status: 'pending' | 'approved' | 'rejected';
  reviewedBy: string | null;
  reviewedRole: 'owner' | 'senior' | 'mod' | null;
  reviewedAt: number | null;
  reviewNote: string | null;
  appliedPunishmentId: string | null;
}

export function formatRequestDuration(durationMs: number, kind: SanctionRequestItem['kind']): string {
  if (kind === 'kick') return 'Instantánea';
  if (durationMs === -1) return 'Permanente';
  if (!Number.isFinite(durationMs) || durationMs <= 0) return 'Temporal';
  const totalMin = Math.round(durationMs / 60000);
  if (totalMin < 60) return `${totalMin} min`;
  const totalHours = Math.round(totalMin / 60);
  if (totalHours < 48) return `${totalHours} h`;
  const totalDays = Math.round(totalHours / 24);
  return `${totalDays} días`;
}

export function formatRequestKind(kind: SanctionRequestItem['kind']): string {
  switch (kind) {
    case 'ban':
      return 'Baneo';
    case 'mute':
      return 'Mute';
    case 'warning':
      return 'Advertencia';
    case 'kick':
      return 'Expulsión';
    default:
      return kind;
  }
}

export interface MetricsRankingItem {
  operator: string;
  total: number;
  bans: number;
  mutes: number;
  warnings: number;
  kicks: number;
}

export interface MetricsResponse {
  configured: boolean;
  connected: boolean;
  message?: string;
  range: '7d' | '30d' | 'all';
  summary: {
    total: number;
    bans: number;
    mutes: number;
    warnings: number;
    kicks: number;
    activeOperators: number;
  };
  ranking: MetricsRankingItem[];
  daily: Array<{ date: string; label: string; count: number }>;
  hourly: Array<{ hour: number; count: number }>;
  topReasons: Array<{ reason: string; count: number }>;
}

export interface PlayerDossierResponse {
  name: string;
  uuid: string | null;
  counts: PunishmentCounts;
  history: PunishmentRecord[];
  alts: Array<{ name: string; count: number }>;
}

export function exportAuditLogsCsv(records: AuditLogRecord[]): void {
  const header = ['id', 'fecha', 'administrador', 'rango', 'accion', 'objetivo', 'detalle'];
  const lines = [
    header.join(','),
    ...records.map((r) =>
      [
        r.id,
        formatDateTime(r.createdAt),
        r.actorUsername,
        formatRoleLabel(r.actorRole),
        formatAuditAction(r.action),
        r.targetName,
        r.summary,
      ]
        .map(escapeCsvCell)
        .join(',')
    ),
  ];

  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'galaxy-network-auditoria.csv';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

