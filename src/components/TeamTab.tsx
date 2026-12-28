import { useEffect, useState, type FormEvent } from 'react';
import { Check, Copy, KeyRound, Link2, Loader2, Trash2, UserCheck, UserX } from 'lucide-react';
import { formatDateTime, getRoleBadgeClass, getRoleDotClass } from '../utils/punishments';

interface StaffUser {
  id: number;
  username: string;
  role: 'senior' | 'mod' | 'staff';
  active: boolean;
  createdAt: number;
  lastLoginAt: number | null;
  lastSeenAt?: number | null;
  online?: boolean;
  sessionVersion?: number;
  lastIp?: string | null;
  lastCountry?: string | null;
}

function formatLastSeen(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return 'Desconectado';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'hace un momento';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `hace ${diffMin} min`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 48) return `hace ${diffHours} h`;
  const diffDays = Math.floor(diffHours / 24);
  return `hace ${diffDays} d`;
}

interface InviteItem {
  id: number;
  label: string;
  targetRole: 'senior' | 'mod' | 'staff';
  createdBy: string;
  createdAt: number;
  expiresAt: number;
  maxUses: number;
  usesCount: number;
  revoked: boolean;
}

interface TeamTabProps {
  token: string;
  onUnauthorized: (notice: string) => void;
}

export function TeamTab({ token, onUnauthorized }: TeamTabProps) {
  const [loading, setLoading] = useState(true);
  const [users, setUsers] = useState<StaffUser[]>([]);
  const [invites, setInvites] = useState<InviteItem[]>([]);
  const [errorMsg, setErrorMsg] = useState('');

  const [label, setLabel] = useState('');
  const [targetRole, setTargetRole] = useState<'senior' | 'mod' | 'staff'>('staff');
  const [expiresInHours, setExpiresInHours] = useState('72');
  const [maxUses, setMaxUses] = useState('1');
  const [creating, setCreating] = useState(false);

  const [createdUrl, setCreatedUrl] = useState('');
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [confirmRevokeId, setConfirmRevokeId] = useState<number | null>(null);
  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [noticeMsg, setNoticeMsg] = useState('');

  useEffect(() => {
    let cancelled = false;
    const loadTeam = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch('/api/team', {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const data = (await res.json()) as {
          users?: StaffUser[];
          invites?: InviteItem[];
          error?: string;
        };
        if (cancelled) return;
        if (!res.ok) {
          setErrorMsg(data.error || 'No se pudo cargar el equipo.');
          return;
        }
        setUsers(Array.isArray(data.users) ? data.users : []);
        setInvites(Array.isArray(data.invites) ? data.invites : []);
      } catch {
        if (!cancelled) setErrorMsg('Error de conexión con el servidor.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void loadTeam();
    const timer = window.setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      void fetch('/api/team', {
        headers: { Authorization: `Bearer ${token}` },
      })
        .then((res) => (res.ok ? res.json() : null))
        .then((data: { users?: StaffUser[]; invites?: InviteItem[] } | null) => {
          if (cancelled || !data) return;
          if (Array.isArray(data.users)) setUsers(data.users);
          if (Array.isArray(data.invites)) setInvites(data.invites);
        })
        .catch(() => {
          // Ignore background polling error
        });
    }, 45_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [token, onUnauthorized, refreshTick]);

  const handleCreateInvite = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');
    setCreatedUrl('');
    setCreating(true);
    try {
      const res = await fetch('/api/team/invites', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          label:
            label.trim() ||
            (targetRole === 'senior'
              ? 'Encargado'
              : targetRole === 'mod'
                ? 'Moderador'
                : 'Invitación de staff'),
          targetRole,
          expiresInHours: Number(expiresInHours),
          maxUses: Number(maxUses),
        }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { token?: string; error?: string };
      if (!res.ok || !data.token) {
        setErrorMsg(data.error || 'No se pudo generar la invitación.');
        return;
      }

      const inviteLink = `${window.location.origin}/?invite=${encodeURIComponent(data.token)}`;
      setCreatedUrl(inviteLink);
      setLabel('');
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al generar la invitación.');
    } finally {
      setCreating(false);
    }
  };

  const handleCopyInvite = async () => {
    if (!createdUrl) return;
    try {
      await navigator.clipboard.writeText(createdUrl);
    } catch {
      // Clipboard fallback ignored
    }
    setCopiedUrl(true);
    window.setTimeout(() => setCopiedUrl(false), 1800);
  };

  const handleToggleUser = async (user: StaffUser) => {
    setErrorMsg('');
    try {
      const res = await fetch(`/api/team/users/${user.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ active: !user.active }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      if (!res.ok) {
        const data = (await res.json()) as { error?: string };
        setErrorMsg(data.error || 'No se pudo actualizar la cuenta.');
        return;
      }
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al actualizar la cuenta.');
    }
  };

  const handleChangeRole = async (user: StaffUser, nextRole: 'senior' | 'mod' | 'staff') => {
    setErrorMsg('');
    try {
      const res = await fetch(`/api/team/users/${user.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ role: nextRole }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      if (!res.ok) {
        const data = (await res.json()) as { error?: string };
        setErrorMsg(data.error || 'No se pudo cambiar el rango.');
        return;
      }
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al cambiar el rango.');
    }
  };

  const handleDeleteUser = async (user: StaffUser) => {
    setErrorMsg('');
    try {
      const res = await fetch(`/api/team/users/${user.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      if (!res.ok) {
        const data = (await res.json()) as { error?: string };
        setErrorMsg(data.error || 'No se pudo eliminar la cuenta.');
        return;
      }
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al eliminar la cuenta.');
    }
  };

  const handleRevokeSessions = async (user: StaffUser) => {
    setErrorMsg('');
    setNoticeMsg('');
    setRevokingId(user.id);
    try {
      const res = await fetch(`/api/team/users/${user.id}/revoke-sessions`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { message?: string; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudieron cerrar las sesiones.');
        return;
      }
      setConfirmRevokeId(null);
      setNoticeMsg(data.message || `Sesiones activas de ${user.username} cerradas al instante.`);
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al revocar las sesiones activas.');
    } finally {
      setRevokingId(null);
    }
  };

  const handleRevokeInvite = async (inviteId: number) => {
    setErrorMsg('');
    try {
      const res = await fetch(`/api/team/invites/${inviteId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      if (!res.ok) {
        const data = (await res.json()) as { error?: string };
        setErrorMsg(data.error || 'No se pudo revocar la invitación.');
        return;
      }
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al revocar la invitación.');
    }
  };

  const getInviteStatus = (inv: InviteItem) => {
    if (inv.revoked) return { text: 'Revocada', tone: 'text-slate-500' };
    if (inv.usesCount >= inv.maxUses) return { text: 'Usada', tone: 'text-slate-400' };
    if (inv.expiresAt <= Date.now()) return { text: 'Expirada', tone: 'text-red-300' };
    return { text: 'Activa', tone: 'text-[#7DD3FC]' };
  };

  return (
    <div className="space-y-8">
      <div className="pb-6 border-b border-violet-200/[0.1]">
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
          Equipo y accesos de staff
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Genera un enlace único de registro para cada staff. Una vez registrado, el enlace queda inutilizado y al volver a entrar siempre verá el inicio de sesión.
        </p>
      </div>

      {errorMsg && (
        <p role="alert" className="text-sm text-red-300 bg-[#0F0B1F] border border-red-400/25 rounded-md px-4 py-3">
          {errorMsg}
        </p>
      )}

      {noticeMsg && (
        <p role="status" className="text-sm text-[#7DD3FC] bg-[#0F0B1F] border border-[#38BDF8]/30 rounded-md px-4 py-3">
          {noticeMsg}
        </p>
      )}

      <form
        onSubmit={handleCreateInvite}
        className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-4"
      >
        <div className="flex items-center gap-2 text-white">
          <Link2 className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
          <h2 className="font-display text-lg font-semibold">Generar enlace de invitación</h2>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-12 gap-4">
          <div className="sm:col-span-4">
            <label htmlFor="invite-label" className="block text-xs font-medium text-slate-300 mb-1.5">
              Nota o nombre (opcional)
            </label>
            <input
              id="invite-label"
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Ej. Socio / Mano derecha"
              maxLength={64}
              className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
            />
          </div>

          <div className="sm:col-span-3">
            <label htmlFor="invite-role" className="block text-xs font-medium text-slate-300 mb-1.5">
              Permiso asignado
            </label>
            <select
              id="invite-role"
              value={targetRole}
              onChange={(e) => setTargetRole(e.target.value as 'senior' | 'mod' | 'staff')}
              className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
            >
              <option value="staff" className="bg-[#0F0B1F]">Staff (solicita sanción)</option>
              <option value="mod" className="bg-[#0F0B1F]">Moderador (sanción temp. / revisa)</option>
              <option value="senior" className="bg-[#0F0B1F]">Encargado (supervisor completo)</option>
            </select>
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="invite-exp" className="block text-xs font-medium text-slate-300 mb-1.5">
              Caducidad
            </label>
            <select
              id="invite-exp"
              value={expiresInHours}
              onChange={(e) => setExpiresInHours(e.target.value)}
              className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
            >
              <option value="24" className="bg-[#0F0B1F]">24 h</option>
              <option value="72" className="bg-[#0F0B1F]">3 días</option>
              <option value="168" className="bg-[#0F0B1F]">7 días</option>
              <option value="720" className="bg-[#0F0B1F]">30 días</option>
            </select>
          </div>

          <div className="sm:col-span-3">
            <label htmlFor="invite-uses" className="block text-xs font-medium text-slate-300 mb-1.5">
              Usos máximos
            </label>
            <select
              id="invite-uses"
              value={maxUses}
              onChange={(e) => setMaxUses(e.target.value)}
              className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
            >
              <option value="1" className="bg-[#0F0B1F]">1 uso (recomendado)</option>
              <option value="5" className="bg-[#0F0B1F]">5 usos</option>
              <option value="10" className="bg-[#0F0B1F]">10 usos</option>
            </select>
          </div>
        </div>

        <button
          type="submit"
          disabled={creating}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 transition-colors cursor-pointer"
        >
          {creating ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              Generando...
            </>
          ) : (
            'Crear enlace'
          )}
        </button>

        {createdUrl && (
          <div className="mt-4 p-4 rounded-md bg-[#070612] border border-[#A855F7]/35 space-y-2">
            <p className="text-xs text-[#7DD3FC] font-medium">
              Enlace listo (copia y envíaselo a tu staff; no volverá a mostrarse completo por seguridad):
            </p>
            <div className="flex flex-col sm:flex-row sm:items-center gap-2">
              <code className="flex-1 text-xs font-mono text-white break-all bg-[#0F0B1F] px-3 py-2 rounded border border-violet-200/[0.1]">
                {createdUrl}
              </code>
              <button
                type="button"
                onClick={handleCopyInvite}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] cursor-pointer whitespace-nowrap shrink-0"
              >
                {copiedUrl ? (
                  <>
                    <Check className="w-3.5 h-3.5" aria-hidden="true" />
                    Copiado
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    Copiar enlace
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </form>

      <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-violet-200/[0.08] flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-lg font-semibold text-white">
            Staff registrado ({users.length})
          </h2>
          {users.length > 0 && (
            <span className="inline-flex items-center gap-2 text-xs text-slate-300 tabular-nums">
              <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
                {users.some((u) => u.online) && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                )}
                <span
                  className={`relative inline-flex h-2 w-2 rounded-full ${
                    users.some((u) => u.online) ? 'bg-emerald-400' : 'bg-red-500'
                  }`}
                />
              </span>
              {users.filter((u) => u.online).length} en línea ahora
            </span>
          )}
        </div>

        {loading ? (
          <div className="p-8 flex items-center justify-center text-[#A855F7]">
            <Loader2 className="w-5 h-5 animate-spin" aria-hidden="true" />
          </div>
        ) : users.length === 0 ? (
          <p className="px-6 py-10 text-sm text-slate-400 text-center">
            Todavía no se ha registrado ningún staff. Genera un enlace de invitación arriba y compártelo.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-violet-200/[0.08] text-xs text-slate-400">
                  <th className="py-3 px-6 font-medium">Usuario</th>
                  <th className="py-3 px-4 font-medium">Rango</th>
                  <th className="py-3 px-4 font-medium">Estado</th>
                  <th className="py-3 px-4 font-medium hidden lg:table-cell">Ubicación</th>
                  <th className="py-3 px-4 font-medium hidden md:table-cell">Último acceso</th>
                  <th className="py-3 px-6 font-medium text-right">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-violet-200/[0.06]">
                {users.map((user) => (
                  <tr key={user.id} className="hover:bg-white/[0.02]">
                    <td className="py-3.5 px-6 font-medium text-white whitespace-nowrap">
                      <div className="flex items-center gap-2.5">
                        <span
                          className="relative flex h-2.5 w-2.5 shrink-0"
                          title={user.online ? 'En línea ahora' : `Desconectado (${formatLastSeen(user.lastSeenAt || user.lastLoginAt)})`}
                        >
                          {user.online && (
                            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                          )}
                          <span
                            className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                              user.online ? 'bg-emerald-400' : 'bg-red-500/85'
                            }`}
                          />
                        </span>
                        <div className="flex flex-col leading-tight">
                          <span>{user.username}</span>
                          <span
                            className={`text-[11px] font-normal ${
                              user.online ? 'text-emerald-300' : 'text-slate-500'
                            }`}
                          >
                            {user.online
                              ? 'En línea'
                              : user.lastSeenAt || user.lastLoginAt
                                ? `Desconectado · ${formatLastSeen(user.lastSeenAt || user.lastLoginAt)}`
                                : 'Desconectado'}
                          </span>
                        </div>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <select
                        aria-label={`Rango de ${user.username}`}
                        value={user.role}
                        onChange={(e) =>
                          handleChangeRole(user, e.target.value as 'senior' | 'mod' | 'staff')
                        }
                        className={`px-2.5 py-1.5 text-xs font-semibold rounded focus:border-[#A855F7] ${getRoleBadgeClass(user.role)}`}
                      >
                        <option value="staff" className="bg-[#0F0B1F] text-[#BAE6FD]">Staff (solicita sanción)</option>
                        <option value="mod" className="bg-[#0F0B1F] text-emerald-200">Moderador (sanción temp. / revisa)</option>
                        <option value="senior" className="bg-[#0F0B1F] text-[#E9D5FF]">Encargado (supervisor completo)</option>
                      </select>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap text-xs">
                      <span className={user.active ? 'text-[#7DD3FC] font-medium' : 'text-red-300 font-medium'}>
                        {user.active ? 'Activa' : 'Suspendida'}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 hidden lg:table-cell text-xs font-mono text-slate-400 whitespace-nowrap">
                      {user.lastCountry || user.lastIp
                        ? `${user.lastCountry || 'N/D'} · ${user.lastIp || '—'}`
                        : '—'}
                    </td>
                    <td className="py-3.5 px-4 hidden md:table-cell text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
                      {user.lastLoginAt ? formatDateTime(user.lastLoginAt) : '—'}
                    </td>
                    <td className="py-3.5 px-6 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        {confirmRevokeId === user.id ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeId(null)}
                              className="px-2 py-1.5 text-xs text-slate-400 hover:text-white cursor-pointer"
                            >
                              Cancelar
                            </button>
                            <button
                              type="button"
                              disabled={revokingId === user.id}
                              onClick={() => handleRevokeSessions(user)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded bg-amber-500 text-slate-950 hover:bg-amber-400 disabled:opacity-60 cursor-pointer"
                            >
                              {revokingId === user.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                              ) : (
                                <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                              )}
                              Confirmar cierre
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(user.id)}
                            title="Cerrar al instante todas las sesiones activas de esta cuenta"
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-amber-400/30 text-amber-200 hover:bg-amber-500/10 cursor-pointer"
                          >
                            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                            <span className="hidden xl:inline">Revocar sesiones</span>
                            <span className="xl:hidden">Cerrar sesión</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleToggleUser(user)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-violet-200/[0.12] text-slate-200 hover:bg-white/[0.05] cursor-pointer"
                        >
                          {user.active ? (
                            <>
                              <UserX className="w-3.5 h-3.5" aria-hidden="true" />
                              Suspender
                            </>
                          ) : (
                            <>
                              <UserCheck className="w-3.5 h-3.5" aria-hidden="true" />
                              Activar
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteUser(user)}
                          aria-label={`Eliminar cuenta de ${user.username}`}
                          className="p-1.5 text-slate-400 hover:text-red-300 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-violet-200/[0.08]">
          <h2 className="font-display text-lg font-semibold text-white">
            Historial de invitaciones ({invites.length})
          </h2>
        </div>

        {invites.length === 0 ? (
          <p className="px-6 py-8 text-sm text-slate-400 text-center">
            No has generado invitaciones todavía.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-violet-200/[0.08] text-xs text-slate-400">
                  <th className="py-3 px-6 font-medium">Nota</th>
                  <th className="py-3 px-4 font-medium">Rango</th>
                  <th className="py-3 px-4 font-medium">Usos</th>
                  <th className="py-3 px-4 font-medium hidden sm:table-cell">Caduca</th>
                  <th className="py-3 px-4 font-medium">Estado</th>
                  <th className="py-3 px-6 font-medium text-right">Acción</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-violet-200/[0.06]">
                {invites.map((inv) => {
                  const status = getInviteStatus(inv);
                  const canRevoke = !inv.revoked && inv.usesCount < inv.maxUses && inv.expiresAt > Date.now();
                  return (
                    <tr key={inv.id} className="hover:bg-white/[0.02]">
                      <td className="py-3 px-6 text-slate-200">{inv.label}</td>
                      <td className="py-3 px-4 text-xs whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded font-semibold ${getRoleBadgeClass(inv.targetRole)}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(inv.targetRole)}`} aria-hidden="true" />
                          {inv.targetRole === 'senior'
                            ? 'Encargado'
                            : inv.targetRole === 'mod'
                              ? 'Moderador'
                              : 'Staff'}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                        {inv.usesCount} / {inv.maxUses}
                      </td>
                      <td className="py-3 px-4 hidden sm:table-cell font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        {formatDateTime(inv.expiresAt)}
                      </td>
                      <td className="py-3 px-4 text-xs font-medium whitespace-nowrap">
                        <span className={status.tone}>{status.text}</span>
                      </td>
                      <td className="py-3 px-6 text-right whitespace-nowrap">
                        {canRevoke ? (
                          <button
                            type="button"
                            onClick={() => handleRevokeInvite(inv.id)}
                            className="text-xs font-medium text-slate-300 hover:text-red-300 cursor-pointer"
                          >
                            Revocar
                          </button>
                        ) : (
                          <span className="text-xs text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
