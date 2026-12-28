import { useEffect, useState, type FormEvent } from 'react';
import {
  Check,
  CheckCheck,
  Eye,
  Loader2,
  Megaphone,
  Pin,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react';
import {
  formatDateTime,
  formatRoleLabel,
  getRoleBadgeClass,
  getRoleDotClass,
  type AnnouncementItem,
  type PanelRole,
} from '../utils/punishments';

interface AnnouncementsTabProps {
  token: string;
  currentUsername: string;
  currentRole: PanelRole;
  onUnauthorized: (notice: string) => void;
  onUnreadChange: (count: number) => void;
}

function getPriorityStyles(priority: AnnouncementItem['priority']) {
  if (priority === 'urgent') {
    return {
      border: 'border-l-red-500',
      label: 'Urgente',
      className: 'bg-red-500/15 text-red-200 border border-red-400/35',
    };
  }
  if (priority === 'important') {
    return {
      border: 'border-l-amber-400',
      label: 'Importante',
      className: 'bg-amber-500/15 text-amber-200 border border-amber-400/35',
    };
  }
  return {
    border: 'border-l-[#A855F7]',
    label: 'Normal',
    className: 'bg-violet-500/15 text-[#D8B4FE] border border-violet-400/30',
  };
}

function formatTargetLabel(target: AnnouncementItem['targetRole']): string {
  if (target === 'senior') return 'Solo Encargados';
  if (target === 'mod') return 'Solo Moderadores';
  if (target === 'staff') return 'Solo Staff';
  return 'Todo el equipo';
}

export function AnnouncementsTab({
  token,
  currentUsername,
  currentRole,
  onUnauthorized,
  onUnreadChange,
}: AnnouncementsTabProps) {
  const canPublish = currentRole === 'owner' || currentRole === 'senior';
  const [loading, setLoading] = useState(true);
  const [items, setItems] = useState<AnnouncementItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [errorMsg, setErrorMsg] = useState('');
  const [noticeMsg, setNoticeMsg] = useState('');
  const [refreshTick, setRefreshTick] = useState(0);

  const [title, setTitle] = useState('');
  const [message, setMessage] = useState('');
  const [targetRole, setTargetRole] = useState<'all' | 'senior' | 'mod' | 'staff'>('all');
  const [priority, setPriority] = useState<'normal' | 'important' | 'urgent'>('normal');
  const [pinned, setPinned] = useState(false);
  const [publishing, setPublishing] = useState(false);

  const [markingAll, setMarkingAll] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadAnnouncements = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch('/api/announcements', {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const data = (await res.json()) as {
          items?: AnnouncementItem[];
          unreadCount?: number;
          error?: string;
        };
        if (cancelled) return;
        if (!res.ok) {
          setErrorMsg(data.error || 'No se pudieron cargar los anuncios.');
          return;
        }
        const list = Array.isArray(data.items) ? data.items : [];
        const unread = Number(data.unreadCount || 0);
        setItems(list);
        setUnreadCount(unread);
        onUnreadChange(unread);
      } catch {
        if (!cancelled) setErrorMsg('Error de conexión al cargar los anuncios.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void loadAnnouncements();
    return () => {
      cancelled = true;
    };
  }, [token, onUnauthorized, onUnreadChange, refreshTick]);

  const handlePublish = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');
    setNoticeMsg('');

    const cleanTitle = title.trim();
    const cleanMessage = message.trim();
    if (cleanTitle.length < 2 || cleanMessage.length < 2) {
      setErrorMsg('Escribe un título y un mensaje antes de publicar.');
      return;
    }

    setPublishing(true);
    try {
      const res = await fetch('/api/announcements', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          title: cleanTitle,
          message: cleanMessage,
          targetRole,
          priority,
          pinned,
        }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo publicar el anuncio.');
        return;
      }
      setTitle('');
      setMessage('');
      setTargetRole('all');
      setPriority('normal');
      setPinned(false);
      setNoticeMsg('Anuncio publicado. Ya aparece en la campanita del equipo.');
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error de conexión al publicar el anuncio.');
    } finally {
      setPublishing(false);
    }
  };

  const handleMarkRead = async (item: AnnouncementItem) => {
    if (item.isRead) return;
    try {
      const res = await fetch(`/api/announcements/${item.id}/read`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) return;
      setItems((prev) =>
        prev.map((a) =>
          a.id === item.id
            ? {
                ...a,
                isRead: true,
                readCount: typeof a.readCount === 'number' ? a.readCount + 1 : a.readCount,
              }
            : a
        )
      );
      setUnreadCount((prev) => {
        const next = Math.max(0, prev - 1);
        onUnreadChange(next);
        return next;
      });
    } catch {
      // Ignore transient error
    }
  };

  const handleMarkAllRead = async () => {
    if (unreadCount === 0) return;
    setMarkingAll(true);
    try {
      const res = await fetch('/api/announcements/read-all', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        setRefreshTick((t) => t + 1);
      }
    } finally {
      setMarkingAll(false);
    }
  };

  const handleDelete = async (id: number) => {
    setErrorMsg('');
    setNoticeMsg('');
    setDeletingId(id);
    try {
      const res = await fetch(`/api/announcements/${id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo eliminar el anuncio.');
        return;
      }
      setConfirmDeleteId(null);
      setNoticeMsg('Anuncio eliminado correctamente.');
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al eliminar el anuncio.');
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-violet-200/[0.1]">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            Anuncios internos
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Comunicados oficiales dentro del panel para coordinar al equipo sin depender de correos externos.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {unreadCount > 0 && (
            <button
              type="button"
              disabled={markingAll}
              onClick={() => void handleMarkAllRead()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border border-[#38BDF8]/35 text-[#7DD3FC] hover:bg-[#38BDF8]/10 disabled:opacity-60 cursor-pointer whitespace-nowrap min-h-[38px]"
            >
              <CheckCheck className="w-4 h-4" aria-hidden="true" />
              Marcar todos ({unreadCount})
            </button>
          )}
          <button
            type="button"
            onClick={() => setRefreshTick((t) => t + 1)}
            aria-label="Actualizar anuncios"
            className="inline-flex items-center justify-center w-10 h-10 rounded-md border border-violet-200/[0.12] bg-[#0F0B1F] text-slate-300 hover:text-white hover:bg-[#1B1433] transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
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

      {canPublish && (
        <form
          onSubmit={handlePublish}
          noValidate
          className="bg-[#0F0B1F] border border-violet-200/[0.12] rounded-lg p-6 space-y-4"
        >
          <div className="flex items-center gap-2 text-white">
            <Megaphone className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
            <h2 className="font-display text-lg font-semibold">Publicar nuevo anuncio</h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-6">
              <label htmlFor="ann-title" className="block text-xs font-medium text-slate-300 mb-1.5">
                Título
              </label>
              <input
                id="ann-title"
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                maxLength={120}
                placeholder="Ej. Mantenimiento hoy a las 22:00 UTC"
                className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
              />
            </div>

            <div className="md:col-span-3">
              <label htmlFor="ann-target" className="block text-xs font-medium text-slate-300 mb-1.5">
                Dirigido a
              </label>
              <select
                id="ann-target"
                value={targetRole}
                onChange={(e) => setTargetRole(e.target.value as 'all' | 'senior' | 'mod' | 'staff')}
                className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
              >
                <option value="all" className="bg-[#0F0B1F]">Todo el equipo</option>
                <option value="staff" className="bg-[#0F0B1F]">Solo Staff</option>
                <option value="mod" className="bg-[#0F0B1F]">Solo Moderadores</option>
                <option value="senior" className="bg-[#0F0B1F]">Solo Encargados</option>
              </select>
            </div>

            <div className="md:col-span-3">
              <label htmlFor="ann-priority" className="block text-xs font-medium text-slate-300 mb-1.5">
                Prioridad
              </label>
              <select
                id="ann-priority"
                value={priority}
                onChange={(e) => setPriority(e.target.value as 'normal' | 'important' | 'urgent')}
                className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
              >
                <option value="normal" className="bg-[#0F0B1F]">Normal</option>
                <option value="important" className="bg-[#0F0B1F]">Importante</option>
                <option value="urgent" className="bg-[#0F0B1F]">Urgente</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="ann-message" className="block text-xs font-medium text-slate-300 mb-1.5">
              Mensaje
            </label>
            <textarea
              id="ann-message"
              rows={3}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              maxLength={2000}
              placeholder="Escribe el comunicado completo para el staff..."
              className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] resize-y"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={pinned}
                onChange={(e) => setPinned(e.target.checked)}
                className="h-4 w-4 accent-[#9333EA] rounded"
              />
              <Pin className="w-3.5 h-3.5 text-[#D8B4FE]" aria-hidden="true" />
              Fijar este anuncio arriba
            </label>

            <button
              type="submit"
              disabled={publishing}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 transition-all cursor-pointer"
            >
              {publishing ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  Publicando...
                </>
              ) : (
                <>
                  <Send className="w-4 h-4" aria-hidden="true" />
                  Publicar anuncio
                </>
              )}
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="space-y-4">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-28 rounded-lg bg-[#0F0B1F] border border-violet-200/[0.08] animate-pulse"
            />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg py-16 px-6 text-center">
          <Megaphone className="w-8 h-8 text-[#A855F7]/80 mx-auto mb-3" aria-hidden="true" />
          <h2 className="font-display text-xl font-bold text-white mb-1.5">
            Sin anuncios por ahora
          </h2>
          <p className="text-sm text-slate-400">
            Cuando el dueño o un encargado publique un aviso interno aparecerá aquí al instante.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((item) => {
            const pr = getPriorityStyles(item.priority);
            const canDelete =
              currentRole === 'owner' ||
              (currentRole === 'senior' && item.authorUsername === currentUsername);
            return (
              <article
                key={item.id}
                className={`bg-[#0F0B1F] border border-violet-200/[0.1] border-l-4 ${pr.border} rounded-lg p-5 sm:p-6 space-y-3 transition-colors ${
                  !item.isRead ? 'ring-1 ring-[#38BDF8]/30 bg-[#130E29]' : ''
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      {!item.isRead && (
                        <span
                          className="h-2.5 w-2.5 rounded-full bg-[#38BDF8] shrink-0"
                          title="Sin leer"
                        />
                      )}
                      {item.pinned && (
                        <Pin className="w-3.5 h-3.5 text-[#D8B4FE] shrink-0" aria-label="Fijado" />
                      )}
                      <h3 className="font-display text-lg font-bold text-white break-words">
                        {item.title}
                      </h3>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span className="font-medium text-slate-200">{item.authorUsername}</span>
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-semibold ${getRoleBadgeClass(item.authorRole)}`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(item.authorRole)}`}
                          aria-hidden="true"
                        />
                        {formatRoleLabel(item.authorRole)}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className={`px-2 py-0.5 rounded font-medium ${pr.className}`}>
                        {pr.label}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400">{formatTargetLabel(item.targetRole)}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono tabular-nums">{formatDateTime(item.createdAt)}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {!item.isRead && (
                      <button
                        type="button"
                        onClick={() => void handleMarkRead(item)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold rounded border border-[#38BDF8]/35 text-[#7DD3FC] hover:bg-[#38BDF8]/10 cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" aria-hidden="true" />
                        Marcar leído
                      </button>
                    )}

                    {canDelete &&
                      (confirmDeleteId === item.id ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="px-2 py-1.5 text-xs text-slate-400 hover:text-white cursor-pointer"
                          >
                            Cancelar
                          </button>
                          <button
                            type="button"
                            disabled={deletingId === item.id}
                            onClick={() => void handleDelete(item.id)}
                            className="px-2.5 py-1.5 text-xs font-semibold rounded bg-red-500 text-white hover:bg-red-400 disabled:opacity-60 cursor-pointer"
                          >
                            {deletingId === item.id ? 'Borrando...' : 'Confirmar'}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(item.id)}
                          aria-label={`Eliminar anuncio ${item.title}`}
                          className="p-1.5 text-slate-400 hover:text-red-300 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      ))}
                  </div>
                </div>

                <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap break-words pt-1">
                  {item.message}
                </p>

                {canPublish && typeof item.readCount === 'number' && (
                  <p className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 pt-2 border-t border-violet-200/[0.06]">
                    <Eye className="w-3.5 h-3.5 text-[#7DD3FC]" aria-hidden="true" />
                    Visto por <strong className="text-slate-200 tabular-nums">{item.readCount}</strong>{' '}
                    {item.readCount === 1 ? 'miembro' : 'miembros'}
                  </p>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
