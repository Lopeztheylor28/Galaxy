import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  ExternalLink,
  Loader2,
  LogOut,
  MicOff,
  Plus,
  RefreshCw,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  formatDateTime,
  formatRequestDuration,
  formatRequestKind,
  formatRoleLabel,
  getRoleBadgeClass,
  getRoleDotClass,
  isModRestrictedBan,
  type PanelRole,
  type SanctionRequestItem,
} from '../utils/punishments';

interface RequestsTabProps {
  token: string;
  currentRole: PanelRole;
  onUnauthorized: (notice: string) => void;
  onPendingChange: (count: number) => void;
  onOpenNewRequest: () => void;
  onViewPlayer: (name: string) => void;
  onPunishmentChanged: () => void;
  refreshSignal: number;
}

function KindIcon({ kind }: { kind: SanctionRequestItem['kind'] }) {
  if (kind === 'mute') return <MicOff className="w-4 h-4 text-sky-300 shrink-0" aria-hidden="true" />;
  if (kind === 'warning')
    return <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0" aria-hidden="true" />;
  if (kind === 'kick') return <LogOut className="w-4 h-4 text-slate-300 shrink-0" aria-hidden="true" />;
  return <Ban className="w-4 h-4 text-red-400 shrink-0" aria-hidden="true" />;
}

function isSafeHttpUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

export function RequestsTab({
  token,
  currentRole,
  onUnauthorized,
  onPendingChange,
  onOpenNewRequest,
  onViewPlayer,
  onPunishmentChanged,
  refreshSignal,
}: RequestsTabProps) {
  const canReview =
    currentRole === 'owner' || currentRole === 'senior' || currentRole === 'mod';
  const [statusFilter, setStatusFilter] = useState<'all' | 'pending' | 'approved' | 'rejected'>(
    canReview ? 'pending' : 'all'
  );
  const [loading, setLoading] = useState(true);
  const [items, setItems] = useState<SanctionRequestItem[]>([]);
  const [pendingCount, setPendingCount] = useState(0);
  const [errorMsg, setErrorMsg] = useState('');
  const [noticeMsg, setNoticeMsg] = useState('');
  const [refreshTick, setRefreshTick] = useState(0);

  const [activeReviewId, setActiveReviewId] = useState<number | null>(null);
  const [reviewNote, setReviewNote] = useState('');
  const [reviewBusy, setReviewBusy] = useState(false);
  const [cancelingId, setCancelingId] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadRequests = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch(`/api/sanction-requests?status=${encodeURIComponent(statusFilter)}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const data = (await res.json()) as {
          items?: SanctionRequestItem[];
          pendingCount?: number;
          error?: string;
        };
        if (cancelled) return;
        if (!res.ok) {
          setErrorMsg(data.error || 'No se pudieron cargar las solicitudes.');
          return;
        }
        setItems(Array.isArray(data.items) ? data.items : []);
        const count = Number(data.pendingCount || 0);
        setPendingCount(count);
        onPendingChange(count);
      } catch {
        if (!cancelled) setErrorMsg('Error de conexión al cargar las solicitudes.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void loadRequests();
    return () => {
      cancelled = true;
    };
  }, [token, statusFilter, refreshTick, refreshSignal, onUnauthorized, onPendingChange]);

  const handleReview = async (id: number, decision: 'approve' | 'reject') => {
    setErrorMsg('');
    setNoticeMsg('');
    setReviewBusy(true);
    try {
      const res = await fetch(`/api/sanction-requests/${id}/review`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ decision, reviewNote: reviewNote.trim() }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo procesar la revisión.');
        return;
      }
      setActiveReviewId(null);
      setReviewNote('');
      setNoticeMsg(
        decision === 'approve'
          ? 'Solicitud aprobada y sanción aplicada en AdvancedBan.'
          : 'Solicitud rechazada. El staff verá tu decisión y nota.'
      );
      setRefreshTick((t) => t + 1);
      if (decision === 'approve') {
        onPunishmentChanged();
      }
    } catch {
      setErrorMsg('Error de conexión al revisar la solicitud.');
    } finally {
      setReviewBusy(false);
    }
  };

  const handleCancel = async (id: number) => {
    setErrorMsg('');
    setNoticeMsg('');
    setCancelingId(id);
    try {
      const res = await fetch(`/api/sanction-requests/${id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo cancelar la solicitud.');
        return;
      }
      setNoticeMsg('Solicitud cancelada.');
      setRefreshTick((t) => t + 1);
    } catch {
      setErrorMsg('Error al cancelar la solicitud.');
    } finally {
      setCancelingId(null);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-violet-200/[0.1]">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            {canReview ? 'Revisión de sanciones' : 'Mis solicitudes de sanción'}
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {canReview
              ? 'Aprueba o rechaza las sanciones enviadas por el staff antes de aplicarlas en AdvancedBan.'
              : 'Envía solicitudes de baneo, mute, advertencia o expulsión para que un encargado las revise.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {!canReview && (
            <button
              type="button"
              onClick={onOpenNewRequest}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs sm:text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] transition-all cursor-pointer whitespace-nowrap min-h-[40px]"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              Solicitar sanción
            </button>
          )}
          <button
            type="button"
            onClick={() => setRefreshTick((t) => t + 1)}
            aria-label="Actualizar solicitudes"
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

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Filtrar solicitudes por estado"
          className="inline-flex items-center p-1 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-md overflow-x-auto"
        >
          {(
            [
              { id: 'pending', label: `Pendientes${pendingCount > 0 ? ` (${pendingCount})` : ''}` },
              { id: 'approved', label: 'Aprobadas' },
              { id: 'rejected', label: 'Rechazadas' },
              { id: 'all', label: 'Todas' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={statusFilter === tab.id}
              onClick={() => setStatusFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap min-h-[34px] ${
                statusFilter === tab.id
                  ? 'bg-[#221842] text-[#D8B4FE]'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="space-y-4">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-32 rounded-lg bg-[#0F0B1F] border border-violet-200/[0.08] animate-pulse"
            />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg py-16 px-6 text-center">
          <ClipboardCheck className="w-8 h-8 text-[#A855F7]/80 mx-auto mb-3" aria-hidden="true" />
          <h2 className="font-display text-xl font-bold text-white mb-1.5">
            {statusFilter === 'pending' ? 'No hay solicitudes pendientes' : 'Sin solicitudes en esta vista'}
          </h2>
          <p className="text-sm text-slate-400">
            {canReview
              ? 'Todo está al día. Cuando un miembro del staff proponga una sanción aparecerá aquí para que la revises.'
              : 'Usa el botón "Solicitar sanción" cuando necesites reportar a un jugador para aprobación.'}
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((req) => {
            const isPending = req.status === 'pending';
            const statusStyle =
              req.status === 'approved'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-400/35'
                : req.status === 'rejected'
                  ? 'bg-red-500/15 text-red-300 border border-red-400/35'
                  : 'bg-amber-500/15 text-amber-200 border border-amber-400/35';

            return (
              <article
                key={req.id}
                className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-5 sm:p-6 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <KindIcon kind={req.kind} />
                      <button
                        type="button"
                        onClick={() => onViewPlayer(req.targetName)}
                        className="font-display text-lg font-bold text-white hover:text-[#7DD3FC] transition-colors cursor-pointer"
                        title="Ver historial completo del jugador"
                      >
                        {req.targetName}
                      </button>
                      <span className="text-xs font-medium text-slate-300">
                        {formatRequestKind(req.kind)} · {formatRequestDuration(req.durationMs, req.kind)}
                      </span>
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold ${statusStyle}`}>
                        {req.status === 'approved' ? (
                          <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                        ) : req.status === 'rejected' ? (
                          <XCircle className="w-3 h-3" aria-hidden="true" />
                        ) : (
                          <Clock className="w-3 h-3" aria-hidden="true" />
                        )}
                        {req.status === 'approved'
                          ? 'Aprobada'
                          : req.status === 'rejected'
                            ? 'Rechazada'
                            : 'Pendiente'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span>Solicitó</span>
                      <span className="font-medium text-slate-200">{req.requesterUsername}</span>
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-semibold ${getRoleBadgeClass(req.requesterRole)}`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(req.requesterRole)}`}
                          aria-hidden="true"
                        />
                        {formatRoleLabel(req.requesterRole)}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono tabular-nums">{formatDateTime(req.createdAt)}</span>
                    </div>
                  </div>

                  {!canReview && isPending && (
                    <button
                      type="button"
                      disabled={cancelingId === req.id}
                      onClick={() => void handleCancel(req.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-violet-200/[0.14] text-slate-300 hover:text-red-300 hover:border-red-400/35 disabled:opacity-60 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      {cancelingId === req.id ? 'Cancelando...' : 'Cancelar'}
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
                  <div className="bg-[#070612] border border-violet-200/[0.08] rounded-md p-3.5">
                    <p className="text-[11px] text-slate-400 mb-1">Motivo propuesto</p>
                    <p className="text-slate-200 break-words">{req.reason}</p>
                  </div>
                  <div className="bg-[#070612] border border-violet-200/[0.08] rounded-md p-3.5">
                    <p className="text-[11px] text-slate-400 mb-1">Pruebas / contexto</p>
                    {req.evidence ? (
                      isSafeHttpUrl(req.evidence) ? (
                        <a
                          href={req.evidence}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 text-[#7DD3FC] hover:text-[#D8B4FE] break-all"
                        >
                          {req.evidence}
                          <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        </a>
                      ) : (
                        <p className="text-slate-200 break-words">{req.evidence}</p>
                      )
                    ) : (
                      <p className="text-slate-500 italic">No adjuntadas</p>
                    )}
                  </div>
                </div>

                {req.status !== 'pending' && req.reviewedBy && (
                  <div className="pt-3 border-t border-violet-200/[0.08] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                    <div className="flex flex-wrap items-center gap-2">
                      <span>Revisada por</span>
                      <span className="font-medium text-white">{req.reviewedBy}</span>
                      {req.reviewedRole && (
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-semibold ${getRoleBadgeClass(req.reviewedRole)}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(req.reviewedRole)}`}
                            aria-hidden="true"
                          />
                          {formatRoleLabel(req.reviewedRole)}
                        </span>
                      )}
                      {req.reviewedAt && (
                        <span className="font-mono tabular-nums">· {formatDateTime(req.reviewedAt)}</span>
                      )}
                    </div>
                    {req.reviewNote && (
                      <p className="text-slate-300">
                        Nota: <span className="text-white">{req.reviewNote}</span>
                      </p>
                    )}
                  </div>
                )}

                {canReview && isPending && (() => {
                  const restrictedForMod =
                    currentRole === 'mod' && isModRestrictedBan(req.kind, req.durationMs);
                  return (
                    <div className="pt-3 border-t border-violet-200/[0.08]">
                      {restrictedForMod && (
                        <p className="mb-3 text-xs text-amber-200 bg-amber-500/10 border border-amber-400/25 rounded-md px-3 py-2">
                          Baneo permanente o mayor a 30 días: solo un Encargado o el Dueño puede aprobar esta solicitud.
                        </p>
                      )}
                      {activeReviewId === req.id ? (
                        <div className="space-y-3">
                          <input
                            type="text"
                            value={reviewNote}
                            onChange={(e) => setReviewNote(e.target.value)}
                            maxLength={220}
                            placeholder="Nota opcional para el staff (ej. Faltan pruebas en video / Confirmado)"
                            className="w-full px-3.5 py-2 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
                          />
                          <div className="flex flex-wrap items-center justify-end gap-2">
                            <button
                              type="button"
                              onClick={() => {
                                setActiveReviewId(null);
                                setReviewNote('');
                              }}
                              className="px-3 py-2 text-xs text-slate-400 hover:text-white cursor-pointer"
                            >
                              Cancelar
                            </button>
                            <button
                              type="button"
                              disabled={reviewBusy}
                              onClick={() => void handleReview(req.id, 'reject')}
                              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md border border-red-400/40 text-red-200 hover:bg-red-500/15 disabled:opacity-60 cursor-pointer"
                            >
                              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              Rechazar
                            </button>
                            <button
                              type="button"
                              disabled={reviewBusy || restrictedForMod}
                              onClick={() => void handleReview(req.id, 'approve')}
                              title={
                                restrictedForMod
                                  ? 'Requiere Encargado o Dueño para aprobar baneos permanentes o >30d'
                                  : undefined
                              }
                              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-emerald-500 text-slate-950 hover:bg-emerald-400 disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
                            >
                              {reviewBusy ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                              ) : (
                                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              )}
                              Aprobar y aplicar
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div className="flex flex-wrap items-center justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              setActiveReviewId(req.id);
                              setReviewNote('');
                            }}
                            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] cursor-pointer"
                          >
                            {restrictedForMod ? 'Responder / Rechazar' : 'Revisar solicitud'}
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
