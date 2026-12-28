import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  Loader2,
  LogOut,
  MicOff,
  Users,
  X,
} from 'lucide-react';
import {
  formatDateTime,
  formatDuration,
  formatPunishmentType,
  formatRemaining,
  getTypeCategory,
  type PlayerDossierResponse,
} from '../utils/punishments';

interface PlayerProfileModalProps {
  playerName: string | null;
  token: string;
  onUnauthorized: (notice: string) => void;
  onSelectPlayer: (name: string) => void;
  onClose: () => void;
}

function HistoryTypeIcon({ punishmentType }: { punishmentType: string }) {
  const cat = getTypeCategory(punishmentType);
  if (cat === 'mute') return <MicOff className="w-3.5 h-3.5 text-sky-300 shrink-0" aria-hidden="true" />;
  if (cat === 'warning') return <AlertTriangle className="w-3.5 h-3.5 text-amber-300 shrink-0" aria-hidden="true" />;
  if (cat === 'kick') return <LogOut className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />;
  return <Ban className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />;
}

export function PlayerProfileModal({
  playerName,
  token,
  onUnauthorized,
  onSelectPlayer,
  onClose,
}: PlayerProfileModalProps) {
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<PlayerDossierResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [avatarFailed, setAvatarFailed] = useState(false);

  useEffect(() => {
    setAvatarFailed(false);
  }, [playerName]);

  useEffect(() => {
    if (!playerName) {
      setData(null);
      setErrorMsg('');
      return;
    }

    let cancelled = false;
    const loadPlayer = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch(`/api/players/${encodeURIComponent(playerName)}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const json = (await res.json()) as PlayerDossierResponse & { error?: string };
        if (cancelled) return;
        if (!res.ok) {
          setData(null);
          setErrorMsg(json.error || 'No se pudo cargar la ficha del jugador.');
          return;
        }
        setData(json);
      } catch {
        if (!cancelled) {
          setData(null);
          setErrorMsg('Error de conexión al consultar la ficha.');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void loadPlayer();
    return () => {
      cancelled = true;
    };
  }, [playerName, token, onUnauthorized]);

  useEffect(() => {
    if (!playerName) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [playerName, onClose]);

  if (!playerName) return null;

  const displayName = data?.name || playerName;
  const counts = data?.counts || { total: 0, active: 0, bans: 0, mutes: 0, warnings: 0, kicks: 0 };
  const avatarUrl = `https://mc-heads.net/avatar/${encodeURIComponent(displayName)}/64`;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="player-dossier-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 sm:p-7 shadow-2xl space-y-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            {!avatarFailed ? (
              <img
                src={avatarUrl}
                alt={`Avatar de ${displayName}`}
                width={52}
                height={52}
                onError={() => setAvatarFailed(true)}
                className="w-13 h-13 rounded-md bg-[#1E153D] border border-violet-200/[0.14] object-cover shrink-0"
              />
            ) : (
              <span
                aria-hidden="true"
                className="w-13 h-13 rounded-md bg-[#1E153D] border border-violet-200/[0.14] text-[#C084FC] text-xl font-mono font-semibold inline-flex items-center justify-center shrink-0"
              >
                {displayName.slice(0, 1).toUpperCase()}
              </span>
            )}
            <div className="min-w-0">
              <p className="text-xs text-[#7DD3FC] font-medium mb-0.5">Ficha de jugador</p>
              <h2
                id="player-dossier-title"
                className="font-display text-2xl font-bold text-white truncate"
              >
                {displayName}
              </h2>
              {data?.uuid && (
                <p className="font-mono text-[11px] text-slate-400 truncate mt-0.5">
                  UUID: {data.uuid}
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Cerrar ficha de jugador"
            className="p-2 text-slate-400 hover:text-white cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center text-[#A855F7]">
            <Loader2 className="w-6 h-6 animate-spin" aria-hidden="true" />
          </div>
        ) : errorMsg ? (
          <p role="alert" className="text-sm text-red-300 bg-[#070612] border border-red-400/25 rounded-md px-4 py-3">
            {errorMsg}
          </p>
        ) : (
          <>
            <div className="grid grid-cols-3 sm:grid-cols-6 border-y border-violet-200/[0.1] divide-x divide-violet-200/[0.08] py-3.5 text-center">
              {[
                { label: 'Total', value: counts.total },
                { label: 'Activas', value: counts.active },
                { label: 'Baneos', value: counts.bans },
                { label: 'Mutes', value: counts.mutes },
                { label: 'Warns', value: counts.warnings },
                { label: 'Kicks', value: counts.kicks },
              ].map((m) => (
                <div key={m.label} className="px-2">
                  <p className="text-[11px] text-slate-400">{m.label}</p>
                  <p className="font-mono text-base font-medium text-white tabular-nums mt-0.5">
                    {m.value}
                  </p>
                </div>
              ))}
            </div>

            {data && (
              <div className="bg-[#070612] border border-violet-200/[0.1] rounded-md p-4 space-y-2.5">
                <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Users className="w-3.5 h-3.5 text-[#A855F7]" aria-hidden="true" />
                  <span>Posibles cuentas relacionadas (por UUID, sin exponer IPs)</span>
                </div>
                {data.alts.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No se detectaron otros nicks con el mismo UUID en AdvancedBan.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {data.alts.map((alt) => (
                      <button
                        key={alt.name}
                        type="button"
                        onClick={() => onSelectPlayer(alt.name)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-violet-200/[0.14] bg-[#0F0B1F] text-white hover:border-[#38BDF8] hover:text-[#7DD3FC] transition-colors cursor-pointer"
                      >
                        <span>{alt.name}</span>
                        <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                          ({alt.count})
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="space-y-3">
              <h3 className="font-display text-base font-semibold text-white">
                Historial completo ({data?.history.length || 0})
              </h3>
              {!data || data.history.length === 0 ? (
                <p className="text-sm text-slate-400 py-6 text-center">
                  No se encontraron sanciones registradas para este jugador.
                </p>
              ) : (
                <div className="divide-y divide-violet-200/[0.08] border border-violet-200/[0.1] rounded-md bg-[#070612] overflow-hidden">
                  {data.history.map((item) => (
                    <div key={`${item.id}-${item.start}`} className="p-4 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="inline-flex items-center gap-2 text-sm font-medium text-white">
                          <HistoryTypeIcon punishmentType={item.punishmentType} />
                          <span>{formatPunishmentType(item.punishmentType)}</span>
                          <span className="text-xs font-normal text-slate-400">
                            · {formatDuration(item.start, item.end, item.punishmentType)}
                          </span>
                        </div>
                        <span
                          className={`text-xs font-medium tabular-nums ${
                            item.active ? 'text-[#7DD3FC]' : 'text-slate-500'
                          }`}
                        >
                          {formatRemaining(item.end, item.active)}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{item.reason}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 font-mono tabular-nums pt-0.5">
                        <span>Staff: {item.operator}</span>
                        <span>{formatDateTime(item.start)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
