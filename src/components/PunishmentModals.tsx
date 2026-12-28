import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Loader2,
  LogOut,
  MicOff,
  Pencil,
  Trash2,
  User,
  X,
} from 'lucide-react';
import {
  formatDateTime,
  formatDuration,
  formatPunishmentType,
  formatRemaining,
  getTypeCategory,
  MAX_MOD_BAN_MS,
  type PunishmentRecord,
} from '../utils/punishments';

export const DURATION_PRESETS: Array<{ label: string; value: string }> = [
  { label: 'Permanente', value: 'permanent' },
  { label: '1 hora', value: String(1 * 3600 * 1000) },
  { label: '6 horas', value: String(6 * 3600 * 1000) },
  { label: '12 horas', value: String(12 * 3600 * 1000) },
  { label: '1 día', value: String(24 * 3600 * 1000) },
  { label: '3 días', value: String(3 * 24 * 3600 * 1000) },
  { label: '7 días', value: String(7 * 24 * 3600 * 1000) },
  { label: '14 días', value: String(14 * 24 * 3600 * 1000) },
  { label: '30 días', value: String(30 * 24 * 3600 * 1000) },
  { label: '90 días', value: String(90 * 24 * 3600 * 1000) },
  { label: 'Personalizada', value: 'custom' },
];

function ModalTypeIcon({ punishmentType }: { punishmentType: string }) {
  const cat = getTypeCategory(punishmentType);
  if (cat === 'mute') return <MicOff className="w-3.5 h-3.5 text-sky-300 shrink-0" aria-hidden="true" />;
  if (cat === 'warning') return <AlertTriangle className="w-3.5 h-3.5 text-amber-300 shrink-0" aria-hidden="true" />;
  if (cat === 'kick') return <LogOut className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />;
  return <Ban className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />;
}

interface CreatePunishmentModalProps {
  isOpen: boolean;
  token: string;
  operatorName: string;
  mode?: 'direct' | 'request';
  canPermanentBan?: boolean;
  onUnauthorized: (notice: string) => void;
  onCreated: () => void;
  onClose: () => void;
}

export function CreatePunishmentModal({
  isOpen,
  token,
  operatorName,
  mode = 'direct',
  canPermanentBan = true,
  onUnauthorized,
  onCreated,
  onClose,
}: CreatePunishmentModalProps) {
  const isRequestMode = mode === 'request';
  const [name, setName] = useState('');
  const [kind, setKind] = useState<'ban' | 'mute' | 'warning' | 'kick'>('ban');
  const [durationPreset, setDurationPreset] = useState(
    !isRequestMode && !canPermanentBan ? String(24 * 3600 * 1000) : 'permanent'
  );
  const [customAmount, setCustomAmount] = useState('2');
  const [customUnit, setCustomUnit] = useState<'hours' | 'days'>('days');
  const [reason, setReason] = useState('');
  const [evidence, setEvidence] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const banDurationRestricted = !isRequestMode && !canPermanentBan && kind === 'ban';
  const availablePresets = banDurationRestricted
    ? DURATION_PRESETS.filter(
        (opt) =>
          opt.value === 'custom' ||
          (opt.value !== 'permanent' && Number(opt.value) <= MAX_MOD_BAN_MS)
      )
    : DURATION_PRESETS;

  useEffect(() => {
    if (
      banDurationRestricted &&
      (durationPreset === 'permanent' ||
        (durationPreset !== 'custom' && Number(durationPreset) > MAX_MOD_BAN_MS))
    ) {
      setDurationPreset(String(24 * 3600 * 1000));
    }
  }, [banDurationRestricted, durationPreset]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');

    const cleanName = name.trim();
    if (!/^[a-zA-Z0-9_]{3,16}$/.test(cleanName)) {
      setErrorMsg('Introduce un nick de Minecraft válido (3 a 16 caracteres).');
      return;
    }

    let durationMs: number | 'permanent' = 'permanent';
    if (kind !== 'kick') {
      if (durationPreset === 'custom') {
        const qty = Number(customAmount);
        if (!Number.isFinite(qty) || qty <= 0) {
          setErrorMsg('Introduce una duración personalizada válida mayor que 0.');
          return;
        }
        durationMs =
          customUnit === 'hours'
            ? Math.round(qty * 3600 * 1000)
            : Math.round(qty * 24 * 3600 * 1000);
      } else if (durationPreset !== 'permanent') {
        durationMs = Number(durationPreset);
      }
      if (
        banDurationRestricted &&
        (durationMs === 'permanent' || durationMs === -1 || durationMs > MAX_MOD_BAN_MS)
      ) {
        setErrorMsg(
          'Como Moderador puedes aplicar baneos temporales de hasta 30 días. Los permanentes requieren Encargado o Dueño.'
        );
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = isRequestMode ? '/api/sanction-requests' : '/api/punishments';
      const payload = isRequestMode
        ? {
            name: cleanName,
            kind,
            durationMs,
            reason: reason.trim(),
            evidence: evidence.trim(),
          }
        : {
            name: cleanName,
            kind,
            durationMs,
            reason: reason.trim(),
          };
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(
          data.error ||
            (isRequestMode
              ? 'No se pudo enviar la solicitud.'
              : 'No se pudo aplicar la sanción.')
        );
        return;
      }

      setName('');
      setReason('');
      setEvidence('');
      setDurationPreset(
        !isRequestMode && !canPermanentBan ? String(24 * 3600 * 1000) : 'permanent'
      );
      onCreated();
      onClose();
    } catch {
      setErrorMsg('Error de conexión con el servidor.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-punishment-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg max-h-[92vh] overflow-y-auto bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 sm:p-7 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 mb-5">
          <div>
            <h2
              id="create-punishment-title"
              className="font-display text-2xl font-bold text-white"
            >
              {isRequestMode ? 'Solicitar sanción' : 'Nueva sanción'}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {isRequestMode ? (
                <>
                  Se enviará a revisión de un encargado antes de aplicarse en AdvancedBan. Solicitante:{' '}
                  <span className="font-mono text-[#7DD3FC]">{operatorName}</span>.
                </>
              ) : (
                <>
                  Se registrará en AdvancedBan a nombre de{' '}
                  <span className="font-mono text-[#7DD3FC]">{operatorName}</span>.
                </>
              )}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Cerrar ventana"
            className="p-2 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="punish-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                Jugador (nick)
              </label>
              <input
                id="punish-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Ej. Notch"
                maxLength={16}
                className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
              />
            </div>

            <div>
              <label htmlFor="punish-kind" className="block text-xs font-medium text-slate-300 mb-1.5">
                Tipo
              </label>
              <select
                id="punish-kind"
                value={kind}
                onChange={(e) => setKind(e.target.value as 'ban' | 'mute' | 'warning' | 'kick')}
                className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
              >
                <option value="ban" className="bg-[#0F0B1F]">Baneo</option>
                <option value="mute" className="bg-[#0F0B1F]">Mute</option>
                <option value="warning" className="bg-[#0F0B1F]">Advertencia</option>
                <option value="kick" className="bg-[#0F0B1F]">Expulsión (Kick)</option>
              </select>
            </div>
          </div>

          {kind !== 'kick' && (
            <div className="space-y-3">
              <div>
                <label htmlFor="punish-duration" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Duración
                </label>
                <select
                  id="punish-duration"
                  value={durationPreset}
                  onChange={(e) => setDurationPreset(e.target.value)}
                  className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
                >
                  {availablePresets.map((opt) => (
                    <option key={opt.value} value={opt.value} className="bg-[#0F0B1F]">
                      {opt.label}
                    </option>
                  ))}
                </select>
                {banDurationRestricted && (
                  <p className="text-[11px] text-emerald-300/90 mt-1.5">
                    Límite de Moderador: hasta 30 días. Baneos permanentes o mayores requieren Encargado o Dueño.
                  </p>
                )}
              </div>

              {durationPreset === 'custom' && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="number"
                    min="1"
                    step="1"
                    value={customAmount}
                    onChange={(e) => setCustomAmount(e.target.value)}
                    aria-label="Cantidad de tiempo"
                    className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7] tabular-nums"
                  />
                  <select
                    aria-label="Unidad de tiempo"
                    value={customUnit}
                    onChange={(e) => setCustomUnit(e.target.value as 'hours' | 'days')}
                    className="w-full px-3 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
                  >
                    <option value="hours" className="bg-[#0F0B1F]">Horas</option>
                    <option value="days" className="bg-[#0F0B1F]">Días</option>
                  </select>
                </div>
              )}
            </div>
          )}

          <div>
            <label htmlFor="punish-reason" className="block text-xs font-medium text-slate-300 mb-1.5">
              Motivo (opcional)
            </label>
            <textarea
              id="punish-reason"
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={200}
              placeholder="Ej. Uso de hacks en arenas 2v2"
              className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] resize-none"
            />
          </div>

          {isRequestMode && (
            <div>
              <label htmlFor="punish-evidence" className="block text-xs font-medium text-slate-300 mb-1.5">
                Pruebas o enlace (opcional)
              </label>
              <input
                id="punish-evidence"
                type="text"
                value={evidence}
                onChange={(e) => setEvidence(e.target.value)}
                maxLength={300}
                placeholder="Ej. https://imgur.com/... o explicación para el encargado"
                className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
              />
            </div>
          )}

          {errorMsg && (
            <p role="alert" className="text-sm text-red-300">
              {errorMsg}
            </p>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2.5 text-sm font-medium rounded-md border border-violet-200/[0.12] text-slate-300 hover:bg-white/[0.04] cursor-pointer"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 cursor-pointer"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  {isRequestMode ? 'Enviando...' : 'Aplicando...'}
                </>
              ) : isRequestMode ? (
                'Enviar a revisión'
              ) : (
                'Aplicar sanción'
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface PunishmentDetailModalProps {
  record: PunishmentRecord | null;
  token: string;
  canModerate: boolean;
  isImportMode: boolean;
  onUnauthorized: (notice: string) => void;
  onChanged: (updated?: PunishmentRecord) => void;
  onViewPlayer?: (playerName: string) => void;
  onClose: () => void;
}

export function PunishmentDetailModal({
  record,
  token,
  canModerate,
  isImportMode,
  onUnauthorized,
  onChanged,
  onViewPlayer,
  onClose,
}: PunishmentDetailModalProps) {
  const [editing, setEditing] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [editPreset, setEditPreset] = useState('permanent');
  const [editCustomAmount, setEditCustomAmount] = useState('1');
  const [editCustomUnit, setEditCustomUnit] = useState<'hours' | 'days'>('days');
  const [editReason, setEditReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    setEditing(false);
    setConfirmRemove(false);
    setErrorMsg('');
    if (record) {
      setEditReason(record.reason === 'Sin motivo' ? '' : record.reason);
      setEditPreset(record.end === -1 ? 'permanent' : String(24 * 3600 * 1000));
    }
  }, [record]);

  useEffect(() => {
    if (!record) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [record, onClose]);

  if (!record) return null;

  const isKick = record.punishmentType.toUpperCase() === 'KICK';
  const showModerateControls = canModerate && !isImportMode && (record.active || isKick);

  const removeLabel =
    getTypeCategory(record.punishmentType) === 'ban'
      ? 'Desbanear'
      : getTypeCategory(record.punishmentType) === 'mute'
        ? 'Quitar mute'
        : getTypeCategory(record.punishmentType) === 'warning'
          ? 'Quitar advertencia'
          : 'Eliminar kick';

  const handleSaveEdit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');

    let durationMs: number | 'permanent' = 'permanent';
    if (editPreset === 'custom') {
      const qty = Number(editCustomAmount);
      if (!Number.isFinite(qty) || qty <= 0) {
        setErrorMsg('Introduce una duración válida mayor que 0.');
        return;
      }
      durationMs =
        editCustomUnit === 'hours'
          ? Math.round(qty * 3600 * 1000)
          : Math.round(qty * 24 * 3600 * 1000);
    } else if (editPreset !== 'permanent') {
      durationMs = Number(editPreset);
    }

    setBusy(true);
    try {
      const res = await fetch(`/api/punishments/${encodeURIComponent(String(record.id))}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          reason: editReason.trim(),
          durationMs,
        }),
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { item?: PunishmentRecord; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo actualizar la sanción.');
        return;
      }
      setEditing(false);
      onChanged(data.item);
    } catch {
      setErrorMsg('Error de conexión con el servidor.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    setErrorMsg('');
    setBusy(true);
    try {
      const scope = record.active ? 'active' : 'history';
      const res = await fetch(
        `/api/punishments/${encodeURIComponent(String(record.id))}?scope=${scope}`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` },
        }
      );
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'No se pudo retirar la sanción.');
        return;
      }
      onChanged();
      onClose();
    } catch {
      setErrorMsg('Error de conexión con el servidor.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="detail-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 sm:p-7 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 mb-6">
          <div>
            <p className="text-xs text-slate-400 font-mono tabular-nums mb-1">
              Sanción #{record.id}
            </p>
            <h2 id="detail-modal-title" className="font-display text-2xl font-bold text-white">
              {record.name}
            </h2>
            {onViewPlayer && /^[a-zA-Z0-9_]{3,16}$/.test(record.name) && !isImportMode && (
              <button
                type="button"
                onClick={() => onViewPlayer(record.name)}
                className="mt-1.5 inline-flex items-center gap-1.5 text-xs font-medium text-[#7DD3FC] hover:text-[#D8B4FE] transition-colors cursor-pointer"
              >
                <User className="w-3.5 h-3.5" aria-hidden="true" />
                Ver ficha completa e historial
              </button>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Cerrar detalle"
            className="p-2 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <dl className="grid grid-cols-2 gap-x-6 gap-y-5 text-sm border-y border-violet-200/[0.1] py-5 mb-5">
          <div>
            <dt className="text-xs text-slate-400 mb-1">Tipo</dt>
            <dd className="text-white font-medium inline-flex items-center gap-1.5">
              <ModalTypeIcon punishmentType={record.punishmentType} />
              {formatPunishmentType(record.punishmentType)}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400 mb-1">Estado</dt>
            <dd className="text-white font-medium inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-[#A855F7]" aria-hidden="true" />
              {formatRemaining(record.end, record.active)}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400 mb-1">Staff responsable</dt>
            <dd className="text-slate-200">{record.operator}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400 mb-1">Duración</dt>
            <dd className="text-slate-200 tabular-nums">
              {formatDuration(record.start, record.end, record.punishmentType)}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400 mb-1">Aplicada</dt>
            <dd className="font-mono text-xs text-slate-300 tabular-nums">
              {formatDateTime(record.start)}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400 mb-1">Expira</dt>
            <dd className="font-mono text-xs text-slate-300 tabular-nums">
              {record.end === -1 ? 'No expira' : formatDateTime(record.end)}
            </dd>
          </div>
        </dl>

        {!editing ? (
          <div>
            <p className="text-xs text-slate-400 mb-1.5">Motivo registrado</p>
            <p className="text-sm text-slate-200 leading-relaxed bg-[#070612] border border-violet-200/[0.1] rounded-md p-4">
              {record.reason}
            </p>
          </div>
        ) : (
          <form onSubmit={handleSaveEdit} className="space-y-3 bg-[#070612] border border-violet-200/[0.12] rounded-md p-4">
            <p className="text-xs font-semibold text-[#7DD3FC]">
              Cambiar duración o motivo
            </p>
            <select
              aria-label="Nueva duración"
              value={editPreset}
              onChange={(e) => setEditPreset(e.target.value)}
              className="w-full px-3 py-2 text-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
            >
              {DURATION_PRESETS.map((opt) => (
                <option key={opt.value} value={opt.value} className="bg-[#0F0B1F]">
                  {opt.label}
                </option>
              ))}
            </select>

            {editPreset === 'custom' && (
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="number"
                  min="1"
                  step="1"
                  value={editCustomAmount}
                  onChange={(e) => setEditCustomAmount(e.target.value)}
                  className="w-full px-3 py-2 text-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-md text-white tabular-nums"
                />
                <select
                  value={editCustomUnit}
                  onChange={(e) => setEditCustomUnit(e.target.value as 'hours' | 'days')}
                  className="w-full px-3 py-2 text-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-md text-white"
                >
                  <option value="hours" className="bg-[#0F0B1F]">Horas</option>
                  <option value="days" className="bg-[#0F0B1F]">Días</option>
                </select>
              </div>
            )}

            <input
              type="text"
              value={editReason}
              onChange={(e) => setEditReason(e.target.value)}
              maxLength={200}
              placeholder="Nuevo motivo (opcional)"
              className="w-full px-3 py-2 text-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7]"
            />

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setEditing(false)}
                className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold rounded bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 cursor-pointer"
              >
                {busy ? 'Guardando...' : 'Guardar cambios'}
              </button>
            </div>
          </form>
        )}

        {errorMsg && (
          <p role="alert" className="mt-4 text-sm text-red-300">
            {errorMsg}
          </p>
        )}

        {showModerateControls && !editing && (
          <div className="mt-6 pt-5 border-t border-violet-200/[0.1] flex flex-wrap items-center justify-between gap-3">
            {record.active && !isKick ? (
              <button
                type="button"
                onClick={() => {
                  setConfirmRemove(false);
                  setEditing(true);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-violet-200/[0.14] text-slate-200 hover:bg-white/[0.05] cursor-pointer"
              >
                <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                Editar duración / motivo
              </button>
            ) : (
              <span />
            )}

            {!confirmRemove ? (
              <button
                type="button"
                onClick={() => setConfirmRemove(true)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border border-red-400/35 text-red-300 hover:bg-red-500/10 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                {removeLabel}
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmRemove(false)}
                  className="px-3 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Cancelar
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleRemove}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-red-500 text-white hover:bg-red-400 disabled:opacity-60 cursor-pointer"
                >
                  {busy ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                      Quitando...
                    </>
                  ) : (
                    `Confirmar: ${removeLabel}`
                  )}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
