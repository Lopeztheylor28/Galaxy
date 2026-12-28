import { useEffect, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Download,
  History,
  KeyRound,
  Pencil,
  RefreshCw,
  Search,
  ShieldAlert,
  Undo2,
  Users,
  X,
} from 'lucide-react';
import {
  exportAuditLogsCsv,
  formatAuditAction,
  formatDateTime,
  formatRoleLabel,
  getRoleBadgeClass,
  getRoleDotClass,
  getRoleTextClass,
  type AuditCategoryFilter,
  type AuditLogCounts,
  type AuditLogRecord,
  type AuditRoleFilter,
} from '../utils/punishments';

interface AuditLogTabProps {
  token: string;
  onUnauthorized: (notice: string) => void;
}

interface ApiAuditResponse {
  configured: boolean;
  connected: boolean;
  message: string;
  items: AuditLogRecord[];
  total: number;
  page: number;
  limit: number;
  counts: AuditLogCounts;
}

const EMPTY_COUNTS: AuditLogCounts = {
  total: 0,
  sanctions: 0,
  edits: 0,
  unbans: 0,
  team: 0,
  security: 0,
};

function CategoryIcon({ category }: { category: AuditLogRecord['category'] }) {
  if (category === 'sanction') {
    return <ShieldAlert className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />;
  }
  if (category === 'edit') {
    return <Pencil className="w-3.5 h-3.5 text-amber-300 shrink-0" aria-hidden="true" />;
  }
  if (category === 'unban') {
    return <Undo2 className="w-3.5 h-3.5 text-[#7DD3FC] shrink-0" aria-hidden="true" />;
  }
  if (category === 'security') {
    return <KeyRound className="w-3.5 h-3.5 text-amber-400 shrink-0" aria-hidden="true" />;
  }
  return <Users className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />;
}

function formatDetailKey(key: string): string {
  switch (key) {
    case 'tipo':
      return 'Tipo';
    case 'tipoAnterior':
      return 'Tipo anterior';
    case 'tipoNuevo':
      return 'Tipo nuevo';
    case 'duracion':
      return 'Duración';
    case 'duracionAnterior':
      return 'Duración anterior';
    case 'duracionNueva':
      return 'Duración nueva';
    case 'motivo':
      return 'Motivo';
    case 'motivoAnterior':
      return 'Motivo anterior';
    case 'motivoNuevo':
      return 'Motivo nuevo';
    case 'motivoOriginal':
      return 'Motivo original';
    case 'aplicadaPor':
      return 'Aplicada originalmente por';
    case 'rango':
      return 'Rango';
    case 'rangoAnterior':
      return 'Rango anterior';
    case 'rangoNuevo':
      return 'Rango nuevo';
    case 'estadoNuevo':
      return 'Estado nuevo';
    case 'expiraHoras':
      return 'Caducidad (horas)';
    case 'usosMaximos':
      return 'Usos máximos';
    case 'invitacionId':
      return 'ID de invitación';
    case 'ubicacionAnterior':
      return 'Ubicación anterior';
    case 'ubicacionNueva':
      return 'Ubicación nueva';
    case 'paisAnterior':
      return 'País anterior';
    case 'paisNuevo':
      return 'País nuevo';
    case 'solicitadaPor':
      return 'Solicitada por';
    case 'aprobadaPor':
      return 'Aprobada por';
    case 'notaRevision':
      return 'Nota de revisión';
    case 'pruebas':
      return 'Pruebas';
    case 'prioridad':
      return 'Prioridad';
    case 'audiencia':
      return 'Dirigido a';
    case 'fijado':
      return 'Fijado arriba';
    default:
      return key;
  }
}

export function AuditLogTab({ token, onUnauthorized }: AuditLogTabProps) {
  const [searchInput, setSearchInput] = useState('');
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<AuditCategoryFilter>('all');
  const [roleFilter, setRoleFilter] = useState<AuditRoleFilter>('all');
  const [page, setPage] = useState(1);
  const [refreshTick, setRefreshTick] = useState(0);

  const [loading, setLoading] = useState(true);
  const [connected, setConnected] = useState(false);
  const [apiMessage, setApiMessage] = useState('');
  const [items, setItems] = useState<AuditLogRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [counts, setCounts] = useState<AuditLogCounts>(EMPTY_COUNTS);
  const [selected, setSelected] = useState<AuditLogRecord | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(searchInput.trim());
      setPage(1);
    }, 280);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    let cancelled = false;
    const loadLogs = async () => {
      setLoading(true);
      try {
        const params = new URLSearchParams({
          category: categoryFilter,
          role: roleFilter,
          page: String(page),
          limit: '20',
        });
        if (query) params.set('q', query);

        const res = await fetch(`/api/audit-logs?${params.toString()}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const data = (await res.json()) as ApiAuditResponse;
        if (cancelled) return;
        setConnected(Boolean(data.connected));
        setApiMessage(data.message || '');
        setItems(Array.isArray(data.items) ? data.items : []);
        setTotal(Number(data.total || 0));
        setCounts(data.counts || EMPTY_COUNTS);
      } catch {
        if (cancelled) return;
        setConnected(false);
        setApiMessage('No se pudo contactar con el servidor de auditoría.');
        setItems([]);
        setTotal(0);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void loadLogs();
    return () => {
      cancelled = true;
    };
  }, [categoryFilter, roleFilter, query, page, refreshTick, token, onUnauthorized]);

  useEffect(() => {
    if (!selected) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selected]);

  const pageSize = 20;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);

  return (
    <div className="space-y-8">
      <div className="pb-6 border-b border-violet-200/[0.1]">
        <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
          Registro de auditoría
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Historial de solo lectura con cada sanción, edición, desbloqueo y cambio de equipo ejecutado desde el panel.
        </p>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-violet-200/[0.1] divide-y sm:divide-y-0 sm:divide-x divide-violet-200/[0.1]">
        {[
          { label: 'Total eventos', value: counts.total },
          { label: 'Sanciones', value: counts.sanctions },
          { label: 'Desbloqueos', value: counts.unbans },
          { label: 'Ediciones', value: counts.edits },
          { label: 'Equipo', value: counts.team },
          { label: 'Seguridad', value: counts.security },
        ].map((metric) => (
          <div key={metric.label} className="py-4 px-3 sm:px-5 first:sm:pl-0 last:sm:pr-0">
            <p className="text-xs text-slate-400 mb-1">{metric.label}</p>
            <p className="font-mono text-xl font-medium text-white tabular-nums">
              {metric.value.toLocaleString('es-ES')}
            </p>
          </div>
        ))}
      </div>

      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="relative flex-1 max-w-md">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Buscar admin, jugador o detalle..."
            aria-label="Buscar en registro de auditoría"
            className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#0F0B1F] border border-violet-200/[0.12] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] transition-colors"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            role="tablist"
            aria-label="Filtrar por categoría"
            className="inline-flex items-center p-1 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-md overflow-x-auto"
          >
            {(
              [
                { id: 'all', label: 'Todas' },
                { id: 'sanction', label: 'Sanciones' },
                { id: 'unban', label: 'Desbloqueos' },
                { id: 'edit', label: 'Ediciones' },
                { id: 'team', label: 'Equipo' },
                { id: 'security', label: 'Seguridad' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={categoryFilter === tab.id}
                onClick={() => {
                  setCategoryFilter(tab.id);
                  setPage(1);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap min-h-[34px] ${
                  categoryFilter === tab.id
                    ? 'bg-[#221842] text-[#D8B4FE]'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filtrar por rango"
            value={roleFilter}
            onChange={(e) => {
              setRoleFilter(e.target.value as AuditRoleFilter);
              setPage(1);
            }}
            className="px-3 py-2 text-xs font-medium bg-[#0F0B1F] border border-violet-200/[0.12] rounded-md text-slate-200 focus:border-[#A855F7] min-h-[40px]"
          >
            <option value="all" className="bg-[#0F0B1F]">Todos los rangos</option>
            <option value="owner" className="bg-[#0F0B1F]">Dueño</option>
            <option value="senior" className="bg-[#0F0B1F]">Encargado</option>
            <option value="mod" className="bg-[#0F0B1F]">Moderador</option>
            <option value="staff" className="bg-[#0F0B1F]">Staff</option>
          </select>

          <button
            type="button"
            onClick={() => setRefreshTick((t) => t + 1)}
            aria-label="Actualizar auditoría"
            className="inline-flex items-center justify-center w-10 h-10 rounded-md border border-violet-200/[0.12] bg-[#0F0B1F] text-slate-300 hover:text-white hover:bg-[#1B1433] transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>

          {items.length > 0 && (
            <button
              type="button"
              onClick={() => exportAuditLogsCsv(items)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-violet-200/[0.12] bg-[#0F0B1F] text-slate-200 hover:bg-[#1B1433] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Exportar CSV
            </button>
          )}
        </div>
      </div>

      <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg overflow-hidden">
        {loading ? (
          <div className="divide-y divide-violet-200/[0.06]">
            {Array.from({ length: 6 }).map((_, idx) => (
              <div key={idx} className="h-14 px-5 flex items-center gap-4 animate-pulse">
                <div className="h-3.5 w-28 bg-violet-200/[0.08] rounded" />
                <div className="h-3.5 w-24 bg-violet-200/[0.08] rounded" />
                <div className="h-3.5 flex-1 max-w-sm bg-violet-200/[0.08] rounded" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="py-16 px-6 text-center max-w-lg mx-auto">
            <History className="w-8 h-8 text-[#A855F7]/85 mx-auto mb-4" aria-hidden="true" />
            <h2 className="font-display text-xl font-bold text-white mb-2">
              {!connected ? 'No se pudo cargar la auditoría' : 'Sin eventos registrados aún'}
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              {!connected && apiMessage
                ? apiMessage
                : 'Cuando un dueño o encargado aplique, edite o retire una sanción desde este panel, aparecerá aquí con fecha, usuario y detalle completo.'}
            </p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-violet-200/[0.08] text-xs text-slate-400">
                    <th className="py-3 px-5 font-medium">Fecha</th>
                    <th className="py-3 px-4 font-medium">Administrador</th>
                    <th className="py-3 px-4 font-medium">Acción</th>
                    <th className="py-3 px-4 font-medium">Objetivo</th>
                    <th className="py-3 px-5 font-medium hidden md:table-cell">Detalle</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-violet-200/[0.06] text-sm">
                  {items.map((row) => (
                    <tr
                      key={String(row.id)}
                      onClick={() => setSelected(row)}
                      className="hover:bg-violet-200/[0.03] transition-colors cursor-pointer"
                    >
                      <td className="py-3.5 px-5 text-xs font-mono text-slate-400 whitespace-nowrap tabular-nums">
                        {formatDateTime(row.createdAt)}
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="flex flex-col">
                          <span className="font-medium text-white">{row.actorUsername}</span>
                          <span className={`inline-flex items-center gap-1 text-[11px] font-semibold ${getRoleTextClass(row.actorRole)}`}>
                            <span className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(row.actorRole)}`} aria-hidden="true" />
                            {formatRoleLabel(row.actorRole)}
                          </span>
                        </div>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap text-slate-200">
                        <span className="inline-flex items-center gap-1.5">
                          <CategoryIcon category={row.category} />
                          {formatAuditAction(row.action)}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 font-medium text-white whitespace-nowrap max-w-[160px] truncate">
                        {row.targetName}
                      </td>
                      <td className="py-3.5 px-5 text-slate-300 hidden md:table-cell max-w-[340px] truncate">
                        {row.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-t border-violet-200/[0.08] text-xs text-slate-400 tabular-nums">
                <span>
                  Página {safePage} de {totalPages} · {total.toLocaleString('es-ES')} eventos
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-violet-200/[0.12] text-slate-200 hover:bg-white/[0.04] disabled:opacity-40 cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                    Anterior
                  </button>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-violet-200/[0.12] text-slate-200 hover:bg-white/[0.04] disabled:opacity-40 cursor-pointer"
                  >
                    Siguiente
                    <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {selected && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="audit-detail-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
          onClick={() => setSelected(null)}
        >
          <div
            className="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 sm:p-7 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 mb-6">
              <div>
                <p className="text-xs text-slate-400 font-mono tabular-nums mb-1">
                  Evento #{selected.id}
                </p>
                <h2 id="audit-detail-title" className="font-display text-2xl font-bold text-white">
                  {formatAuditAction(selected.action)}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                aria-label="Cerrar detalle de auditoría"
                className="p-2 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <dl className="grid grid-cols-2 gap-x-6 gap-y-5 text-sm border-y border-violet-200/[0.1] py-5 mb-5">
              <div>
                <dt className="text-xs text-slate-400 mb-1">Ejecutado por</dt>
                <dd className="text-white font-medium flex flex-wrap items-center gap-2">
                  <span>{selected.actorUsername}</span>
                  <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold ${getRoleBadgeClass(selected.actorRole)}`}>
                    <span className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(selected.actorRole)}`} aria-hidden="true" />
                    {formatRoleLabel(selected.actorRole)}
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Fecha y hora</dt>
                <dd className="font-mono text-xs text-slate-300 tabular-nums">
                  {formatDateTime(selected.createdAt)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Objetivo</dt>
                <dd className="text-white font-medium">{selected.targetName}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Referencia</dt>
                <dd className="font-mono text-xs text-slate-300 tabular-nums">
                  {selected.targetId ? `#${selected.targetId}` : '—'}
                </dd>
              </div>
            </dl>

            <div className="space-y-4">
              <div>
                <p className="text-xs text-slate-400 mb-1.5">Resumen registrado</p>
                <p className="text-sm text-slate-200 leading-relaxed bg-[#070612] border border-violet-200/[0.1] rounded-md p-4">
                  {selected.summary}
                </p>
              </div>

              {selected.details && Object.keys(selected.details).length > 0 && (
                <div>
                  <p className="text-xs text-slate-400 mb-1.5">Datos adicionales</p>
                  <dl className="divide-y divide-violet-200/[0.08] bg-[#070612] border border-violet-200/[0.1] rounded-md px-4">
                    {Object.entries(selected.details).map(([k, v]) => (
                      <div key={k} className="py-2.5 flex items-start justify-between gap-4 text-xs">
                        <dt className="text-slate-400 shrink-0">{formatDetailKey(k)}</dt>
                        <dd className="text-slate-200 text-right break-words">
                          {v === null || v === undefined || v === '' ? '—' : String(v)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
