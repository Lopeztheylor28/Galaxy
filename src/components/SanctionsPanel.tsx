import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Copy,
  Database,
  Download,
  Loader2,
  LogOut,
  MicOff,
  RefreshCw,
  Search,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import {
  computeCounts,
  exportPunishmentsCsv,
  formatDateTime,
  formatDuration,
  formatPunishmentType,
  formatRemaining,
  getTypeCategory,
  parseAdvancedBanExport,
  type PunishmentCounts,
  type PunishmentRecord,
  type PunishmentStatusFilter,
  type PunishmentTypeFilter,
} from '../utils/punishments';
import type { AuthSession } from './LoginScreen';

type PanelTab = 'sanciones' | 'conexion' | 'cuenta';

interface SanctionsPanelProps {
  session: AuthSession;
  onUnauthorized: (notice: string) => void;
  onLogout: () => void;
}

interface ApiPunishmentsResponse {
  configured: boolean;
  connected: boolean;
  message: string;
  items: PunishmentRecord[];
  total: number;
  page: number;
  limit: number;
  counts: PunishmentCounts;
}

const EMPTY_COUNTS: PunishmentCounts = {
  total: 0,
  active: 0,
  bans: 0,
  mutes: 0,
  warnings: 0,
  kicks: 0,
};

const CONFIG_SNIPPET = `# plugins/AdvancedBan/config.yml
UseMySQL: true

MySQL:
  IP: "tu-host-mysql.com"
  DB-Name: "galaxy_advancedban"
  Username: "usuario_solo_lectura"
  Password: "tu_password_segura"
  Port: 3306`;

const ENV_GROUPS = [
  {
    title: 'Conexión MySQL (AdvancedBan)',
    vars: [
      'ADVANCEDBAN_DB_HOST',
      'ADVANCEDBAN_DB_PORT',
      'ADVANCEDBAN_DB_USER',
      'ADVANCEDBAN_DB_PASSWORD',
      'ADVANCEDBAN_DB_NAME',
      'ADVANCEDBAN_DB_SSL',
      'ADVANCEDBAN_TABLE_PREFIX',
    ],
  },
  {
    title: 'Acceso de administrador (opcional si ya creaste cuenta)',
    vars: ['ADMIN_USERNAME', 'ADMIN_PASSWORD'],
  },
];

function TypeIcon({ punishmentType }: { punishmentType: string }) {
  const cat = getTypeCategory(punishmentType);
  if (cat === 'mute') return <MicOff className="w-3.5 h-3.5 text-amber-300 shrink-0" aria-hidden="true" />;
  if (cat === 'warning') return <AlertTriangle className="w-3.5 h-3.5 text-yellow-300 shrink-0" aria-hidden="true" />;
  if (cat === 'kick') return <LogOut className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />;
  return <Ban className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />;
}

export function SanctionsPanel({ session, onUnauthorized, onLogout }: SanctionsPanelProps) {
  const [activeTab, setActiveTab] = useState<PanelTab>('sanciones');
  const [searchInput, setSearchInput] = useState('');
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<PunishmentStatusFilter>('all');
  const [typeFilter, setTypeFilter] = useState<PunishmentTypeFilter>('all');
  const [page, setPage] = useState(1);

  const [loading, setLoading] = useState(true);
  const [configured, setConfigured] = useState(false);
  const [connected, setConnected] = useState(false);
  const [apiMessage, setApiMessage] = useState('');
  const [serverItems, setServerItems] = useState<PunishmentRecord[]>([]);
  const [serverTotal, setServerTotal] = useState(0);
  const [serverCounts, setServerCounts] = useState<PunishmentCounts>(EMPTY_COUNTS);

  const [importedRecords, setImportedRecords] = useState<PunishmentRecord[] | null>(null);
  const [importedFileName, setImportedFileName] = useState('');
  const [importError, setImportError] = useState('');
  const [selectedRecord, setSelectedRecord] = useState<PunishmentRecord | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  const [testingConnection, setTestingConnection] = useState(false);
  const [connectionFeedback, setConnectionFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [passwordStatus, setPasswordStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [savingPassword, setSavingPassword] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(searchInput.trim());
      setPage(1);
    }, 280);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedRecord) setSelectedRecord(null);
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [selectedRecord]);

  useEffect(() => {
    if (activeTab !== 'sanciones' || importedRecords !== null) {
      if (importedRecords !== null) setLoading(false);
      return;
    }

    let cancelled = false;
    const loadPunishments = async () => {
      setLoading(true);
      try {
        const params = new URLSearchParams({
          status: statusFilter,
          type: typeFilter,
          page: String(page),
          limit: '15',
        });
        if (query) params.set('q', query);

        const res = await fetch(`/api/punishments?${params.toString()}`, {
          headers: { Authorization: `Bearer ${session.token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const data = (await res.json()) as ApiPunishmentsResponse;
        if (cancelled) return;

        setConfigured(Boolean(data.configured));
        setConnected(Boolean(data.connected));
        setApiMessage(data.message || '');
        setServerItems(Array.isArray(data.items) ? data.items : []);
        setServerTotal(Number(data.total || 0));
        setServerCounts(data.counts || EMPTY_COUNTS);
      } catch {
        if (cancelled) return;
        setConnected(false);
        setApiMessage('No se pudo contactar con el servidor de consultas.');
        setServerItems([]);
        setServerTotal(0);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void loadPunishments();
    return () => {
      cancelled = true;
    };
  }, [activeTab, importedRecords, statusFilter, typeFilter, query, page, refreshTick, session.token, onUnauthorized]);

  const importedFiltered = useMemo(() => {
    if (importedRecords === null) return [];
    const q = query.toLowerCase();
    return importedRecords.filter((item) => {
      if (statusFilter === 'active' && !item.active) return false;
      if (statusFilter === 'history' && item.active) return false;
      if (typeFilter !== 'all' && getTypeCategory(item.punishmentType) !== typeFilter) {
        return false;
      }
      if (q) {
        const match =
          item.name.toLowerCase().includes(q) ||
          item.reason.toLowerCase().includes(q) ||
          item.operator.toLowerCase().includes(q);
        if (!match) return false;
      }
      return true;
    });
  }, [importedRecords, query, statusFilter, typeFilter]);

  const isImportMode = importedRecords !== null;
  const pageSize = 15;
  const displayTotal = isImportMode ? importedFiltered.length : serverTotal;
  const totalPages = Math.max(1, Math.ceil(displayTotal / pageSize));
  const safePage = Math.min(page, totalPages);

  const displayItems = isImportMode
    ? importedFiltered.slice((safePage - 1) * pageSize, safePage * pageSize)
    : serverItems;

  const displayCounts = isImportMode ? computeCounts(importedRecords) : serverCounts;

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setImportError('');
    try {
      const text = await file.text();
      const parsed = parseAdvancedBanExport(file.name, text);
      if (parsed.length === 0) {
        setImportError(
          'No se encontraron filas válidas. Usa un archivo .csv o .json exportado de la tabla Punishments de AdvancedBan.'
        );
        return;
      }
      setImportedRecords(parsed);
      setImportedFileName(file.name);
      setPage(1);
    } catch {
      setImportError('No se pudo leer el archivo seleccionado. Comprueba que sea JSON o CSV válido.');
    }
  };

  const handleTestConnection = async () => {
    setTestingConnection(true);
    setConnectionFeedback(null);
    try {
      const res = await fetch('/api/punishments/status', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
        return;
      }
      const data = (await res.json()) as { connected?: boolean; configured?: boolean; message?: string };
      setConfigured(Boolean(data.configured));
      setConnected(Boolean(data.connected));
      setConnectionFeedback({
        ok: Boolean(data.connected),
        text: data.message || (data.connected ? 'Conexión activa.' : 'Sin conexión.'),
      });
    } catch {
      setConnectionFeedback({
        ok: false,
        text: 'Error al comprobar la conexión con el servidor.',
      });
    } finally {
      setTestingConnection(false);
    }
  };

  const handleCopySnippet = async () => {
    try {
      await navigator.clipboard.writeText(CONFIG_SNIPPET);
    } catch {
      // Clipboard ignored
    }
    setCopiedSnippet(true);
    window.setTimeout(() => setCopiedSnippet(false), 1800);
  };

  const handleUpdatePassword = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setPasswordStatus(null);

    if (!currentPassword || newPassword.length < 8) {
      setPasswordStatus({
        ok: false,
        text: 'Introduce la contraseña actual y una nueva de al menos 8 caracteres.',
      });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setPasswordStatus({ ok: false, text: 'Las contraseñas nuevas no coinciden.' });
      return;
    }

    setSavingPassword(true);
    try {
      const res = await fetch('/api/auth/password', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      if (res.status === 401 && res.headers.get('content-type')?.includes('json')) {
        const errData = (await res.json()) as { error?: string };
        setPasswordStatus({ ok: false, text: errData.error || 'Contraseña actual incorrecta.' });
        return;
      }
      const data = (await res.json()) as { ok?: boolean; message?: string; error?: string };
      if (!res.ok) {
        setPasswordStatus({ ok: false, text: data.error || 'No se pudo actualizar.' });
        return;
      }
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setPasswordStatus({ ok: true, text: data.message || 'Contraseña actualizada.' });
    } catch {
      setPasswordStatus({ ok: false, text: 'Error de conexión con el servidor.' });
    } finally {
      setSavingPassword(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090C12] text-[#E6EBF2] flex flex-col">
      <header className="sticky top-0 z-30 bg-[#090C12]/95 backdrop-blur-md border-b border-white/[0.08]">
        <div className="max-w-[1280px] mx-auto px-5 sm:px-8 h-16 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <span className="font-display text-lg font-bold tracking-tight text-[#F4F7FB] whitespace-nowrap shrink-0">
              Galaxy Network
            </span>
            <span aria-hidden="true" className="text-slate-600 hidden sm:inline">
              /
            </span>
            <span className="text-sm text-slate-400 truncate hidden sm:inline">
              Panel de sanciones
            </span>
          </div>

          <nav aria-label="Secciones del panel" className="flex items-center gap-1 sm:gap-2">
            {(
              [
                { id: 'sanciones', label: 'Sanciones' },
                { id: 'conexion', label: 'AdvancedBan' },
                { id: 'cuenta', label: 'Cuenta' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 text-xs sm:text-sm font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 min-h-[38px] ${
                  activeTab === tab.id
                    ? 'bg-[#182032] text-[#F8FAFC]'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <span className="hidden md:inline text-xs text-slate-400 font-mono truncate max-w-[140px]">
              {session.username}
            </span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-white/[0.12] text-slate-200 hover:bg-white/[0.05] transition-colors cursor-pointer whitespace-nowrap shrink-0 min-h-[38px]"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Cerrar sesión</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1280px] w-full mx-auto px-5 sm:px-8 py-8 sm:py-10">
        {activeTab === 'sanciones' && (
          <>
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-5 mb-8">
              <div>
                <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[#F8FAFC]">
                  Registro de sanciones
                </h1>
                <p className="text-sm text-slate-400 mt-1">
                  {isImportMode
                    ? `Mostrando archivo importado: ${importedFileName}`
                    : connected
                      ? 'Conectado a AdvancedBan en modo solo lectura'
                      : configured
                        ? 'Sin respuesta de MySQL en este momento'
                        : 'Pendiente de vincular MySQL de AdvancedBan'}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs sm:text-sm font-medium rounded-md border border-white/[0.12] bg-[#101520] text-slate-200 hover:bg-[#161D2C] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
                >
                  <Upload className="w-4 h-4" aria-hidden="true" />
                  Importar CSV / JSON
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,.json,text/csv,application/json"
                  onChange={handleFileChange}
                  className="hidden"
                />

                {isImportMode && (
                  <button
                    type="button"
                    onClick={() => {
                      setImportedRecords(null);
                      setImportedFileName('');
                      setImportError('');
                      setPage(1);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs sm:text-sm font-medium text-slate-300 hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap min-h-[40px]"
                  >
                    <X className="w-4 h-4" aria-hidden="true" />
                    Volver a vivo
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => setActiveTab('conexion')}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs sm:text-sm font-semibold rounded-md bg-[#E5A336] text-[#090C12] hover:bg-[#F0B44D] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
                >
                  <Database className="w-4 h-4" aria-hidden="true" />
                  Configurar MySQL
                </button>
              </div>
            </div>

            {importError && (
              <p role="alert" className="mb-6 text-sm text-amber-300 bg-[#101520] border border-amber-400/25 rounded-md px-4 py-3">
                {importError}
              </p>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-white/[0.08] divide-y sm:divide-y-0 sm:divide-x divide-white/[0.08] mb-8">
              {[
                { label: 'Total', value: displayCounts.total },
                { label: 'Activas', value: displayCounts.active },
                { label: 'Baneos', value: displayCounts.bans },
                { label: 'Mutes', value: displayCounts.mutes },
                { label: 'Advertencias', value: displayCounts.warnings },
                { label: 'Expulsiones', value: displayCounts.kicks },
              ].map((metric) => (
                <div key={metric.label} className="py-4 px-3 sm:px-5 first:sm:pl-0 last:sm:pr-0">
                  <p className="text-xs text-slate-400 mb-1">{metric.label}</p>
                  <p className="font-mono text-xl font-medium text-[#F8FAFC] tabular-nums">
                    {metric.value.toLocaleString('es-ES')}
                  </p>
                </div>
              ))}
            </div>

            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-6">
              <div className="relative flex-1 max-w-md">
                <Search
                  className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Buscar jugador, staff o motivo..."
                  aria-label="Buscar sanciones"
                  className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#101520] border border-white/[0.1] rounded-md text-[#F8FAFC] placeholder:text-slate-500 focus:border-[#E5A336] transition-colors"
                />
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <div
                  role="tablist"
                  aria-label="Filtrar por estado"
                  className="inline-flex items-center p-1 bg-[#101520] border border-white/[0.08] rounded-md"
                >
                  {(
                    [
                      { id: 'all', label: 'Todas' },
                      { id: 'active', label: 'Activas' },
                      { id: 'history', label: 'Historial' },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      role="tab"
                      type="button"
                      aria-selected={statusFilter === tab.id}
                      onClick={() => {
                        setStatusFilter(tab.id);
                        setPage(1);
                      }}
                      className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap min-h-[34px] ${
                        statusFilter === tab.id
                          ? 'bg-[#1D2638] text-[#F8FAFC]'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <select
                  aria-label="Filtrar por tipo de sanción"
                  value={typeFilter}
                  onChange={(e) => {
                    setTypeFilter(e.target.value as PunishmentTypeFilter);
                    setPage(1);
                  }}
                  className="px-3 py-2 text-xs font-medium bg-[#101520] border border-white/[0.1] rounded-md text-slate-200 focus:border-[#E5A336] min-h-[40px]"
                >
                  <option value="all" className="bg-[#101520]">Todos los tipos</option>
                  <option value="ban" className="bg-[#101520]">Baneos</option>
                  <option value="mute" className="bg-[#101520]">Mutes</option>
                  <option value="warning" className="bg-[#101520]">Advertencias</option>
                  <option value="kick" className="bg-[#101520]">Expulsiones</option>
                </select>

                {!isImportMode && (
                  <button
                    type="button"
                    onClick={() => setRefreshTick((t) => t + 1)}
                    aria-label="Actualizar sanciones"
                    className="inline-flex items-center justify-center w-10 h-10 rounded-md border border-white/[0.1] bg-[#101520] text-slate-300 hover:text-[#F8FAFC] hover:bg-[#161D2C] transition-colors cursor-pointer"
                  >
                    <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
                  </button>
                )}

                {displayItems.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      exportPunishmentsCsv(isImportMode ? importedFiltered : displayItems)
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-white/[0.1] bg-[#101520] text-slate-200 hover:bg-[#161D2C] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Exportar CSV
                  </button>
                )}
              </div>
            </div>

            <div className="bg-[#101520] border border-white/[0.08] rounded-lg overflow-hidden">
              {loading ? (
                <div className="divide-y divide-white/[0.06]">
                  {Array.from({ length: 6 }).map((_, idx) => (
                    <div key={idx} className="h-14 px-5 flex items-center gap-4 animate-pulse">
                      <div className="h-3.5 w-28 bg-white/[0.06] rounded" />
                      <div className="h-3.5 w-20 bg-white/[0.06] rounded" />
                      <div className="h-3.5 flex-1 max-w-xs bg-white/[0.06] rounded" />
                      <div className="h-3.5 w-24 bg-white/[0.06] rounded hidden sm:block" />
                    </div>
                  ))}
                </div>
              ) : displayItems.length === 0 ? (
                <div className="py-16 px-6 text-center max-w-lg mx-auto">
                  <Database className="w-8 h-8 text-[#E5A336]/80 mx-auto mb-4" aria-hidden="true" />
                  <h2 className="font-display text-xl font-bold text-[#F8FAFC] mb-2">
                    {!isImportMode && !configured
                      ? 'Conecta AdvancedBan para cargar datos'
                      : !isImportMode && !connected
                        ? 'No se pudo leer MySQL'
                        : 'Sin resultados para este filtro'}
                  </h2>
                  <p className="text-sm text-slate-400 leading-relaxed mb-6">
                    {!isImportMode && apiMessage
                      ? apiMessage
                      : 'Ajusta la búsqueda o importa un archivo exportado de AdvancedBan desde phpMyAdmin.'}
                  </p>
                  {!isImportMode && !connected && (
                    <div className="flex flex-wrap items-center justify-center gap-3">
                      <button
                        type="button"
                        onClick={() => setActiveTab('conexion')}
                        className="px-4 py-2.5 text-sm font-semibold rounded-md bg-[#E5A336] text-[#090C12] hover:bg-[#F0B44D] transition-colors cursor-pointer"
                      >
                        Ver configuración
                      </button>
                      <button
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="px-4 py-2.5 text-sm font-medium rounded-md border border-white/[0.12] text-slate-200 hover:bg-white/[0.04] transition-colors cursor-pointer"
                      >
                        Importar CSV / JSON
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-white/[0.08] text-xs text-slate-400">
                          <th className="py-3 px-5 font-medium">Jugador</th>
                          <th className="py-3 px-4 font-medium">Tipo</th>
                          <th className="py-3 px-4 font-medium">Motivo</th>
                          <th className="py-3 px-4 font-medium hidden md:table-cell">Staff</th>
                          <th className="py-3 px-4 font-medium hidden sm:table-cell">Fecha</th>
                          <th className="py-3 px-5 font-medium text-right">Estado</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.06] text-sm">
                        {displayItems.map((row) => (
                          <tr
                            key={`${row.id}-${row.start}-${row.name}`}
                            onClick={() => setSelectedRecord(row)}
                            className="hover:bg-white/[0.03] transition-colors cursor-pointer"
                          >
                            <td className="py-3.5 px-5 font-medium text-[#F8FAFC] whitespace-nowrap">
                              <div className="flex items-center gap-3">
                                <span
                                  aria-hidden="true"
                                  className="w-7 h-7 rounded bg-[#1B2436] text-[#F8D591] text-xs font-mono font-medium inline-flex items-center justify-center shrink-0"
                                >
                                  {row.name.slice(0, 1).toUpperCase()}
                                </span>
                                <span className="truncate max-w-[160px]">{row.name}</span>
                              </div>
                            </td>
                            <td className="py-3.5 px-4 whitespace-nowrap text-slate-200">
                              <span className="inline-flex items-center gap-1.5">
                                <TypeIcon punishmentType={row.punishmentType} />
                                {formatPunishmentType(row.punishmentType)}
                              </span>
                            </td>
                            <td className="py-3.5 px-4 text-slate-300 max-w-[260px] truncate">
                              {row.reason}
                            </td>
                            <td className="py-3.5 px-4 text-slate-400 hidden md:table-cell whitespace-nowrap">
                              {row.operator}
                            </td>
                            <td className="py-3.5 px-4 text-slate-400 hidden sm:table-cell whitespace-nowrap font-mono text-xs tabular-nums">
                              {formatDateTime(row.start)}
                            </td>
                            <td className="py-3.5 px-5 text-right whitespace-nowrap text-xs tabular-nums">
                              {row.active ? (
                                <span className="text-[#F8D591] font-medium">
                                  {formatRemaining(row.end, true)}
                                </span>
                              ) : (
                                <span className="text-slate-500">Finalizada</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {totalPages > 1 && (
                    <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-t border-white/[0.08] text-xs text-slate-400 tabular-nums">
                      <span>
                        Página {safePage} de {totalPages} · {displayTotal.toLocaleString('es-ES')} registros
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={safePage <= 1}
                          onClick={() => setPage((p) => Math.max(1, p - 1))}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-white/[0.1] text-slate-200 hover:bg-white/[0.04] disabled:opacity-40 cursor-pointer"
                        >
                          <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                          Anterior
                        </button>
                        <button
                          type="button"
                          disabled={safePage >= totalPages}
                          onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-white/[0.1] text-slate-200 hover:bg-white/[0.04] disabled:opacity-40 cursor-pointer"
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
          </>
        )}

        {activeTab === 'conexion' && (
          <div className="max-w-3xl space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-white/[0.08]">
              <div>
                <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#F8FAFC]">
                  Conexión con AdvancedBan
                </h1>
                <p className="text-sm text-slate-400 mt-1">
                  Lee directamente las tablas <span className="font-mono text-slate-300">Punishments</span> y <span className="font-mono text-slate-300">PunishmentHistory</span> mediante MySQL en modo solo lectura.
                </p>
              </div>
              <button
                type="button"
                onClick={handleTestConnection}
                disabled={testingConnection}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold rounded-md bg-[#E5A336] text-[#090C12] hover:bg-[#F0B44D] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap self-start sm:self-auto"
              >
                {testingConnection ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                    Probando...
                  </>
                ) : (
                  <>
                    <RefreshCw className="w-4 h-4" aria-hidden="true" />
                    Probar conexión
                  </>
                )}
              </button>
            </div>

            {connectionFeedback && (
              <div
                className={`p-4 rounded-md border text-sm ${
                  connectionFeedback.ok
                    ? 'bg-[#101520] border-[#E5A336]/40 text-[#F8D591]'
                    : 'bg-[#101520] border-white/[0.12] text-slate-300'
                }`}
              >
                {connectionFeedback.text}
              </div>
            )}

            <div className="bg-[#101520] border border-white/[0.08] rounded-lg p-6 space-y-4">
              <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">
                1. Activa MySQL en tu plugin AdvancedBan
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Crea una base de datos MySQL en tu hosting y un usuario con permiso <span className="font-mono text-slate-200">SELECT</span> para esta web. Luego pega esta configuración en el plugin y reinicia el servidor de Minecraft.
              </p>
              <div className="relative bg-[#090C12] border border-white/[0.1] rounded-md p-4">
                <pre className="font-mono text-xs text-slate-200 overflow-x-auto leading-relaxed">
                  {CONFIG_SNIPPET}
                </pre>
                <button
                  type="button"
                  onClick={handleCopySnippet}
                  className="mt-3 sm:mt-0 sm:absolute sm:top-3 sm:right-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-[#182032] text-slate-200 hover:text-[#F8D591] cursor-pointer"
                >
                  {copiedSnippet ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#E5A336]" aria-hidden="true" />
                      Copiado
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      Copiar
                    </>
                  )}
                </button>
              </div>
            </div>

            <div className="bg-[#101520] border border-white/[0.08] rounded-lg p-6 space-y-5">
              <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">
                2. Configura los secretos del servidor (Ajustes → Secrets)
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Todas las credenciales se leen únicamente en el servidor y nunca llegan al navegador.
              </p>
              {ENV_GROUPS.map((group) => (
                <div key={group.title}>
                  <p className="text-xs font-medium text-slate-400 mb-2">{group.title}</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-xs text-[#F8D591] bg-[#090C12] border border-white/[0.1] rounded-md p-4">
                    {group.vars.map((name) => (
                      <span key={name}>{name}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'cuenta' && (
          <div className="max-w-xl space-y-6">
            <div className="pb-6 border-b border-white/[0.08]">
              <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#F8FAFC]">
                Cuenta de administrador
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Sesión activa como <span className="font-mono text-slate-200">{session.username}</span>.
              </p>
            </div>

            <div className="bg-[#101520] border border-white/[0.08] rounded-lg p-6 space-y-4">
              <div className="flex items-start gap-3">
                <ShieldCheck className="w-5 h-5 text-[#E5A336] shrink-0 mt-0.5" aria-hidden="true" />
                <div className="text-sm text-slate-300 leading-relaxed">
                  <p className="font-semibold text-[#F8FAFC] mb-1">
                    Origen de credenciales: {session.source === 'env' ? 'Variables de entorno (Secrets)' : 'Configuración inicial del panel'}
                  </p>
                  <p className="text-slate-400">
                    {session.source === 'env'
                      ? 'Para cambiar tu usuario o contraseña, edita ADMIN_USERNAME y ADMIN_PASSWORD en Ajustes → Secrets.'
                      : 'La contraseña se almacena protegida mediante hash en el servidor. Puedes cambiarla a continuación.'}
                  </p>
                </div>
              </div>
            </div>

            {session.source === 'setup' && (
              <form
                onSubmit={handleUpdatePassword}
                noValidate
                className="bg-[#101520] border border-white/[0.08] rounded-lg p-6 space-y-4"
              >
                <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">
                  Cambiar contraseña
                </h2>

                <div>
                  <label htmlFor="cur-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Contraseña actual
                  </label>
                  <input
                    id="cur-pass"
                    type="password"
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] focus:border-[#E5A336]"
                  />
                </div>

                <div>
                  <label htmlFor="next-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Nueva contraseña
                  </label>
                  <input
                    id="next-pass"
                    type="password"
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Mínimo 8 caracteres"
                    className="w-full px-3.5 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] focus:border-[#E5A336]"
                  />
                </div>

                <div>
                  <label htmlFor="confirm-next-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Confirmar nueva contraseña
                  </label>
                  <input
                    id="confirm-next-pass"
                    type="password"
                    autoComplete="new-password"
                    value={confirmNewPassword}
                    onChange={(e) => setConfirmNewPassword(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] focus:border-[#E5A336]"
                  />
                </div>

                {passwordStatus && (
                  <p className={`text-sm ${passwordStatus.ok ? 'text-[#F8D591]' : 'text-red-300'}`}>
                    {passwordStatus.text}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={savingPassword}
                  className="px-5 py-2.5 text-sm font-semibold rounded-md bg-[#E5A336] text-[#090C12] hover:bg-[#F0B44D] disabled:opacity-60 transition-colors cursor-pointer"
                >
                  {savingPassword ? 'Guardando...' : 'Actualizar contraseña'}
                </button>
              </form>
            )}
          </div>
        )}
      </main>

      {selectedRecord && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="detail-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
          onClick={() => setSelectedRecord(null)}
        >
          <div
            className="w-full max-w-lg bg-[#101520] border border-white/[0.12] rounded-lg p-6 sm:p-7 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 mb-6">
              <div>
                <p className="text-xs text-slate-400 font-mono tabular-nums mb-1">
                  Sanción #{selectedRecord.id}
                </p>
                <h2
                  id="detail-modal-title"
                  className="font-display text-2xl font-bold text-[#F8FAFC]"
                >
                  {selectedRecord.name}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setSelectedRecord(null)}
                aria-label="Cerrar detalle"
                className="p-2 text-slate-400 hover:text-[#F8FAFC] cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <dl className="grid grid-cols-2 gap-x-6 gap-y-5 text-sm border-y border-white/[0.08] py-5 mb-5">
              <div>
                <dt className="text-xs text-slate-400 mb-1">Tipo</dt>
                <dd className="text-[#F8FAFC] font-medium inline-flex items-center gap-1.5">
                  <TypeIcon punishmentType={selectedRecord.punishmentType} />
                  {formatPunishmentType(selectedRecord.punishmentType)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Estado</dt>
                <dd className="text-[#F8FAFC] font-medium inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[#E5A336]" aria-hidden="true" />
                  {formatRemaining(selectedRecord.end, selectedRecord.active)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Staff responsable</dt>
                <dd className="text-slate-200">{selectedRecord.operator}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Duración</dt>
                <dd className="text-slate-200 tabular-nums">
                  {formatDuration(
                    selectedRecord.start,
                    selectedRecord.end,
                    selectedRecord.punishmentType
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Aplicada</dt>
                <dd className="font-mono text-xs text-slate-300 tabular-nums">
                  {formatDateTime(selectedRecord.start)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-400 mb-1">Expira</dt>
                <dd className="font-mono text-xs text-slate-300 tabular-nums">
                  {selectedRecord.end === -1
                    ? 'No expira'
                    : formatDateTime(selectedRecord.end)}
                </dd>
              </div>
            </dl>

            <div>
              <p className="text-xs text-slate-400 mb-1.5">Motivo registrado</p>
              <p className="text-sm text-slate-200 leading-relaxed bg-[#090C12] border border-white/[0.08] rounded-md p-4">
                {selectedRecord.reason}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
