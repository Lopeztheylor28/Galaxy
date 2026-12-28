import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  Ban,
  Bell,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Database,
  Download,
  Loader2,
  LogOut,
  Megaphone,
  MicOff,
  Plus,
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
  formatPunishmentType,
  formatRemaining,
  formatRoleLabel,
  getRoleBadgeClass,
  getRoleDotClass,
  getTypeCategory,
  parseAdvancedBanExport,
  type PunishmentCounts,
  type PunishmentRecord,
  type PunishmentStatusFilter,
  type PunishmentTypeFilter,
} from '../utils/punishments';
import { useOnlineStatus } from '../hooks/useOnlineStatus';
import type { AuthSession } from './LoginScreen';
import { AnnouncementsTab } from './AnnouncementsTab';
import { AuditLogTab } from './AuditLogTab';
import { MetricsTab } from './MetricsTab';
import { PlayerProfileModal } from './PlayerProfileModal';
import { CreatePunishmentModal, PunishmentDetailModal } from './PunishmentModals';
import { PWAInstallButton } from './PWAInstallButton';
import { RequestsTab } from './RequestsTab';
import { TeamTab } from './TeamTab';

type PanelTab =
  | 'sanciones'
  | 'solicitudes'
  | 'anuncios'
  | 'metricas'
  | 'auditoria'
  | 'equipo'
  | 'conexion'
  | 'cuenta';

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
  Username: "usuario_advancedban"
  Password: "tu_password_segura"
  Port: 3306`;

const ENV_GROUPS = [
  {
    title: 'Conexión MySQL (AdvancedBan y cuentas de staff)',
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
    title: 'Cuenta de dueño principal',
    vars: ['ADMIN_USERNAME', 'ADMIN_PASSWORD'],
  },
];

function TypeIcon({ punishmentType }: { punishmentType: string }) {
  const cat = getTypeCategory(punishmentType);
  if (cat === 'mute') return <MicOff className="w-3.5 h-3.5 text-sky-300 shrink-0" aria-hidden="true" />;
  if (cat === 'warning') return <AlertTriangle className="w-3.5 h-3.5 text-amber-300 shrink-0" aria-hidden="true" />;
  if (cat === 'kick') return <LogOut className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />;
  return <Ban className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />;
}

export function SanctionsPanel({ session, onUnauthorized, onLogout }: SanctionsPanelProps) {
  const isOnline = useOnlineStatus();
  const isOwner = session.role === 'owner';
  const isSupervisor = session.role === 'owner' || session.role === 'senior';
  const canModerate = isSupervisor || session.role === 'mod';
  const roleLabel = formatRoleLabel(session.role);
  const [activeTab, setActiveTab] = useState<PanelTab>('sanciones');
  const [searchInput, setSearchInput] = useState('');
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<PunishmentStatusFilter>('all');
  const [typeFilter, setTypeFilter] = useState<PunishmentTypeFilter>('all');
  const [page, setPage] = useState(1);
  const [createOpen, setCreateOpen] = useState(false);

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
  const [profilePlayer, setProfilePlayer] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [requestsRefreshTick, setRequestsRefreshTick] = useState(0);
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  const [unreadAnnouncements, setUnreadAnnouncements] = useState(0);
  const [pendingRequests, setPendingRequests] = useState(0);
  const [bannerDismissed, setBannerDismissed] = useState(false);
  const [requestNotice, setRequestNotice] = useState('');

  const [testingConnection, setTestingConnection] = useState(false);
  const [connectionFeedback, setConnectionFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [passwordStatus, setPasswordStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [savingPassword, setSavingPassword] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const navTabs: Array<{ id: PanelTab; label: string; badge?: number }> = isOwner
    ? [
        { id: 'sanciones', label: 'Sanciones' },
        { id: 'solicitudes', label: 'Solicitudes', badge: pendingRequests },
        { id: 'anuncios', label: 'Anuncios', badge: unreadAnnouncements },
        { id: 'metricas', label: 'Métricas' },
        { id: 'auditoria', label: 'Auditoría' },
        { id: 'equipo', label: 'Equipo' },
        { id: 'conexion', label: 'AdvancedBan' },
        { id: 'cuenta', label: 'Cuenta' },
      ]
    : isSupervisor
      ? [
          { id: 'sanciones', label: 'Sanciones' },
          { id: 'solicitudes', label: 'Solicitudes', badge: pendingRequests },
          { id: 'anuncios', label: 'Anuncios', badge: unreadAnnouncements },
          { id: 'metricas', label: 'Métricas' },
          { id: 'auditoria', label: 'Auditoría' },
          { id: 'cuenta', label: 'Cuenta' },
        ]
      : canModerate
        ? [
            { id: 'sanciones', label: 'Sanciones' },
            { id: 'solicitudes', label: 'Solicitudes', badge: pendingRequests },
            { id: 'anuncios', label: 'Anuncios', badge: unreadAnnouncements },
            { id: 'cuenta', label: 'Cuenta' },
          ]
        : [
            { id: 'sanciones', label: 'Sanciones' },
            { id: 'solicitudes', label: 'Mis solicitudes', badge: pendingRequests },
            { id: 'anuncios', label: 'Anuncios', badge: unreadAnnouncements },
            { id: 'cuenta', label: 'Cuenta' },
          ];

  useEffect(() => {
    let cancelled = false;
    const sendHeartbeat = async () => {
      if (document.visibilityState !== 'visible') return;
      try {
        const res = await fetch('/api/auth/heartbeat', {
          method: 'POST',
          headers: { Authorization: `Bearer ${session.token}` },
        });
        if (res.status === 401 && !cancelled) {
          const data = (await res.json().catch(() => ({}))) as { error?: string };
          onUnauthorized(
            data.error ||
              'Se inició sesión en otro dispositivo. Tu sesión anterior fue cerrada por seguridad.'
          );
          return;
        }
        if (res.ok && !cancelled) {
          const data = (await res.json().catch(() => ({}))) as {
            unreadAnnouncements?: number;
            pendingRequests?: number;
          };
          if (typeof data.unreadAnnouncements === 'number') {
            setUnreadAnnouncements(data.unreadAnnouncements);
          }
          if (typeof data.pendingRequests === 'number') {
            setPendingRequests(data.pendingRequests);
          }
        }
      } catch {
        // Ignore transient network errors during heartbeat
      }
    };
    void sendHeartbeat();
    const timer = window.setInterval(() => {
      void sendHeartbeat();
    }, 20_000);
    const onVisible = () => {
      if (document.visibilityState === 'visible') void sendHeartbeat();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [session.token, onUnauthorized]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(searchInput.trim());
      setPage(1);
    }, 280);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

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
          onUnauthorized('Tu sesión ha expirado o fue suspendida. Inicia sesión nuevamente.');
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
      if (res.status === 401) {
        onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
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
    <div className="min-h-screen bg-[#070612] text-[#EDF3FA] flex flex-col">
      <header className="sticky top-0 z-30 bg-[#070612]/95 backdrop-blur-md border-b border-violet-200/[0.1]">
        <div className="max-w-[1280px] mx-auto px-3 sm:px-8">
          <div className="h-14 md:h-16 flex items-center justify-between gap-1.5 sm:gap-4">
            <div className="flex items-center gap-1.5 sm:gap-2.5 min-w-0 shrink-0">
              <img
                src="/assets/aistudio/galaxy_logo_eea1c28f.png"
                alt="Logo de GalaxyMC"
                className="w-9 sm:w-12 h-7 sm:h-9 object-contain shrink-0 drop-shadow-[0_4px_12px_rgba(168,85,247,0.32)]"
              />
              <span className="font-display text-[13px] sm:text-lg font-bold tracking-tight whitespace-nowrap shrink-0">
                <span className="text-[#D8B4FE]">Galaxy</span>{' '}
                <span className="text-[#38BDF8]">Network</span>
              </span>
            </div>

            <nav aria-label="Secciones del panel" className="hidden md:flex items-center gap-0.5 lg:gap-1.5 overflow-x-auto">
              {navTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 lg:px-3 py-1.5 text-xs lg:text-sm font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 min-h-[38px] ${
                    activeTab === tab.id
                      ? 'bg-[#221842] text-[#D8B4FE]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <span>{tab.label}</span>
                  {typeof tab.badge === 'number' && tab.badge > 0 && (
                    <span
                      className={`inline-flex items-center justify-center min-w-[18px] h-[18px] px-1 text-[10px] font-bold rounded-full tabular-nums ${
                        tab.id === 'anuncios'
                          ? 'bg-[#38BDF8] text-slate-950'
                          : 'bg-amber-400 text-slate-950'
                      }`}
                    >
                      {tab.badge > 99 ? '99+' : tab.badge}
                    </span>
                  )}
                </button>
              ))}
            </nav>

            <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
              <span
                title={isOnline ? 'Tu sesión está en línea' : 'Sin conexión a internet'}
                className="inline-flex items-center gap-2 text-xs text-slate-400 whitespace-nowrap"
              >
                <span className="relative flex h-2.5 w-2.5 shrink-0" aria-hidden="true">
                  {isOnline && (
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  )}
                  <span
                    className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                      isOnline ? 'bg-emerald-400' : 'bg-red-500'
                    }`}
                  />
                </span>
                <span className="hidden xl:inline-flex items-center gap-1.5">
                  <span className="font-mono text-white">{session.username}</span>
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold ${getRoleBadgeClass(session.role)}`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(session.role)}`}
                      aria-hidden="true"
                    />
                    {roleLabel}
                  </span>
                </span>
              </span>
              <button
                type="button"
                onClick={() => setActiveTab('anuncios')}
                aria-label={`Anuncios${unreadAnnouncements > 0 ? ` (${unreadAnnouncements} sin leer)` : ''}`}
                title="Anuncios internos"
                className={`relative inline-flex items-center justify-center w-9 h-9 rounded-md border transition-colors cursor-pointer shrink-0 ${
                  activeTab === 'anuncios'
                    ? 'border-[#A855F7]/50 bg-[#221842] text-[#D8B4FE]'
                    : 'border-violet-200/[0.14] text-slate-200 hover:bg-white/[0.05]'
                }`}
              >
                <Bell className="w-4 h-4" aria-hidden="true" />
                {unreadAnnouncements > 0 && (
                  <span className="absolute -top-1 -right-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-full bg-[#38BDF8] text-slate-950 text-[9px] font-bold tabular-nums shadow">
                    {unreadAnnouncements > 9 ? '9+' : unreadAnnouncements}
                  </span>
                )}
              </button>
              <PWAInstallButton compact />
              <button
                type="button"
                onClick={onLogout}
                aria-label="Cerrar sesión"
                className="inline-flex items-center gap-1.5 px-2 sm:px-3 py-2 text-xs font-medium rounded-md border border-violet-200/[0.14] text-slate-200 hover:bg-white/[0.05] transition-colors cursor-pointer whitespace-nowrap shrink-0 min-h-[36px] sm:min-h-[38px]"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Salir</span>
              </button>
            </div>
          </div>

          <nav
            aria-label="Secciones del panel móvil"
            className="flex md:hidden items-center gap-1.5 overflow-x-auto py-2 border-t border-violet-200/[0.08]"
          >
            {navTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 min-h-[34px] ${
                  activeTab === tab.id
                    ? 'bg-[#221842] text-[#D8B4FE]'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <span>{tab.label}</span>
                {typeof tab.badge === 'number' && tab.badge > 0 && (
                  <span
                    className={`inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 text-[9px] font-bold rounded-full tabular-nums ${
                      tab.id === 'anuncios'
                        ? 'bg-[#38BDF8] text-slate-950'
                        : 'bg-amber-400 text-slate-950'
                    }`}
                  >
                    {tab.badge > 99 ? '99+' : tab.badge}
                  </span>
                )}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="flex-1 max-w-[1280px] w-full mx-auto px-5 sm:px-8 py-8 sm:py-10">
        {unreadAnnouncements > 0 && activeTab !== 'anuncios' && !bannerDismissed && (
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg bg-[#130E29] border border-[#38BDF8]/35">
            <div className="flex items-center gap-2.5 text-sm text-slate-200">
              <Megaphone className="w-4 h-4 text-[#38BDF8] shrink-0" aria-hidden="true" />
              <span>
                Tienes <strong className="text-white tabular-nums">{unreadAnnouncements}</strong>{' '}
                {unreadAnnouncements === 1 ? 'anuncio nuevo sin leer' : 'anuncios nuevos sin leer'}.
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setActiveTab('anuncios')}
                className="px-3 py-1.5 text-xs font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] cursor-pointer"
              >
                Ver anuncios
              </button>
              <button
                type="button"
                onClick={() => setBannerDismissed(true)}
                aria-label="Ocultar aviso"
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {activeTab === 'sanciones' && (
          <>
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-5 mb-8">
              <div>
                <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                  Registro de sanciones
                </h1>
                <p className="text-sm text-slate-400 mt-1">
                  {isImportMode
                    ? `Mostrando archivo importado: ${importedFileName}`
                    : connected
                      ? 'Conectado en vivo con AdvancedBan'
                      : configured
                        ? 'Sin respuesta de MySQL en este momento'
                        : 'Pendiente de vincular MySQL de AdvancedBan'}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                {isOwner && (
                  <>
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs sm:text-sm font-medium rounded-md border border-violet-200/[0.14] bg-[#0F0B1F] text-slate-200 hover:bg-[#1B1433] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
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
                  </>
                )}

                {isImportMode && (
                  <button
                    type="button"
                    onClick={() => {
                      setImportedRecords(null);
                      setImportedFileName('');
                      setImportError('');
                      setPage(1);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs sm:text-sm font-medium text-slate-300 hover:text-white cursor-pointer whitespace-nowrap min-h-[40px]"
                  >
                    <X className="w-4 h-4" aria-hidden="true" />
                    Volver a vivo
                  </button>
                )}

                {!isImportMode && (
                  <button
                    type="button"
                    onClick={() => {
                      setRequestNotice('');
                      setCreateOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs sm:text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] transition-colors cursor-pointer whitespace-nowrap min-h-[40px]"
                  >
                    <Plus className="w-4 h-4" aria-hidden="true" />
                    {canModerate ? 'Nueva sanción' : 'Solicitar sanción'}
                  </button>
                )}
              </div>
            </div>

            {requestNotice && (
              <p role="status" className="mb-6 text-sm text-[#7DD3FC] bg-[#0F0B1F] border border-[#38BDF8]/30 rounded-md px-4 py-3">
                {requestNotice}
              </p>
            )}

            {importError && (
              <p role="alert" className="mb-6 text-sm text-sky-200 bg-[#0F0B1F] border border-[#A855F7]/30 rounded-md px-4 py-3">
                {importError}
              </p>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-violet-200/[0.1] divide-y sm:divide-y-0 sm:divide-x divide-violet-200/[0.1] mb-8">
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
                  <p className="font-mono text-xl font-medium text-white tabular-nums">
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
                  className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#0F0B1F] border border-violet-200/[0.12] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] transition-colors"
                />
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <div
                  role="tablist"
                  aria-label="Filtrar por estado"
                  className="inline-flex items-center p-1 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-md"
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
                          ? 'bg-[#221842] text-[#D8B4FE]'
                          : 'text-slate-400 hover:text-white'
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
                  className="px-3 py-2 text-xs font-medium bg-[#0F0B1F] border border-violet-200/[0.12] rounded-md text-slate-200 focus:border-[#A855F7] min-h-[40px]"
                >
                  <option value="all" className="bg-[#0F0B1F]">Todos los tipos</option>
                  <option value="ban" className="bg-[#0F0B1F]">Baneos</option>
                  <option value="mute" className="bg-[#0F0B1F]">Mutes</option>
                  <option value="warning" className="bg-[#0F0B1F]">Advertencias</option>
                  <option value="kick" className="bg-[#0F0B1F]">Expulsiones</option>
                </select>

                {!isImportMode && (
                  <button
                    type="button"
                    onClick={() => setRefreshTick((t) => t + 1)}
                    aria-label="Actualizar sanciones"
                    className="inline-flex items-center justify-center w-10 h-10 rounded-md border border-violet-200/[0.12] bg-[#0F0B1F] text-slate-300 hover:text-white hover:bg-[#1B1433] transition-colors cursor-pointer"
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
                      <div className="h-3.5 w-20 bg-violet-200/[0.08] rounded" />
                      <div className="h-3.5 flex-1 max-w-xs bg-violet-200/[0.08] rounded" />
                      <div className="h-3.5 w-24 bg-violet-200/[0.08] rounded hidden sm:block" />
                    </div>
                  ))}
                </div>
              ) : displayItems.length === 0 ? (
                <div className="py-16 px-6 text-center max-w-lg mx-auto">
                  <Database className="w-8 h-8 text-[#A855F7]/85 mx-auto mb-4" aria-hidden="true" />
                  <h2 className="font-display text-xl font-bold text-white mb-2">
                    {!isImportMode && !configured
                      ? 'Conecta AdvancedBan para cargar datos'
                      : !isImportMode && !connected
                        ? 'No se pudo leer MySQL'
                        : 'Sin resultados para este filtro'}
                  </h2>
                  <p className="text-sm text-slate-400 leading-relaxed mb-6">
                    {!isImportMode && apiMessage
                      ? apiMessage
                      : 'Ajusta la búsqueda o los filtros para ver otros registros.'}
                  </p>
                  {isOwner && !isImportMode && !connected && (
                    <button
                      type="button"
                      onClick={() => setActiveTab('conexion')}
                      className="px-4 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] transition-colors cursor-pointer"
                    >
                      Ver configuración
                    </button>
                  )}
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-violet-200/[0.08] text-xs text-slate-400">
                          <th className="py-3 px-5 font-medium">Jugador</th>
                          <th className="py-3 px-4 font-medium">Tipo</th>
                          <th className="py-3 px-4 font-medium">Motivo</th>
                          <th className="py-3 px-4 font-medium hidden md:table-cell">Staff</th>
                          <th className="py-3 px-4 font-medium hidden sm:table-cell">Fecha</th>
                          <th className="py-3 px-5 font-medium text-right">Estado</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-violet-200/[0.06] text-sm">
                        {displayItems.map((row) => (
                          <tr
                            key={`${row.id}-${row.start}-${row.name}`}
                            onClick={() => setSelectedRecord(row)}
                            className="hover:bg-violet-200/[0.03] transition-colors cursor-pointer"
                          >
                            <td className="py-3.5 px-5 font-medium text-white whitespace-nowrap">
                              <div className="flex items-center gap-3">
                                <span
                                  aria-hidden="true"
                                  className="w-7 h-7 rounded bg-[#1E153D] text-[#C084FC] text-xs font-mono font-medium inline-flex items-center justify-center shrink-0"
                                >
                                  {row.name.slice(0, 1).toUpperCase()}
                                </span>
                                {!isImportMode && /^[a-zA-Z0-9_]{3,16}$/.test(row.name) ? (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setProfilePlayer(row.name);
                                    }}
                                    title={`Ver ficha completa de ${row.name}`}
                                    className="truncate max-w-[160px] text-left hover:text-[#7DD3FC] hover:underline underline-offset-2 transition-colors cursor-pointer"
                                  >
                                    {row.name}
                                  </button>
                                ) : (
                                  <span className="truncate max-w-[160px]">{row.name}</span>
                                )}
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
                                <span className="text-[#7DD3FC] font-medium">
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
                    <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-t border-violet-200/[0.08] text-xs text-slate-400 tabular-nums">
                      <span>
                        Página {safePage} de {totalPages} · {displayTotal.toLocaleString('es-ES')} registros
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
          </>
        )}

        {activeTab === 'metricas' && isSupervisor && (
          <MetricsTab token={session.token} onUnauthorized={onUnauthorized} />
        )}

        {activeTab === 'solicitudes' && (
          <RequestsTab
            token={session.token}
            currentRole={session.role}
            onUnauthorized={onUnauthorized}
            onPendingChange={setPendingRequests}
            onOpenNewRequest={() => setCreateOpen(true)}
            onViewPlayer={(name) => setProfilePlayer(name)}
            onPunishmentChanged={() => setRefreshTick((t) => t + 1)}
            refreshSignal={requestsRefreshTick}
          />
        )}

        {activeTab === 'anuncios' && (
          <AnnouncementsTab
            token={session.token}
            currentUsername={session.username}
            currentRole={session.role}
            onUnauthorized={onUnauthorized}
            onUnreadChange={setUnreadAnnouncements}
          />
        )}

        {activeTab === 'auditoria' && isSupervisor && (
          <AuditLogTab token={session.token} onUnauthorized={onUnauthorized} />
        )}

        {activeTab === 'equipo' && isOwner && (
          <TeamTab token={session.token} onUnauthorized={onUnauthorized} />
        )}

        {activeTab === 'conexion' && isOwner && (
          <div className="max-w-3xl space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-violet-200/[0.1]">
              <div>
                <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
                  Conexión con AdvancedBan
                </h1>
                <p className="text-sm text-slate-400 mt-1">
                  Lee las tablas <span className="font-mono text-slate-200">Punishments</span> y <span className="font-mono text-slate-200">PunishmentHistory</span> sin duplicar sanciones activas.
                </p>
              </div>
              <button
                type="button"
                onClick={handleTestConnection}
                disabled={testingConnection}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap self-start sm:self-auto"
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
                    ? 'bg-[#0F0B1F] border-[#A855F7]/40 text-[#7DD3FC]'
                    : 'bg-[#0F0B1F] border-white/[0.12] text-slate-300'
                }`}
              >
                {connectionFeedback.text}
              </div>
            )}

            <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-4">
              <h2 className="font-display text-lg font-semibold text-white">
                1. Configuración en AdvancedBan
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Asegúrate de tener MySQL activado en <span className="font-mono text-slate-200">plugins/AdvancedBan/config.yml</span>.
              </p>
              <div className="relative bg-[#070612] border border-violet-200/[0.12] rounded-md p-4">
                <pre className="font-mono text-xs text-slate-200 overflow-x-auto leading-relaxed">
                  {CONFIG_SNIPPET}
                </pre>
                <button
                  type="button"
                  onClick={handleCopySnippet}
                  className="mt-3 sm:mt-0 sm:absolute sm:top-3 sm:right-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-[#1B1433] text-slate-200 hover:text-[#D8B4FE] cursor-pointer"
                >
                  {copiedSnippet ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#A855F7]" aria-hidden="true" />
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

            <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-5">
              <h2 className="font-display text-lg font-semibold text-white">
                2. Variables del servidor (Railway → Variables)
              </h2>
              {ENV_GROUPS.map((group) => (
                <div key={group.title}>
                  <p className="text-xs font-medium text-slate-400 mb-2">{group.title}</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-xs text-[#7DD3FC] bg-[#070612] border border-violet-200/[0.12] rounded-md p-4">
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
            <div className="pb-6 border-b border-violet-200/[0.1]">
              <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
                Mi cuenta
              </h1>
              <p className="text-sm text-slate-400 mt-1 flex flex-wrap items-center gap-2">
                <span className="relative flex h-2.5 w-2.5 shrink-0" aria-hidden="true">
                  {isOnline && (
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  )}
                  <span
                    className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                      isOnline ? 'bg-emerald-400' : 'bg-red-500'
                    }`}
                  />
                </span>
                <span className={isOnline ? 'text-emerald-300 font-medium' : 'text-red-300 font-medium'}>
                  {isOnline ? 'En línea' : 'Sin conexión'}
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="inline-flex flex-wrap items-center gap-2">
                  Sesión activa como <span className="font-mono text-white">{session.username}</span>
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold ${getRoleBadgeClass(session.role)}`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${getRoleDotClass(session.role)}`}
                      aria-hidden="true"
                    />
                    {roleLabel}
                  </span>
                </span>
              </p>
            </div>

            <div className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-4">
              <div className="flex items-start gap-3">
                <ShieldCheck className="w-5 h-5 text-[#A855F7] shrink-0 mt-0.5" aria-hidden="true" />
                <div className="text-sm text-slate-300 leading-relaxed">
                  <p className="font-semibold text-white mb-1">
                    {session.source === 'env'
                      ? 'Credenciales configuradas en Railway'
                      : session.source === 'setup'
                        ? 'Cuenta inicial del panel'
                        : 'Cuenta individual de staff'}
                  </p>
                  <p className="text-slate-400">
                    {session.source === 'env'
                      ? 'Para cambiar tu usuario o contraseña principal, edita ADMIN_USERNAME y ADMIN_PASSWORD en Railway → Variables.'
                      : 'Tu contraseña se guarda cifrada mediante hash en el servidor. Puedes cambiarla cuando quieras.'}
                  </p>
                </div>
              </div>
            </div>

            {session.source !== 'env' && (
              <form
                onSubmit={handleUpdatePassword}
                noValidate
                className="bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-4"
              >
                <h2 className="font-display text-lg font-semibold text-white">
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
                    className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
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
                    className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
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
                    className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white focus:border-[#A855F7]"
                  />
                </div>

                {passwordStatus && (
                  <p className={`text-sm ${passwordStatus.ok ? 'text-[#7DD3FC]' : 'text-red-300'}`}>
                    {passwordStatus.text}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={savingPassword}
                  className="px-5 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 transition-colors cursor-pointer"
                >
                  {savingPassword ? 'Guardando...' : 'Actualizar contraseña'}
                </button>
              </form>
            )}
          </div>
        )}
      </main>

      <CreatePunishmentModal
        isOpen={createOpen}
        token={session.token}
        operatorName={session.username}
        mode={canModerate ? 'direct' : 'request'}
        canPermanentBan={isSupervisor}
        onUnauthorized={onUnauthorized}
        onCreated={() => {
          if (canModerate) {
            setRefreshTick((t) => t + 1);
          } else {
            setRequestsRefreshTick((t) => t + 1);
            setPendingRequests((c) => c + 1);
            setRequestNotice('Tu solicitud fue enviada a revisión de un Moderador o Encargado.');
          }
        }}
        onClose={() => setCreateOpen(false)}
      />

      <PunishmentDetailModal
        record={selectedRecord}
        token={session.token}
        canModerate={isSupervisor}
        isImportMode={isImportMode}
        onUnauthorized={onUnauthorized}
        onChanged={(updated) => {
          if (updated) setSelectedRecord(updated);
          setRefreshTick((t) => t + 1);
        }}
        onViewPlayer={(name) => {
          setSelectedRecord(null);
          setProfilePlayer(name);
        }}
        onClose={() => setSelectedRecord(null)}
      />

      <PlayerProfileModal
        playerName={profilePlayer}
        token={session.token}
        onUnauthorized={onUnauthorized}
        onSelectPlayer={(name) => setProfilePlayer(name)}
        onClose={() => setProfilePlayer(null)}
      />
    </div>
  );
}
