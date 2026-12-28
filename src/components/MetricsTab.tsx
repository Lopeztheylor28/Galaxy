import { useEffect, useState } from 'react';
import { BarChart3, Clock, Loader2, RefreshCw, Trophy } from 'lucide-react';
import type { MetricsResponse } from '../utils/punishments';

interface MetricsTabProps {
  token: string;
  onUnauthorized: (notice: string) => void;
}

const RANGE_OPTIONS: Array<{ id: '7d' | '30d' | 'all'; label: string }> = [
  { id: '7d', label: '7 días' },
  { id: '30d', label: '30 días' },
  { id: 'all', label: 'Todo' },
];

export function MetricsTab({ token, onUnauthorized }: MetricsTabProps) {
  const [range, setRange] = useState<'7d' | '30d' | 'all'>('30d');
  const [refreshTick, setRefreshTick] = useState(0);
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<MetricsResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    let cancelled = false;
    const loadMetrics = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch(`/api/metrics?range=${encodeURIComponent(range)}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) {
          onUnauthorized('Tu sesión ha expirado. Inicia sesión nuevamente.');
          return;
        }
        const json = (await res.json()) as MetricsResponse;
        if (cancelled) return;
        setData(json);
        if (!res.ok || !json.connected) {
          setErrorMsg(json.message || 'No se pudieron cargar las métricas en este momento.');
        }
      } catch {
        if (!cancelled) {
          setData(null);
          setErrorMsg('No se pudo contactar con el servidor de métricas.');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void loadMetrics();
    return () => {
      cancelled = true;
    };
  }, [range, refreshTick, token, onUnauthorized]);

  const summary = data?.summary || {
    total: 0,
    bans: 0,
    mutes: 0,
    warnings: 0,
    kicks: 0,
    activeOperators: 0,
  };
  const ranking = data?.ranking || [];
  const daily = data?.daily || [];
  const hourly = data?.hourly || Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 }));
  const topReasons = data?.topReasons || [];

  const maxRankTotal = Math.max(1, ...ranking.map((r) => r.total));
  const maxDaily = Math.max(1, ...daily.map((d) => d.count));
  const maxHourly = Math.max(1, ...hourly.map((h) => h.count));
  const maxReason = Math.max(1, ...topReasons.map((r) => r.count));

  const peakHourEntry = hourly.reduce(
    (best, cur) => (cur.count > best.count ? cur : best),
    { hour: 0, count: 0 }
  );

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-violet-200/[0.1]">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
            Métricas y ranking del staff
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Actividad de moderación, operadores más activos y franjas horarias con más sanciones.
          </p>
        </div>

        <div className="flex items-center gap-2.5 self-start sm:self-auto">
          <div
            role="tablist"
            aria-label="Periodo de métricas"
            className="inline-flex items-center p-1 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-md"
          >
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                role="tab"
                type="button"
                aria-selected={range === opt.id}
                onClick={() => setRange(opt.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap min-h-[34px] ${
                  range === opt.id
                    ? 'bg-[#221842] text-[#D8B4FE]'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setRefreshTick((t) => t + 1)}
            aria-label="Actualizar métricas"
            className="inline-flex items-center justify-center w-10 h-10 rounded-md border border-violet-200/[0.12] bg-[#0F0B1F] text-slate-300 hover:text-white hover:bg-[#1B1433] transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {errorMsg && (
        <p
          role="alert"
          className="text-sm text-slate-300 bg-[#0F0B1F] border border-violet-200/[0.12] rounded-md px-4 py-3"
        >
          {errorMsg}
        </p>
      )}

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-violet-200/[0.1] divide-y sm:divide-y-0 sm:divide-x divide-violet-200/[0.1]">
        {[
          { label: 'Total sanciones', value: summary.total },
          { label: 'Baneos', value: summary.bans },
          { label: 'Mutes', value: summary.mutes },
          { label: 'Advertencias', value: summary.warnings },
          { label: 'Expulsiones', value: summary.kicks },
          { label: 'Staff activo', value: summary.activeOperators },
        ].map((metric) => (
          <div key={metric.label} className="py-4 px-3 sm:px-5 first:sm:pl-0 last:sm:pr-0">
            <p className="text-xs text-slate-400 mb-1">{metric.label}</p>
            <p className="font-mono text-xl font-medium text-white tabular-nums">
              {loading ? '—' : metric.value.toLocaleString('es-ES')}
            </p>
          </div>
        ))}
      </div>

      {loading ? (
        <div className="py-16 flex items-center justify-center text-[#A855F7]">
          <Loader2 className="w-6 h-6 animate-spin" aria-hidden="true" />
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Staff Ranking */}
          <section className="lg:col-span-7 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-white">
                <Trophy className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
                <h2 className="font-display text-lg font-semibold">Ranking del staff</h2>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-red-500/85" aria-hidden="true" />
                  Baneos
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-sky-400/90" aria-hidden="true" />
                  Mutes
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-amber-400/90" aria-hidden="true" />
                  Advertencias
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-slate-400/80" aria-hidden="true" />
                  Kicks
                </span>
              </div>
            </div>

            {ranking.length === 0 ? (
              <p className="text-sm text-slate-400 py-8 text-center">
                No hay sanciones registradas en este periodo.
              </p>
            ) : (
              <div className="space-y-4">
                {ranking.map((op, index) => {
                  const banPct = (op.bans / maxRankTotal) * 100;
                  const mutePct = (op.mutes / maxRankTotal) * 100;
                  const warnPct = (op.warnings / maxRankTotal) * 100;
                  const kickPct = (op.kicks / maxRankTotal) * 100;
                  return (
                    <div key={op.operator} className="space-y-1.5">
                      <div className="flex items-baseline justify-between gap-3 text-sm">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="font-mono text-xs text-slate-500 tabular-nums w-5 shrink-0">
                            #{index + 1}
                          </span>
                          <span className="font-medium text-white truncate">{op.operator}</span>
                        </div>
                        <div className="flex items-center gap-3 text-xs font-mono tabular-nums shrink-0">
                          <span className="text-slate-400 hidden sm:inline">
                            {op.bans}B · {op.mutes}M · {op.warnings}W · {op.kicks}K
                          </span>
                          <span className="text-[#D8B4FE] font-semibold">
                            {op.total.toLocaleString('es-ES')}
                          </span>
                        </div>
                      </div>
                      <div
                        className="h-2.5 w-full bg-[#070612] border border-violet-200/[0.06] rounded overflow-hidden flex"
                        title={`${op.operator}: ${op.bans} baneos, ${op.mutes} mutes, ${op.warnings} advertencias, ${op.kicks} kicks`}
                      >
                        {op.bans > 0 && (
                          <div className="h-full bg-red-500/85" style={{ width: `${banPct}%` }} />
                        )}
                        {op.mutes > 0 && (
                          <div className="h-full bg-sky-400/90" style={{ width: `${mutePct}%` }} />
                        )}
                        {op.warnings > 0 && (
                          <div className="h-full bg-amber-400/90" style={{ width: `${warnPct}%` }} />
                        )}
                        {op.kicks > 0 && (
                          <div className="h-full bg-slate-400/80" style={{ width: `${kickPct}%` }} />
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Top Reasons */}
          <section className="lg:col-span-5 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-5">
            <div className="flex items-center gap-2 text-white">
              <BarChart3 className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
              <h2 className="font-display text-lg font-semibold">Motivos más frecuentes</h2>
            </div>

            {topReasons.length === 0 ? (
              <p className="text-sm text-slate-400 py-8 text-center">
                Aún no hay suficientes motivos registrados.
              </p>
            ) : (
              <div className="space-y-4">
                {topReasons.map((item) => {
                  const pct = Math.max(4, Math.round((item.count / maxReason) * 100));
                  return (
                    <div key={item.reason} className="space-y-1.5">
                      <div className="flex items-baseline justify-between gap-3 text-sm">
                        <span className="text-slate-200 truncate">{item.reason}</span>
                        <span className="font-mono text-xs text-[#7DD3FC] tabular-nums shrink-0">
                          {item.count.toLocaleString('es-ES')}
                        </span>
                      </div>
                      <div className="h-2 w-full bg-[#070612] border border-violet-200/[0.06] rounded overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-[#9333EA] to-[#38BDF8]"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Daily activity */}
          <section className="lg:col-span-6 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-5">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-lg font-semibold text-white">
                Actividad diaria ({range === '7d' ? 'últimos 7 días' : 'últimos 14 días'})
              </h2>
              <span className="text-xs font-mono text-slate-400">UTC</span>
            </div>

            {daily.length === 0 ? (
              <p className="text-sm text-slate-400 py-8 text-center">Sin datos diarios.</p>
            ) : (
              <div className="flex items-end gap-1.5 sm:gap-2 h-44 pt-4">
                {daily.map((day) => {
                  const heightPct = day.count > 0 ? Math.max(8, (day.count / maxDaily) * 100) : 2;
                  return (
                    <div
                      key={day.date}
                      className="flex-1 flex flex-col items-center gap-2 h-full justify-end min-w-0"
                      title={`${day.label}: ${day.count} sanciones`}
                    >
                      <span className="text-[10px] font-mono text-slate-400 tabular-nums">
                        {day.count > 0 ? day.count : ''}
                      </span>
                      <div
                        className={`w-full rounded-t transition-all ${
                          day.count > 0
                            ? 'bg-gradient-to-t from-[#7E22CE] to-[#38BDF8]'
                            : 'bg-violet-200/[0.08]'
                        }`}
                        style={{ height: `${heightPct}%` }}
                      />
                      <span className="text-[10px] font-mono text-slate-500 truncate w-full text-center">
                        {day.label.split(' ')[0]}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Peak hours */}
          <section className="lg:col-span-6 bg-[#0F0B1F] border border-violet-200/[0.1] rounded-lg p-6 space-y-5">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-white">
                <Clock className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
                <h2 className="font-display text-lg font-semibold">Horas pico (UTC)</h2>
              </div>
              {peakHourEntry.count > 0 && (
                <span className="text-xs font-mono text-[#7DD3FC] tabular-nums">
                  Pico: {String(peakHourEntry.hour).padStart(2, '0')}:00 ({peakHourEntry.count})
                </span>
              )}
            </div>

            <div className="flex items-end gap-[3px] sm:gap-1 h-44 pt-4">
              {hourly.map((slot) => {
                const isPeak = slot.count > 0 && slot.hour === peakHourEntry.hour;
                const heightPct = slot.count > 0 ? Math.max(8, (slot.count / maxHourly) * 100) : 2;
                return (
                  <div
                    key={slot.hour}
                    className="flex-1 flex flex-col items-center gap-2 h-full justify-end min-w-0"
                    title={`${String(slot.hour).padStart(2, '0')}:00 UTC — ${slot.count} sanciones`}
                  >
                    <div
                      className={`w-full rounded-t transition-all ${
                        isPeak
                          ? 'bg-[#38BDF8]'
                          : slot.count > 0
                            ? 'bg-[#A855F7]/75'
                            : 'bg-violet-200/[0.08]'
                      }`}
                      style={{ height: `${heightPct}%` }}
                    />
                    <span className="text-[9px] font-mono text-slate-500 tabular-nums">
                      {slot.hour % 3 === 0 ? String(slot.hour).padStart(2, '0') : ''}
                    </span>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
