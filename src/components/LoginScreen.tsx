import { useEffect, useState, type FormEvent } from 'react';
import { Eye, EyeOff, Loader2, Lock, UserPlus } from 'lucide-react';
import { MediaImage } from './MediaImage';
import { PWAInstallButton } from './PWAInstallButton';

export interface AuthSession {
  token: string;
  username: string;
  role: 'owner' | 'senior' | 'mod' | 'staff';
  source: 'env' | 'setup' | 'db';
}

interface LoginScreenProps {
  initialNotice?: string;
  onAuthenticated: (session: AuthSession) => void;
}

const GATE_IMAGE = '/src/assets/images/hero_galaxy_spawn_1797615834464.jpg';
const GALAXY_LOGO = '/assets/aistudio/galaxy_logo_eea1c28f.png';

function clearInviteFromUrl() {
  try {
    const url = new URL(window.location.href);
    if (url.searchParams.has('invite')) {
      url.searchParams.delete('invite');
      window.history.replaceState(null, '', url.pathname + (url.search ? url.search : ''));
    }
  } catch {
    // Ignore URL mutation errors
  }
}

export function LoginScreen({ initialNotice = '', onAuthenticated }: LoginScreenProps) {
  const [checkingState, setCheckingState] = useState(true);
  const [mode, setMode] = useState<'login' | 'setup' | 'register'>('login');
  const [inviteToken, setInviteToken] = useState('');
  const [inviteLabel, setInviteLabel] = useState('');

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [infoNotice, setInfoNotice] = useState(initialNotice);

  useEffect(() => {
    setInfoNotice(initialNotice);
  }, [initialNotice]);

  useEffect(() => {
    let cancelled = false;
    const loadState = async () => {
      try {
        const params = new URLSearchParams(window.location.search);
        const rawInvite = (params.get('invite') || '').trim();

        if (rawInvite) {
          const invRes = await fetch(
            `/api/auth/invite?token=${encodeURIComponent(rawInvite)}`
          );
          const invData = (await invRes.json()) as {
            valid?: boolean;
            label?: string;
            targetRole?: 'senior' | 'mod' | 'staff';
            error?: string;
          };

          if (cancelled) return;
          if (invRes.ok && invData.valid) {
            setInviteToken(rawInvite);
            const roleTag =
              invData.targetRole === 'senior'
                ? 'Encargado'
                : invData.targetRole === 'mod'
                  ? 'Moderador'
                  : 'Staff';
            setInviteLabel(`${roleTag} · ${invData.label || 'Galaxy Network'}`);
            setMode('register');
            return;
          }

          clearInviteFromUrl();
          setInfoNotice(
            invData.error ||
              'Este enlace de invitación ya fue usado o expiró. Inicia sesión con tu cuenta.'
          );
        }

        const res = await fetch('/api/auth/state');
        const data = (await res.json()) as { needsSetup?: boolean };
        if (cancelled) return;
        setMode(data.needsSetup ? 'setup' : 'login');
      } catch {
        if (!cancelled) {
          setErrorMsg('No se pudo verificar el estado de acceso. Reintenta en unos segundos.');
        }
      } finally {
        if (!cancelled) setCheckingState(false);
      }
    };
    void loadState();
    return () => {
      cancelled = true;
    };
  }, []);

  const isRegistration = mode === 'setup' || mode === 'register';

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');

    const cleanUser = username.trim();
    if (!cleanUser || !password) {
      setErrorMsg('Completa el usuario y la contraseña.');
      return;
    }

    if (isRegistration) {
      if (cleanUser.length < 3 || !/^[a-zA-Z0-9_.-]+$/.test(cleanUser)) {
        setErrorMsg('Usa un usuario de 3 a 32 caracteres (letras, números, punto o guiones).');
        return;
      }
      if (password.length < 8) {
        setErrorMsg('La contraseña debe tener al menos 8 caracteres.');
        return;
      }
      if (password !== confirmPassword) {
        setErrorMsg('Las contraseñas no coinciden.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint =
        mode === 'register'
          ? '/api/auth/register'
          : mode === 'setup'
            ? '/api/auth/setup'
            : '/api/auth/login';

      const payload =
        mode === 'register'
          ? { token: inviteToken, username: cleanUser, password }
          : { username: cleanUser, password };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = (await res.json()) as {
        token?: string;
        username?: string;
        role?: 'owner' | 'senior' | 'mod' | 'staff';
        source?: 'env' | 'setup' | 'db';
        error?: string;
      };

      if (!res.ok || !data.token || !data.username) {
        setErrorMsg(data.error || 'No se pudo completar el acceso.');
        if (res.status === 410 && mode === 'register') {
          clearInviteFromUrl();
          setMode('login');
          setInviteToken('');
        } else if (res.status === 409 && mode === 'setup') {
          setMode('login');
        }
        return;
      }

      if (mode === 'register') {
        clearInviteFromUrl();
      }

      onAuthenticated({
        token: data.token,
        username: data.username,
        role: data.role || (mode === 'register' ? 'staff' : 'owner'),
        source: data.source || (mode === 'register' ? 'db' : mode === 'setup' ? 'setup' : 'env'),
      });
    } catch {
      setErrorMsg('Error de conexión con el servidor.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070612] relative grid grid-cols-1 lg:grid-cols-12 overflow-hidden">
      {/* Mobile top atmospheric backdrop that smoothly dissolves downward into #070612 */}
      <div
        aria-hidden="true"
        className="lg:hidden absolute inset-x-0 top-0 h-[440px] pointer-events-none overflow-hidden"
      >
        <MediaImage
          src={GATE_IMAGE}
          alt=""
          fallbackTitle=""
          loading="eager"
          className="absolute inset-0 w-full h-full object-cover"
        />
        <div className="absolute inset-0 bg-[linear-gradient(to_bottom,rgba(7,6,18,0.32)_0%,rgba(11,7,28,0.68)_55%,#070612_100%)]" />
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_30%,rgba(168,85,247,0.22),transparent_60%)]" />
      </div>

      {/* Desktop left visual column dissolving seamlessly into right login panel */}
      <div className="hidden lg:block lg:col-span-6 relative overflow-hidden">
        <MediaImage
          src={GATE_IMAGE}
          alt="Ciudadela nocturna de Galaxy Network"
          fallbackTitle="Galaxy Network"
          loading="eager"
          className="absolute inset-0 w-full h-full object-cover"
        />
        <div
          aria-hidden="true"
          className="absolute inset-0 bg-gradient-to-t from-[#070612] via-[#0B071C]/55 to-[#070612]/40"
        />
        <div
          aria-hidden="true"
          className="absolute inset-0 bg-[linear-gradient(to_right,transparent_40%,rgba(7,6,18,0.5)_70%,#070612_100%)]"
        />
        <div
          aria-hidden="true"
          className="absolute inset-0 bg-[radial-gradient(circle_at_48%_46%,rgba(168,85,247,0.2),transparent_55%)]"
        />
        <div className="relative z-10 h-full flex flex-col justify-between p-12">
          <p className="font-display text-lg font-bold tracking-tight text-white">
            <span className="text-[#D8B4FE]">Galaxy</span>{' '}
            <span className="text-[#38BDF8]">Network</span>
          </p>

          <div className="flex flex-col items-center text-center my-auto py-8 pr-6">
            <img
              src={GALAXY_LOGO}
              alt="GalaxyMC"
              className="w-72 xl:w-80 h-auto object-contain drop-shadow-[0_14px_34px_rgba(168,85,247,0.34)] mb-6"
            />
            <p className="text-sm text-[#C084FC] font-medium mb-2">
              Acceso privado · Solo equipo autorizado
            </p>
            <h1 className="font-display text-3xl xl:text-4xl font-bold leading-tight text-white mb-3">
              Panel de sanciones
            </h1>
            <p className="text-sm xl:text-base text-slate-300 leading-relaxed max-w-md">
              Consulta baneos, mutes, advertencias e historial de AdvancedBan en tiempo real desde un entorno privado para el staff.
            </p>
          </div>

          <div />
        </div>
      </div>

      <div className="relative z-10 lg:col-span-6 flex items-center justify-center px-5 py-12 sm:px-10">
        <div className="w-full max-w-md">
          <div className="lg:hidden flex flex-col items-center text-center mb-8">
            <img
              src={GALAXY_LOGO}
              alt="Logo de GalaxyMC"
              className="w-52 h-auto object-contain drop-shadow-[0_12px_28px_rgba(168,85,247,0.34)] mb-2"
            />
            <p className="text-sm text-slate-300">Panel privado de sanciones</p>
          </div>

          <div className="bg-[#0F0B1F]/90 backdrop-blur-md border border-violet-200/[0.12] rounded-lg p-7 sm:p-8 shadow-[0_20px_60px_rgba(0,0,0,0.45)]">
            <div className="flex items-center gap-2.5 text-[#7DD3FC] mb-3">
              {mode === 'register' ? (
                <UserPlus className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Lock className="w-4 h-4" aria-hidden="true" />
              )}
              <span className="text-xs font-semibold">
                {mode === 'register'
                  ? `Invitación · ${inviteLabel}`
                  : mode === 'setup'
                    ? 'Configuración inicial'
                    : 'Área restringida'}
              </span>
            </div>

            <h2 className="font-display text-2xl font-bold text-white mb-2">
              {checkingState
                ? 'Verificando acceso...'
                : mode === 'register'
                  ? 'Crea tu cuenta de staff'
                  : mode === 'setup'
                    ? 'Crear cuenta de administrador'
                    : 'Iniciar sesión'}
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed mb-6">
              {mode === 'register'
                ? 'Elige tu usuario y contraseña. La próxima vez que abras el enlace del panel entrarás directamente con Inicio de sesión.'
                : mode === 'setup'
                  ? 'Crea la cuenta inicial de dueño o configura ADMIN_USERNAME y ADMIN_PASSWORD en Cloudflare.'
                  : 'Introduce tu usuario y contraseña para entrar al registro de sanciones.'}
            </p>

            {infoNotice && !errorMsg && (
              <p className="mb-5 text-sm text-[#E9D5FF] bg-[#070612] border border-[#A855F7]/30 rounded-md px-3.5 py-2.5">
                {infoNotice}
              </p>
            )}

            {checkingState ? (
              <div className="py-10 flex items-center justify-center text-[#A855F7]">
                <Loader2 className="w-5 h-5 animate-spin" aria-hidden="true" />
              </div>
            ) : (
              <form onSubmit={handleSubmit} noValidate className="space-y-4">
                <div>
                  <label
                    htmlFor="admin-username"
                    className="block text-xs font-medium text-slate-300 mb-1.5"
                  >
                    Usuario
                  </label>
                  <input
                    id="admin-username"
                    name="username"
                    type="text"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={isRegistration ? 'TuNickMC' : 'Tu usuario'}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] transition-colors"
                  />
                </div>

                <div>
                  <label
                    htmlFor="admin-password"
                    className="block text-xs font-medium text-slate-300 mb-1.5"
                  >
                    Contraseña
                  </label>
                  <div className="relative">
                    <input
                      id="admin-password"
                      name="password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete={isRegistration ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={isRegistration ? 'Mínimo 8 caracteres' : '••••••••'}
                      className="w-full pl-3.5 pr-11 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] transition-colors"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Ocultar contraseña' : 'Ver contraseña'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 text-slate-400 hover:text-white cursor-pointer"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <Eye className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                {isRegistration && (
                  <div>
                    <label
                      htmlFor="admin-password-confirm"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Confirmar contraseña
                    </label>
                    <input
                      id="admin-password-confirm"
                      name="confirmPassword"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Repite la contraseña"
                      className="w-full px-3.5 py-2.5 text-sm bg-[#070612] border border-violet-200/[0.14] rounded-md text-white placeholder:text-slate-500 focus:border-[#A855F7] transition-colors"
                    />
                  </div>
                )}

                {errorMsg && (
                  <p role="alert" className="text-sm text-red-300 pt-1">
                    {errorMsg}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] disabled:opacity-60 transition-colors cursor-pointer min-h-[44px] mt-2"
                >
                  {submitting ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                      {isRegistration ? 'Creando cuenta...' : 'Entrando...'}
                    </>
                  ) : mode === 'register' ? (
                    'Registrarme y entrar'
                  ) : mode === 'setup' ? (
                    'Crear cuenta y entrar'
                  ) : (
                    'Entrar al panel'
                  )}
                </button>

                {mode === 'register' && (
                  <button
                    type="button"
                    onClick={() => {
                      clearInviteFromUrl();
                      setMode('login');
                      setInviteToken('');
                      setErrorMsg('');
                    }}
                    className="w-full text-center text-xs text-slate-400 hover:text-[#D8B4FE] pt-2 cursor-pointer"
                  >
                    ¿Ya tienes cuenta? Inicia sesión aquí
                  </button>
                )}
              </form>
            )}
          </div>

          <div className="mt-5 flex justify-center">
            <PWAInstallButton />
          </div>

          <p className="text-xs text-slate-500 text-center mt-5">
            Galaxy Network · Esta página no aparece en buscadores.
          </p>
        </div>
      </div>
    </div>
  );
}
