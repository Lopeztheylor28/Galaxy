import { useEffect, useState, type FormEvent } from 'react';
import { Eye, EyeOff, Loader2, Lock } from 'lucide-react';
import { MediaImage } from './MediaImage';

export interface AuthSession {
  token: string;
  username: string;
  source: 'env' | 'setup';
}

interface LoginScreenProps {
  initialNotice?: string;
  onAuthenticated: (session: AuthSession) => void;
}

const GATE_IMAGE = '/src/assets/images/hero_galaxy_spawn_1797615834464.jpg';

export function LoginScreen({ initialNotice = '', onAuthenticated }: LoginScreenProps) {
  const [checkingState, setCheckingState] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    let cancelled = false;
    const loadState = async () => {
      try {
        const res = await fetch('/api/auth/state');
        const data = (await res.json()) as { needsSetup?: boolean };
        if (!cancelled) {
          setNeedsSetup(Boolean(data.needsSetup));
        }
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

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg('');

    const cleanUser = username.trim();
    if (!cleanUser || !password) {
      setErrorMsg('Completa el usuario y la contraseña.');
      return;
    }

    if (needsSetup) {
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
      const endpoint = needsSetup ? '/api/auth/setup' : '/api/auth/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: cleanUser, password }),
      });
      const data = (await res.json()) as {
        token?: string;
        username?: string;
        source?: 'env' | 'setup';
        error?: string;
      };

      if (!res.ok || !data.token || !data.username) {
        setErrorMsg(data.error || 'No se pudo iniciar sesión.');
        if (res.status === 409) {
          setNeedsSetup(false);
        }
        return;
      }

      onAuthenticated({
        token: data.token,
        username: data.username,
        source: data.source || (needsSetup ? 'setup' : 'env'),
      });
    } catch {
      setErrorMsg('Error de conexión con el servidor.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090C12] grid grid-cols-1 lg:grid-cols-12">
      <div className="hidden lg:block lg:col-span-6 relative overflow-hidden border-r border-white/[0.08]">
        <MediaImage
          src={GATE_IMAGE}
          alt="Ciudadela nocturna de Galaxy Network"
          fallbackTitle="Galaxy Network"
          loading="eager"
          className="absolute inset-0 w-full h-full object-cover"
        />
        <div
          aria-hidden="true"
          className="absolute inset-0 bg-gradient-to-t from-[#090C12] via-[#090C12]/65 to-[#090C12]/35"
        />
        <div className="relative z-10 h-full flex flex-col justify-between p-12">
          <p className="font-display text-xl font-bold tracking-tight text-[#F4F7FB]">
            Galaxy Network
          </p>
          <div className="max-w-md">
            <p className="text-sm text-[#F8D591] font-medium mb-3">
              Acceso privado · Solo enlace directo
            </p>
            <h1 className="font-display text-4xl font-bold leading-tight text-[#F8FAFC] mb-4">
              Panel de sanciones
            </h1>
            <p className="text-base text-slate-300 leading-relaxed">
              Consulta baneos, mutes, advertencias e historial de AdvancedBan desde un entorno restringido exclusivamente para administradores.
            </p>
          </div>
        </div>
      </div>

      <div className="lg:col-span-6 flex items-center justify-center px-5 py-12 sm:px-10">
        <div className="w-full max-w-md">
          <div className="lg:hidden mb-8">
            <p className="font-display text-xl font-bold tracking-tight text-[#F4F7FB]">
              Galaxy Network
            </p>
            <p className="text-sm text-slate-400 mt-1">Panel privado de sanciones</p>
          </div>

          <div className="bg-[#101520] border border-white/[0.1] rounded-lg p-7 sm:p-8">
            <div className="flex items-center gap-2.5 text-[#F8D591] mb-3">
              <Lock className="w-4 h-4" aria-hidden="true" />
              <span className="text-xs font-semibold">
                {needsSetup ? 'Configuración inicial' : 'Área restringida'}
              </span>
            </div>

            <h2 className="font-display text-2xl font-bold text-[#F8FAFC] mb-2">
              {checkingState
                ? 'Verificando acceso...'
                : needsSetup
                  ? 'Crear cuenta de administrador'
                  : 'Iniciar sesión'}
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed mb-6">
              {needsSetup
                ? 'Aún no hay credenciales definidas. Crea el usuario y contraseña inicial para bloquear el panel. También puedes definir ADMIN_USERNAME y ADMIN_PASSWORD en Secrets.'
                : 'Introduce tus credenciales de administrador para ver y filtrar las sanciones de AdvancedBan.'}
            </p>

            {initialNotice && !errorMsg && (
              <p className="mb-5 text-sm text-[#F8D591] bg-[#090C12] border border-[#E5A336]/30 rounded-md px-3.5 py-2.5">
                {initialNotice}
              </p>
            )}

            {checkingState ? (
              <div className="py-10 flex items-center justify-center text-slate-400">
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
                    placeholder={needsSetup ? 'admin_galaxy' : 'Tu usuario'}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] placeholder:text-slate-500 focus:border-[#E5A336] transition-colors"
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
                      autoComplete={needsSetup ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={needsSetup ? 'Mínimo 8 caracteres' : '••••••••'}
                      className="w-full pl-3.5 pr-11 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] placeholder:text-slate-500 focus:border-[#E5A336] transition-colors"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Ocultar contraseña' : 'Ver contraseña'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 text-slate-400 hover:text-slate-200 cursor-pointer"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <Eye className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                {needsSetup && (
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
                      className="w-full px-3.5 py-2.5 text-sm bg-[#090C12] border border-white/[0.12] rounded-md text-[#F8FAFC] placeholder:text-slate-500 focus:border-[#E5A336] transition-colors"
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
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold rounded-md bg-[#E5A336] text-[#090C12] hover:bg-[#F0B44D] disabled:opacity-60 transition-colors cursor-pointer min-h-[44px] mt-2"
                >
                  {submitting ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                      {needsSetup ? 'Guardando...' : 'Entrando...'}
                    </>
                  ) : needsSetup ? (
                    'Crear cuenta y entrar'
                  ) : (
                    'Entrar al panel'
                  )}
                </button>
              </form>
            )}
          </div>

          <p className="text-xs text-slate-500 text-center mt-6">
            Galaxy Network · Esta página no aparece en buscadores.
          </p>
        </div>
      </div>
    </div>
  );
}
