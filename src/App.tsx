import { useCallback, useState } from 'react';
import { LoginScreen, type AuthSession } from './components/LoginScreen';
import { SanctionsPanel } from './components/SanctionsPanel';

export default function App() {
  // Keep admin Bearer token strictly in React memory (never persisted in localStorage/sessionStorage)
  const [session, setSession] = useState<AuthSession | null>(null);
  const [notice, setNotice] = useState('');

  const handleAuthenticated = useCallback((nextSession: AuthSession) => {
    setNotice('');
    setSession(nextSession);
  }, []);

  const handleUnauthorized = useCallback((message: string) => {
    setSession(null);
    setNotice(message);
  }, []);

  const handleLogout = useCallback(async () => {
    const token = session?.token;
    setSession(null);
    setNotice('Has cerrado sesión correctamente.');
    if (token) {
      try {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
        });
      } catch {
        // Ignore network error during logout
      }
    }
  }, [session?.token]);

  if (!session) {
    return (
      <LoginScreen
        initialNotice={notice}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <SanctionsPanel
      session={session}
      onUnauthorized={handleUnauthorized}
      onLogout={handleLogout}
    />
  );
}
