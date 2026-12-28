import { useEffect, useState } from 'react';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

interface NavigatorWithUAData extends Navigator {
  userAgentData?: { mobile?: boolean };
  standalone?: boolean;
}

// Capture the native install prompt once at module level so it is never lost
// across route/view switches (e.g. LoginScreen -> SanctionsPanel).
let cachedDeferredPrompt: BeforeInstallPromptEvent | null = null;
let cachedInstalled = false;
const promptListeners = new Set<() => void>();

function notifyListeners() {
  promptListeners.forEach((listener) => listener());
}

if (typeof window !== 'undefined') {
  const nav = window.navigator as NavigatorWithUAData;
  cachedInstalled =
    window.matchMedia?.('(display-mode: standalone)').matches === true ||
    nav.standalone === true;

  window.addEventListener('beforeinstallprompt', (e: Event) => {
    e.preventDefault();
    cachedDeferredPrompt = e as BeforeInstallPromptEvent;
    notifyListeners();
  });

  window.addEventListener('appinstalled', () => {
    cachedInstalled = true;
    cachedDeferredPrompt = null;
    notifyListeners();
  });

  window.matchMedia?.('(display-mode: standalone)').addEventListener?.('change', (e) => {
    if (e.matches) {
      cachedInstalled = true;
      cachedDeferredPrompt = null;
      notifyListeners();
    }
  });
}

function detectMobileDevice(): boolean {
  if (typeof window === 'undefined') return false;
  const nav = window.navigator as NavigatorWithUAData;
  if (nav.userAgentData?.mobile === true) {
    return true;
  }
  const ua = nav.userAgent || '';
  if (/android|iphone|ipad|ipod|iemobile|opera mini|mobile/i.test(ua)) {
    return true;
  }
  // Also catch phones/tablets using "Desktop site" mode (touchscreen + coarse pointer)
  const hasCoarsePointer = window.matchMedia?.('(pointer: coarse)').matches === true;
  return hasCoarsePointer && (nav.maxTouchPoints || 0) > 0;
}

function detectIOS(): boolean {
  if (typeof window === 'undefined') return false;
  const nav = window.navigator as NavigatorWithUAData;
  const ua = (nav.userAgent || '').toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) {
    return true;
  }
  // iPadOS 13+ reports Macintosh UA with multi-touch
  return /macintosh/.test(ua) && (nav.maxTouchPoints || 0) > 1;
}

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(
    () => cachedDeferredPrompt
  );
  const [isInstalled, setIsInstalled] = useState<boolean>(() => cachedInstalled);
  const [isIOS, setIsIOS] = useState<boolean>(() => detectIOS());
  const [isMobile, setIsMobile] = useState<boolean>(() => detectMobileDevice());

  useEffect(() => {
    const syncPrompt = () => {
      setDeferredPrompt(cachedDeferredPrompt);
      setIsInstalled(cachedInstalled);
    };

    syncPrompt();
    setIsIOS(detectIOS());
    setIsMobile(detectMobileDevice());

    promptListeners.add(syncPrompt);
    const handleResize = () => {
      setIsMobile(detectMobileDevice());
      setIsIOS(detectIOS());
    };
    window.addEventListener('resize', handleResize);

    return () => {
      promptListeners.delete(syncPrompt);
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  const install = async () => {
    const promptEvent = cachedDeferredPrompt || deferredPrompt;
    if (!promptEvent) return false;
    await promptEvent.prompt();
    const { outcome } = await promptEvent.userChoice;
    cachedDeferredPrompt = null;
    if (outcome === 'accepted') {
      cachedInstalled = true;
    }
    notifyListeners();
    return outcome === 'accepted';
  };

  return {
    isInstallable: Boolean(deferredPrompt),
    isInstalled,
    isIOS,
    isMobile,
    install,
  };
}
