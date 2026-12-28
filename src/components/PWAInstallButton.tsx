import { useEffect, useState } from 'react';
import { Download, Share, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

interface PWAInstallButtonProps {
  compact?: boolean;
}

export function PWAInstallButton({ compact = false }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, isMobile, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  useEffect(() => {
    if (!showIOSGuide) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowIOSGuide(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showIOSGuide]);

  // Only show on mobile devices when not already installed as a standalone app
  if (isInstalled || !isMobile) {
    return null;
  }

  const buttonClasses = `inline-flex items-center gap-1.5 font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] shadow-[0_8px_22px_rgba(147,51,234,0.35)] transition-all cursor-pointer whitespace-nowrap shrink-0 ${
    compact ? 'px-3 py-2 text-xs min-h-[38px]' : 'px-4 py-2.5 text-sm min-h-[42px]'
  }`;

  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        title="Instalar Galaxy Network como aplicación"
        className={buttonClasses}
      >
        <Download className="w-4 h-4 shrink-0" aria-hidden="true" />
        <span className={compact ? 'hidden sm:inline' : ''}>Instalar app</span>
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowIOSGuide(true)}
          title="Agregar a pantalla de inicio en iPhone o iPad"
          className={buttonClasses}
        >
          <Share className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span className={compact ? 'hidden sm:inline' : ''}>Instalar app</span>
        </button>

        {showIOSGuide && (
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="ios-install-title"
            className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
            onClick={() => setShowIOSGuide(false)}
          >
            <div
              className="w-full max-w-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 shadow-2xl space-y-4"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-start justify-between gap-3">
                <h2 id="ios-install-title" className="font-display text-lg font-bold text-white">
                  Instalar en iPhone / iPad
                </h2>
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  aria-label="Cerrar instrucciones"
                  className="p-1 text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
              <ol className="text-sm text-slate-300 space-y-2.5 list-decimal list-inside leading-relaxed">
                <li>
                  Pulsa el botón <strong className="text-white">Compartir</strong> en Safari.
                </li>
                <li>
                  Baja y elige <strong className="text-white">Agregar a pantalla de inicio</strong>.
                </li>
                <li>
                  Confirma tocando <strong className="text-white">Agregar</strong> para abrirlo a pantalla completa.
                </li>
              </ol>
              <button
                type="button"
                onClick={() => setShowIOSGuide(false)}
                className="w-full py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] cursor-pointer"
              >
                Entendido
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
}
