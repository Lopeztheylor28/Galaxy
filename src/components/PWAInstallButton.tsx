import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { Download, MoreVertical, Share, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

interface PWAInstallButtonProps {
  compact?: boolean;
}

export function PWAInstallButton({ compact = false }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, isMobile, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  useEffect(() => {
    if (!showGuide) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowGuide(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showGuide]);

  // Only show on mobile devices when not already installed as a standalone app
  if (isInstalled || !isMobile) {
    return null;
  }

  const handleClick = async () => {
    if (isInstallable) {
      await install();
      return;
    }
    setShowGuide(true);
  };

  const buttonClasses = `inline-flex items-center justify-center gap-1.5 font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] shadow-[0_8px_22px_rgba(147,51,234,0.35)] transition-all cursor-pointer whitespace-nowrap shrink-0 ${
    compact
      ? 'px-2.5 py-2 text-[11px] sm:text-xs min-h-[36px]'
      : 'px-4 py-2.5 text-sm min-h-[42px]'
  }`;

  const modal = showGuide
    ? createPortal(
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="pwa-install-title"
          className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
          onClick={() => setShowGuide(false)}
        >
          <div
            className="w-full max-w-sm bg-[#0F0B1F] border border-violet-200/[0.14] rounded-lg p-6 shadow-2xl space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-gradient-to-br from-[#9333EA]/30 to-[#0284C7]/30 border border-violet-300/20 text-[#D8B4FE]">
                  <Smartphone className="w-4 h-4" aria-hidden="true" />
                </span>
                <h2 id="pwa-install-title" className="font-display text-lg font-bold text-white leading-tight">
                  {isIOS ? 'Instalar en iPhone / iPad' : 'Instalar en tu celular'}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowGuide(false)}
                aria-label="Cerrar instrucciones"
                className="p-1 text-slate-400 hover:text-white cursor-pointer shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {isIOS ? (
              <ol className="text-sm text-slate-300 space-y-2.5 list-decimal list-inside leading-relaxed">
                <li>
                  Abre esta página en <strong className="text-white">Safari</strong> y pulsa el botón{' '}
                  <strong className="text-white inline-flex items-center gap-1">
                    Compartir <Share className="w-3.5 h-3.5 inline text-[#38BDF8]" aria-hidden="true" />
                  </strong>
                  .
                </li>
                <li>
                  Desliza hacia abajo y elige{' '}
                  <strong className="text-white">Agregar a pantalla de inicio</strong>.
                </li>
                <li>
                  Toca <strong className="text-white">Agregar</strong> para abrir Galaxy Network como app a pantalla completa.
                </li>
              </ol>
            ) : (
              <>
                <ol className="text-sm text-slate-300 space-y-2.5 list-decimal list-inside leading-relaxed">
                  <li>
                    Toca el menú del navegador{' '}
                    <strong className="text-white inline-flex items-center gap-0.5">
                      <MoreVertical className="w-3.5 h-3.5 inline text-[#38BDF8]" aria-hidden="true" />
                    </strong>{' '}
                    (arriba a la derecha en Chrome o Brave).
                  </li>
                  <li>
                    Elige <strong className="text-white">Instalar aplicación</strong> o{' '}
                    <strong className="text-white">Agregar a pantalla principal</strong>.
                  </li>
                  <li>
                    Confirma en <strong className="text-white">Instalar</strong> y se abrirá como app sin barras del navegador.
                  </li>
                </ol>
                <p className="text-xs text-slate-400 leading-relaxed pt-1 border-t border-violet-200/[0.08]">
                  Si usas Brave o Firefox, el aviso automático puede no aparecer; desde el menú del navegador se instala igual.
                </p>
              </>
            )}

            <button
              type="button"
              onClick={() => setShowGuide(false)}
              className="w-full py-2.5 text-sm font-semibold rounded-md bg-gradient-to-r from-[#9333EA] to-[#0284C7] text-white hover:from-[#A855F7] hover:to-[#0EA5E9] cursor-pointer transition-all"
            >
              Entendido
            </button>
          </div>
        </div>,
        document.body
      )
    : null;

  return (
    <>
      <button
        type="button"
        onClick={() => void handleClick()}
        title="Instalar Galaxy Network como aplicación"
        className={buttonClasses}
      >
        {isIOS ? (
          <Share className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        ) : (
          <Download className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        )}
        <span>{compact ? 'Instalar' : 'Instalar app'}</span>
      </button>
      {modal}
    </>
  );
}
