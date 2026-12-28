import { useOnlineStatus } from '../hooks/useOnlineStatus';

export function OfflineIndicator() {
  const isOnline = useOnlineStatus();

  if (isOnline) return null;

  return (
    <div
      role="status"
      className="fixed bottom-4 left-4 z-50 flex items-center gap-2 rounded-md border border-red-400/35 bg-[#0F0B1F]/95 backdrop-blur-md px-3.5 py-2 text-xs font-medium text-red-200 shadow-xl"
    >
      <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse" aria-hidden="true" />
      Sin conexión a internet
    </div>
  );
}
