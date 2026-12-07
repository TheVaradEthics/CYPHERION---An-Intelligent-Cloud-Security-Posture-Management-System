import { AlertTriangle } from 'lucide-react';

export default function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-red-200" role="alert">
      <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
      <div className="min-w-0 flex-1">
        <p className="font-semibold">Something went wrong</p>
        <p className="mt-1 text-sm text-red-200/80">{message}</p>
      </div>
      {onRetry && (
        <button onClick={onRetry} className="shrink-0 rounded-lg bg-red-500/20 px-3 py-1.5 text-sm font-semibold text-red-200 ring-1 ring-red-500/40 hover:bg-red-500/30">
          Retry
        </button>
      )}
    </div>
  );
}
