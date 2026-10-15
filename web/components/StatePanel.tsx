import { AlertCircle, LoaderCircle, Radio } from "lucide-react";

export function LoadingState({ label = "Reading local Runflect data…" }: { label?: string }) {
  return <div className="state-panel"><LoaderCircle size={19} className="spin" /><span>{label}</span></div>;
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return <div className="state-panel state-error" role="alert"><AlertCircle size={19} /><div><strong>Couldn’t reach local data</strong><p>{message}</p>{onRetry && <button className="text-button" onClick={onRetry}>Try again</button>}</div></div>;
}

export function EmptyState({ title, children }: { title: string; children: React.ReactNode }) {
  return <div className="empty-state"><div className="empty-icon"><Radio size={20} /></div><h3>{title}</h3><div className="empty-copy">{children}</div></div>;
}
