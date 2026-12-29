"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { toApiError } from "@/lib/api/client";

export function ApiErrorNotice({ error }: { error: unknown }) {
  const failure = toApiError(error);
  return <div className="error" role="alert">
    {failure.message}
    {failure.status === 401 && <> <Link className="row-link" href="/login">Sign in again</Link></>}
    {failure.requestId && <div className="secondary">Request {failure.requestId}</div>}
  </div>;
}

export function pretty(value: unknown): string {
  if (value === null || value === undefined || value === "") return "Not recorded";
  return String(value).toLowerCase().replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

/** The API's times are UTC, and some come without saying so; a browser would read those as local time. */
export function serverDate(value: string): Date {
  return new Date(/:\d\d(\.\d+)?$/.test(value) && !/[+-]\d\d:\d\d$/.test(value) ? `${value.replace(" ", "T")}Z` : value);
}

/** The value a datetime-local field needs to show this moment in the viewer's own time. */
export function localInput(value: string): string {
  const date = serverDate(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

export function displayDate(value: unknown, includeTime = true): string {
  if (typeof value !== "string" || !value) return "Not recorded";
  const date = serverDate(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, includeTime
    ? { dateStyle: "medium", timeStyle: "short" }
    : { dateStyle: "medium" }).format(date);
}

export function StatusBadge({ value }: { value: unknown }) {
  const text = pretty(value);
  const tone = String(value ?? "").toLowerCase();
  const statusClass = /critical|high|revoked|rejected|invalidated|overdue|failed|declined|blocked|error|reconciliation_required/.test(tone)
    ? "danger"
    : /medium|pending|awaiting|running|paused|open|unknown|stale|disputed|not_current|proposed|possible|declared|unanalyzable/.test(tone)
      ? "warning"
      : /approved|complete|verified|ready|healthy|success|closed|low|confirmed|^current$/.test(tone)
        ? "success" : "neutral";
  return <span className={`status-badge ${statusClass}`}>{text}</span>;
}

export function MetricCard({ label, value, note }: { label: string; value: React.ReactNode; note?: string }) {
  return <div className="metric"><div className="metric-label">{label}</div><div className="metric-value">{value}</div>{note && <div className="metric-note">{note}</div>}</div>;
}

export function Pagination({ offset, limit, total, hasMore, busy, onPage }: {
  offset: number; limit: number; total: number; hasMore: boolean; busy?: boolean; onPage: (nextOffset: number) => void;
}) {
  const first = total === 0 ? 0 : offset + 1;
  const last = Math.min(offset + limit, total);
  return <div className="pagination" aria-label="Result pages">
    <span>Showing {first}–{last} of {total}</span>
    <div className="pagination-actions">
      <button className="button" disabled={offset === 0 || busy} onClick={() => onPage(Math.max(0, offset - limit))}>Previous</button>
      <button className="button" disabled={!hasMore || busy} onClick={() => onPage(offset + limit)}>Next</button>
    </div>
  </div>;
}

export function ConfirmDialog({ title, summary, confirmLabel, danger, busy, onConfirm, onCancel }: {
  title: string; summary: React.ReactNode; confirmLabel: string; danger?: boolean; busy?: boolean; onConfirm: () => void | Promise<unknown>; onCancel: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const inFlight = useRef(false);
  const [confirming, setConfirming] = useState(false);
  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) {
      if (typeof element.showModal === "function") element.showModal();
      else element.setAttribute("open", "");
    }
    return () => { if (element?.open && typeof element.close === "function") element.close(); };
  }, []);
  return <dialog className="confirm-dialog" ref={dialog} aria-labelledby="confirm-title" onCancel={(event) => {
    event.preventDefault();
    if (!busy && !inFlight.current) onCancel();
  }}>
    <div className="confirm-content">
      <div className="eyebrow">Confirm governance action</div>
      <h2 id="confirm-title">{title}</h2>
      <div className="confirm-summary">{summary}</div>
      <div className="decision-actions">
        <button className="button" disabled={busy || confirming} onClick={onCancel}>Go back</button>
        <button className={`button ${danger ? "danger" : "primary"}`} disabled={busy || confirming} onClick={async () => {
          if (inFlight.current) return;
          inFlight.current = true;
          setConfirming(true);
          try { await onConfirm(); } finally {
            inFlight.current = false;
            setConfirming(false);
          }
        }}>{busy || confirming ? "Saving…" : confirmLabel}</button>
      </div>
    </div>
  </dialog>;
}

export function EmptyState({ title, detail }: { title: string; detail?: string }) {
  return <div className="empty-state"><span className="evidence-mark" aria-hidden="true"/><strong>{title}</strong>{detail && <span>{detail}</span>}</div>;
}
