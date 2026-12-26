"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, toApiError } from "@/lib/api/client";
import { ApiErrorNotice, ConfirmDialog, displayDate, EmptyState, MetricCard, Pagination, pretty, StatusBadge } from "./workspace-ui";

export type Row = Record<string, unknown>;
type List = { [key: string]: unknown; total?: number; limit?: number; offset?: number; has_more?: boolean; next_offset?: number | null };
const PAGE_SIZE = 25;
export const text = (value: unknown) => value == null || value === "" ? "Not recorded" : String(value);
export const field = (label: string, value: unknown, mono = false) => <div className="evidence-item" key={label}><dt>{label}</dt><dd className={mono ? "mono" : ""}>{text(value)}</dd></div>;

export function useData<T>(key: string, path: string, enabled = true) {
  return useQuery({ queryKey: [key, path], queryFn: () => apiFetch<T>(path), enabled });
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return <ApiErrorNotice error={error} />;
}

export function ActionNotice({ message, pending }: { message: string | Error; pending: boolean }) {
  if (pending) return <div role="status" className="loading">Saving changes…</div>;
  if (message instanceof Error) return <ApiErrorNotice error={message} />;
  return message ? <div className="notice" role="status">{message}</div> : null;
}

export function useWorkspaceMutation() {
  const running = useRef(false);
  const [saving, setSaving] = useState(false);

  async function save<T>(operation: () => Promise<T>) {
    if (running.current) return;
    running.current = true;
    setSaving(true);
    try {
      return await operation();
    } finally {
      running.current = false;
      setSaving(false);
    }
  }

  return { save, saving };
}

export function Heading({ eyebrow, heading, subtitle, action }: { eyebrow: string; heading: string; subtitle: string; action?: React.ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{heading}</h1><p className="subhead">{subtitle}</p></div>{action}</div>;
}

export function SectionTitle({ title, detail, count }: { title: string; detail?: string; count?: unknown }) {
  return <div className="panel-head"><div><h2>{title}</h2>{detail && <div className="secondary">{detail}</div>}</div>{count !== undefined && <span className="secondary">{text(count)} in scope</span>}</div>;
}

function ProgressBar({ value }: { value: unknown }) {
  const amount = Math.min(100, Math.max(0, Number(value) || 0));
  return <div className="progress-track" role="progressbar" aria-label="Campaign completion" aria-valuemin={0} aria-valuemax={100} aria-valuenow={amount}><span style={{ width: `${amount}%` }} /></div>;
}

function Timeline({ rows, empty, linkReviews = false, auditLinks = false }: { rows: Row[]; empty: string; linkReviews?: boolean; auditLinks?: boolean }) {
  if (!rows.length) return <EmptyState title={empty} />;
  return <ol className="timeline">{rows.map((row, index) => <li className="timeline-item" key={text(row.event_id ?? row.id ?? index)}><span className="timeline-dot" aria-hidden="true" /><div><div className="timeline-title">{pretty(row.summary ?? row.event_type ?? row.action ?? row.event_type)}</div><div className="timeline-meta">{displayDate(row.created_at ?? row.approved_at ?? row.timestamp)} · {text(row.actor_sub ?? row.actor_id ?? row.approver_sub ?? "System")}</div>{Boolean(row.comment) && <p>{text(row.comment)}</p>}{Boolean(row.review_id) && linkReviews && <Link className="row-link" href={`/reviews/${encodeURIComponent(String(row.review_id))}`}>Open originating review</Link>}{Boolean(row.review_id) && auditLinks && <Link className="row-link" href={`/audit/reviews/${encodeURIComponent(String(row.review_id))}`}>Reconstruct historical review</Link>}{Boolean(row.review_id) && !linkReviews && !auditLinks && <div className="timeline-meta">Review reference: {text(row.review_id)}</div>}{Boolean(row.details) && <details className="event-details"><summary>View recorded details</summary><pre className="policy">{JSON.stringify(row.details, null, 2)}</pre></details>}</div></li>)}</ol>;
}

export function CampaignWorkspace({ campaignId }: { campaignId?: string }) {
  const router = useRouter();
  const qc = useQueryClient();
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const [snapshot, setSnapshot] = useState("");
  const [readiness, setReadiness] = useState<Row | null>(null);
  const [name, setName] = useState("");
  const [due, setDue] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [reviewerSub, setReviewerSub] = useState("");
  const [bulkReviewer, setBulkReviewer] = useState("");
  const [removeReviewer, setRemoveReviewer] = useState("");
  const [reviewAssign, setReviewAssign] = useState("");
  const [selectedReviews, setSelectedReviews] = useState<string[]>([]);
  const [exceptionReason, setExceptionReason] = useState("");
  const [campaignState, setCampaignState] = useState("");
  const [listOffset, setListOffset] = useState(0);
  const [snapshotOffset, setSnapshotOffset] = useState(0);
  const [attemptOffset, setAttemptOffset] = useState(0);
  const [compareBefore, setCompareBefore] = useState("");
  const [compareAfter, setCompareAfter] = useState("");
  const [compareOffset, setCompareOffset] = useState(0);
  const [reviewOffset, setReviewOffset] = useState(0);
  const [eventOffset, setEventOffset] = useState(0);
  const [reviewStatus, setReviewStatus] = useState("");
  const [confirm, setConfirm] = useState<{ title: string; summary: string; action: () => Promise<void> } | null>(null);
  const list = useData<List>("campaigns", `campaigns?limit=${PAGE_SIZE}&offset=${listOffset}${campaignState ? `&state=${campaignState}` : ""}`, !campaignId);
  const snapshots = useData<List>("snapshots", `snapshots?limit=${PAGE_SIZE}&offset=${snapshotOffset}`, !campaignId);
  const attempts = useData<List>("discovery-attempts", `discovery-attempts?limit=${PAGE_SIZE}&offset=${attemptOffset}`, !campaignId);
  const comparison = useData<Row>("snapshot-comparison", `snapshots/${encodeURIComponent(compareBefore)}/compare/${encodeURIComponent(compareAfter)}?limit=${PAGE_SIZE}&offset=${compareOffset}`, !campaignId && Boolean(compareBefore && compareAfter && compareBefore !== compareAfter));
  const campaign = useData<Row>("campaign", `campaigns/${campaignId ?? ""}`, Boolean(campaignId));
  const identity = useData<Row>("assignment-capability", "me", Boolean(campaignId));
  const assignmentAvailable = Boolean(identity.data?.reviewer_assignment_available);
  const assignmentMode = identity.data?.reviewer_assignment_mode;
  const progress = useData<Row>("progress", `campaigns/${campaignId}/progress`, Boolean(campaignId));
  const assignments = useData<List>("campaign-reviewers", `campaigns/${campaignId}/reviewers`, Boolean(campaignId));
  const reviews = useData<List>("campaign-reviews", `campaigns/${campaignId}/reviews?limit=${PAGE_SIZE}&offset=${reviewOffset}${reviewStatus ? `&status=${reviewStatus}` : ""}`, Boolean(campaignId));
  const events = useData<List>("campaign-events", `campaigns/${campaignId}/events?limit=${PAGE_SIZE}&offset=${eventOffset}`, Boolean(campaignId));
  const campaignRows = (list.data?.campaigns as Row[] | undefined) ?? [];
  const snapshotRows = (snapshots.data?.snapshots as Row[] | undefined) ?? [];
  const readinessCoverage = readiness?.coverage as Row | undefined;
  const attemptRows = (attempts.data?.attempts as Row[] | undefined) ?? [];
  const comparisonRows = (comparison.data?.changes as Row[] | undefined) ?? [];
  const run = (path: string, method: string, body?: Row) => save(async () => {
    setMessage("");
    try {
      const result = await apiFetch<Row>(path, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
      setMessage("The change was recorded.");
      await qc.invalidateQueries();
      return result;
    } catch (error) {
      const failure = toApiError(error);
      setMessage(failure);
      setConfirm(null);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries();
      return null;
    }
  });
  const checkSnapshot = async (id: string) => {
    setSnapshot(id); setReadiness(null); setMessage("");
    if (!id) return;
    try { setReadiness(await apiFetch<Row>(`snapshots/${encodeURIComponent(id)}/readiness`)); }
    catch (error) { const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  };

  if (!campaignId) return <>
    <Heading eyebrow="Campaign administration" heading="Certification campaigns" subtitle="Create campaigns from eligible published evidence, allocate reviewers and follow completion." action={<a className="button primary" href="#create-campaign">Create campaign</a>} />
    <ErrorBox error={list.error} />
    <section className="panel"><div className="panel-head"><div><h2>Campaign portfolio</h2><div className="secondary">Status and reviewer progress for the selected account scope</div></div><span className="secondary">{list.data?.total ?? 0} campaigns</span></div>
      <div className="filters"><div className="field"><label htmlFor="campaign-state-filter">Lifecycle</label><select id="campaign-state-filter" className="select" value={campaignState} onChange={(e) => { setCampaignState(e.target.value); setListOffset(0); }}><option value="">All states</option><option value="OPEN">Open</option><option value="PAUSED">Paused</option><option value="CLOSED">Closed</option><option value="CANCELLED">Cancelled</option></select></div></div>
      {list.isLoading ? <div className="loading" role="status">Loading campaigns…</div> : campaignRows.length === 0 ? <EmptyState title="No campaigns in this view" detail="Create a campaign from a ready snapshot to start a certification cycle." /> : <div className="table-wrap"><table><thead><tr><th>Campaign</th><th>Account and evidence</th><th>Lifecycle</th><th>Reviews</th><th>Progress</th><th>Needs attention</th></tr></thead><tbody>{campaignRows.map((row) => {
        const complete = Number(row.approved ?? 0) + Number(row.revoked ?? 0);
        const total = Number(row.total_reviews ?? 0);
        const percent = total ? complete / total * 100 : 0;
        return <tr key={text(row.campaign_id)}><td><Link className="row-link" href={`/campaigns/${encodeURIComponent(String(row.campaign_id))}`}>{text(row.name)}</Link><div className="secondary">Created {displayDate(row.created_at, false)}</div></td><td>{text(row.account_id)}<div className="secondary mono">Snapshot {text(row.snapshot_id).slice(0, 14)}</div></td><td><StatusBadge value={row.state} /></td><td>{complete} / {total}<div className="secondary">{text(row.pending ?? 0)} awaiting review</div></td><td><div className="progress-cell"><ProgressBar value={percent} /><span>{percent.toFixed(0)}%</span></div></td><td>{text(row.overdue ?? 0)} overdue<div className="secondary">{text(row.open_exceptions ?? 0)} open exceptions</div></td></tr>;
      })}</tbody></table></div>}
      {list.data && <Pagination offset={listOffset} limit={Number(list.data.limit ?? PAGE_SIZE)} total={Number(list.data.total ?? 0)} hasMore={Boolean(list.data.has_more)} busy={list.isFetching} onPage={setListOffset} />}
    </section>
    <section className="panel">
      <SectionTitle title="Discovery attempts" detail="Collection and publication are separate outcomes; a failed scan does not erase an older publication" count={attempts.data?.total ?? 0}/>
      <ErrorBox error={attempts.error}/>
      {attempts.isLoading ? <div className="loading" role="status">Loading discovery attempts…</div> : attemptRows.length === 0 ? <EmptyState title="No discovery attempts in scope"/> : <div className="table-wrap"><table><thead><tr><th>Started</th><th>Account and scope</th><th>Collection</th><th>Publication</th><th>Coverage and observations</th><th>Recorded reason</th></tr></thead><tbody>{attemptRows.map((row) => {
        const coverage = row.coverage as Row | undefined;
        const details = row.details as Row | undefined;
        return <tr key={text(row.attempt_id)}><td>{displayDate(row.started_at)}<div className="secondary mono">{text(row.attempt_id).slice(0, 14)}</div></td><td>{text(row.account_id)}<div className="secondary">{pretty(row.source_scope)}</div></td><td><StatusBadge value={row.collection}/>{Boolean(row.collected_at) && <div className="secondary">Completed {displayDate(row.collected_at)}</div>}</td><td><StatusBadge value={row.publication}/></td><td>{row.grant_count == null ? "No validated receipt" : `${text(row.grant_count)} observed grants`}<div className="secondary">{coverage?.complete_for_declared_scope ? "Declared scope complete" : "Coverage not proven"} · {text(row.missing_document_count ?? "Unknown")} missing documents</div></td><td>{text(details?.reason ?? (Number(row.errors) > 0 ? `${text(row.errors)} recorded errors` : null))}</td></tr>;
      })}</tbody></table></div>}
      {attempts.data && <Pagination offset={attemptOffset} limit={Number(attempts.data.limit ?? PAGE_SIZE)} total={Number(attempts.data.total ?? 0)} hasMore={Boolean(attempts.data.has_more)} busy={attempts.isFetching} onPage={setAttemptOffset}/>}
    </section>
    <section className="panel">
      <SectionTitle title="Published snapshot history" detail="Compare observations from the same AWS account and declared source scope" count={snapshots.data?.total ?? 0}/>
      <ErrorBox error={snapshots.error}/>
      <div className="table-wrap"><table><thead><tr><th>Published</th><th>Account and scope</th><th>Snapshot</th><th>Current eligibility</th><th>Compare</th></tr></thead><tbody>{snapshotRows.map((row) => <tr key={text(row.snapshot_id)}><td>{displayDate(row.published_at)}</td><td>{text(row.account_id)}<div className="secondary">{pretty(row.source_scope)}</div></td><td className="mono">{text(row.snapshot_id)}</td><td><StatusBadge value={row.eligible_for_campaign ? "ELIGIBLE" : row.is_current_publication ? "BLOCKED" : "HISTORICAL"}/></td><td><button className="button" onClick={() => { setCompareBefore(String(row.snapshot_id)); setCompareOffset(0); }}>Use as before</button> <button className="button" onClick={() => { setCompareAfter(String(row.snapshot_id)); setCompareOffset(0); }}>Use as after</button></td></tr>)}</tbody></table>{snapshotRows.length === 0 && !snapshots.isLoading && <EmptyState title="No published snapshots in scope"/>}</div>
      {snapshots.data && <Pagination offset={snapshotOffset} limit={Number(snapshots.data.limit ?? PAGE_SIZE)} total={Number(snapshots.data.total ?? 0)} hasMore={Boolean(snapshots.data.has_more)} busy={snapshots.isFetching} onPage={setSnapshotOffset}/>}
      <div className="panel-body stack"><div className="form-grid"><div className="field"><label htmlFor="compare-before">Earlier snapshot ID</label><input id="compare-before" className="input mono" value={compareBefore} onChange={(event) => { setCompareBefore(event.target.value.trim()); setCompareOffset(0); }}/></div><div className="field"><label htmlFor="compare-after">Later snapshot ID</label><input id="compare-after" className="input mono" value={compareAfter} onChange={(event) => { setCompareAfter(event.target.value.trim()); setCompareOffset(0); }}/></div></div>
        <ErrorBox error={comparison.error}/>
        {comparison.isLoading && <div className="loading" role="status">Comparing published observations…</div>}
        {comparison.data && <><div className="notice"><strong>Observed grant-path comparison only.</strong> No effective access or cross-source relationship was evaluated.</div><dl className="evidence-list compact-evidence">{field("Before published", displayDate((comparison.data.before as Row)?.published_at))}{field("After published", displayDate((comparison.data.after as Row)?.published_at))}{field("Before manifest SHA-256", (comparison.data.before as Row)?.manifest_sha256, true)}{field("After manifest SHA-256", (comparison.data.after as Row)?.manifest_sha256, true)}{field("Added", (comparison.data.counts as Row)?.added)}{field("Removed", (comparison.data.counts as Row)?.removed)}{field("Changed", (comparison.data.counts as Row)?.changed)}{field("Unchanged", (comparison.data.counts as Row)?.unchanged)}</dl>
          {comparisonRows.length ? <div className="table-wrap"><table><thead><tr><th>Change</th><th>Observed path</th><th>Before</th><th>After</th></tr></thead><tbody>{comparisonRows.map((row) => {
            const before = row.before as Row | null;
            const after = row.after as Row | null;
            return <tr key={text(row.grant_id)}><td><StatusBadge value={row.kind}/>{Array.isArray(row.changed_fields) && row.changed_fields.length > 0 && <div className="secondary">{row.changed_fields.map(pretty).join(", ")}</div>}</td><td>{text(after?.principal_name ?? before?.principal_name)}<div className="secondary">{pretty(after?.grant_type ?? before?.grant_type)} via {text(after?.source_name ?? before?.source_name)}</div></td><td>{text(before?.policy_name)}<div className="secondary">{text(before?.policy_version)} · {text(before?.policy_sha256).slice(0, 14)} · observed {displayDate(before?.observed_at)}</div></td><td>{text(after?.policy_name)}<div className="secondary">{text(after?.policy_version)} · {text(after?.policy_sha256).slice(0, 14)} · observed {displayDate(after?.observed_at)}</div></td></tr>;
          })}</tbody></table></div> : <EmptyState title="No changed grant paths in this comparison"/>}
          <Pagination offset={compareOffset} limit={Number(comparison.data.limit ?? PAGE_SIZE)} total={Number(comparison.data.total ?? 0)} hasMore={Boolean(comparison.data.has_more)} busy={comparison.isFetching} onPage={setCompareOffset}/></>}
      </div>
    </section>
    <section className="panel create-panel" id="create-campaign"><SectionTitle title="Create a campaign" detail="Every review is pinned to one published snapshot." />
      <div className="panel-body stack"><ErrorBox error={snapshots.error} />
        <div className="field"><label htmlFor="snapshot-select">Published snapshot</label><select id="snapshot-select" className="select" value={snapshot} onChange={(e) => void checkSnapshot(e.target.value)}><option value="">Select snapshot evidence</option>{snapshotRows.map((item) => <option key={text(item.snapshot_id)} value={text(item.snapshot_id)}>{text(item.account_id)} · {pretty(item.source_scope)} · {text(item.snapshot_id).slice(0, 12)} · {item.eligible_for_campaign ? "Ready" : "Blocked"}</option>)}</select>
          {snapshots.data && <Pagination offset={snapshotOffset} limit={Number(snapshots.data.limit ?? PAGE_SIZE)} total={Number(snapshots.data.total ?? 0)} hasMore={Boolean(snapshots.data.has_more)} busy={snapshots.isFetching} onPage={setSnapshotOffset} />}</div>
        {readiness && <div className={`notice ${readiness.eligible_for_campaign ? "" : "warning"}`}><strong>{readiness.eligible_for_campaign ? "Evidence is ready" : "Campaign creation is blocked"}</strong><dl className="evidence-list compact-evidence">{field("AWS account", readiness.account_id)}{field("Source scope", pretty(readiness.source_scope))}{field("Reviewable grant paths", readiness.reviewable_grants)}{field("Published snapshot", readiness.published_snapshot_id, true)}{field("Published at", displayDate(readiness.published_at))}{field("Observed from", displayDate((readiness.observation_window as Row | undefined)?.start))}{field("Observed through", displayDate((readiness.observation_window as Row | undefined)?.end))}{field("Source manifest SHA-256", readiness.source_manifest_sha256, true)}{field("Latest collection", pretty((readiness.latest_attempt_outcome as Row | undefined)?.collection))}{field("Latest publication", pretty((readiness.latest_attempt_outcome as Row | undefined)?.publication))}</dl>{Array.isArray(readinessCoverage?.unassessed_surfaces) && <p className="secondary">Not evaluated by this source: {(readinessCoverage.unassessed_surfaces as string[]).map(pretty).join(", ")}.</p>}{Array.isArray(readiness.blockers) && <ul>{(readiness.blockers as Row[]).map((blocker, index) => <li key={`${text(blocker.code)}-${index}`}>{text(blocker.message)}</li>)}</ul>}</div>}
        <div className="form-grid"><div className="field"><label htmlFor="campaign-name">Campaign name</label><input id="campaign-name" className="input" minLength={3} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="Quarterly access certification" /></div><div className="field"><label htmlFor="campaign-due">Deadline <span className="optional">Optional</span></label><input id="campaign-due" type="datetime-local" className="input" value={due} onChange={(e) => setDue(e.target.value)} /></div></div>
        {Boolean(readiness?.eligible_for_campaign) && <div className="campaign-preview"><span>Campaign preview</span><strong>{text(readiness?.reviewable_grants)} reviews</strong><span>{text(readiness?.account_id)} · {pretty(readiness?.source_scope)}</span></div>}
        <button className="button primary align-start" disabled={saving || !readiness?.eligible_for_campaign || name.trim().length < 3} onClick={async () => { try { const result = await run("campaigns", "POST", { name: name.trim(), snapshot_id: snapshot, ...(due ? { due_at: new Date(due).toISOString() } : {}) }); if (result?.campaign_id) router.push(`/campaigns/${encodeURIComponent(String(result.campaign_id))}`); } catch { /* message is rendered below */ } }}>Create campaign</button>
        <ActionNotice message={message} pending={saving}/>
      </div>
    </section>
  </>;

  const reviewRows = (reviews.data?.reviews as Row[] | undefined) ?? [];
  const reviewerRows = (assignments.data?.reviewers as Row[] | undefined) ?? [];
  const eventRows = (events.data?.events as Row[] | undefined) ?? [];
  const completed = Number(progress.data?.completed ?? 0);
  const total = Number(progress.data?.total ?? 0);
  return <>
    <div className="breadcrumb-link"><Link className="row-link" href="/campaigns">← Campaigns</Link></div>
    <Heading eyebrow="Campaign administration" heading={text(campaign.data?.name ?? "Campaign detail")} subtitle={`${text(campaign.data?.account_id)} · ${pretty(campaign.data?.source_scope)} · Snapshot ${text(campaign.data?.snapshot_id)}`} />
    <ErrorBox error={campaign.error ?? progress.error ?? reviews.error} />
    <section className="campaign-progress panel"><div className="campaign-progress-top"><div><span>Campaign completion</span><strong>{text(progress.data?.completion_percent ?? 0)}%</strong></div><StatusBadge value={campaign.data?.state} /></div><ProgressBar value={progress.data?.completion_percent} /><div className="campaign-progress-meta"><span>{completed} of {total} decisions recorded</span><span>{text(progress.data?.pending ?? 0)} awaiting · {text(progress.data?.overdue ?? 0)} overdue{Number(progress.data?.cancelled ?? 0) > 0 && ` · ${text(progress.data?.cancelled)} cancelled`}</span></div></section>
    <section className="cards" aria-label="Campaign status"><MetricCard label="Pending" value={text(progress.data?.pending ?? "—")} note="Awaiting a reviewer decision"/><MetricCard label="Overdue" value={text(progress.data?.overdue ?? "—")} note="Pending past the deadline"/><MetricCard label="High risk" value={text(progress.data?.high_risk ?? "—")} note="Prioritize careful evidence review"/><MetricCard label="Open exceptions" value={text(progress.data?.open_exceptions ?? "—")} note="Block review decisions"/></section>
    <ActionNotice message={message} pending={saving}/>
    {Boolean(campaign.data?.evidence_invalidated) && ["OPEN", "PAUSED"].includes(String(campaign.data?.state)) && <div className="notice danger" role="alert"><strong>This campaign&apos;s scan was marked invalid.</strong> Its pending reviews cannot be decided. Cancel the campaign, then start a new one from a valid scan.<div className="decision-actions"><button className="button danger" disabled={saving} onClick={() => setConfirm({ title: "Cancel this campaign?", summary: "Pending reviews will be cancelled without a decision. Decisions already recorded are kept. This cannot be undone.", action: async () => { await run(`campaigns/${campaignId}/state`, "POST", { state: "CANCELLED" }); setConfirm(null); } })}>Cancel campaign</button></div></div>}
    <section className="panel"><SectionTitle title="Campaign controls" detail="Changes are recorded in campaign history."/><div className="panel-body"><div className="form-grid"><div className="field"><label htmlFor="lifecycle-state">Lifecycle state</label><select id="lifecycle-state" className="select" value={text(campaign.data?.state)} onChange={(e) => setConfirm({ title: `${pretty(e.target.value)} this campaign?`, summary: e.target.value === "CLOSED" ? "Closing stops further review decisions for this campaign." : `The campaign will move to ${pretty(e.target.value)}.`, action: async () => { await run(`campaigns/${campaignId}/state`, "POST", { state: e.target.value }); setConfirm(null); } })}><option>OPEN</option><option>PAUSED</option><option>CLOSED</option>{campaign.data?.state === "CANCELLED" && <option>CANCELLED</option>}</select></div><div className="field"><label htmlFor="campaign-owner">Campaign owner subject</label><input id="campaign-owner" className="input" defaultValue={text(campaign.data?.owner_sub)} placeholder="OIDC subject" /></div><div className="field"><label htmlFor="campaign-deadline">Campaign deadline</label><input id="campaign-deadline" className="input" type="datetime-local" defaultValue={typeof campaign.data?.due_at === "string" ? new Date(String(campaign.data.due_at)).toISOString().slice(0, 16) : ""}/></div></div><div className="decision-actions"><button className="button" disabled={saving} onClick={() => { const input = document.getElementById("campaign-owner") as HTMLInputElement; if (input.value.trim()) void run(`campaigns/${campaignId}/owner`, "POST", { owner_sub: input.value.trim() }); }}>Save owner</button><button className="button" disabled={saving} onClick={() => { const input = document.getElementById("campaign-deadline") as HTMLInputElement; if (input.value) void run(`campaigns/${campaignId}/deadline`, "POST", { due_at: new Date(input.value).toISOString() }); }}>Save deadline</button></div></div></section>
    <div className="detail-grid campaign-detail-grid"><section className="panel"><SectionTitle title="Review coverage" detail="Assignments and decisions by reviewer"/>
      <div className="table-wrap"><table><thead><tr><th>Reviewer identity</th><th>Assigned</th><th>Pending</th><th>Completed</th><th>Coverage</th></tr></thead><tbody>{reviewerRows.map((row) => { const count = Number(row.assigned ?? 0); const done = Number(row.completed ?? 0); return <tr key={text(row.reviewer_sub)}><td><span className="mono">{text(row.reviewer_sub)}</span><div className="secondary">Assigned {displayDate(row.assigned_at, false)}</div></td><td>{count}</td><td>{text(row.pending ?? 0)}</td><td>{done}</td><td><div className="progress-cell"><ProgressBar value={count ? done / count * 100 : 0}/><span>{count ? Math.round(done / count * 100) : 0}%</span></div></td></tr>; })}</tbody></table>{reviewerRows.length === 0 && <EmptyState title="No reviewers allocated" detail="Assign a reviewer to distribute campaign review work."/>}</div>
      <div className="panel-body stack"><div className="notice warning">{assignmentMode === "directory" ? "Assignments require active reviewer membership for this AWS account." : assignmentMode === "development" ? "Local development is allowing manual reviewer assignment." : "Reviewer assignment requires a configured directory."}</div><div className="form-grid"><div className="field"><label htmlFor="reviewer-subject">Reviewer OIDC subject</label><input id="reviewer-subject" className="input" value={reviewer} onChange={(e) => setReviewer(e.target.value)} /></div><button className="button" disabled={saving || !assignmentAvailable || !reviewer.trim()} onClick={() => setConfirm({ title: "Assign this reviewer?", summary: `The OIDC subject ${reviewer.trim()} will be eligible for campaign review work.`, action: async () => { if (!await run(`campaigns/${campaignId}/reviewers`, "POST", { reviewer_sub: reviewer.trim() })) return; setReviewer(""); setConfirm(null); } })}>Assign reviewer</button></div><div className="form-grid"><div className="field"><label htmlFor="review-to-reassign">Review ID</label><input id="review-to-reassign" className="input" value={reviewAssign} onChange={(e) => setReviewAssign(e.target.value)} /></div><div className="field"><label htmlFor="new-reviewer-subject">New reviewer OIDC subject</label><input id="new-reviewer-subject" className="input" value={reviewerSub} onChange={(e) => setReviewerSub(e.target.value)} /></div><button className="button" disabled={saving || !assignmentAvailable || !reviewAssign.trim() || !reviewerSub.trim()} onClick={() => setConfirm({ title: "Reassign this review?", summary: `Review ${reviewAssign.trim()} will be assigned to ${reviewerSub.trim()}.`, action: async () => { if (!await run(`campaigns/${encodeURIComponent(campaignId)}/assignments`, "POST", { review_ids: [reviewAssign.trim()], reviewer_sub: reviewerSub.trim() })) return; setReviewAssign(""); setReviewerSub(""); setConfirm(null); } })}>Reassign review</button></div><div className="form-grid"><div className="field"><label htmlFor="remove-reviewer">Remove reviewer from campaign</label><select id="remove-reviewer" className="select" value={removeReviewer} onChange={(e) => setRemoveReviewer(e.target.value)}><option value="">Select reviewer</option>{reviewerRows.map((row) => <option key={text(row.reviewer_sub)} value={text(row.reviewer_sub)}>{text(row.reviewer_sub)}</option>)}</select></div><button className="button danger" disabled={saving || !removeReviewer} onClick={() => setConfirm({ title: "Remove this reviewer?", summary: `The reviewer ${removeReviewer} will be removed from campaign eligibility. Existing review history is retained.`, action: async () => { if (await run(`campaigns/${campaignId}/reviewers?reviewer_sub=${encodeURIComponent(removeReviewer)}`, "DELETE")) setRemoveReviewer(""); setConfirm(null); } })}>Remove reviewer</button></div></div>
      <div className="panel-divider"><SectionTitle title="Review records" detail="Filter by decision state, resolve exceptions, or reassign selected pending reviews."/></div><div className="filters"><div className="field"><label htmlFor="review-status">Decision state</label><select id="review-status" className="select" value={reviewStatus} onChange={(e) => { setReviewStatus(e.target.value); setReviewOffset(0); setSelectedReviews([]); }}><option value="">All reviews</option><option value="PENDING">Pending</option><option value="APPROVED">Approved</option><option value="REVOKED">Revoked</option><option value="CANCELLED">Cancelled</option></select></div></div>
      <div className="filters bulk-assignment"><div className="field grow"><label htmlFor="bulk-reviewer">Assign selected pending reviews to</label><input id="bulk-reviewer" className="input" value={bulkReviewer} onChange={(e) => setBulkReviewer(e.target.value)} placeholder="Reviewer OIDC subject"/></div><button className="button" disabled={saving || !assignmentAvailable || !selectedReviews.length || !bulkReviewer.trim()} onClick={() => setConfirm({ title: `Assign ${selectedReviews.length} selected review${selectedReviews.length === 1 ? "" : "s"}?`, summary: `Assign all selected reviews to ${bulkReviewer.trim()} in one operation.`, action: async () => {
        const result = await run(`campaigns/${encodeURIComponent(campaignId)}/assignments`, "POST", {
          review_ids: selectedReviews, reviewer_sub: bulkReviewer.trim(),
        });
        if (result) {
          setMessage(`${selectedReviews.length} review${selectedReviews.length === 1 ? "" : "s"} processed.`);
          setSelectedReviews([]);
          setBulkReviewer("");
        }
        setConfirm(null);
      } })}>Assign selected ({selectedReviews.length})</button></div>
      <div className="table-wrap"><table><thead><tr><th><label className="selection-label"><input type="checkbox" aria-label="Select all pending reviews on this page" checked={reviewRows.filter((row) => row.status === "PENDING").length > 0 && reviewRows.filter((row) => row.status === "PENDING").every((row) => selectedReviews.includes(String(row.review_id)))} onChange={(event) => setSelectedReviews(event.target.checked ? reviewRows.filter((row) => row.status === "PENDING").map((row) => String(row.review_id)) : [])}/><span>Assign</span></label></th><th>Principal and grant</th><th>Risk</th><th>Decision</th><th>Reviewer</th><th>Deadline</th><th>Exception</th><th>Review</th></tr></thead><tbody>{reviewRows.map((row) => <tr key={text(row.review_id)}><td><input type="checkbox" aria-label={`Select review ${text(row.review_id)}`} disabled={row.status !== "PENDING"} checked={selectedReviews.includes(String(row.review_id))} onChange={(event) => setSelectedReviews((current) => event.target.checked ? [...new Set([...current, String(row.review_id)])] : current.filter((id) => id !== String(row.review_id)))}/></td><td><div className="principal">{text(row.principal)}</div><div className="secondary">{text(row.grant_name)} · {text(row.account_id)}</div></td><td><StatusBadge value={row.risk_level}/></td><td><StatusBadge value={row.status}/></td><td className="mono">{text(row.assigned_reviewer_sub)}</td><td>{displayDate(row.due_at, false)}</td><td><StatusBadge value={row.exception_state}/>{row.exception_state === "OPEN" && row.status === "PENDING" && <div className="exception-action"><input aria-label={`Exception reason for ${text(row.review_id)}`} className="input" value={exceptionReason} onChange={(e) => setExceptionReason(e.target.value)} placeholder="Resolution reason"/><button className="button" disabled={saving || !exceptionReason.trim()} onClick={() => setConfirm({ title: "Resolve this exception?", summary: `The reason will be attached to review ${text(row.review_id)} and retained in its history.`, action: async () => { if (await run(`reviews/${encodeURIComponent(String(row.review_id))}/exception/resolve`, "POST", { reason: exceptionReason.trim() })) setExceptionReason(""); setConfirm(null); } })}>Resolve</button></div>}</td><td><Link className="row-link" href={`/reviews/${encodeURIComponent(String(row.review_id))}`}>Open review</Link></td></tr>)}</tbody></table>{reviewRows.length === 0 && <EmptyState title="No reviews match this state"/>}</div>
      {reviews.data && <Pagination offset={Number(reviews.data.offset ?? reviewOffset)} limit={Number(reviews.data.limit ?? PAGE_SIZE)} total={Number(reviews.data.total ?? 0)} hasMore={Boolean(reviews.data.has_more)} busy={reviews.isFetching} onPage={(nextOffset) => { setReviewOffset(nextOffset); setSelectedReviews([]); }}/>}</section>
      <div className="stack"><section className="panel"><SectionTitle title="Campaign activity" detail="Lifecycle and assignment history"/><div className="panel-body"><Timeline rows={eventRows} empty="No campaign events recorded yet." linkReviews/></div>{events.data && <Pagination offset={eventOffset} limit={Number(events.data.limit ?? PAGE_SIZE)} total={Number(events.data.total ?? 0)} hasMore={Boolean(events.data.has_more)} busy={events.isFetching} onPage={setEventOffset}/>}</section>
        <section className="panel"><SectionTitle title="Risk distribution" detail="Risk levels across the frozen review set"/><div className="panel-body risk-distribution">{[["Critical", progress.data?.critical_risk, "high"], ["High", progress.data?.high_risk, "high"], ["Medium", progress.data?.medium_risk, "medium"], ["Low", progress.data?.low_risk, "low"], ["Unknown", progress.data?.unknown_risk, "unknown"]].map(([label, value, tone]) => <div className="risk-row" key={String(label)}><span className={`risk-swatch ${String(tone)}`}/><span>{text(label)}</span><strong>{text(value ?? "—")}</strong></div>)}</div></section></div></div>
    {confirm && <ConfirmDialog title={confirm.title} summary={<p>{confirm.summary}</p>} confirmLabel="Confirm change" onCancel={() => setConfirm(null)} onConfirm={() => confirm.action()}/>}
  </>;
}

export function RemediationWorkspace({ reviewId }: { reviewId?: string }) {
  const qc = useQueryClient();
  const [offset, setOffset] = useState(0);
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const [decision, setDecision] = useState<"APPROVED" | "DECLINED">("APPROVED");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const queue = useData<List>("approvals", `approvals?limit=${PAGE_SIZE}&offset=${offset}`, !reviewId);
  const detail = useData<Row>("approval-detail", `approvals/${reviewId ?? ""}`, Boolean(reviewId));
  const items = (queue.data?.items as Row[] | undefined) ?? [];
  const submit = () => save(async () => {
    try {
      await apiFetch(`approvals/${encodeURIComponent(reviewId!)}/decision`, { method: "POST", body: JSON.stringify({ decision, reason: reason.trim() }) });
      setConfirmOpen(false); setMessage(`Independent ${decision.toLowerCase()} decision recorded. This is not proof of AWS execution.`);
      await qc.invalidateQueries();
    } catch (error) { setConfirmOpen(false); const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });
  if (!reviewId) return <>
    <Heading eyebrow="Independent control" heading="Remediation approvals" subtitle="Check exact grant evidence and eligibility blockers before recording an independent approval."/>
    <ErrorBox error={queue.error}/><section className="panel"><SectionTitle title="Approval inbox" detail="Each request follows an authenticated reviewer revoke decision." count={queue.data?.total ?? 0}/>
      {queue.isLoading ? <div className="loading" role="status">Loading approval requests…</div> : items.length === 0 ? <EmptyState title="No requests in this view" detail="Eligible and blocked requests from revoked review decisions appear here."/> : <div className="table-wrap"><table><thead><tr><th>Principal and grant</th><th>Account</th><th>Original decision</th><th>Eligibility</th><th>Workflow</th><th></th></tr></thead><tbody>{items.map((item) => <tr key={text(item.review_id)}><td><div className="principal">{text(item.principal)}</div><div className="secondary">{text(item.grant_name)} · {pretty(item.action_type)}</div></td><td>{text(item.account_id)}</td><td><StatusBadge value={item.status}/><div className="secondary">Risk {pretty(item.risk_level)}</div></td><td><StatusBadge value={item.eligible ? "ELIGIBLE" : "BLOCKED"}/><div className="secondary">{Array.isArray(item.blockers) ? item.blockers.length : 0} blockers</div></td><td><StatusBadge value={item.workflow_state}/></td><td><Link className="row-link" href={`/remediation/${encodeURIComponent(String(item.review_id))}`}>Inspect request</Link></td></tr>)}</tbody></table></div>}
      {queue.data && <Pagination offset={offset} limit={Number(queue.data.limit ?? PAGE_SIZE)} total={Number(queue.data.total ?? 0)} hasMore={Boolean(queue.data.has_more)} busy={queue.isFetching} onPage={setOffset}/>}</section>
  </>;
  const rem = detail.data?.remediation as Row | undefined;
  const review = detail.data?.review as Row | undefined;
  const blockers = (rem?.blockers as Row[] | undefined) ?? [];
  const history = rem?.history as Row | undefined;
  const historyRows = [...((history?.approval_events as Row[] | undefined) ?? []), ...((history?.action_events as Row[] | undefined) ?? []), ...((history?.reconciliation_events as Row[] | undefined) ?? [])].sort((a, b) => String(a.created_at ?? a.approved_at ?? "").localeCompare(String(b.created_at ?? b.approved_at ?? "")));
  const declineHardStops = new Set(["REVIEW_NOT_REVOKED", "SELF_APPROVAL", "REVIEWER_IDENTITY_MISSING", "AUTHENTICATED_REVOCATION_REQUIRED", "EVIDENCE_NOT_PINNED", "ALREADY_APPROVED", "ALREADY_DECLINED"]);
  const declineBlocked = blockers.some((blocker) => declineHardStops.has(String(blocker.code)));
  return <>
    <div className="breadcrumb-link"><Link className="row-link" href="/remediation">← Approval inbox</Link></div>
    <Heading eyebrow="Independent remediation approval" heading={text(rem?.grant_name ?? reviewId)} subtitle={`${text(rem?.principal)} · ${text(rem?.account_id)} · ${pretty(rem?.source_scope)}`}/>
    <ErrorBox error={detail.error}/>
    <ActionNotice message={message} pending={saving}/>
    <div className="notice warning"><strong>Approval is authorization, not execution evidence.</strong> A revoke applies to this observed grant path. It does not prove the principal has lost all effective access.</div>
    <section className="cards"><MetricCard label="Workflow" value={<StatusBadge value={rem?.execution_state ?? "AWAITING_APPROVAL"}/>} note="Current recorded remediation state"/><MetricCard label="Eligibility" value={<StatusBadge value={rem?.eligible ? "ELIGIBLE" : "BLOCKED"}/>} note={`${blockers.length} current blockers`}/><MetricCard label="Requested AWS action" value={pretty(rem?.action_type)} note={pretty(rem?.grant_type)}/><MetricCard label="Risk" value={<StatusBadge value={rem?.risk_level}/>} note="From pinned review evidence"/></section>
    <div className="detail-grid"><div className="stack">
      <section className="panel"><SectionTitle title="Exact grant evidence" detail="Identity and policy values from the review's bound snapshot"/><div className="panel-body"><dl className="evidence-list">{field("Principal", rem?.principal)}{field("Principal ARN", rem?.principal_arn, true)}{field("AWS account", rem?.account_id)}{field("Grant or policy", rem?.grant_name)}{field("Policy version", review?.policy_version)}{field("Policy SHA-256", review?.policy_sha256, true)}{field("Grant type", pretty(rem?.grant_type))}{field("Requested action", pretty(rem?.action_type))}{field("Source scope", pretty(rem?.source_scope))}{field("Snapshot ID", rem?.snapshot_id, true)}{field("Grant ID", rem?.grant_id, true)}{field("Observation ID", rem?.observation_id, true)}{field("Risk assessment", rem?.risk_assessment_id, true)}</dl></div></section>
      <section className="panel"><SectionTitle title="Eligibility checks" detail="The action remains blocked while any required preflight check fails"/><div className="panel-body">{blockers.length ? <ul className="blocker-list">{blockers.map((blocker, index) => <li key={`${text(blocker.code)}-${index}`}><StatusBadge value="BLOCKED"/><div><strong>{pretty(blocker.code)}</strong><p>{text(blocker.message)}</p></div></li>)}</ul> : <div className="notice">All current preflight checks passed. Execution remains a separate workflow outcome.</div>}</div></section>
      <section className="panel"><SectionTitle title="Approval and execution history" detail="An approval event never implies an AWS action succeeded"/><div className="panel-body"><Timeline rows={historyRows} empty="No approval, action, or reconciliation events recorded."/></div></section>
    </div><section className="panel"><SectionTitle title="Original reviewer decision" detail="Independent approvers cannot approve their own revoke decision"/><div className="panel-body"><dl className="evidence-list single-evidence">{field("Decision", review?.status)}{field("Reviewer", rem?.reviewer_sub, true)}{field("Reviewer comment", rem?.reviewer_comment)}{field("Campaign", rem?.campaign_name)}</dl>
      <div className="notice warning">This decision authorizes only the requested controlled workflow and exact target. Review other observed grant paths before drawing conclusions about effective access.</div>
      <div className="field"><label htmlFor="approval-decision">Your independent decision</label><select className="select" id="approval-decision" value={decision} onChange={(e) => setDecision(e.target.value as "APPROVED" | "DECLINED")}><option value="APPROVED">Approve remediation</option><option value="DECLINED">Decline remediation</option></select></div>
      <div className="field form-space"><label htmlFor="approval-reason">Reason <span className="optional">Required and audited</span></label><textarea id="approval-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Explain the independent approval or decline decision"/></div>
      <button className="button primary full-width form-space" disabled={saving || !reason.trim() || (decision === "APPROVED" ? blockers.length > 0 : declineBlocked)} onClick={() => setConfirmOpen(true)}>Review {decision.toLowerCase()} decision</button>
      {decision === "APPROVED" && blockers.length > 0 && <p className="secondary">Approval is disabled while preflight blockers remain.</p>}{decision === "DECLINED" && declineBlocked && <p className="secondary">Decline is unavailable because a required identity or evidence condition is not met.</p>}
    </div></section></div>
    {confirmOpen && <ConfirmDialog title={`Record ${decision.toLowerCase()}?`} summary={<><p>{decision === "APPROVED" ? "This records independent authorization for the controlled remediation workflow." : "This records an independent decline and its audited reason."}</p><dl className="evidence-list compact-evidence">{field("Principal", rem?.principal)}{field("AWS account", rem?.account_id)}{field("Exact grant", rem?.grant_name)}{field("Requested action", pretty(rem?.action_type))}</dl><p className="decision-disclaimer">Recording approval does not confirm that remediation ran or succeeded.</p></>} confirmLabel="Record decision" busy={false} onCancel={() => setConfirmOpen(false)} onConfirm={() => submit()}/>}
  </>;
}

export function AuditWorkspace() {
  const qc = useQueryClient();
  const [campaignId, setCampaignId] = useState("");
  const [accountId, setAccountId] = useState("");
  const [principal, setPrincipal] = useState("");
  const [actorSub, setActorSub] = useState("");
  const [decision, setDecision] = useState("");
  const [eventType, setEventType] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [offset, setOffset] = useState(0);
  const [exportOffset, setExportOffset] = useState(0);
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const query = useMemo(() => new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(offset), ...(campaignId ? { campaign_id: campaignId } : {}), ...(accountId ? { account_id: accountId } : {}), ...(principal ? { principal } : {}), ...(actorSub ? { actor_sub: actorSub } : {}), ...(decision ? { decision } : {}), ...(eventType ? { event_type: eventType } : {}), ...(since ? { since: new Date(since).toISOString() } : {}), ...(until ? { until: new Date(until).toISOString() } : {}) }).toString(), [campaignId, accountId, principal, actorSub, decision, eventType, since, until, offset]);
  const events = useData<List>("audit-events", `audit/events?${query}`);
  const exports = useData<List>("exports", `exports?limit=${PAGE_SIZE}&offset=${exportOffset}`);
  const campaigns = useData<List>("audit-campaigns", `campaigns?limit=100&offset=0`);
  const rows = (events.data?.events as Row[] | undefined) ?? [];
  const exportRows = (exports.data?.exports as Row[] | undefined) ?? [];
  const createExport = () => save(async () => {
    try {
      const result = await apiFetch<Row>("exports", { method: "POST", body: JSON.stringify({ ...(campaignId ? { campaign_id: campaignId } : {}), ...(accountId ? { account_id: accountId } : {}) }) });
      setMessage(`Export created with ${text(result.record_count)} records.`); await qc.invalidateQueries();
    } catch (error) { const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });
  const verify = async (id: string) => {
    try { const result = await apiFetch<Row>(`exports/${encodeURIComponent(id)}/verify`); setMessage(result.valid ? "Manifest and artifacts verified." : "Manifest or artifact verification failed."); }
    catch (error) { const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  };
  const filtersChanged = (setter: (value: string) => void) => (value: string) => { setter(value); setOffset(0); };
  return <>
    <Heading eyebrow="Read-only evidence" heading="Audit and exports" subtitle="Investigate recorded decisions and workflow history, then verify the integrity of exported evidence."/>
    <section className="panel"><SectionTitle title="Evidence search" detail="Filters are applied by the audit API before returning scoped results"/>
      <div className="filters audit-filters"><div className="field"><label htmlFor="audit-campaign">Campaign</label><select className="select" id="audit-campaign" value={campaignId} onChange={(e) => filtersChanged(setCampaignId)(e.target.value)}><option value="">All in scope</option>{((campaigns.data?.campaigns as Row[] | undefined) ?? []).map((row) => <option key={text(row.campaign_id)} value={text(row.campaign_id)}>{text(row.name)}</option>)}</select></div><div className="field"><label htmlFor="audit-account">AWS account</label><input id="audit-account" className="input" value={accountId} onChange={(e) => filtersChanged(setAccountId)(e.target.value)} maxLength={12}/></div><div className="field"><label htmlFor="audit-principal">Principal contains</label><input id="audit-principal" className="input" value={principal} onChange={(e) => filtersChanged(setPrincipal)(e.target.value)}/></div><div className="field"><label htmlFor="audit-actor">Actor subject</label><input id="audit-actor" className="input" value={actorSub} onChange={(e) => filtersChanged(setActorSub)(e.target.value)}/></div><div className="field"><label htmlFor="audit-event-type">Event type</label><input id="audit-event-type" className="input" value={eventType} onChange={(e) => filtersChanged(setEventType)(e.target.value)} placeholder="Exact event name" maxLength={64}/></div><div className="field"><label htmlFor="audit-decision">Decision</label><select className="select" id="audit-decision" value={decision} onChange={(e) => filtersChanged(setDecision)(e.target.value)}><option value="">Any</option><option value="APPROVED">Approved</option><option value="REVOKED">Revoked</option></select></div><div className="field"><label htmlFor="audit-since">From</label><input id="audit-since" type="datetime-local" className="input" value={since} onChange={(e) => filtersChanged(setSince)(e.target.value)}/></div><div className="field"><label htmlFor="audit-until">To</label><input id="audit-until" type="datetime-local" className="input" value={until} onChange={(e) => filtersChanged(setUntil)(e.target.value)}/></div></div>
      <div className="panel-head"><div><h2>Decision and workflow timeline</h2><div className="secondary">Newest recorded events first</div></div><span className="secondary">{events.data?.total ?? 0} matching events</span></div>
      <ErrorBox error={events.error}/>
      {events.isLoading ? <div className="loading" role="status">Loading audit events…</div> : rows.length === 0 ? <EmptyState title="No events match these filters" detail="Adjust the time range, campaign, account, principal, actor, or decision."/> : <div className="panel-body"><Timeline rows={rows} empty="No events match these filters." auditLinks/></div>}
      {events.data && <Pagination offset={offset} limit={Number(events.data.limit ?? PAGE_SIZE)} total={Number(events.data.total ?? 0)} hasMore={Boolean(events.data.has_more)} busy={events.isFetching} onPage={setOffset}/>}</section>
    <section className="panel export-panel"><div className="panel-head"><div><h2>Verifiable exports</h2><div className="secondary">Download artifacts and verify their manifest before use</div></div><button className="button primary" disabled={saving} onClick={() => void createExport()}>Generate export</button></div>
      <ActionNotice message={message} pending={saving}/><ErrorBox error={exports.error}/>
      <div className="table-wrap"><table><thead><tr><th>Created</th><th>Scope</th><th>Records</th><th>Manifest SHA-256</th><th>Integrity</th><th>Artifacts</th></tr></thead><tbody>{exportRows.map((row) => <tr key={text(row.export_id)}><td>{displayDate(row.created_at)}</td><td>{row.campaign_id ? `Campaign ${text(row.campaign_id)}` : "Account scope"}</td><td>{text(row.record_count)}</td><td className="mono hash-cell">{text(row.manifest_sha256)}</td><td><button className="button" onClick={() => void verify(String(row.export_id))}>Verify artifacts</button></td><td><a className="button" href={`/api/backend/exports/${encodeURIComponent(String(row.export_id))}/download?artifact=csv`}>CSV</a> <a className="button" href={`/api/backend/exports/${encodeURIComponent(String(row.export_id))}/download?artifact=json`}>JSON</a> {Boolean(row.evidence_sha256) && <a className="button" href={`/api/backend/exports/${encodeURIComponent(String(row.export_id))}/download?artifact=evidence`}>Evidence</a>} <a className="button" href={`/api/backend/exports/${encodeURIComponent(String(row.export_id))}/download?artifact=manifest`}>Manifest</a></td></tr>)}</tbody></table>{exportRows.length === 0 && <EmptyState title="No exports generated" detail="Generate a scoped evidence export to create a verifiable manifest."/>}</div>
      {exports.data && <Pagination offset={exportOffset} limit={Number(exports.data.limit ?? PAGE_SIZE)} total={Number(exports.data.total ?? 0)} hasMore={Boolean(exports.data.has_more)} busy={exports.isFetching} onPage={setExportOffset}/>}</section>
  </>;
}

export function OperationsWorkspace() {
  const qc = useQueryClient();
  const [reviewId, setReviewId] = useState("");
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const [jobOffset, setJobOffset] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const health = useData<Row>("ops-health", "operations/health");
  const integrations = useData<Row>("ops-integrations", "operations/integrations");
  const jobs = useData<List>("ops-jobs", `operations/jobs?limit=${PAGE_SIZE}&offset=${jobOffset}`);
  const audit = useData<List>("ops-audit", `operations/audit?limit=${PAGE_SIZE}&offset=${auditOffset}`);
  const jobRows = (jobs.data?.jobs as Row[] | undefined) ?? [];
  const eventRows = (audit.data?.events as Row[] | undefined) ?? [];
  const requestRecheck = () => save(async () => {
    try { const result = await apiFetch<Row>(`reviews/${encodeURIComponent(reviewId.trim())}/remediation/reconciliation`, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) }); setMessage(`Exact-path recheck requested. Request ${text(result.request_id)}. This does not change access.`); setReason(""); setConfirmOpen(false); await qc.invalidateQueries(); }
    catch (error) { setConfirmOpen(false); const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });
    const aws = (integrations.data?.aws as Row | undefined) ?? {};
    const oidc = (integrations.data?.oidc as Row | undefined) ?? {};
    const genai = (integrations.data?.genai as Row | undefined) ?? {};
    const auditStorage = (integrations.data?.audit_storage as Row | undefined) ?? {};
    const remediation = (integrations.data?.remediation as Row | undefined) ?? {};
  return <>
    <Heading eyebrow="Restricted operations" heading="Platform operations" subtitle="Inspect service readiness, integration configuration, processing activity, and redacted operational events."/>
    <ErrorBox error={health.error ?? integrations.error}/>
    <section className="cards" aria-label="Service health"><MetricCard label="API service" value={<StatusBadge value={health.data?.api ?? "UNKNOWN"}/>} note="Application process health"/><MetricCard label="Database" value={<StatusBadge value={health.data?.database ?? "UNKNOWN"}/>} note="Database connectivity check"/><MetricCard label="Service status" value={<StatusBadge value={health.data?.status ?? "UNKNOWN"}/>} note="Service checks only"/><MetricCard label="AWS connectivity" value={<StatusBadge value={aws.connectivity ?? "NOT_CHECKED"}/>} note="A configured integration is not a live connection test"/></section>
    <div className="notice warning"><strong>Worker heartbeat is unavailable.</strong> Recent job rows show recorded work and do not prove a worker is currently healthy. Service health also does not prove AWS connectivity.</div>
    <section className="detail-grid"><section className="panel"><SectionTitle title="Integration readiness" detail="Configuration presence and safety gates; secrets are not displayed"/><div className="panel-body"><dl className="evidence-list">{field("IAM source mode", pretty(aws.source_mode))}{field("AWS region configured", aws.region_configured ? "Yes" : "No")}{field("AWS credential source", aws.credential_source_configured ? "Configured" : "Not configured")}{field("AWS live connectivity", pretty(aws.connectivity))}{field("Seeded discovery", aws.mock_mode ? "Enabled" : "Disabled")}{field("OIDC configuration", oidc.configured ? "Configured" : "Incomplete")}{field("GenAI explanations", genai.enabled ? "Enabled" : "Disabled")}{field("Provider approval", genai.provider_approval_current ? `Current (${text(genai.provider_region)})` : "Unavailable")}{field("Audit object storage", auditStorage.s3_bucket_configured ? "Configured" : "Not configured")}{field("KMS encryption key", auditStorage.kms_key_configured ? "Configured" : "Not configured")}{field("Remediation", remediation.enabled ? (remediation.dry_run ? "Enabled in dry-run mode" : "Enabled") : "Disabled")}{field("Live remediation gate", remediation.live_gate_configured ? "Configured" : "Not configured")}</dl><p className="decision-disclaimer">Readiness reflects application configuration. Verify connectivity and credentials in your deployment environment.</p></div></section>
      <section className="panel"><SectionTitle title="Request exact-path reconciliation" detail="Read-only verification of the grant bound to a review"/><div className="panel-body"><p className="subhead">A worker will recheck the exact AWS grant path. This does not revoke access or bypass approval.</p><div className="field form-space"><label htmlFor="recheck-review">Review ID</label><input id="recheck-review" className="input" value={reviewId} onChange={(e) => setReviewId(e.target.value)}/></div><div className="field form-space"><label htmlFor="recheck-reason">Reason</label><textarea id="recheck-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)} /></div><button className="button primary form-space" disabled={saving || !reviewId.trim() || !reason.trim()} onClick={() => setConfirmOpen(true)}>Review recheck request</button><ActionNotice message={message} pending={saving}/></div></section></section>
    <section className="panel operations-panel"><SectionTitle title="Discovery, AI, and remediation activity" detail="Recorded jobs in the authorized account scope" count={jobs.data?.total ?? 0}/><ErrorBox error={jobs.error}/><div className="table-wrap"><table><thead><tr><th>Activity</th><th>Started</th><th>Account</th><th>State</th><th>Outcome</th><th>Review reference</th></tr></thead><tbody>{jobRows.map((row) => <tr key={text(row.job_id)}><td><div className="principal">{pretty(row.job_type)}</div><div className="secondary mono">{text(row.job_id)}</div></td><td>{displayDate(row.started_at)}</td><td>{text(row.account_id)}</td><td><StatusBadge value={row.status}/></td><td>{row.errors ? `${text(row.errors)} errors` : text(row.error_code ?? row.source ?? "No error recorded")}</td><td className="mono">{text(row.review_id ?? "—")}</td></tr>)}</tbody></table>{jobRows.length === 0 && <EmptyState title="No processing activity recorded"/>}</div>{jobs.data && <Pagination offset={jobOffset} limit={Number(jobs.data.limit ?? PAGE_SIZE)} total={Number(jobs.data.total ?? 0)} hasMore={Boolean(jobs.data.has_more)} busy={jobs.isFetching} onPage={setJobOffset}/>}</section>
    <section className="panel operations-panel"><SectionTitle title="Operational events" detail="Sensitive event details are intentionally redacted" count={eventRows.length}/><ErrorBox error={audit.error}/><div className="table-wrap"><table><thead><tr><th>Recorded</th><th>Event</th><th>Entity</th><th>Outcome</th><th>Evidence detail</th></tr></thead><tbody>{eventRows.map((row) => <tr key={text(row.event_id)}><td>{displayDate(row.created_at)}</td><td>{pretty(row.action)}</td><td>{pretty(row.entity_type)}</td><td><StatusBadge value={row.status}/></td><td>{row.details_redacted ? "Details redacted" : "No detail available"}</td></tr>)}</tbody></table>{eventRows.length === 0 && <EmptyState title="No scoped operational events"/>}</div>{audit.data && <Pagination offset={auditOffset} limit={Number(audit.data.limit ?? PAGE_SIZE)} total={Number(audit.data.total ?? eventRows.length)} hasMore={audit.data.next_offset != null} busy={audit.isFetching} onPage={setAuditOffset}/>}</section>
    {confirmOpen && <ConfirmDialog title="Request a grant-path recheck?" summary={<><p>This asks the worker to inspect the existing evidence binding. It does not perform a destructive action.</p><dl className="evidence-list compact-evidence">{field("Review", reviewId.trim(), true)}{field("Reason", reason.trim())}</dl></>} confirmLabel="Request recheck" onCancel={() => setConfirmOpen(false)} onConfirm={() => requestRecheck()}/>}
  </>;
}

type Pin = { asset_id: string; content_sha256: string; mode?: string; resources?: string[]; parameters?: Record<string, unknown>; attestation_id?: string };
type BlueprintContent = { agent: Pin; models: Pin[]; mcp_servers: Pin[]; tools: Pin[]; resources: Pin[] };
const BLUEPRINT_SECTIONS = ["agent", "models", "mcp_servers", "tools", "resources"] as const;
const pinOf = (asset: Row): Pin => ({ asset_id: String(asset.asset_id), content_sha256: String(asset.content_sha256) });
const assetRisk = (asset: Row) => String((asset.attributes as Row | undefined)?.risk ?? "UNCLASSIFIED");

function useBlueprintPermissions() {
  const me = useData<Row>("me", "me");
  const permissions = (me.data?.permissions as string[] | undefined) ?? [];
  return { me, canWrite: permissions.includes("blueprints:write"), canApprove: permissions.includes("blueprints:approve") };
}

function BlueprintBuilder({ assets, onChange }: { assets: Row[]; onChange: (content: BlueprintContent) => void }) {
  const byKind = (kind: string) => assets.filter((asset) => asset.kind === kind);
  const [agent, setAgent] = useState("");
  const [picked, setPicked] = useState<Record<string, boolean>>({});
  const [modes, setModes] = useState<Record<string, string>>({});
  const build = (nextAgent: string, nextPicked: Record<string, boolean>, nextModes: Record<string, string>) => {
    const chosen = (kind: string) => byKind(kind).filter((asset) => nextPicked[String(asset.asset_id)]);
    const agentAsset = assets.find((asset) => asset.asset_id === nextAgent);
    if (!agentAsset) return;
    const resources = chosen("RESOURCE").map(pinOf);
    onChange({
      agent: pinOf(agentAsset), models: chosen("MODEL").map(pinOf), mcp_servers: chosen("MCP_SERVER").map(pinOf), resources,
      tools: chosen("TOOL").map((asset) => {
        const mode = nextModes[String(asset.asset_id)] ?? "REQUIRE_APPROVAL";
        const review = asset.attestation as Row | undefined;
        return { ...pinOf(asset), mode, resources: resources.map((r) => r.asset_id), parameters: {},
          ...(mode === "ALLOW" && review?.disposition === "OVERRIDDEN" && typeof review.attestation_id === "string"
            ? { attestation_id: review.attestation_id } : {}) };
      }),
    });
  };
  const toggle = (id: string, value: boolean) => { const next = { ...picked, [id]: value }; setPicked(next); build(agent, next, modes); };
  const setMode = (id: string, value: string) => { const next = { ...modes, [id]: value }; setModes(next); build(agent, picked, next); };
  const section = (kind: string, label: string) => <fieldset className="field form-space" key={kind}><legend>{label}</legend>{byKind(kind).length === 0 ? <span className="secondary">None in the current inventory</span> : byKind(kind).map((asset) => {
    const id = String(asset.asset_id);
    const risk = assetRisk(asset);
    const review = asset.attestation as Row | undefined;
    const allowable = (risk === "LOW" || risk === "MEDIUM") && review?.valid_for_current_classification === true;
    return <div key={`${id}-${text(asset.source_name)}`} className="secondary"><label><input type="checkbox" checked={Boolean(picked[id])} onChange={(e) => toggle(id, e.target.checked)} aria-label={`Include ${text(asset.external_id)}`}/> {text(asset.external_id)}</label>{kind === "TOOL" && <> <StatusBadge value={risk}/> <select className="select" aria-label={`Mode for ${text(asset.external_id)}`} value={modes[id] ?? "REQUIRE_APPROVAL"} disabled={!picked[id]} onChange={(e) => setMode(id, e.target.value)}><option value="REQUIRE_APPROVAL">Require approval per call</option>{allowable && <option value="ALLOW">Allow</option>}</select></>}</div>;
  })}</fieldset>;
  return <div>
    <div className="field form-space"><label htmlFor="bp-agent">Agent</label><select className="select" id="bp-agent" value={agent} onChange={(e) => { setAgent(e.target.value); build(e.target.value, picked, modes); }}><option value="">Choose an agent</option>{byKind("AGENT").map((asset) => <option key={text(asset.asset_id)} value={text(asset.asset_id)}>{text(asset.external_id)}</option>)}</select></div>
    {section("MODEL", "Approved models")}{section("MCP_SERVER", "Approved MCP servers")}{section("TOOL", "Approved tools")}{section("RESOURCE", "Resource boundary")}
    <p className="secondary">Only low or medium risk tools that a Blueprint approver has attested can be allowed without per-call approval. Add per-parameter rules in the JSON below, for example {"{\"path\": {\"pattern\": \"/srv/share/.*\"}}"}. A tool that lists resources must bind them to an argument with {"{\"path\": {\"resource\": true}}"}; remove its resources if it uses none.</p>
  </div>;
}

export function BlueprintWorkspace({ blueprintId }: { blueprintId?: string }) {
  const router = useRouter();
  const qc = useQueryClient();
  const { me, canWrite, canApprove } = useBlueprintPermissions();
  const scopes = (me.data?.account_scopes as string[] | undefined) ?? [];
  const [accountId, setAccountId] = useState("");
  const account = accountId || (scopes[0] !== "*" ? scopes[0] ?? "" : "");
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("");
  const [contentText, setContentText] = useState("");
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const [selected, setSelected] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [compareFrom, setCompareFrom] = useState("");
  const [compareTo, setCompareTo] = useState("");
  const list = useData<Row>("blueprints", "blueprints", !blueprintId);
  const detail = useData<Row>("blueprint", `blueprints/${encodeURIComponent(blueprintId ?? "")}`, Boolean(blueprintId));
  const detailAccount = String(detail.data?.account_id ?? "");
  const inventoryAccount = blueprintId ? detailAccount : account;
  const inventory = useData<Row>("ai-assets", `ai-assets?account_id=${inventoryAccount}`, /^\d{12}$/.test(inventoryAccount));
  const assets = (inventory.data?.assets as Row[] | undefined) ?? [];
  const assetName = (id: unknown) => text(assets.find((asset) => asset.asset_id === id)?.external_id ?? id);
  const versions = (detail.data?.versions as Row[] | undefined) ?? [];
  const versionNumber = selected ?? Number(detail.data?.latest_version ?? 0);
  const version = useData<Row>("blueprint-version", `blueprints/${encodeURIComponent(blueprintId ?? "")}/versions/${versionNumber}`, Boolean(blueprintId) && versionNumber > 0);
  const comparison = useData<Row>("blueprint-compare", `blueprints/${encodeURIComponent(blueprintId ?? "")}/compare/${compareFrom}/${compareTo}`, Boolean(blueprintId && compareFrom && compareTo && compareFrom !== compareTo));
  const parsed = () => { try { return JSON.parse(contentText) as unknown; } catch { throw new Error("Blueprint content is not valid JSON."); } };
  const run = (fn: () => Promise<unknown>, done: string) => save(async () => {
    try { await fn(); setMessage(done); setPending(null); setReason(""); await qc.invalidateQueries(); }
    catch (error) { setPending(null); const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });

  if (!blueprintId) {
    const rows = (list.data?.blueprints as Row[] | undefined) ?? [];
    const create = () => run(async () => {
      const result = await apiFetch<Row>("blueprints", { method: "POST", body: JSON.stringify({ account_id: account, name: name.trim(), owner_sub: owner.trim(), content: parsed() }) });
      router.push(`/blueprints/${encodeURIComponent(String(result.blueprint_id))}`);
    }, "Draft Blueprint created.");
    return <>
      <Heading eyebrow="AI design governance" heading="AI Blueprints" subtitle="Approved agent configurations pinned to the exact models, MCP servers, tools and resources in the current inventory."/>
      <ErrorBox error={list.error}/><ActionNotice message={message} pending={saving}/>
      <section className="panel"><SectionTitle title="Blueprints" detail="A published version is only effective while every pin still matches the inventory" count={rows.length}/>
        {list.isLoading ? <div className="loading" role="status">Loading Blueprints…</div> : rows.length === 0 ? <EmptyState title="No Blueprints in your scope"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Blueprints table"><table><thead><tr><th>Blueprint</th><th>Account</th><th>Owner</th><th>Latest version</th><th>Published version</th><th></th></tr></thead><tbody>{rows.map((row) => <tr key={text(row.blueprint_id)}><td className="principal">{text(row.name)}</td><td>{text(row.account_id)}</td><td>{text(row.owner_sub)}</td><td>{text(row.latest_version)}</td><td>{row.published_version ? text(row.published_version) : <StatusBadge value="NONE"/>}</td><td><Link className="row-link" href={`/blueprints/${encodeURIComponent(String(row.blueprint_id))}`}>Open Blueprint</Link></td></tr>)}</tbody></table></div>}
      </section>
      {canWrite && <section className="panel"><SectionTitle title="New Blueprint" detail="Pick assets from the current inventory; the draft pins their exact content hashes"/><div className="panel-body">
        <div className="filters"><div className="field"><label htmlFor="bp-account">AWS account</label><input id="bp-account" className="input" value={account} maxLength={12} onChange={(e) => setAccountId(e.target.value)}/></div><div className="field"><label htmlFor="bp-name">Blueprint name</label><input id="bp-name" className="input" value={name} maxLength={160} onChange={(e) => setName(e.target.value)}/></div><div className="field"><label htmlFor="bp-owner">Owner subject</label><input id="bp-owner" className="input" value={owner} maxLength={256} onChange={(e) => setOwner(e.target.value)}/></div></div>
        <ErrorBox error={inventory.error}/>
        {inventory.data && <BlueprintBuilder assets={assets} onChange={(content) => setContentText(JSON.stringify(content, null, 2))}/>}
        <div className="field form-space"><label htmlFor="bp-content">Blueprint content (JSON)</label><textarea id="bp-content" className="textarea mono" rows={14} value={contentText} onChange={(e) => setContentText(e.target.value)}/></div>
        <button className="button primary form-space" disabled={saving || !/^\d{12}$/.test(account) || name.trim().length < 3 || !owner.trim() || !contentText.trim()} onClick={() => void create()}>Create draft</button>
      </div></section>}
      {canApprove && /^\d{12}$/.test(account) && <ToolAttestations account={account} assets={assets} saving={saving} run={run}/>}
    </>;
  }

  const status = String(version.data?.status ?? "");
  const content = version.data?.content as BlueprintContent | undefined;
  const problems = (version.data?.problems as string[] | undefined) ?? [];
  const effective = detail.data?.effective as Row | undefined;
  const history = ((detail.data?.history as Row[] | undefined) ?? []).map((event) => ({ event_id: `${text(event.version)}-${text(event.event)}-${text(event.recorded_at)}`, event_type: `Version ${text(event.version)}: ${text(event.event)}`, created_at: event.recorded_at, actor_sub: event.actor_sub, comment: event.reason }));
  const base = `blueprints/${encodeURIComponent(blueprintId)}/versions`;
  const actions: { action: string; label: string; allowed: boolean; needsReason: boolean; danger?: boolean }[] = [
    { action: "submit", label: "Submit for approval", allowed: canWrite && status === "DRAFT", needsReason: false },
    { action: "approve", label: "Approve and publish", allowed: canApprove && status === "SUBMITTED", needsReason: false },
    { action: "reject", label: "Reject", allowed: canApprove && status === "SUBMITTED", needsReason: true, danger: true },
    { action: "deprecate", label: "Deprecate", allowed: canApprove && status === "PUBLISHED", needsReason: true },
    { action: "revoke", label: "Revoke", allowed: canApprove && (status === "PUBLISHED" || status === "DEPRECATED"), needsReason: true, danger: true },
  ];
  const current = actions.find((item) => item.action === pending);
  const pinRows = content ? BLUEPRINT_SECTIONS.flatMap((section) => (section === "agent" ? [content.agent] : content[section]).map((pin) => ({ section, pin }))) : [];
  const diff = comparison.data as Record<string, Record<string, unknown[]>> | undefined;
  return <>
    <div className="breadcrumb-link"><Link className="row-link" href="/blueprints">← AI Blueprints</Link></div>
    <Heading eyebrow="AI Blueprint" heading={text(detail.data?.name ?? blueprintId)} subtitle={`${text(detail.data?.account_id)} · Owner ${text(detail.data?.owner_sub)}`}/>
    <ErrorBox error={detail.error ?? version.error}/><ActionNotice message={message} pending={saving}/>
    <section className="cards"><MetricCard label="Published version" value={text(effective?.version ?? "None")} note="Only one version is published at a time"/><MetricCard label="Effective now" value={<StatusBadge value={effective?.effective ? "APPROVED" : "BLOCKED"}/>} note="Every pin must match the current inventory"/><MetricCard label="Latest version" value={text(detail.data?.latest_version)} note={`${versions.length} versions recorded`}/></section>
    {effective && !effective.effective && <div className="notice warning"><strong>The published configuration is not usable as approved.</strong><ul>{((effective.problems as string[] | undefined) ?? []).map((problem) => <li key={problem}>{problem}</li>)}</ul></div>}
    <div className="detail-grid"><div className="stack">
      <section className="panel"><SectionTitle title="Versions"/><div className="table-wrap" tabIndex={0} role="region" aria-label="Blueprint versions table"><table><thead><tr><th>Version</th><th>Status</th><th>Author</th><th>Content SHA-256</th><th></th></tr></thead><tbody>{versions.map((row) => <tr key={text(row.version)}><td>{text(row.version)}</td><td><StatusBadge value={row.status}/></td><td>{text(row.author_sub)}</td><td className="mono hash-cell">{text(row.content_sha256)}</td><td><button className="button" onClick={() => setSelected(Number(row.version))}>View version {text(row.version)}</button></td></tr>)}</tbody></table></div></section>
      <section className="panel"><SectionTitle title={`Version ${versionNumber} pins`} detail="Each entry is bound to an exact inventory content hash"/>
        {problems.length > 0 && <div className="notice warning"><strong>Does not match the current inventory</strong><ul>{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul></div>}
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Version pins table"><table><thead><tr><th>Section</th><th>Asset</th><th>Mode</th><th>Parameter rules</th><th>Pinned SHA-256</th></tr></thead><tbody>{pinRows.map(({ section, pin }) => <tr key={`${section}-${pin.asset_id}`}><td>{pretty(section)}</td><td>{assetName(pin.asset_id)}</td><td>{pin.mode ? <StatusBadge value={pin.mode}/> : "—"}</td><td className="mono">{pin.parameters && Object.keys(pin.parameters).length ? JSON.stringify(pin.parameters) : "—"}</td><td className="mono hash-cell">{pin.content_sha256}</td></tr>)}</tbody></table></div>
      </section>
      <section className="panel"><SectionTitle title="Compare versions"/><div className="panel-body"><div className="filters"><div className="field"><label htmlFor="bp-from">From version</label><select className="select" id="bp-from" value={compareFrom} onChange={(e) => setCompareFrom(e.target.value)}><option value="">Choose</option>{versions.map((row) => <option key={text(row.version)} value={text(row.version)}>{text(row.version)}</option>)}</select></div><div className="field"><label htmlFor="bp-to">To version</label><select className="select" id="bp-to" value={compareTo} onChange={(e) => setCompareTo(e.target.value)}><option value="">Choose</option>{versions.map((row) => <option key={text(row.version)} value={text(row.version)}>{text(row.version)}</option>)}</select></div></div>
        {diff && <ul>{BLUEPRINT_SECTIONS.map((section) => <li key={section}>{pretty(section)}: {diff[section].added.length} added, {diff[section].removed.length} removed, {diff[section].changed.length} changed{[...diff[section].added, ...diff[section].removed].length > 0 && <span className="secondary"> ({[...diff[section].added.map((pin) => `+${assetName((pin as Pin).asset_id)}`), ...diff[section].removed.map((pin) => `−${assetName((pin as Pin).asset_id)}`)].join(", ")})</span>}</li>)}</ul>}</div></section>
      <section className="panel"><SectionTitle title="History" detail="Append-only lifecycle events"/><div className="panel-body"><Timeline rows={history} empty="No events recorded."/></div></section>
    </div><section className="panel"><SectionTitle title={`Act on version ${versionNumber}`} detail="Anyone who wrote or submitted a version cannot approve it"/><div className="panel-body">
      <div className="field form-space"><label htmlFor="bp-reason">Reason <span className="optional">Required to reject, deprecate or revoke</span></label><textarea id="bp-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
      {actions.filter((item) => item.allowed).map((item) => <button key={item.action} className={`button ${item.danger ? "danger" : "primary"} full-width form-space`} disabled={saving || (item.needsReason && !reason.trim())} onClick={() => setPending(item.action)}>{item.label}</button>)}
      {actions.every((item) => !item.allowed) && <p className="secondary">No lifecycle action is available to your role for a {pretty(status).toLowerCase()} version.</p>}
      {canWrite && <><div className="field form-space"><label htmlFor="bp-edit">{status === "DRAFT" ? "Edit draft content (JSON)" : "Content for a new draft version (JSON)"}</label><textarea id="bp-edit" className="textarea mono" rows={12} value={contentText} placeholder={content ? JSON.stringify(content, null, 2) : ""} onChange={(e) => setContentText(e.target.value)}/></div>
        <button className="button form-space" onClick={() => setContentText(JSON.stringify(content, null, 2))} disabled={!content}>Copy this version&apos;s content</button>{" "}
        {status === "DRAFT"
          ? <button className="button primary form-space" disabled={saving || !contentText.trim()} onClick={() => void run(() => apiFetch(`${base}/${versionNumber}/content`, { method: "POST", body: JSON.stringify({ content: parsed() }) }), "Draft saved.")}>Save draft</button>
          : <button className="button primary form-space" disabled={saving || !contentText.trim()} onClick={() => void run(async () => { const result = await apiFetch<Row>(base, { method: "POST", body: JSON.stringify({ content: parsed() }) }); setSelected(Number(result.version)); }, "New draft version created.")}>Create new draft version</button>}</>}
    </div></section></div>
    {current && <ConfirmDialog title={`${current.label}?`} danger={current.danger} summary={<><p>{current.action === "approve" ? "Publishing makes this version the approved configuration and deprecates the previous published version." : current.action === "revoke" ? "A revoked version can never be used again." : "This lifecycle change is recorded with your identity."}</p><dl className="evidence-list compact-evidence">{field("Blueprint", detail.data?.name)}{field("Version", versionNumber)}{field("Reason", reason.trim() || "None")}</dl></>} busy={saving} confirmLabel={current.label} onCancel={() => setPending(null)} onConfirm={() => run(() => apiFetch(`${base}/${versionNumber}/${current.action}`, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) }), `${current.label} recorded.`)}/>}
  </>;
}

export function AgentWorkspace({ principalId }: { principalId?: string }) {
  const router = useRouter();
  const qc = useQueryClient();
  const me = useData<Row>("me", "me");
  const canManage = ((me.data?.permissions as string[] | undefined) ?? []).includes("agents:manage");
  const scopes = (me.data?.account_scopes as string[] | undefined) ?? [];
  const [accountId, setAccountId] = useState("");
  const account = accountId || (scopes[0] !== "*" ? scopes[0] ?? "" : "");
  const [agentAsset, setAgentAsset] = useState("");
  const [owner, setOwner] = useState("");
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const [pending, setPending] = useState<string | null>(null);
  const list = useData<Row>("agents", "agents", !principalId);
  const detail = useData<Row>("agent", `agents/${encodeURIComponent(principalId ?? "")}`, Boolean(principalId));
  const inventoryAccount = principalId ? String(detail.data?.account_id ?? "") : account;
  const inventory = useData<Row>("ai-assets", `ai-assets?account_id=${inventoryAccount}`, canManage && /^\d{12}$/.test(inventoryAccount));
  const agentAssets = ((inventory.data?.assets as Row[] | undefined) ?? []).filter((asset) => asset.kind === "AGENT");
  const agentName = (id: unknown) => text(agentAssets.find((asset) => asset.asset_id === id)?.external_id ?? id);
  const run = (fn: () => Promise<unknown>, done: string) => save(async () => {
    try { await fn(); setMessage(done); setPending(null); setReason(""); setOwner(""); await qc.invalidateQueries(); }
    catch (error) { setPending(null); const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });

  if (!principalId) {
    const rows = (list.data?.agents as Row[] | undefined) ?? [];
    const register = () => run(async () => {
      const result = await apiFetch<Row>("agents", { method: "POST", body: JSON.stringify({ account_id: account, agent_asset_id: agentAsset, owner_sub: owner.trim(), reason: reason.trim() }) });
      router.push(`/agents/${encodeURIComponent(String(result.principal_id))}`);
    }, "Agent registered; waiting for the owner to accept.");
    return <>
      <Heading eyebrow="AI identity governance" heading="AI agents" subtitle="Each agent has its own principal and an accountable owner who accepted it. A principal grants no access by itself."/>
      <ErrorBox error={list.error}/><ActionNotice message={message} pending={saving}/>
      <section className="panel"><SectionTitle title={canManage ? "Agent principals" : "Agents you own or may accept"} count={rows.length}/>
        {list.isLoading ? <div className="loading" role="status">Loading agents…</div> : rows.length === 0 ? <EmptyState title="No agents in this view"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Agents table"><table><thead><tr><th>Principal</th><th>Account</th><th>Owner</th><th>Pending owner</th><th>Status</th><th></th></tr></thead><tbody>{rows.map((row) => <tr key={text(row.principal_id)}><td className="mono">{text(row.principal_id)}</td><td>{text(row.account_id)}</td><td>{text(row.owner_sub)}</td><td>{row.pending_owner_sub ? text(row.pending_owner_sub) : "—"}</td><td><StatusBadge value={row.status}/></td><td><Link className="row-link" href={`/agents/${encodeURIComponent(String(row.principal_id))}`}>Open agent</Link></td></tr>)}</tbody></table></div>}
      </section>
      {canManage && <section className="panel"><SectionTitle title="Register an agent" detail="The owner must be a USER owner of the agent in the current inventory, and must accept while signed in"/><div className="panel-body">
        <div className="filters"><div className="field"><label htmlFor="agent-account">AWS account</label><input id="agent-account" className="input" value={account} maxLength={12} onChange={(e) => setAccountId(e.target.value)}/></div>
          <div className="field"><label htmlFor="agent-asset">Inventory agent</label><select id="agent-asset" className="select" value={agentAsset} onChange={(e) => setAgentAsset(e.target.value)}><option value="">Choose an agent</option>{agentAssets.map((asset) => <option key={`${text(asset.asset_id)}-${text(asset.source_name)}`} value={text(asset.asset_id)}>{text(asset.external_id)}</option>)}</select></div>
          <div className="field"><label htmlFor="agent-owner">Owner subject</label><input id="agent-owner" className="input" value={owner} maxLength={256} onChange={(e) => setOwner(e.target.value)}/></div></div>
        <ErrorBox error={inventory.error}/>
        <div className="field form-space"><label htmlFor="agent-reason">Reason <span className="optional">Optional</span></label><textarea id="agent-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
        <button className="button primary form-space" disabled={saving || !/^\d{12}$/.test(account) || !agentAsset || !owner.trim()} onClick={() => void register()}>Register agent</button>
      </div></section>}
    </>;
  }

  const status = String(detail.data?.status ?? "");
  const effective = detail.data?.effective as Row | undefined;
  const subject = String(me.data?.subject ?? "");
  const canAccept = Boolean(subject) && detail.data?.pending_owner_sub === subject;
  const base = `agents/${encodeURIComponent(principalId)}`;
  const history = ((detail.data?.history as Row[] | undefined) ?? []).map((event) => ({ event_id: `${text(event.seq)}`, event_type: event.owner_sub ? `${text(event.event)}: ${text(event.owner_sub)}` : event.event, created_at: event.recorded_at, actor_sub: event.actor_sub, comment: event.reason }));
  const actions = [
    { action: "suspend", label: "Suspend agent", allowed: status === "ACTIVE", danger: true },
    { action: "reactivate", label: "Reactivate agent", allowed: status === "SUSPENDED", danger: false },
    { action: "decommission", label: "Decommission agent", allowed: status !== "DECOMMISSIONED", danger: true },
  ];
  const current = actions.find((item) => item.action === pending);
  return <>
    <div className="breadcrumb-link"><Link className="row-link" href="/agents">← AI agents</Link></div>
    <Heading eyebrow="Agent principal" heading={agentName(detail.data?.agent_asset_id)} subtitle={`${text(principalId)} · ${text(detail.data?.account_id)}`}/>
    <ErrorBox error={detail.error}/><ActionNotice message={message} pending={saving}/>
    <section className="cards"><MetricCard label="Status" value={<StatusBadge value={status}/>} note="Decommissioned principals are never reused"/><MetricCard label="Effective now" value={<StatusBadge value={effective?.effective ? "APPROVED" : "BLOCKED"}/>} note="Active, in the inventory, and owned by a listed owner"/><MetricCard label="Owner" value={text(detail.data?.owner_sub)} note={detail.data?.pending_owner_sub ? `Waiting for ${text(detail.data?.pending_owner_sub)} to accept` : "Accepted while signed in"}/></section>
    {effective && !effective.effective && <div className="notice warning"><strong>This agent cannot act right now.</strong><ul>{((effective.problems as string[] | undefined) ?? []).map((problem) => <li key={problem}>{problem}</li>)}</ul></div>}
    <div className="detail-grid"><div className="stack">
      <section className="panel"><SectionTitle title="Identity"/><div className="panel-body"><dl className="evidence-list">{field("Principal ID", principalId, true)}{field("Inventory agent", detail.data?.agent_asset_id, true)}{field("Registered by", detail.data?.registered_by)}{field("Registered", displayDate(detail.data?.registered_at))}</dl></div></section>
      <section className="panel"><SectionTitle title="History" detail="Append-only identity events"/><div className="panel-body"><Timeline rows={history} empty="No events recorded."/></div></section>
    </div><section className="panel"><SectionTitle title="Actions" detail="Whoever proposed an owner cannot accept that ownership"/><div className="panel-body">
      {canAccept && <button className="button primary full-width form-space" disabled={saving} onClick={() => void run(() => apiFetch(`${base}/accept-ownership`, { method: "POST" }), "You now own this agent.")}>Accept ownership</button>}
      {canManage && status !== "DECOMMISSIONED" && <>
        <div className="field form-space"><label htmlFor="agent-reason">Reason</label><textarea id="agent-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
        <div className="field form-space"><label htmlFor="agent-new-owner">New owner subject</label><input id="agent-new-owner" className="input" value={owner} maxLength={256} onChange={(e) => setOwner(e.target.value)}/></div>
        <button className="button full-width form-space" disabled={saving || !owner.trim() || !reason.trim()} onClick={() => void run(() => apiFetch(`${base}/owner`, { method: "POST", body: JSON.stringify({ owner_sub: owner.trim(), reason: reason.trim() }) }), "Ownership proposed; the new owner must accept.")}>Propose new owner</button>
        {actions.filter((item) => item.allowed).map((item) => <button key={item.action} className={`button ${item.danger ? "danger" : "primary"} full-width form-space`} disabled={saving || !reason.trim()} onClick={() => setPending(item.action)}>{item.label}</button>)}
      </>}
      {!canAccept && !(canManage && status !== "DECOMMISSIONED") && <p className="secondary">No action is available to you for this agent.</p>}
    </div></section></div>
    {detail.data && <AgentRuntime principalId={principalId} isOwner={Boolean(subject) && detail.data.owner_sub === subject} canManage={canManage}/>}
    {current && <ConfirmDialog title={`${current.label}?`} danger={current.danger} summary={<><p>{current.action === "decommission" ? "A decommissioned principal can never be used again; registering the agent later creates a new principal." : "This change is recorded with your identity."}</p><dl className="evidence-list compact-evidence">{field("Principal", principalId)}{field("Reason", reason.trim())}</dl></>} busy={saving} confirmLabel={current.label} onCancel={() => setPending(null)} onConfirm={() => run(() => apiFetch(`${base}/${current.action}`, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) }), `${current.label} recorded.`)}/>}
  </>;
}

const isoInDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();

function AgentRuntime({ principalId, isOwner, canManage }: { principalId: string; isOwner: boolean; canManage: boolean }) {
  const qc = useQueryClient();
  const base = `agents/${encodeURIComponent(principalId)}`;
  const delegationsData = useData<Row>("agent-delegations", `${base}/delegations`);
  const offered = useData<Row>("agent-delegable", `${base}/delegable`, isOwner);
  const approvalsData = useData<Row>("agent-approvals", `${base}/approvals`);
  const activityData = useData<Row>("agent-activity", `${base}/activity?limit=100`);
  const [blueprintId, setBlueprintId] = useState("");
  const [tools, setTools] = useState<string[]>([]);
  const [days, setDays] = useState("7");
  const [reason, setReason] = useState("");
  const [token, setToken] = useState<Row | null>(null);
  const [confirmation, setConfirmation] = useState<{ label: string; effect: string; action: () => Promise<unknown> } | null>(null);
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const run = (fn: () => Promise<unknown>, done: string) => save(async () => {
    try { await fn(); setMessage(done); setReason(""); await qc.invalidateQueries(); }
    catch (error) { const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409 || failure.status === 412) await qc.invalidateQueries(); }
  });
  const blueprintsOffered = (offered.data?.blueprints as Row[] | undefined) ?? [];
  const chosen = blueprintsOffered.find((item) => item.blueprint_id === blueprintId);
  const delegations = (delegationsData.data?.delegations as Row[] | undefined) ?? [];
  const approvals = (approvalsData.data?.approvals as Row[] | undefined) ?? [];
  const activity = (activityData.data?.activity as Row[] | undefined) ?? [];
  const pendingApprovals = approvals.filter((item) => item.status === "PENDING");
  const grant = () => run(() => apiFetch(`${base}/delegations`, { method: "POST", body: JSON.stringify({ blueprint_id: blueprintId, tools, expires_at: isoInDays(Number(days)), reason: reason.trim() }) }), "Delegation granted.");
  const issue = (delegationId: unknown) => run(async () => setToken(await apiFetch<Row>(`${base}/delegations/${encodeURIComponent(String(delegationId))}/credentials`, { method: "POST", body: JSON.stringify({ ttl_seconds: 900 }) })), "Credential issued. Copy it now; it is not shown again.");

  return <>
    {confirmation && <ConfirmDialog title={`${confirmation.label}?`} summary={confirmation.effect}
      confirmLabel={confirmation.label} danger busy={saving} onCancel={() => setConfirmation(null)}
      onConfirm={async () => {
        await run(confirmation.action, "The change was recorded.");
        setConfirmation(null);
      }}/>}
    <ActionNotice message={message} pending={saving}/>
    {token && <section className="panel"><SectionTitle title="New agent credential" detail={`Expires ${displayDate(token.expires_at)}. Give it to the agent runtime; it is shown only once.`}/><div className="panel-body"><label htmlFor="agent-token">Credential</label><textarea id="agent-token" className="textarea mono" readOnly value={text(token.token)}/><button className="button form-space" onClick={() => setToken(null)}>Hide credential</button></div></section>}
    <section className="panel"><SectionTitle title="Delegations" detail="Tools of one published Blueprint the owner lets this agent use, until expiry" count={delegations.length}/><div className="panel-body">
      <ErrorBox error={delegationsData.error}/>
      {delegations.length === 0 ? <EmptyState title="No delegations"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Delegations table"><table><thead><tr><th>Blueprint</th><th>Version</th><th>Tools</th><th>Expires</th><th>State</th><th>Credentials</th><th></th></tr></thead><tbody>{delegations.map((row) => {
        const active = row.state === "ACTIVE";
        const live = ((row.credentials as Row[] | undefined) ?? []).filter((c) => !c.revoked_at && new Date(String(c.expires_at)) > new Date());
        return <tr key={text(row.delegation_id)}><td className="mono">{text(row.blueprint_id)}</td><td>{text(row.blueprint_version)}</td><td>{((row.tools as string[] | undefined) ?? []).length}</td><td>{displayDate(row.expires_at)}</td><td><StatusBadge value={row.state}/></td><td>{live.length} live{live.map((c) => (isOwner || canManage) && <button key={text(c.jti)} className="button form-space" disabled={saving} onClick={() => setConfirmation({
          label: "Revoke credential", effect: "Sessions using this credential will lose access.",
          action: () => apiFetch(`${base}/credentials/${encodeURIComponent(String(c.jti))}/revoke`, { method: "POST" }),
        })}>Revoke credential {text(c.jti).slice(0, 8)}</button>)}</td>
          <td>{active && isOwner && <button className="button primary" disabled={saving} onClick={() => void issue(row.delegation_id)}>Issue credential</button>}{active && (isOwner || canManage) && <button className="button danger form-space" disabled={saving || !reason.trim()} onClick={() => setConfirmation({
          label: "Revoke delegation", effect: "All credentials issued for this delegation will lose gateway access.",
          action: () => apiFetch(`${base}/delegations/${encodeURIComponent(String(row.delegation_id))}/revoke`, {
            method: "POST", body: JSON.stringify({ reason: reason.trim() }),
          }),
        })}>Revoke delegation</button>}</td></tr>;
      })}</tbody></table></div>}
      {(isOwner || canManage) && <div className="field form-space"><label htmlFor="runtime-reason">Reason <span className="optional">Needed to revoke or deny</span></label><textarea id="runtime-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>}
      {isOwner && <><h3>Delegate tools</h3>
        <ErrorBox error={offered.error}/>
        {blueprintsOffered.length === 0 ? <p className="secondary">No effective published Blueprint covers this agent.</p> : <>
          <div className="filters"><div className="field"><label htmlFor="delegate-blueprint">Blueprint</label><select id="delegate-blueprint" className="select" value={blueprintId} onChange={(e) => { setBlueprintId(e.target.value); setTools([]); }}><option value="">Choose a Blueprint</option>{blueprintsOffered.map((item) => <option key={text(item.blueprint_id)} value={text(item.blueprint_id)}>{`${text(item.name)} v${text(item.version)}`}</option>)}</select></div>
            <div className="field"><label htmlFor="delegate-days">Expires in (days, max 30)</label><input id="delegate-days" className="input" type="number" min={1} max={30} value={days} onChange={(e) => setDays(e.target.value)}/></div></div>
          {chosen && <fieldset className="form-space"><legend>Tools</legend>{((chosen.tools as Row[] | undefined) ?? []).map((tool) => <label key={text(tool.asset_id)} className="check"><input type="checkbox" checked={tools.includes(String(tool.asset_id))} onChange={(e) => setTools(e.target.checked ? [...tools, String(tool.asset_id)] : tools.filter((id) => id !== tool.asset_id))}/> {text(tool.name)} {tool.mode === "REQUIRE_APPROVAL" ? "(each call needs your approval)" : ""}</label>)}</fieldset>}
          <button className="button primary form-space" disabled={saving || !chosen || tools.length === 0 || !(Number(days) >= 1 && Number(days) <= 30)} onClick={() => void grant()}>Grant delegation</button></>}
      </>}
    </div></section>
    <section className="panel"><SectionTitle title="Approvals" detail="Calls to approval-required tools wait for the owner; an approval covers one exact call. An agent may have 20 waiting." count={pendingApprovals.length}/><div className="panel-body">
      <ErrorBox error={approvalsData.error}/>
      {approvals.length === 0 ? <EmptyState title="No approval requests"/> : <ul className="stack">{approvals.map((item) => <li key={text(item.approval_id)} className="evidence-item"><div><StatusBadge value={item.status}/> <strong>{text(item.tool_name)}</strong> requested {displayDate(item.requested_at)}</div><pre className="policy">{JSON.stringify(item.arguments, null, 2)}</pre>
        {item.status === "PENDING" && isOwner && <div className="form-space"><button className="button primary" disabled={saving} onClick={() => void run(() => apiFetch(`${base}/approvals/${encodeURIComponent(String(item.approval_id))}/approve`, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) }), "Call approved; the agent may make it once.")}>Approve this call</button> <button className="button danger" disabled={saving || !reason.trim()} onClick={() => setConfirmation({
          label: "Deny this call", effect: "This approval request will be closed and retained in the audit history.",
          action: () => apiFetch(`${base}/approvals/${encodeURIComponent(String(item.approval_id))}/deny`, {
            method: "POST", body: JSON.stringify({ reason: reason.trim() }),
          }),
        })}>Deny this call</button></div>}
        {item.decided_by ? <div className="timeline-meta">{`Decided by ${text(item.decided_by)}${item.decision_reason ? `: ${text(item.decision_reason)}` : ""}`}</div> : null}</li>)}</ul>}
    </div></section>
    <section className="panel"><SectionTitle title="Activity" detail="Every gateway decision, stored before anything was forwarded, with the call's outcome" count={activity.length}/><div className="panel-body">
      <ErrorBox error={activityData.error}/>
      {activity.length === 0 ? <EmptyState title="No tool calls yet"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Agent activity table"><table><thead><tr><th>Decided</th><th>Tool</th><th>Decision</th><th>Outcome</th><th>Reasons</th><th>Execution</th><th>Evidence</th></tr></thead><tbody>{activity.map((row) => <tr key={text(row.request_id)}><td>{displayDate(row.decided_at)}</td><td>{text(row.tool_name)}</td><td><StatusBadge value={row.decision}/></td><td>{row.outcome ? <StatusBadge value={row.outcome}/> : row.decision === "ALLOW" ? "Not recorded" : "Not forwarded"}</td><td>{((row.reasons as string[] | undefined) ?? []).join("; ")}</td><td className="mono">{text(row.execution_id).slice(0, 8)}{row.verified_parent_execution_id ? ` ← ${text(row.verified_parent_execution_id).slice(0, 8)} (verified)` : row.claimed_parent_execution_id ? ` ← ${text(row.claimed_parent_execution_id).slice(0, 8)} (unverified claim)` : ""}</td><td>{row.evidence_verified ? "Hash verified" : "Hash mismatch"}</td></tr>)}</tbody></table></div>}
    </div></section>
  </>;
}

function ToolAttestations({ account, assets, saving, run }: { account: string; assets: Row[]; saving: boolean; run: (fn: () => Promise<unknown>, done: string) => Promise<void> }) {
  const [evidence, setEvidence] = useState<Record<string, string>>({});
  const tools = assets.filter((asset) => asset.kind === "TOOL" && ["LOW", "MEDIUM"].includes(assetRisk(asset)));
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const attest = (asset: Row, capability: string, disputed = false) => {
    const id = String(asset.asset_id);
    return run(() => apiFetch(`ai-assets/${encodeURIComponent(id)}/attestations`, {
      method: "POST",
      body: JSON.stringify({ account_id: account, capability, evidence: evidence[id]?.trim(),
        override_reason: reasons[id]?.trim() || undefined, disputed }),
    }), disputed ? `Classification disputed for ${text(asset.external_id)}.` : `Attested ${text(asset.external_id)} as ${capability}.`);
  };
  return <section className="panel"><SectionTitle title="Tool attestations" detail="A tool's name only suggests what it does. Confirm the real behaviour before any Blueprint may allow it without per-call approval; contract and classification-policy changes require a current attestation." count={tools.length}/><div className="panel-body">
    {tools.length === 0 ? <EmptyState title="No low or medium risk tools in this inventory"/> : <ul className="stack">{tools.map((asset) => {
      const id = String(asset.asset_id);
      const current = asset.attestation as Row | null | undefined;
      return <li key={`${id}-${text(asset.source_name)}`} className="evidence-item"><div><strong>{text(asset.external_id)}</strong> <StatusBadge value={assetRisk(asset)}/> {current ? `${pretty(current.disposition)} · ${text(current.capability)} by ${text(current.attested_by)}` : "Not attested"}</div>
        {<><div className="field form-space"><label htmlFor={`attest-${id}`}>Evidence for {text(asset.external_id)}</label><textarea id={`attest-${id}`} className="textarea" maxLength={4000} value={evidence[id] ?? ""} onChange={(e) => setEvidence({ ...evidence, [id]: e.target.value })}/></div>
          <div className="field form-space"><label htmlFor={`override-${id}`}>Override or dispute reason</label><input id={`override-${id}`} className="input" maxLength={4000} value={reasons[id] ?? ""} onChange={(event) => setReasons({ ...reasons, [id]: event.target.value })}/></div>
          <button className="button" disabled={saving || !evidence[id]?.trim() || ((asset.attributes as Row | undefined)?.capability !== "READ" && !reasons[id]?.trim())} onClick={() => void attest(asset, "READ")}>Attest read-only</button>
          <button className="button" disabled={saving || !evidence[id]?.trim() || ((asset.attributes as Row | undefined)?.capability !== "WRITE" && !reasons[id]?.trim())} onClick={() => void attest(asset, "WRITE")}>Attest writes data</button>
          <button className="button" disabled={saving || !evidence[id]?.trim() || !reasons[id]?.trim()} onClick={() => void attest(asset, current?.capability === "WRITE" ? "WRITE" : "READ", true)}>Dispute classification</button></>}</li>;
    })}</ul>}
  </div></section>;
}
