"use client";

import Link from "next/link";
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { apiFetch, toApiError } from "@/lib/api/client";
import type { AppIdentity } from "@/lib/api/types";
import { ActionNotice, ErrorBox, field, Heading, type Row, SectionTitle, text, useData, useWorkspaceMutation } from "./workspace-pages";
import { ConfirmDialog, displayDate, EmptyState, pretty, StatusBadge } from "./workspace-ui";

const PAGE = 25;
const PATHS_SHOWN = 10;
const KIND: Record<string, string> = {
  DECLARED_EXPOSURE: "Declared exposure",
  STANDING_AUTHORITY: "Standing authority",
};
const KIND_MEANING: Record<string, string> = {
  DECLARED_EXPOSURE: "If the declared configuration is true, the agent can reach this grant through tools it holds now. Nothing has verified that the server uses this identity.",
  STANDING_AUTHORITY: "Every step is established by collected evidence, or by an identity link that two people confirmed.",
};
const EDGE: Record<string, string> = {
  ACCOUNTABLE_OWNER: "Is accountable for",
  DELEGATED: "Was delegated",
  PROVIDES_TOOL: "Provides the tool",
  CONFIGURED_TO_AUTHENTICATE_AS: "Is configured to use (declared, not verified)",
  ROLE_TRUST: "Is trusted by the role",
  IAM_GRANT: "Holds the policy",
  STATEMENT_MATCH: "Allows, by policy statement",
  SAME_PERSON: "Is the same person as",
  MEMBER_OF: "Is a member of",
  IDC_ASSIGNMENT: "Is assigned the permission set",
};
/** How a step is known. Whether it still holds is its status, which is separate. */
const EVIDENCE: Record<string, string> = {
  OBSERVED: "Read from AWS, the AI inventory or this system's own records.",
  DECLARED: "A person entered this. Nothing has checked it against a real system.",
  VERIFIED: "Checked against a trusted source. Nothing produces this today.",
  EXERCISED: "The agent called this tool successfully through the gateway. That does not show that AWS access was used, or that it is still there.",
  UNKNOWN: "This step is needed, but there is no usable evidence for it.",
};
/** Who stands behind a declaration. */
const CONFIRMATION: Record<string, string> = {
  ONE_PERSON: "entered by one person, confirmed by nobody",
  TWO_PEOPLE: "entered by one person and confirmed by another",
  CONFIGURATION: "taken from the gateway's own settings",
};
/** The API decides how something is known. Without its answer, nothing is claimed. */
const basisOf = (item: Row) => String(item.evidence_basis ?? "UNKNOWN");
const counted = (item: Row, order = Object.keys(EVIDENCE)) => order.map((state) => [state.toLowerCase(), Number((item.evidence_summary as Row | undefined)?.[state.toLowerCase()] ?? 0)] as const)
  .filter(([, count]) => count).map(([state, count]) => `${count} ${state}`).join(", ") || "None recorded";
const EXCLUDED: Record<string, string> = {
  AGENT_OWNER: "you own this agent or are proposed as its owner",
  DELEGATION_GRANTOR: "you granted the delegation",
  CERTIFICATION_ASSIGNER: "you created or assigned this item",
  BLUEPRINT_AUTHOR_OR_APPROVER: "you wrote or approved the Blueprint",
  OVERRIDE_ATTESTER: "you overrode a tool's classification in the Blueprint",
  IDENTITY_DECLARER: "you declared an identity used by one of its servers",
};

const rowsOf = (data: Row | undefined, key: string) => (data?.[key] as Row[] | undefined) ?? [];
const nodeName = (node: unknown): string => {
  const item = node as Row | null;
  if (!item) return "Not established";
  if (item.type !== "STATEMENT" || item.label) return text(item.label ?? item.ref);
  const index = String(item.ref).split("#").pop(); // a statement without a Sid has only its position
  return index === "document" ? "The whole policy document" : `Statement ${Number(index) + 1}`;
};
const limitation = (value: string) => pretty(value.replace(/_NOT_EVALUATED$/, "")).replace(/\b[SR]cp\b/, (name) => name.toUpperCase());
const can = (me: AppIdentity | undefined, permission: string) => me?.permissions.includes(permission) ?? false;

function useMe() {
  return useData<AppIdentity>("me", "me").data;
}

/** Runs one change, reports its result, and reloads what is on screen. */
function useAction() {
  const qc = useQueryClient();
  const [message, setMessage] = useState<string | Error>("");
  const { save, saving } = useWorkspaceMutation();
  const run = (path: string, body: Row, done: string | ((result: Row) => string), after?: () => void) => save(async () => {
    try {
      const result = await apiFetch<Row>(path, { method: "POST", body: JSON.stringify(body) });
      setMessage(typeof done === "string" ? done : done(result));
      after?.();
      await qc.invalidateQueries();
    } catch (error) {
      const failure = toApiError(error);
      setMessage(failure);
      if (failure.status === 409) await qc.invalidateQueries();
    }
  });
  return { message, saving, run };
}

function useAccount() {
  const scopes = useMe()?.account_scopes ?? [];
  const [chosen, setChosen] = useState("");
  const account = chosen || (scopes[0] && scopes[0] !== "*" ? scopes[0] : "");
  return { account, setAccount: setChosen, scopes, ready: /^\d{12}$/.test(account) };
}

function AccountField({ id, account, setAccount, scopes }: { id: string; account: string; setAccount: (value: string) => void; scopes: string[] }) {
  return <div className="field"><label htmlFor={id}>AWS account</label>{scopes.includes("*")
    ? <input id={id} className="input" value={account} maxLength={12} inputMode="numeric" onChange={(e) => setAccount(e.target.value)}/>
    : <select id={id} className="select" value={account} onChange={(e) => setAccount(e.target.value)}>{scopes.map((scope) => <option key={scope}>{scope}</option>)}</select>}</div>;
}

function Pager({ offset, limit, next, busy, onPage }: { offset: number; limit: number; next: unknown; busy: boolean; onPage: (offset: number) => void }) {
  if (offset === 0 && next == null) return null;
  return <div className="pagination" role="group" aria-label="Result pages"><span>Starting at {offset + 1}</span><div className="pagination-actions">
    <button className="button" disabled={offset === 0 || busy} onClick={() => onPage(Math.max(0, offset - limit))}>Previous</button>
    <button className="button" disabled={next == null || busy} onClick={() => onPage(Number(next))}>Next</button></div></div>;
}

// --- one path, hop by hop ---

/** `calls` is null if no successful call is recorded, and undefined where that was not looked up. */
function Hop({ hop, calls }: { hop: Row; calls?: Row | null }) {
  const source = hop.source as Row | null;
  const state = basisOf(hop);
  const evidence = (hop.evidence as Row | undefined) ?? {};
  // A tool is drawn as provided by its server, so that hop reads against the direction of the path.
  return <li className="timeline-item"><span className="timeline-dot" aria-hidden="true"/><div>
    <div className="timeline-title">{nodeName(hop.from)} <span className="hop-edge">{EDGE[String(hop.edge_type)] ?? pretty(hop.edge_type)}</span> {nodeName(hop.to)}</div>
    <div className="hop-status"><StatusBadge value={state}/>{state !== "UNKNOWN" && <StatusBadge value={hop.claim_status}/>}{calls && <StatusBadge value="EXERCISED"/>}{(hop.interpretation === "POSSIBLE" || hop.interpretation === "UNANALYZABLE") && <StatusBadge value={hop.interpretation}/>}
      {Boolean(hop.status_reason) && <span className="secondary">{pretty(hop.status_reason)}</span>}</div>
    {calls !== undefined && <div className="secondary">{calls ? `Successful calls through the gateway under this delegation: ${text(calls.calls)}, last on ${displayDate(calls.last_at)}. This does not show that AWS access was used.` : "No successful call through the gateway is recorded for this delegation."}</div>}
    <div className="timeline-meta">{hop.provenance ? `${pretty(hop.provenance)} evidence${source?.confirmation ? `, ${CONFIRMATION[String(source.confirmation)]}` : ""}${evidence.confirmed_by ? ` (${text(evidence.confirmed_by)})` : ""}` : "No evidence"}{source && <> · {displayDate(source.as_of)} · <span className="mono">{text(source.table)} {text(source.key)}</span></>}</div>
    {Boolean(evidence.statement) && <details className="event-details"><summary>Policy statement</summary><pre className="policy" tabIndex={0}>{JSON.stringify(evidence.statement, null, 2)}</pre></details>}
  </div></li>;
}

function AccessPath({ path, open }: { path: Row; open: boolean }) {
  const hops = rowsOf(path, "hops");
  const last = hops[hops.length - 1];
  const severity = (last.evidence as Row | undefined)?.grant_severity;
  const broken = rowsOf(path, "non_current_hops");
  const tool = hops.find((hop) => hop.edge_type === "DELEGATED")?.to; // two tools can lead to the same policy
  const end = last.edge_type === "STATEMENT_MATCH" ? last.from : last.to ?? last.from; // the policy says more than a statement number
  const list = (value: unknown, name = pretty as (item: string) => string) => ((value as string[] | undefined) ?? []).map(name).join(", ") || "None";
  const window = path.as_of_window as Row | null;
  return <details className="access-path" open={open}><summary>
    <StatusBadge value={path.status}/><span className="status-badge neutral">{KIND[String(path.path_kind)] ?? pretty(path.path_kind)}</span>
    {severity ? <StatusBadge value={severity}/> : null}<strong>{nodeName(hops[0].from ?? hops[0].to)} to {nodeName(end)}{tool ? ` through ${nodeName(tool)}` : ""}</strong></summary>
    {broken.length > 0 && <div className="notice warning"><strong>This path is not current, but the access may still exist.</strong> {broken.map((hop) => `${EDGE[String(hop.edge_type)] ?? pretty(hop.edge_type)}: ${pretty(hop.status_reason ?? hop.interpretation)}`).join(". ")}.</div>}
    <ol className="timeline" aria-label="Path steps">{hops.map((hop, index) => <Hop hop={hop} calls={hop.edge_type === "DELEGATED" ? path.exercised as Row | null | undefined : undefined} key={index}/>)}</ol>
    <dl className="evidence-list compact-evidence">{field("How the steps are known", counted(path))}{field("Conditions", list(path.conditions))}{field("Not evaluated or verified", list(path.limitations, limitation))}{field("Evidence from", window ? `${displayDate(window.oldest)} to ${displayDate(window.newest)}` : null)}{path.terminal ? field("Ends at", "An identity outside AWS") : null}{field("Path hash", path.path_sha256, true)}</dl>
  </details>;
}

export function PathList({ result }: { result: Row }) {
  const [shown, setShown] = useState(PATHS_SHOWN);
  const found = rowsOf(result, "paths");
  const kind = String(result.path_kind);
  return <div className="stack">
    <p className="subhead">{KIND_MEANING[kind]}</p>
    <details className="event-details"><summary>What the evidence labels mean</summary><dl className="evidence-list compact-evidence">{Object.entries(EVIDENCE).map(([state, meaning]) => field(pretty(state), meaning))}</dl></details>
    {Boolean(result.truncated) && <div className="notice warning">There are more paths than can be shown. The most severe are listed first, and this list is incomplete.</div>}
    {found.length === 0 && <EmptyState title="No path to show" detail={text(result.notice)}/>}
    {found.slice(0, shown).map((path, index) => <AccessPath path={path} open={index === 0} key={`${text(path.path_sha256)}-${index}`}/>)}
    {found.length > shown && <button className="button" onClick={() => setShown(shown + PATHS_SHOWN)}>Show more paths ({found.length - shown} left)</button>}
    {found.length > 0 && <p className="secondary">{text(result.notice)}</p>}
  </div>;
}

// --- Access path explorer ---

const TEMPLATES = [
  { value: "E1", label: "Agent: declared exposure" },
  { value: "E1_TRUST", label: "Agent: declared exposure through a role that trusts it" },
  { value: "T2", label: "Person: standing authority" },
];

export function AccessPathExplorer({ template: first = "E1", subject: asked = "" }: { template?: string; subject?: string }) {
  const agents = rowsOf(useData<Row>("agents", "agents").data, "agents");
  const [template, setTemplate] = useState(TEMPLATES.some((item) => item.value === first) ? first : "E1");
  const [subject, setSubject] = useState(asked);
  const [query, setQuery] = useState(asked ? { template, subject: asked } : null);
  const person = template === "T2";
  const result = useData<Row>("paths", query ? `governance/paths?${new URLSearchParams(query)}` : "", Boolean(query));
  const agent = query && query.template !== "T2" ? query.subject : "";
  const history = useData<Row>("agent-activity", `agents/${encodeURIComponent(agent)}/activity?limit=${PAGE}`, Boolean(agent));
  const calls = rowsOf(history.data, "activity");
  return <>
    <Heading eyebrow="Read-only evidence" heading="Access path explorer" subtitle="Follow what an agent could reach, or what a person holds, one recorded step at a time."/>
    <section className="panel"><form className="filters" onSubmit={(event) => { event.preventDefault(); setQuery({ template, subject: subject.trim() }); }}>
      <div className="field"><label htmlFor="path-template">Show</label><select id="path-template" className="select" value={template} onChange={(e) => { if ((e.target.value === "T2") !== person) setSubject(""); setTemplate(e.target.value); }}>{TEMPLATES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select></div>
      <div className="field grow"><label htmlFor="path-subject">{person ? "Person (sign-in subject)" : "Agent"}</label>{person
        ? <input id="path-subject" className="input" value={subject} maxLength={255} onChange={(e) => setSubject(e.target.value)}/>
        : <select id="path-subject" className="select" value={subject} onChange={(e) => setSubject(e.target.value)}><option value="">Choose an agent</option>{agents.map((row) => <option key={text(row.principal_id)} value={text(row.principal_id)}>{`${text(row.owner_sub ?? "No owner")} · ${pretty(row.status)} · ${text(row.principal_id)}`}</option>)}</select>}</div>
      <button className="button primary" disabled={!subject.trim()}>Show paths</button></form></section>
    <ErrorBox error={result.error}/>
    {result.isLoading && <div className="loading" role="status">Reading evidence…</div>}
    {result.data && <section className="panel create-panel"><SectionTitle title={`${KIND[String(result.data.path_kind)]}: ${nodeName(result.data.subject)}`} detail={`Evaluated ${displayDate(result.data.evaluated_at)}`} count={rowsOf(result.data, "paths").length}/><div className="panel-body"><PathList result={result.data}/></div></section>}
    {result.data && agent && <>
      <section className="panel create-panel"><SectionTitle title="Agent standing authority"/><div className="panel-body"><strong>Not available.</strong> No source verifies which identity an MCP server really uses, so this cannot be evaluated. It does not mean that the agent has none.</div></section>
      <section className="panel create-panel"><SectionTitle title="Exercise history" detail="Calls this agent made through the gateway. Past use is not proof of current access."/><ErrorBox error={history.error}/>
        {calls.length === 0 ? <EmptyState title="No calls recorded"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Exercise history table"><table><thead><tr><th>Decided</th><th>Tool</th><th>Decision</th><th>Outcome</th><th>Record</th></tr></thead><tbody>{calls.map((row) => <tr key={text(row.request_id)}><td>{displayDate(row.decided_at)}</td><td>{text(row.tool_name)}</td><td><StatusBadge value={row.decision}/></td><td>{pretty(row.outcome ?? "Not forwarded")}</td><td>{row.evidence_verified ? "Unchanged since written" : "Hash does not match"}</td></tr>)}</tbody></table></div>}</section>
    </>}
  </>;
}

// --- Certification workspace ---

const itemHref = (row: Row, me: AppIdentity | undefined) => row.item_type !== "IAM_GRANT" ? `/certifications/${encodeURIComponent(String(row.item_id))}`
  : `${me?.roles.some((role) => role === "reviewer" || role === "campaign_admin") ? "/reviews" : "/audit/reviews"}/${encodeURIComponent(String(row.item_id))}`;

function BatchForm() {
  const { account, setAccount, scopes, ready } = useAccount();
  const [name, setName] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [due, setDue] = useState("");
  const { message, saving, run } = useAction();
  return <section className="panel create-panel"><SectionTitle title="Create a batch" detail="One item for each owned agent and each live delegation that has none open, longest-waiting first. You cannot decide items you create or assign."/><div className="panel-body">
    <form onSubmit={(event) => { event.preventDefault(); void run("governance/certifications/batches", { account_id: account, name: name.trim(), reviewer_sub: reviewer.trim(), due_at: new Date(due).toISOString() },
      (result) => `Batch created with ${text(result.items)} items.${result.more_to_certify ? ` More remain: another batch starts with those ${result.next_last_certified_at ? `last given an item on ${displayDate(result.next_last_certified_at, false)}` : "never certified"}.` : ""}`, () => { setName(""); setReviewer(""); setDue(""); }); }}>
      <div className="form-grid"><AccountField id="batch-account" account={account} setAccount={setAccount} scopes={scopes}/>
        <div className="field"><label htmlFor="batch-name">Batch name</label><input id="batch-name" className="input" value={name} maxLength={256} onChange={(e) => setName(e.target.value)}/></div>
        <div className="field"><label htmlFor="batch-reviewer">Agent reviewer (sign-in subject)</label><input id="batch-reviewer" className="input" value={reviewer} maxLength={255} onChange={(e) => setReviewer(e.target.value)}/></div>
        <div className="field"><label htmlFor="batch-due">Due</label><input id="batch-due" type="datetime-local" className="input" value={due} onChange={(e) => setDue(e.target.value)}/></div></div>
      <button className="button primary form-space" disabled={saving || !ready || !name.trim() || !reviewer.trim() || !due}>Create batch</button></form>
    <ActionNotice message={message} pending={saving}/></div></section>;
}

export function CertificationWorkspace() {
  const me = useMe();
  const [state, setState] = useState("PENDING");
  const [offset, setOffset] = useState(0);
  const list = useData<Row>("certifications", `governance/certifications?${new URLSearchParams({ limit: String(PAGE), offset: String(offset), ...(state ? { state } : {}) })}`);
  const rows = rowsOf(list.data, "items");
  return <>
    <Heading eyebrow="Periodic review" heading="Certification workspace" subtitle="Agent ownership and delegations beside IAM reviews. Each item has one assigned reviewer."/>
    <section className="panel"><div className="filters"><div className="field"><label htmlFor="cert-state">State</label><select id="cert-state" className="select" value={state} onChange={(e) => { setState(e.target.value); setOffset(0); }}><option value="PENDING">Pending</option><option value="APPROVED">Approved</option><option value="REJECTED">Rejected (agents)</option><option value="REVOKED">Revoked (IAM)</option><option value="">All</option></select></div></div>
      <ErrorBox error={list.error}/>
      {list.isLoading ? <div className="loading" role="status">Loading items…</div> : rows.length === 0 ? <EmptyState title="No items in this view"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Certification items table"><table><thead><tr><th>Item</th><th>Batch</th><th>Reviewer</th><th>Due</th><th>State</th><th>Action</th></tr></thead><tbody>{rows.map((row) => <tr key={text(row.item_id)}>
        <td><div className="principal">{pretty(row.item_type)}</div><div className="secondary mono">{text(row.delegation_id ?? row.principal_id ?? row.item_id)}</div></td><td>{text(row.batch_name)}</td><td>{text(row.assigned_reviewer_sub ?? "Unassigned")}</td><td>{displayDate(row.due_at)}</td>
        <td><StatusBadge value={row.state}/>{row.problem === "NO_ELIGIBLE_REVIEWER" && <div className="secondary">Assigned reviewer may not decide this</div>}{Boolean(row.sod_bypassed) && <div className="secondary">Separation of duties was bypassed</div>}</td>
        <td><Link className="row-link" href={itemHref(row, me)}>Open item</Link></td></tr>)}</tbody></table></div>}
      <Pager offset={offset} limit={PAGE} next={list.data?.next_offset} busy={list.isFetching} onPage={setOffset}/></section>
    {can(me, "certifications:manage") && <BatchForm/>}
  </>;
}

export function CertificationItem({ itemId }: { itemId: string }) {
  const me = useMe();
  const base = `governance/certifications/${encodeURIComponent(itemId)}`;
  const item = useData<Row>("certification", base);
  const { message, saving, run } = useAction();
  const [reason, setReason] = useState("");
  const [declared, setDeclared] = useState(false);
  const [gaps, setGaps] = useState(false);
  // The hash that was ticked, not a yes: if the path changes again, the tick no longer counts.
  const [seen, setSeen] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [pending, setPending] = useState<"APPROVED" | "REJECTED" | null>(null);
  const data = item.data;
  const path = data?.current_path as Row | undefined;
  const decided = data?.decided_path as Row | null | undefined;
  const hash = String(path?.path_sha256 ?? "");
  const excluded = (data?.you_are_excluded_as as string[] | undefined) ?? [];
  const open = data?.state === "PENDING";
  const mine = open && can(me, "certifications:decide") && data?.assigned_reviewer_sub === me?.subject;
  const hasPaths = rowsOf(path, "paths").length > 0;
  const ready = !excluded.length && (!data?.path_changed || seen === hash) && (!hasPaths || declared);
  const ownership = data?.item_type === "AGENT_OWNERSHIP";
  const effect = ownership ? "This suspends the agent now. Its delegations stay, and an agent admin can reactivate it." : "This revokes the delegation now. It cannot be restored; the owner would have to grant a new one.";
  return <>
    <div className="breadcrumb-link"><Link className="row-link" href="/certifications">← Certification workspace</Link></div>
    <Heading eyebrow={text(data?.batch_name)} heading={ownership ? "Certify agent ownership" : "Certify agent delegation"} subtitle={`Account ${text(data?.account_id)} · due ${displayDate(data?.due_at)}`}/>
    <ErrorBox error={item.error}/><ActionNotice message={message} pending={saving}/>
    {data && <div className="detail-grid"><div className="stack">
      <section className="panel"><SectionTitle title="Item"/><div className="panel-body"><dl className="evidence-list">{field("Agent principal", data.principal_id, true)}{data.delegation_id ? field("Delegation", data.delegation_id, true) : null}{path ? field("Accountable owner", nodeName((path.accountable_owner as Row | undefined)?.from)) : null}{field("Assigned reviewer", data.assigned_reviewer_sub)}{field("State", pretty(data.state))}</dl></div></section>
      {path ? <section className="panel"><SectionTitle title={`${open ? "Access path" : "Access path now"}: ${KIND[String(path.path_kind)]}`} count={rowsOf(path, "paths").length}/><div className="panel-body">
        {Boolean(data.path_changed) && <div className="notice warning"><strong>{open ? "The access changed after this item was created." : "The agent has access now that this decision did not cover."}</strong> What you see below is the current state.</div>}<PathList result={path}/></div></section>
        : <section className="panel"><div className="panel-body"><p className="subhead">The access path is shown only to the assigned reviewer and auditors.</p></div></section>}
      {path && !open && <section className="panel"><SectionTitle title="What the reviewer saw" detail="Kept with the decision"/><div className="panel-body">{decided ? <PathList result={decided}/> : <p className="subhead">Not recorded: this decision was made before the path was kept.</p>}</div></section>}
    </div><div className="stack">
      {mine && <section className="panel"><SectionTitle title="Your decision"/><div className="panel-body">
        {excluded.length > 0 && <div className="notice danger" role="alert"><strong>You cannot decide this item</strong> because {excluded.map((role) => EXCLUDED[role] ?? pretty(role)).join(", and ")}. A campaign admin must assign someone else.</div>}
        {Boolean(data.path_changed) && <label className="selection-label form-space"><input type="checkbox" checked={seen === hash} onChange={(e) => setSeen(e.target.checked ? hash : "")}/> I reviewed the changed access path</label>}
        {hasPaths && <label className="selection-label form-space"><input type="checkbox" checked={declared} onChange={(e) => setDeclared(e.target.checked)}/> I understand the server identity is declared, not verified</label>}
        {Boolean(data.evidence_gaps) && <label className="selection-label form-space"><input type="checkbox" checked={gaps} onChange={(e) => setGaps(e.target.checked)}/> I understand that some evidence is missing, out of date or not shown <span className="optional">Required to approve</span></label>}
        <div className="field form-space"><label htmlFor="cert-reason">Reason <span className="optional">Required to reject</span></label><textarea id="cert-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
        <div className="decision-actions"><button className="button primary" disabled={saving || !ready || Boolean(data.evidence_gaps) && !gaps} onClick={() => setPending("APPROVED")}>Approve</button><button className="button danger" disabled={saving || !ready || !reason.trim()} onClick={() => setPending("REJECTED")}>Reject</button></div>
      </div></section>}
      {open && can(me, "certifications:manage") && <section className="panel"><SectionTitle title="Reassign" detail="You cannot assign the item to yourself"/><div className="panel-body"><div className="field"><label htmlFor="cert-reviewer">Agent reviewer (sign-in subject)</label><input id="cert-reviewer" className="input" value={reviewer} maxLength={255} onChange={(e) => setReviewer(e.target.value)}/></div>
        <button className="button primary form-space" disabled={saving || !reviewer.trim()} onClick={() => void run(`${base}/assign`, { reviewer_sub: reviewer.trim() }, "Reviewer changed.", () => setReviewer(""))}>Assign reviewer</button></div></section>}
      <section className="panel"><SectionTitle title="Record" detail="Append-only"/><div className="panel-body"><ol className="timeline">{rowsOf(data, "events").map((event) => <li className="timeline-item" key={text(event.seq)}><span className="timeline-dot" aria-hidden="true"/><div>
        <div className="timeline-title">{event.event === "ASSIGNED" ? `Assigned to ${text(event.reviewer_sub)}` : `${pretty(event.event)}: ${pretty(event.outcome)}`}</div><div className="timeline-meta">{displayDate(event.created_at)} · {text(event.actor_sub)}</div>{Boolean(event.reason) && <p>{text(event.reason)}</p>}{Boolean(event.evidence_gaps_acknowledged) && <p>Approved knowing that some evidence was missing, out of date or not shown.</p>}{Boolean(event.sod_bypassed) && <p>Separation of duties was bypassed.</p>}</div></li>)}</ol></div></section>
    </div></div>}
    {pending && <ConfirmDialog title={pending === "APPROVED" ? "Approve this item?" : ownership ? "Reject and suspend the agent?" : "Reject and revoke the delegation?"} danger={pending === "REJECTED"} busy={saving} confirmLabel={pending === "APPROVED" ? "Record approval" : ownership ? "Suspend agent" : "Revoke delegation"}
      summary={<><p>{pending === "APPROVED" ? "This records your decision and changes nothing else." : effect}</p>{reason.trim() && <dl className="evidence-list compact-evidence">{field("Reason", reason.trim())}</dl>}</>}
      onCancel={() => setPending(null)} onConfirm={async () => { await run(`${base}/decision`, { decision: pending, reason: reason.trim(), acknowledge_declared_identity: declared, acknowledge_evidence_gaps: gaps, acknowledged_path_sha256: seen || null }, "Your decision is recorded."); setPending(null); }}/>}
  </>;
}

// --- Risk center ---

const SCALES = [
  { scale: "IAM_GRANT_SEVERITY", label: "IAM grant severity", values: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] },
  { scale: "AI_TOOL_RISK", label: "AI tool risk", values: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] },
];
const scaleName = (scale: unknown) => SCALES.find((item) => item.scale === scale)?.label ?? pretty(scale);

const PAGES: Record<string, { label: string; needs: string }> = {
  "/campaigns": { label: "Campaigns", needs: "campaigns:manage" },
  "/certifications": { label: "Certification", needs: "certifications:read" },
  "/blueprints": { label: "AI Blueprints", needs: "blueprints:read" },
  "/agents": { label: "the agent", needs: "agents:read" },
  "/identity-links": { label: "Identity explorer", needs: "identity_links:manage" },
  "/server-identities": { label: "Server identities", needs: "runtime_identities:declare" },
  "/freshness": { label: "Evidence freshness", needs: "governance_findings:read" },
};
const REVIEW_GRANT = { who: "Campaign admin", what: "Put the grant in an access review campaign, so that a reviewer decides whether to keep it.", page: "/campaigns" };
const LINK_OWNER = { who: "Governance analyst", what: "Propose the owner's IAM or Identity Center user as a link. A second analyst confirms it.", page: "/identity-links" };
type Step = { who: string; what: string; page?: string; state?: (affected: Row) => string };
const certifiedOf = (affected: Row) => `${text(affected.certified)} of ${text(affected.total)} agents have an approval that covers their access.`;
/** Who can act on each type, and how. Different people do different steps. The link shows only for people who can open it. */
const NEXT: Record<string, Step | Step[]> = {
  HIGH_RISK_GRANT: REVIEW_GRANT,
  POSSIBLE_TRUST_PATH: REVIEW_GRANT,
  GRANT_RISK_UNKNOWN: { ...REVIEW_GRANT, what: "Find out why the policy could not be assessed. Until then, have a reviewer read it in a campaign." },
  EVIDENCE_NOT_CURRENT: { who: "Platform operator", what: "Run the scan again and check that it completes. Do not read an old result as removed access.", page: "/freshness" },
  TOOL_NOT_ATTESTED: { who: "Blueprint approver", what: "Read what the tool does, then attest its capability or dispute it.", page: "/blueprints" },
  TOOL_DISPUTED: { who: "Blueprint approver", what: "Settle the dispute with a new attestation, or publish a Blueprint without the tool.", page: "/blueprints" },
  BLUEPRINT_NOT_EFFECTIVE: { who: "Blueprint author", what: "Draft a version that matches the inventory, for a different person to approve.", page: "/blueprints" },
  DELEGATION_EXPIRING: { who: "Agent owner", what: "Grant a new delegation if the agent still needs these tools. Otherwise let it end.", page: "/agents" },
  DELEGATION_INVALID: { who: "Agent owner", what: "Fix the reason shown, or revoke the delegation.", page: "/agents" },
  OWNER_CHANGED: { who: "Agent admin", what: "Propose the right owner, or correct the inventory. The new owner must accept and delegate again.", page: "/agents" },
  SERVER_HIGH_SEVERITY_IDENTITY: [
    { who: "Agent admin", what: "Find out which identity the server really uses, and replace the declaration if it is wrong.", page: "/server-identities", state: () => "Not verified. Nothing in this system can verify it, so the exposure stays declared whatever happens in the next steps." },
    { who: "Campaign admin", what: "Have the agents that use this server certified.", page: "/certifications", state: (affected) => `${certifiedOf(affected)} A certification does not verify the server's identity.` },
    { who: "Campaign admin", what: "Have the identity's policies reviewed in a campaign, and access that nobody needs removed.", page: "/campaigns" },
  ],
  SERVER_IDENTITY_UNKNOWN: [
    { who: "Agent admin", what: "Declare which identity the server signs in as.", page: "/server-identities", state: () => "Missing. Until then, nobody can say what the agents that use this server could reach." },
    { who: "Campaign admin", what: "Then have the agents that use this server certified.", page: "/certifications", state: (affected) => `${certifiedOf(affected)} Decide these after the first step, because the access cannot be shown yet.` },
  ],
  UPSTREAM_CREDENTIAL_SHARED: { who: "Platform operator", what: "Give each MCP server its own gateway credential." },
  ACCESS_NOT_CERTIFIED: { who: "Campaign admin", what: "Create a certification batch. The reviewer approves the new access, or rejects it, which suspends the agent or revokes the delegation.", page: "/certifications" },
  OWNER_IDENTITY_NOT_LINKED: LINK_OWNER,
  OWNER_IDENTITY_LINK_REVOKED: LINK_OWNER,
  OWNER_IDENTITY_DISABLED: { who: "Agent admin", what: "Ask the directory team why the account is disabled. If someone else should own the agent, propose them.", page: "/agents" },
};
const CLEARS: Record<string, string> = {
  SERVER_HIGH_SEVERITY_IDENTITY: "This finding stays until the declared identity holds no grant of high or critical severity, or another identity is declared. Certifying agents or recording a note does not close it.",
  SERVER_IDENTITY_UNKNOWN: "This finding stays until the server has a declaration that can be used. Certifying agents or recording a note does not close it.",
};

function NextSteps({ finding, affected }: { finding: Row; affected: Row }) {
  const me = useMe();
  const next = NEXT[String(finding.type)];
  if (!next) return null;
  const steps = Array.isArray(next) ? next : [next];
  const role = (who: string) => who.toLowerCase().replace("blueprint", "Blueprint");
  const link = (step: Step) => step.page && can(me, PAGES[step.page].needs) && <> <Link className="row-link" href={step.page === "/agents" ? `/agents/${encodeURIComponent(String((finding.subject as Row).ref))}` : step.page}>Open {PAGES[step.page].label}</Link></>;
  return <div className="notice">{steps.length === 1
    ? <><strong>Next step, for the {role(steps[0].who)}:</strong> {steps[0].what}{link(steps[0])}</>
    : <ol className="step-list" aria-label="Next steps">{steps.map((step, index) => <li key={index}><strong>Step {index + 1}, for the {role(step.who)}:</strong> {step.what}{link(step)}{step.state && <div className="secondary">{step.state(affected)}</div>}</li>)}</ol>}
    {CLEARS[String(finding.type)] && <p>{CLEARS[String(finding.type)]}</p>}</div>;
}

const GATEWAY: Record<string, string> = { ALLOWED: "Would allow calls", REFUSED: "Would refuse calls" };
const CERTIFIED: Record<string, string> = { CERTIFIED: "Approved", ACCESS_GREW: "Access grew after approval", NOT_CERTIFIED: "No approval covers it" };

/** Every agent behind a finding about a server, a page at a time. */
function AffectedAgents({ finding }: { finding: Row }) {
  const [filters, setFilters] = useState({ gateway: "", certification: "", called: "", owner: "" });
  const [owner, setOwner] = useState("");
  const [offset, setOffset] = useState(0);
  const id = String(finding.finding_key);
  const list = useData<Row>("finding-agents", `governance/findings/${encodeURIComponent(id)}/agents?${new URLSearchParams({ account_id: String(finding.account_id), limit: String(PAGE), offset: String(offset), ...Object.fromEntries(Object.entries(filters).filter(([, value]) => value)) })}`);
  const rows = rowsOf(list.data, "agents");
  const set = (name: keyof typeof filters, value: string) => { setFilters({ ...filters, [name]: value }); setOffset(0); };
  const choice = (name: keyof typeof filters, label: string, options: [string, string][]) => <div className="field"><label htmlFor={`${name}-${id}`}>{label}</label><select id={`${name}-${id}`} className="select" value={filters[name]} onChange={(e) => set(name, e.target.value)}><option value="">Any</option>{options.map(([value, shown]) => <option key={value} value={value}>{shown}</option>)}</select></div>;
  return <div className="form-space">
    <form className="filters" onSubmit={(event) => { event.preventDefault(); set("owner", owner.trim()); }}>
      {choice("gateway", "Gateway now", Object.entries(GATEWAY))}{choice("certification", "Certification", Object.entries(CERTIFIED))}{choice("called", "Successful calls", [["true", "Has called"], ["false", "Has never called"]])}
      <div className="field"><label htmlFor={`owner-${id}`}>Accountable person</label><input id={`owner-${id}`} className="input" value={owner} maxLength={255} onChange={(e) => setOwner(e.target.value)}/></div><button className="button">Filter</button></form>
    <ErrorBox error={list.error}/>
    {list.isLoading ? <div className="loading" role="status">Loading agents…</div> : list.data && <><p className="secondary" role="status">Agents that match: {text(list.data.total)}. {text(list.data.notice)}</p>{rows.length === 0 ? <EmptyState title="No agents match"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Affected agents table"><table><thead><tr><th>Agent</th><th>Accountable</th><th>Gateway now</th><th>Certification</th><th>Successful calls</th></tr></thead><tbody>{rows.map((row) => { const agent = row.agent as Row; const reasons = [...new Set(rowsOf(row, "delegations").map((item) => item.status_reason).filter(Boolean))]; return <tr key={text(agent.ref)}>
      <td><Link className="row-link" href={`/access-paths?${new URLSearchParams({ template: "E1", subject: String(agent.ref) })}`}>Show paths of {nodeName(agent)}</Link></td><td>{text(row.owner_sub)}</td>
      <td>{GATEWAY[String(row.gateway)]}{reasons.length > 0 && <div className="secondary">{reasons.map(pretty).join(", ")}</div>}</td><td>{CERTIFIED[String(row.certification)]}</td><td>{Number(row.successful_calls) ? <>{text(row.successful_calls)}<div className="secondary">Last {displayDate(row.last_success_at)}</div></> : "None recorded"}</td></tr>; })}</tbody></table></div>}</>}
    <Pager offset={offset} limit={PAGE} next={list.data?.next_offset} busy={list.isFetching} onPage={setOffset}/>
  </div>;
}

export function Finding({ finding }: { finding: Row }) {
  const { message, saving, run } = useAction();
  const me = useMe();
  const [note, setNote] = useState("");
  const subject = finding.subject as Row;
  const objects = rowsOf(finding, "objects");
  const severity = finding.severity as Row | null;
  const seen = finding.acknowledgement as Row | null;
  const person = [subject, ...objects].find((item) => item.type === "HUMAN");
  const broken = rowsOf(finding, "non_current_hops");
  const id = `ack-${text(finding.finding_key)}`;
  const [listed, setListed] = useState(false);
  const detail = (finding.detail as Row | undefined) ?? {};
  const affected = detail.affected_agents as Row | undefined;
  return <details className="access-path"><summary>{severity ? <StatusBadge value={severity.value}/> : <span className="status-badge neutral">No severity</span>}<strong>{text(finding.title)}</strong><span className="secondary">{nodeName(subject)}{objects.length > 0 && ` · ${objects.slice(0, 2).map(nodeName).join(", ")}${objects.length > 2 ? ` and ${objects.length - 2} more` : ""}`}</span>{seen && <span className="status-badge neutral">Seen by {text(seen.actor_sub)}</span>}</summary>
    <NextSteps finding={finding} affected={affected ?? {}}/>
    <dl className="evidence-list compact-evidence">{field("Rests on", `${pretty(basisOf(finding))} evidence. ${EVIDENCE[basisOf(finding)]}`)}{field("All its evidence", counted(finding))}{field("Severity scale", severity ? `${scaleName(severity.scale)}: ${pretty(severity.value)}` : "This source gives none")}{field("Evidence status", `${pretty(finding.claim_status)}${finding.status_reason ? `: ${pretty(finding.status_reason)}` : ""}`)}{detail.reason && !finding.status_reason ? field("Reason", pretty(detail.reason)) : null}{Array.isArray(detail.problems) ? field("Problems", detail.problems.join(". ")) : null}{field("Completeness", pretty(finding.completeness))}{finding.path_kind ? field("Path kind", KIND[String(finding.path_kind)]) : null}{field("Evidence hash", finding.evidence_sha256, true)}</dl>
    {broken.length > 0 && <div className="notice warning"><strong>Some evidence is not current, but the access may still exist.</strong> {broken.map((hop) => `${EDGE[String(hop.edge_type)] ?? pretty(hop.edge_type)}: ${pretty(hop.status_reason ?? hop.interpretation)}`).join(". ")}.</div>}
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Source rows"><table><thead><tr><th>Source row</th><th>Known by</th><th>Key</th><th>As of</th></tr></thead><tbody>{rowsOf(finding, "sources").map((row, index) => <tr key={index}><td>{text(row.table)}</td><td><StatusBadge value={basisOf(row)}/>{Boolean(row.confirmation) && <div className="secondary">{CONFIRMATION[String(row.confirmation)]}</div>}</td><td className="mono">{text(row.key)}</td><td>{displayDate(row.as_of)}</td></tr>)}</tbody></table></div>
    <div className="decision-actions">{subject.type === "AGENT_PRINCIPAL" && <Link className="button" href={`/access-paths?${new URLSearchParams({ template: "E1", subject: String(subject.ref) })}`}>Show the agent&apos;s paths</Link>}{person && <Link className="button" href={`/access-paths?${new URLSearchParams({ template: "T2", subject: String(person.label) })}`}>Show the person&apos;s paths</Link>}</div>
    {affected && <div className="form-space"><strong>{text(affected.total)} agents hold tools of this server.</strong> <span>The gateway would let {text(affected.gateway_allows)} of them call now, {text(affected.called)} have called successfully, and {text(affected.certified)} have an approval that covers their access.</span>
      {Number(affected.total) > 0 && (listed ? <AffectedAgents finding={finding}/> : <div className="decision-actions">{rowsOf(affected, "preview").map((agent) => <Link className="button" key={text(agent.ref)} href={`/access-paths?${new URLSearchParams({ template: "E1", subject: String(agent.ref) })}`}>Show paths of {nodeName(agent)}</Link>)}<button className="button" onClick={() => setListed(true)}>List all {text(affected.total)} agents</button></div>)}</div>}
    {seen && <p className="secondary">{text(seen.actor_sub)} noted on {displayDate(seen.acknowledged_at)}: {text(seen.note)}</p>}
    {can(me, "governance_findings:acknowledge") && <div className="field form-space"><label htmlFor={id}>Note that you have seen this</label><textarea id={id} className="textarea" maxLength={4000} value={note} onChange={(e) => setNote(e.target.value)}/><span className="secondary">This hides nothing, and ends when the evidence changes.</span>
      <button className="button align-start" disabled={saving || !note.trim()} onClick={() => void run(`governance/findings/${encodeURIComponent(String(finding.finding_key))}/acknowledge`, { account_id: finding.account_id, evidence_sha256: finding.evidence_sha256, note: note.trim() }, "Recorded.", () => setNote(""))}>Record note</button></div>}
    <ActionNotice message={message} pending={saving}/>
  </details>;
}

export function RiskCenter() {
  const { account, setAccount, scopes, ready } = useAccount();
  const [producer, setProducer] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [scale, value] = severity.split(":");
  const list = useData<Row>("findings", `governance/findings?${new URLSearchParams({ account_id: account, limit: String(PAGE), offset: String(offset), ...(producer ? { producer } : {}), ...(severity ? { severity_scale: scale, severity: value } : {}) })}`, ready);
  const rows = rowsOf(list.data, "findings");
  const unknown = rowsOf(list.data, "unknown");
  const filter = (set: (value: string) => void) => (event: React.ChangeEvent<HTMLSelectElement>) => { set(event.target.value); setOffset(0); };
  return <>
    <Heading eyebrow="Evidence that needs attention" heading="Risk center" subtitle="Findings are worked out from current evidence each time you look. The two severity scales are not comparable."/>
    <section className="panel"><div className="filters"><AccountField id="risk-account" account={account} setAccount={(next) => { setAccount(next); setOffset(0); }} scopes={scopes}/>
      <div className="field"><label htmlFor="risk-producer">Area</label><select id="risk-producer" className="select" value={producer} onChange={filter(setProducer)}><option value="">All areas</option><option value="IAM">IAM</option><option value="AI">AI</option><option value="CROSS_DOMAIN">Across both</option></select></div>
      <div className="field"><label htmlFor="risk-severity">Severity</label><select id="risk-severity" className="select" value={severity} onChange={filter(setSeverity)}><option value="">Any</option>{SCALES.map((item) => <optgroup label={item.label} key={item.scale}>{item.values.map((level) => <option key={level} value={`${item.scale}:${level}`}>{`${item.label}: ${pretty(level)}`}</option>)}</optgroup>)}</select></div></div>
      <ErrorBox error={list.error}/>
      {list.data && !list.data.complete && <div className="panel-body"><div className="notice warning">This list is incomplete: a limit was reached.</div></div>}
      {list.isLoading ? <div className="loading" role="status">Checking evidence…</div> : list.data && <div className="panel-body stack"><p className="secondary" role="status">{text(list.data.total)} findings match.</p>{rows.length === 0 ? <EmptyState title="No findings match" detail={text(list.data.notice)}/> : rows.map((row) => <Finding finding={row} key={text(row.finding_key)}/>)}</div>}
      <Pager offset={offset} limit={PAGE} next={list.data?.next_offset} busy={list.isFetching} onPage={setOffset}/></section>
    {unknown.length > 0 && <section className="panel create-panel"><SectionTitle title="Checks that could not be answered" detail="Missing evidence, not a clean result"/><div className="panel-body"><ul className="blocker-list">{unknown.map((row, index) => <li key={index}><div><strong>{nodeName(row.subject)}</strong><p>{pretty(row.type)}: {pretty(row.reason)}</p></div></li>)}</ul></div></section>}
  </>;
}

// --- Identity explorer ---

const LINK_ACTIONS = [
  { action: "confirm", label: "Confirm", states: ["PROPOSED"], own: false },
  { action: "resolve", label: "Resolve dispute", states: ["DISPUTED"], own: false },
  { action: "dispute", label: "Dispute", states: ["PROPOSED", "CONFIRMED"], own: true },
  { action: "revoke", label: "Revoke", states: ["PROPOSED", "CONFIRMED", "DISPUTED"], own: true },
];

function IdentityLink({ link, me }: { link: Row; me: AppIdentity | undefined }) {
  const { message, saving, run } = useAction();
  const [reason, setReason] = useState("");
  const analyst = can(me, "identity_links:manage");
  const own = link.human_sub === me?.subject;
  const id = `reason-${text(link.link_id)}`;
  const confirmed = rowsOf(link, "events").some((event) => event.event === "CONFIRMED");
  const actions = LINK_ACTIONS.filter((item) => item.states.includes(String(link.state)) && (own ? item.own && !(item.action === "revoke" && confirmed) : analyst));
  return <li className="panel"><SectionTitle title={`${text(link.human_sub)} is ${text(link.target_label)}`} detail={`${link.target_type === "IAM_USER" ? "IAM user" : "Identity Center user"} in account ${text(link.account_id)}`}/><div className="panel-body">
    <div className="hop-status"><StatusBadge value={link.state}/>{can(me, "governance_paths:read") && <Link className="row-link" href={`/access-paths?${new URLSearchParams({ template: "T2", subject: String(link.human_sub) })}`}>Show what this person holds</Link>}</div>
    <ol className="timeline form-space" aria-label="Link history">{rowsOf(link, "events").map((event) => <li className="timeline-item" key={text(event.seq)}><span className="timeline-dot" aria-hidden="true"/><div><div className="timeline-title">{pretty(event.event)}</div><div className="timeline-meta">{displayDate(event.created_at)} · {text(event.actor_sub)}</div><p>{text(event.reason)}</p></div></li>)}</ol>
    {actions.length > 0 && <><div className="field"><label htmlFor={id}>Reason</label><input id={id} className="input" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
      <div className="decision-actions">{actions.map((item) => <button className="button" key={item.action} disabled={saving || !reason.trim()} onClick={() => void run(`governance/identity-links/${encodeURIComponent(String(link.link_id))}/${item.action}`, { reason: reason.trim() }, `${item.label}: recorded.`, () => setReason(""))}>{item.label}</button>)}</div></>}
    <ActionNotice message={message} pending={saving}/></div></li>;
}

function ProposeLink() {
  const { account, setAccount, scopes, ready } = useAccount();
  const [person, setPerson] = useState("");
  const [type, setType] = useState("IAM_USER");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const { message, saving, run } = useAction();
  return <section className="panel create-panel"><SectionTitle title="Propose a link" detail="A different analyst must confirm it, and neither of you may be the person"/><div className="panel-body">
    <form onSubmit={(event) => { event.preventDefault(); void run("governance/identity-links", { human_sub: person.trim(), account_id: account, target_type: type, target: target.trim(), reason: reason.trim() }, "Proposed. Another analyst must confirm it.", () => { setPerson(""); setTarget(""); setReason(""); }); }}>
      <div className="form-grid"><AccountField id="link-account" account={account} setAccount={setAccount} scopes={scopes}/>
        <div className="field"><label htmlFor="link-person">Person (sign-in subject)</label><input id="link-person" className="input" value={person} maxLength={255} onChange={(e) => setPerson(e.target.value)}/></div>
        <div className="field"><label htmlFor="link-type">Kind of user</label><select id="link-type" className="select" value={type} onChange={(e) => setType(e.target.value)}><option value="IAM_USER">IAM user</option><option value="IDC_USER">Identity Center user</option></select></div>
        <div className="field"><label htmlFor="link-target">{type === "IAM_USER" ? "IAM user ARN" : "Identity Store user ID"}</label><input id="link-target" className="input" value={target} maxLength={640} onChange={(e) => setTarget(e.target.value)}/></div></div>
      <div className="field form-space"><label htmlFor="link-reason">Reason</label><textarea id="link-reason" className="textarea" maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}/></div>
      <button className="button primary form-space" disabled={saving || !ready || !person.trim() || !target.trim() || !reason.trim()}>Propose link</button></form>
    <ActionNotice message={message} pending={saving}/></div></section>;
}

export function IdentityExplorer() {
  const me = useMe();
  const [offset, setOffset] = useState(0);
  const list = useData<Row>("identity-links", `governance/identity-links?limit=${PAGE}&offset=${offset}`);
  const rows = rowsOf(list.data, "links");
  const reader = can(me, "identity_links:read");
  return <>
    <Heading eyebrow="Declared by people, confirmed by two" heading="Identity explorer" subtitle={reader ? "Which IAM and Identity Center users belong to which person." : "IAM and Identity Center users linked to you. Dispute or revoke any that are wrong."}/>
    <ErrorBox error={list.error}/>
    {list.isLoading ? <div className="loading" role="status">Loading links…</div> : rows.length === 0 ? <section className="panel"><EmptyState title={reader ? "No links in your accounts" : "Nothing is linked to you"}/></section> : <ul className="stack plain-list">{rows.map((link) => <IdentityLink link={link} me={me} key={text(link.link_id)}/>)}</ul>}
    <Pager offset={offset} limit={PAGE} next={list.data?.next_offset} busy={list.isFetching} onPage={setOffset}/>
    {can(me, "identity_links:manage") && <ProposeLink/>}
  </>;
}

// --- Server identities ---

const TARGETS = [
  { value: "IAM_ROLE", label: "IAM role", hint: "Role ARN" },
  { value: "IAM_USER", label: "IAM user", hint: "User ARN" },
  { value: "NON_AWS", label: "Something outside AWS", hint: "Short description" },
];

function ServerIdentity({ server, account }: { server: Row; account: string }) {
  const { message, saving, run } = useAction();
  const [type, setType] = useState("IAM_ROLE");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const declared = server.declaration as Row | null;
  const urls = server.urls as string[];
  const id = text(server.server_asset_id);
  const hint = TARGETS.find((item) => item.value === type)!.hint;
  return <li className="panel"><SectionTitle title={text(server.name)} detail={urls.join(", ") || "No address recorded"}/><div className="panel-body">
    {!declared ? <p className="subhead">Nothing is declared. Paths through this server stop here.</p> : declared.withheld
      ? <div className="notice warning">{text(declared.declared_by)} declared an identity on {displayDate(declared.declared_at)}, in an account you cannot see. Declaring again replaces it.</div>
      : <dl className="evidence-list compact-evidence">{field("Declared identity", declared.target_ref, true)}{field("Kind", TARGETS.find((item) => item.value === declared.target_type)?.label)}{field("Declared by", `${text(declared.declared_by)}, ${displayDate(declared.declared_at)}`)}{field("Reason", declared.reason)}</dl>}
    {Boolean(declared?.server_moved) && <div className="notice warning"><strong>The server&apos;s address changed after this was declared.</strong> The declaration is not used until someone declares it again.</div>}
    {urls.length === 1 ? <form className="form-space" onSubmit={(event) => { event.preventDefault(); void run("governance/runtime-identities", { account_id: account, server_asset_id: id, target_type: type, target_ref: target.trim(), reason: reason.trim() }, "Declared.", () => { setTarget(""); setReason(""); }); }}>
      <div className="form-grid"><div className="field"><label htmlFor={`type-${id}`}>The server signs in as</label><select id={`type-${id}`} className="select" value={type} onChange={(e) => setType(e.target.value)}>{TARGETS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select></div>
        <div className="field"><label htmlFor={`target-${id}`}>{hint}</label><input id={`target-${id}`} className="input" value={target} maxLength={640} onChange={(e) => setTarget(e.target.value)}/></div></div>
      <div className="field form-space"><label htmlFor={`why-${id}`}>How you know</label><input id={`why-${id}`} className="input" value={reason} maxLength={4000} onChange={(e) => setReason(e.target.value)}/></div>
      <button className="button primary form-space" disabled={saving || !target.trim() || !reason.trim()}>{declared ? "Replace declaration" : "Declare identity"}</button></form>
      : <p className="secondary">An identity can be declared only while the inventory shows exactly one address.</p>}
    <ActionNotice message={message} pending={saving}/></div></li>;
}

export function ServerIdentities() {
  const { account, setAccount, scopes, ready } = useAccount();
  const list = useData<Row>("runtime-identities", `governance/runtime-identities?account_id=${account}`, ready);
  const rows = rowsOf(list.data, "servers");
  return <>
    <Heading eyebrow="Configuration, not proof" heading="Server identities" subtitle="Declare which identity each MCP server is configured to use. Nothing checks that the server really uses it, or that the ARN exists."/>
    <section className="panel"><div className="filters"><AccountField id="server-account" account={account} setAccount={setAccount} scopes={scopes}/></div><ErrorBox error={list.error}/>
      {list.isLoading && <div className="loading" role="status">Loading servers…</div>}
      {list.data && rows.length === 0 && <EmptyState title="No MCP servers in the inventory"/>}</section>
    {rows.length > 0 && <div className="create-panel"><ul className="stack plain-list">{rows.map((server) => <ServerIdentity server={server} account={account} key={text(server.server_asset_id)}/>)}</ul></div>}
  </>;
}

// --- Freshness ---

export function FreshnessWorkspace() {
  const { account, setAccount, scopes, ready } = useAccount();
  const list = useData<Row>("freshness", `governance/freshness?account_id=${account}`, ready);
  return <>
    <Heading eyebrow="Can the evidence be trusted today?" heading="Evidence freshness" subtitle="A path or finding is only as current as the source behind it."/>
    <section className="panel"><div className="filters"><AccountField id="fresh-account" account={account} setAccount={setAccount} scopes={scopes}/></div><ErrorBox error={list.error}/>
      {list.isLoading && <div className="loading" role="status">Checking sources…</div>}
      {list.data && <div className="table-wrap" tabIndex={0} role="region" aria-label="Evidence sources table"><table><thead><tr><th>Source</th><th>Status</th><th>Last complete collection</th><th>Latest attempt</th><th>Counts as current for</th></tr></thead><tbody>{rowsOf(list.data, "sources").map((row) => { const attempt = row.latest_attempt as Row | null; return <tr key={text(row.source)}>
        <td><div className="principal">{text(row.name)}</div><div className="secondary">{text(row.domain)}</div></td><td><StatusBadge value={row.status}/>{Boolean(row.status_reason) && <div className="secondary">{pretty(row.status_reason)}</div>}</td><td>{displayDate(row.last_complete_at)}</td><td>{attempt ? pretty(attempt.status) : "Not recorded"}</td><td>{text(row.window_hours)} hours</td></tr>; })}</tbody></table></div>}</section>
  </>;
}

// --- additions to existing screens ---

/** Auditors only, below the audit workspace. */
export function ActivityHistory() {
  const me = useMe();
  const allowed = can(me, "activity:read");
  const { account, setAccount, scopes, ready } = useAccount();
  const [source, setSource] = useState("");
  const [offset, setOffset] = useState(0);
  const all = useData<Row>("activity", `governance/activity?account_id=${account}&limit=5`, allowed && ready);
  const one = useData<Row>("activity", `governance/activity?${new URLSearchParams({ account_id: account, source, limit: String(PAGE), offset: String(offset) })}`, allowed && ready && Boolean(source));
  if (!allowed) return null;
  const shown = source ? one : all;
  const groups = rowsOf(shown.data, "sources").filter((group) => source || rowsOf(group, "events").length);
  return <section className="panel create-panel"><SectionTitle title="Activity by source" detail="What each source recorded, including agents. Sources keep their own clocks, so there is no single order."/>
    <div className="filters"><AccountField id="activity-account" account={account} setAccount={(next) => { setAccount(next); setOffset(0); }} scopes={scopes}/>
      <div className="field"><label htmlFor="activity-source">Source</label><select id="activity-source" className="select" value={source} onChange={(e) => { setSource(e.target.value); setOffset(0); }}><option value="">Newest 5 of each</option>{rowsOf(all.data, "sources").map((group) => <option key={text(group.source)} value={text(group.source)}>{pretty(group.source)}</option>)}</select></div></div>
    <ErrorBox error={shown.error}/>{shown.isLoading && <div className="loading" role="status">Loading activity…</div>}
    {shown.data && groups.length === 0 && <EmptyState title="No activity recorded"/>}
    {groups.map((group) => <div className="panel-body" key={text(group.source)}><h3>{pretty(group.source)}</h3><p className="secondary">{group.integrity === "LOG" ? "Log: rows can be changed" : "Append-only: the database refuses changes"}</p>
      <div className="table-wrap" tabIndex={0} role="region" aria-label={`${pretty(group.source)} table`}><table><thead><tr><th>Recorded</th><th>Event</th><th>By</th><th>About</th></tr></thead><tbody>{rowsOf(group, "events").map((event) => <tr key={text(event.event_id)}><td>{displayDate(event.occurred_at)}</td><td>{pretty(event.event)}{event.self_hash_valid === false && <div className="secondary">Hash does not match</div>}</td><td>{text(event.actor)}</td><td className="mono">{text(event.subject)}</td></tr>)}</tbody></table></div></div>)}
    {source && <Pager offset={offset} limit={PAGE} next={groups[0]?.next_offset} busy={one.isFetching} onPage={setOffset}/>}
  </section>;
}

/** The agent's owner only, below the agent's page (13.1). */
export function RuntimeSummary({ principalId }: { principalId: string }) {
  const me = useMe();
  const path = `agents/${encodeURIComponent(principalId)}`;
  const agent = useData<Row>("agent", path);
  const owner = Boolean(me?.unified_governance) && Boolean(agent.data?.owner_sub) && agent.data?.owner_sub === me?.subject;
  const summary = useData<Row>("runtime-summary", `${path}/runtime-summary`, owner);
  if (!owner) return null;
  const servers = rowsOf(summary.data, "servers");
  return <section className="panel create-panel"><SectionTitle title="What your agent's servers could reach" detail="Based on declared identities that nothing has verified"/><ErrorBox error={summary.error}/>
    {summary.data && (servers.length === 0 ? <EmptyState title="No tools are delegated"/> : <div className="table-wrap" tabIndex={0} role="region" aria-label="Declared exposure table"><table><thead><tr><th>MCP server</th><th>Declared identity</th><th>Highest IAM severity through it</th></tr></thead><tbody>{servers.map((row) => { const identity = row.declared_runtime_identity as Row | null; return <tr key={text(row.server)}><td className="principal">{text(row.server)}</td><td className="mono">{identity ? text(identity.declared) : "Not declared, or outside your accounts"}</td><td><StatusBadge value={row.declared_identity_exposure}/>{row.declared_identity_exposure === "UNKNOWN" && <div className="secondary">Not enough evidence to say</div>}</td></tr>; })}</tbody></table></div>)}
  </section>;
}
