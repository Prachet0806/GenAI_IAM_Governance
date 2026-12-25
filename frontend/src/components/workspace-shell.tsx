"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { signOut, useSession } from "next-auth/react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "@/lib/api/client";
import type { AppIdentity } from "@/lib/api/types";
import { agentReaderRoles, defaultWorkspacePath } from "@/lib/navigation";

const blueprintRoles = ["blueprint_author", "blueprint_approver", "auditor"];
const workspaceNav = [
  { href: "/reviews", label: "My review queue", icon: "▤", roles: ["reviewer"] },
  { href: "/campaigns", label: "Campaigns", icon: "◫", roles: ["campaign_admin"] },
  { href: "/remediation", label: "Remediation approvals", icon: "✓", roles: ["remediation_approver"] },
  { href: "/audit", label: "Audit and exports", icon: "≡", roles: ["auditor", "campaign_admin"] },
  { href: "/operations", label: "Operations", icon: "⌁", roles: ["remediation_operator"] },
  { href: "/blueprints", label: "AI Blueprints", icon: "◇", roles: blueprintRoles },
  { href: "/agents", label: "AI agents", icon: "◎", roles: agentReaderRoles },
];
// The API grants these permissions only while unified governance is on; identity links are open to anyone signed in.
const governanceNav = [
  { href: "/access-paths", label: "Access paths", icon: "↦", permissions: ["governance_paths:read"] },
  { href: "/certifications", label: "Certification", icon: "☑", permissions: ["certifications:read", "certifications:read_assigned"] },
  { href: "/risk", label: "Risk center", icon: "△", permissions: ["governance_findings:read"] },
  { href: "/identity-links", label: "Identity explorer", icon: "≈", permissions: [] },
  { href: "/server-identities", label: "Server identities", icon: "⚿", permissions: ["runtime_identities:declare"] },
  { href: "/freshness", label: "Evidence freshness", icon: "◷", permissions: ["governance_findings:read"] },
];

export function WorkspaceShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { data: session } = useSession();
  const identityQuery = useQuery({ queryKey: ["me"], queryFn: () => apiFetch<AppIdentity>("me") });
  const identity = identityQuery.data;
  const roles = identity?.roles ?? [];
  // Owners without a reader role still reach their agents; the API shows them only their own.
  const agentAccess = agentReaderRoles.some((role) => roles.includes(role)) || (identity?.agent_ownerships ?? 0) > 0;
  const governance = identity?.unified_governance ? governanceNav.filter((item) => !item.permissions.length || item.permissions.some((name) => identity.permissions.includes(name))) : [];
  const visibleNav = [...workspaceNav.filter((item) => item.href === "/agents" ? agentAccess : item.roles.some((role) => roles.includes(role))), ...governance];
  const home = defaultWorkspacePath(roles, identity?.agent_ownerships, identity?.unified_governance);
  const requiredRole = pathname.startsWith("/campaigns") ? "campaign_admin"
    : pathname.startsWith("/remediation") ? "remediation_approver"
      : pathname.startsWith("/audit") ? (roles.includes("auditor") || roles.includes("campaign_admin") ? "auditor" : "campaign_admin")
        : pathname.startsWith("/operations") ? "remediation_operator" : "reviewer";
  const campaignEvidenceRead = pathname.startsWith("/reviews/") && roles.includes("campaign_admin");
  const blueprintRead = pathname.startsWith("/blueprints") && blueprintRoles.some((role) => roles.includes(role));
  const authorized = governanceNav.some((item) => pathname.startsWith(item.href)) ? governance.some((item) => pathname.startsWith(item.href)) : pathname.startsWith("/agents") ? agentAccess : (!pathname.startsWith("/blueprints")
    ? (requiredRole === "auditor" && roles.includes("campaign_admin")) || roles.includes(requiredRole) || campaignEvidenceRead
    : blueprintRead);
  const name = identity?.display_name || session?.user?.name || session?.user?.email || "Reviewer";
  const initials = name.trim().split(/\s+/).slice(0, 2).map((part) => part[0]).join("").toUpperCase() || "R";
  return (
    <div className="shell">
      <aside className="sidebar">
        <Link href={home} className="brand"><span className="brand-mark">IG</span><span>IAM Governance</span></Link>
        <div>
          <div className="nav-label">Workspace</div>
          {visibleNav.map((item) => <Link aria-current={pathname.startsWith(item.href) ? "page" : undefined} className={`nav-link ${pathname.startsWith(item.href) ? "active" : ""}`} href={item.href} key={item.href}><span className="nav-icon" aria-hidden="true">{item.icon}</span>{item.label}</Link>)}
        </div>
        <div className="sidebar-footer">
          <div>Evidence-led certification</div>
          <div className="scope-label">{identity?.scope_mode === "claim" ? "Account-scoped access" : "Organization-wide scope"}</div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="crumb"><Link href={home}>Workspace</Link> <span aria-hidden="true">/</span> {titleForPath(pathname)}</div>
          <nav className="mobile-nav" aria-label="Workspaces">{visibleNav.map((item) => <Link aria-current={pathname.startsWith(item.href) ? "page" : undefined} className={pathname.startsWith(item.href) ? "active" : ""} href={item.href} key={item.href}>{item.label}</Link>)}</nav>
          <details className="profile-menu"><summary className="user-menu"><span className="avatar" aria-hidden="true">{initials}</span><span className="user-name">{name}</span><span className="profile-caret" aria-hidden="true">⌄</span></summary><div className="profile-popover"><strong>{name}</strong><span className="secondary">{identity?.email || "Organization account"}</span><div className="profile-divider"/><span className="profile-label">Assigned roles</span><div className="profile-roles">{identity?.roles.map((role) => <span className="status-badge neutral" key={role}>{role.replaceAll("_", " ")}</span>)}</div><span className="profile-label">Account scope</span><span>{identity?.scope_mode === "claim" ? identity.account_scopes?.join(", ") || "No account scope claim" : "Organization-wide scope"}</span><button className="button subtle signout" onClick={() => void signOut({ callbackUrl: "/login" })}>Sign out</button></div></details>
        </header>
        <main className="page">
          {identityQuery.isLoading && <div className="loading" role="status">Checking your workspace access…</div>}
          {identityQuery.isError && <div className="error" role="alert">Your workspace permissions could not be verified. <button className="button" onClick={() => void identityQuery.refetch()}>Try again</button></div>}
          {identity && !authorized && <div className="panel"><div className="panel-body"><div className="eyebrow">Workspace unavailable</div><h1>Your role does not include this workspace</h1><p className="subhead">Contact your IAM administrator if you need access to this function.</p></div></div>}
          {identity && authorized && children}
        </main>
      </div>
    </div>
  );
}

function titleForPath(path: string) {
  if (path.startsWith("/campaigns")) return "Campaign administration";
  if (path.startsWith("/remediation")) return "Remediation approval";
  if (path.startsWith("/audit")) return "Audit and exports";
  if (path.startsWith("/operations")) return "Platform operations";
  if (path.startsWith("/blueprints")) return "AI Blueprints";
  if (path.startsWith("/agents")) return "AI agents";
  return governanceNav.find((item) => path.startsWith(item.href))?.label ?? "Reviewer";
}
