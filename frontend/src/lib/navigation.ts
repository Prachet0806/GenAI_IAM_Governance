export const agentReaderRoles = ["agent_admin", "blueprint_author", "blueprint_approver", "auditor", "governance_analyst"];

export function defaultWorkspacePath(roles: string[], agentOwnerships = 0, unifiedGovernance = false): string {
  if (roles.includes("reviewer")) return "/reviews";
  if (roles.includes("campaign_admin")) return "/campaigns";
  if (roles.includes("remediation_approver")) return "/remediation";
  if (roles.includes("auditor")) return "/audit";
  if (roles.includes("remediation_operator")) return "/operations";
  if (roles.includes("blueprint_author") || roles.includes("blueprint_approver")) return "/blueprints";
  if (roles.includes("agent_admin") || agentOwnerships > 0) return "/agents";
  if (roles.includes("governance_analyst")) return "/access-paths";
  if (roles.includes("agent_reviewer")) return "/certifications";
  if (unifiedGovernance) return "/identity-links"; // anyone may see and dispute links to themselves
  return "/access-denied";
}
