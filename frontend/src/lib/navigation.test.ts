import { describe, expect, it } from "vitest";
import { defaultWorkspacePath } from "./navigation";

describe("default workspace", () => {
  it("routes users to the first workspace granted by their roles", () => {
    expect(defaultWorkspacePath(["reviewer", "campaign_admin"])).toBe("/reviews");
    expect(defaultWorkspacePath(["campaign_admin"])).toBe("/campaigns");
    expect(defaultWorkspacePath(["remediation_approver"])).toBe("/remediation");
    expect(defaultWorkspacePath(["auditor"])).toBe("/audit");
    expect(defaultWorkspacePath(["remediation_operator"])).toBe("/operations");
    expect(defaultWorkspacePath(["blueprint_approver"])).toBe("/blueprints");
    expect(defaultWorkspacePath(["agent_admin"])).toBe("/agents");
    expect(defaultWorkspacePath([], 1)).toBe("/agents");
    expect(defaultWorkspacePath([], 0)).toBe("/access-denied");
    expect(defaultWorkspacePath(["reviewer"], 1)).toBe("/reviews");
    expect(defaultWorkspacePath([])).toBe("/access-denied");
    expect(defaultWorkspacePath(["governance_analyst"], 0, true)).toBe("/access-paths");
    expect(defaultWorkspacePath(["agent_reviewer"], 0, true)).toBe("/certifications");
    expect(defaultWorkspacePath([], 0, true)).toBe("/identity-links");
  });
});
