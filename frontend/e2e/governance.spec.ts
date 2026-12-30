import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { encode } from "next-auth/jwt";
import { e2eAuthSecret } from "../playwright.config";

// These run against the real API on demo data (tests/governance_demo.py). Later tests build on what earlier ones
// changed, so they run in order and are not retried on their own.
test.describe.configure({ mode: "serial", retries: 0 });

const account = "111111111111";
const messyAccount = "222222222222"; // one finding of every type

async function signIn(page: Page, baseURL: string | undefined, sub: string, groups = "staff", scope = account) {
  const token = await encode({
    token: { sub, name: sub, email: `${sub}@example.test`, backendAccessToken: `${sub}|${groups}|${scope}`, backendAccessTokenExpiresAt: Date.now() + 3_600_000 },
    secret: e2eAuthSecret, salt: "authjs.session-token",
  });
  await page.context().addCookies([{ name: "authjs.session-token", value: token, url: baseURL! }]);
}

async function expectAccessible(page: Page) {
  const audit = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  const failures = audit.violations.flatMap((item) => item.nodes.map((node) => `${item.id}: ${node.target.join(" ")}`));
  expect(failures, failures.join("\n")).toEqual([]);
  // Nothing may push the page wider than the window.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  // A panel hides what does not fit, so nothing inside may be wider than it.
  expect(await page.locator(".panel").evaluateAll((panels) => panels.filter((panel) => panel.scrollWidth > panel.clientWidth).length)).toBe(0);
}

async function trace(page: Page, template: string, subject: string) {
  await page.goto(`/access-paths?template=${template}&subject=${encodeURIComponent(subject)}`);
  await expect(page.locator(".access-path").first()).toBeVisible();
}

const steps = (page: Page, summary: RegExp | string) => page.locator(".access-path").filter({ hasText: summary }).first();

test("a person signs in through the identity provider and out again", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: "Continue with your organization" }).click();
  await expect(page.getByRole("heading", { name: "Demo sign-in" })).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("link", { name: "bea" }).click();
  await expect(page).toHaveURL(/\/access-paths$/);
  await page.goto("/risk");
  await page.getByLabel("AWS account").selectOption(messyAccount);
  await expect(page.getByText("22 findings match.")).toBeVisible();
  await page.locator(".profile-menu > summary").click();
  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page.getByRole("button", { name: "Continue with your organization" })).toBeVisible();
});

test("analyst opens a finding of every type down to its source rows", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts", messyAccount);
  await page.goto("/risk");
  await expect(page.getByText("22 findings match.")).toBeVisible();
  const titles = [
    "Grant assessed as high or critical risk", "Role trust policy assessed as high or critical risk", "Grant whose risk could not be assessed", "Published evidence is stale or invalidated",
    "Tool has no valid human attestation of its current contract", "Tool classification is disputed", "Published Blueprint does not match the current inventory", "Delegation expires within 7 days", "Delegation is active but the gateway would refuse it", "Agent owner no longer matches the inventory or the delegation",
    "MCP server is declared to use a high-severity AWS identity", "MCP server has no usable declared runtime identity", "One gateway credential is used for several MCP servers", "Agent has access that its approved certification did not include", "Owner of a delegated agent has no confirmed identity link in scope", "Owner's identity link was revoked while delegations are live", "Owner's linked Identity Center account is disabled",
  ];
  for (const title of titles) {
    const finding = page.locator(".access-path").filter({ has: page.locator("summary").getByText(title, { exact: true }) }).first();
    await finding.locator("summary").first().click();
    // A header and at least one row naming where the evidence is.
    expect(await finding.getByRole("region", { name: "Source rows" }).getByRole("row").count(), title).toBeGreaterThan(1);
    await expect(finding, title).toContainText(/(Next step|Step 1), for the .+: .+/);
    await expect(finding, title).toContainText(/(Observed|Declared|Unknown) evidence\./);
  }
  // The reason is on the screen, not only in the API.
  await expect(page.locator(".access-path").filter({ hasText: "Delegation is active but the gateway would refuse it" }).filter({ hasText: "Blueprint Not Effective" })).toHaveCount(1);
  await expectAccessible(page);
});

test("agent admin declares the identity a server uses", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "adam", "agent-admins", messyAccount);
  await page.goto("/server-identities");
  await expect(page.getByRole("heading", { name: "Server identities" })).toBeVisible();
  const server = (name: string) => page.locator("li.panel").filter({ has: page.getByRole("heading", { name }) });
  await expect(server("billing-mcp")).toContainText("arn:aws:iam::222222222222:role/billing-mcp");
  const notes = server("notes-mcp");
  await expect(notes).toContainText("Nothing is declared.");
  await expectAccessible(page);
  await notes.getByLabel("The server signs in as").selectOption("IAM_USER");
  await notes.getByLabel("User ARN").fill("arn:aws:iam::222222222222:role/notes");
  await notes.getByLabel("How you know").fill("Deployment manifest");
  await notes.getByRole("button", { name: "Declare identity" }).click();
  await expect(notes.getByRole("alert")).toContainText("Target must be the ARN of one IAM_USER");
  await notes.getByLabel("The server signs in as").selectOption("IAM_ROLE");
  await notes.getByRole("button", { name: "Declare identity" }).click();
  await expect(notes.getByRole("status")).toContainText("Declared.");
  await expect(notes).toContainText("adam");
  await expect(notes.getByRole("button", { name: "Replace declaration" })).toBeVisible();
});

test("analyst traces what an agent could reach, with and without a trusting role", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts");
  await page.goto("/");
  await expect(page).toHaveURL(/\/access-paths$/);
  await expect(page.getByRole("heading", { name: "Access path explorer" })).toBeVisible();
  await page.getByLabel("Agent", { exact: true }).selectOption({ index: 1 });
  const agent = await page.getByLabel("Agent", { exact: true }).inputValue();
  await page.getByRole("button", { name: "Show paths" }).click();

  // E1: six steps, always named as declared exposure and never as standing authority.
  await expect(page.getByRole("heading", { name: "Declared exposure: ops-agent" })).toBeVisible();
  const path = page.locator(".access-path").first();
  await expect(path.locator("summary").first()).toContainText(/Declared exposure.*through files-mcp\//);
  await expect(path.getByRole("list", { name: "Path steps" }).getByRole("listitem")).toHaveCount(6);
  for (const step of ["alice Is accountable for ops-agent", "ops-agent Was delegated files-mcp/", "files-mcp Provides the tool files-mcp/", "files-mcp Is configured to use (declared, not verified) arn:aws:iam::111111111111:role/mcp-files", "Holds the policy inline-1", "Allows, by policy statement"]) await expect(path).toContainText(step);
  const hops = path.getByRole("list", { name: "Path steps" }).getByRole("listitem");
  await expect(hops.filter({ hasText: "Is configured to use" }).locator(".status-badge").first()).toHaveText("Declared");
  await expect(hops.filter({ hasText: "Holds the policy" }).locator(".status-badge").first()).toHaveText("Observed");
  await expect(path).toContainText("5 observed, 1 declared");
  // Only the tool that was called says so, and using a tool is not proof that AWS access was used.
  const called = page.locator(".access-path").filter({ hasText: "through files-mcp/read_file" }).first();
  await expect(called).toContainText("Successful calls through the gateway under this delegation: 1");
  await expect(called).toContainText("This does not show that AWS access was used.");
  await page.getByText("What the evidence labels mean").click();
  await expect(page.getByText("Checked against a trusted source. Nothing produces this today.")).toBeVisible();
  await expect(page.getByText(/No source verifies which identity an MCP server really uses/)).toBeVisible();
  const history = page.getByRole("region", { name: "Exercise history table" });
  await expect(history.getByRole("row")).toHaveCount(3);
  await expect(page.getByText("Past use is not proof of current access.")).toBeVisible();
  await expectAccessible(page);

  // E1 with trust: one more step, into the role that trusts the declared identity.
  await trace(page, "E1_TRUST", agent);
  const trusted = page.locator(".access-path").first();
  await expect(trusted.getByRole("list", { name: "Path steps" }).getByRole("listitem")).toHaveCount(7);
  await expect(trusted).toContainText(/Is trusted by the role (arn:aws:iam::111111111111:role\/)?deploy/);
  await expectAccessible(page);
});

test("analyst traces what a person holds, three ways", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts");
  await trace(page, "T2", "carol");
  await expect(page.getByRole("heading", { name: "Standing authority: carol" })).toBeVisible();
  await expect(page.locator(".access-path")).toHaveCount(2);
  await expect(page.getByText(/Agent standing authority/)).toHaveCount(0);
  for (const item of await page.locator(".access-path:not([open]) > summary").all()) await item.click();
  const iam = steps(page, "Holds the policy");
  await expect(iam.getByRole("list", { name: "Path steps" }).getByRole("listitem")).toHaveCount(3);
  await expect(iam).toContainText("carol Is the same person as arn:aws:iam::111111111111:user/carol");
  await expect(iam).toContainText("Declared evidence, entered by one person and confirmed by another (bea)");
  const direct = steps(page, "Is assigned the permission set");
  await expect(direct.getByRole("list", { name: "Path steps" }).getByRole("listitem")).toHaveCount(3);
  await expect(direct).toContainText("Reader");
  await expectAccessible(page);

  await trace(page, "T2", "alice");
  const group = steps(page, "Is a member of");
  await expect(group.getByRole("list", { name: "Path steps" }).getByRole("listitem")).toHaveCount(4);
  await expect(group).toContainText("Is a member of g-ops");
  await expectAccessible(page);

  await page.goto("/access-paths?template=T2&subject=nobody");
  await expect(page.getByText("This path is not current, but the access may still exist.")).toBeVisible();
});

test("analyst inspects a finding, records a note and follows it to the paths", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts");
  await page.goto("/risk");
  await expect(page.getByText(/findings match/)).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel("Area").selectOption("CROSS_DOMAIN");
  const disabled = page.locator(".access-path").filter({ hasText: "Identity Center account is disabled" });
  await disabled.locator("summary").first().click();
  await expect(disabled).toContainText("identity_center_directory_users");
  expect((await disabled.innerText()).toLowerCase()).not.toMatch(/inactive|\bleft\b|not accountable|no longer/);
  await expectAccessible(page);
  await disabled.getByLabel("Note that you have seen this").fill("Checked with the directory team");
  await disabled.getByRole("button", { name: "Record note" }).click();
  await expect(disabled).toContainText("bea noted on");
  await disabled.getByRole("link", { name: "Show the person's paths" }).click();
  await expect(page.getByRole("heading", { name: "Standing authority: alice" })).toBeVisible();
  await page.goto("/risk");
  await page.getByLabel("Severity").selectOption("AI_TOOL_RISK:CRITICAL");
  await expect(page.getByText("0 findings match.")).toBeVisible(); // IAM has critical ones, on its own scale
});

test("a second analyst confirms a link and the linked person disputes it", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts");
  await page.goto("/identity-links");
  await expect(page.getByRole("heading", { name: "Identity explorer" })).toBeVisible();
  await expectAccessible(page);
  const link = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: "erin is erin" }) });
  await link.getByLabel("Reason").fill("Matches the HR record");
  await link.getByRole("button", { name: "Confirm" }).click();
  await expect(link.getByRole("status")).toContainText("Confirm: recorded.");
  await expect(link.locator(".status-badge").first()).toHaveText("Confirmed");

  // Someone with no role lands on their own links, and sees nobody else's.
  await signIn(page, baseURL, "erin");
  await page.goto("/");
  await expect(page).toHaveURL(/\/identity-links$/);
  await expect(page.getByRole("heading", { name: "erin is erin" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /carol/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Confirm" })).toHaveCount(0);
  await page.getByLabel("Reason").fill("That is not my account");
  await page.getByRole("button", { name: "Dispute" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Dispute: recorded." })).toBeVisible();
  await expectAccessible(page);
  await page.goto("/risk");
  await expect(page.getByRole("heading", { name: "Your role does not include this workspace" })).toBeVisible();
});

test("anyone who reads findings can see how fresh each source is", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "aud", "auditors");
  await page.goto("/freshness");
  const table = page.getByRole("region", { name: "Evidence sources table" });
  await expect(table.getByRole("row").filter({ hasText: "MCP: files-mcp" })).toContainText("Current");
  await expect(table.getByRole("row").filter({ hasText: /identity-center-directory/i })).toContainText("Complete");
  await expectAccessible(page);
});

test("agent owner sees two facts per server and nothing about how they were found", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "alice");
  await page.goto("/agents");
  await page.getByRole("region", { name: "Agents table" }).getByRole("link").first().click();
  const summary = page.getByRole("region", { name: "Declared exposure table" });
  await expect(summary.getByRole("row")).toHaveCount(2);
  await expect(summary).toContainText("arn:aws:iam::111111111111:role/mcp-files");
  await expect(summary).toContainText("Critical");
  await expect(summary).not.toContainText("inline-");
  await expectAccessible(page);
});

test("agent reviewer approves the owner, then rejects the delegation", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "cara", "campaign-admins");
  await page.goto("/certifications");
  await expect(page.getByRole("heading", { name: "Create a batch" })).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("row").filter({ hasText: "Agent Ownership" }).getByRole("link", { name: "Open item" }).click();
  await expect(page.getByText("The access path is shown only to the assigned reviewer and auditors.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve" })).toHaveCount(0);

  await signIn(page, baseURL, "rita", "agent-reviewers");
  await page.goto("/");
  await expect(page).toHaveURL(/\/certifications$/);
  await page.getByRole("row").filter({ hasText: "Agent Ownership" }).getByRole("link", { name: "Open item" }).click();
  await expect(page.getByRole("button", { name: "Approve" })).toBeDisabled();
  await page.getByLabel(/declared, not verified/).check();
  await expectAccessible(page);
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("dialog")).toContainText("changes nothing else");
  await page.getByRole("button", { name: "Record approval" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Your decision is recorded." })).toBeVisible();

  await page.goto("/certifications");
  await page.getByRole("row").filter({ hasText: "Agent Delegation" }).getByRole("link", { name: "Open item" }).click();
  await page.getByLabel(/declared, not verified/).check();
  await expect(page.getByRole("button", { name: "Reject" })).toBeDisabled();
  await page.getByLabel(/Reason/).fill("Nobody uses it");
  await page.getByRole("button", { name: "Reject" }).click();
  await expect(page.getByRole("dialog")).toContainText("This revokes the delegation now.");
  await page.getByRole("button", { name: "Revoke delegation" }).click();
  await expect(page.getByText("Rejected: Delegation Revoked")).toBeVisible();
  // The delegation is gone, and what was rejected is still on record.
  const seen = page.locator(".panel").filter({ has: page.getByRole("heading", { name: "What the reviewer saw" }) });
  await expect(seen.locator(".access-path").first()).toBeVisible();
  await expectAccessible(page);
});

test("auditor sees the rejection in the activity of each source", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "aud", "auditors");
  await page.goto("/audit");
  await expect(page.getByRole("heading", { name: "Activity by source" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Agent Delegation Events table" })).toContainText("Revoked");
  await expect(page.getByText("Log: rows can be changed")).toHaveCount(0);
  await expectAccessible(page);
  await page.getByLabel("Source", { exact: true }).selectOption("agent_certification_events");
  await expect(page.getByRole("region", { name: "Agent Certification Events table" }).getByRole("row").filter({ hasText: "rita" })).toHaveCount(2);
});

test("one investigation, from a risky server to the agent, its person and the action", async ({ page, baseURL }) => {
  await signIn(page, baseURL, "bea", "analysts", messyAccount);
  await page.goto("/risk");
  await page.getByLabel("Area").selectOption("CROSS_DOMAIN");
  const finding = (title: string) => page.locator(".access-path").filter({ has: page.locator("summary").getByText(title, { exact: true }) });
  const server = finding("MCP server is declared to use a high-severity AWS identity");
  await server.locator("summary").first().click();
  await expect(server).toContainText("Declared evidence. A person entered this.");
  // Finding out who the server is and deciding who keeps access are different people's work, and one does not settle the other.
  const steps = server.getByRole("list", { name: "Next steps" }).getByRole("listitem");
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(0)).toContainText("Step 1, for the agent admin: Find out which identity the server really uses");
  await expect(steps.nth(0)).toContainText("Not verified.");
  await expect(steps.nth(1)).toContainText("Step 2, for the campaign admin: Have the agents that use this server certified.");
  await expect(steps.nth(1)).toContainText("0 of 3 agents have an approval that covers their access. A certification does not verify the server's identity.");
  await expect(server).toContainText("Certifying agents or recording a note does not close it.");
  await expect(server).toContainText("The gateway would let 1 of them call now, 0 have called successfully");
  await server.getByRole("button", { name: "List all 3 agents" }).click();
  const agents = server.getByRole("region", { name: "Affected agents table" });
  await expect(agents.getByRole("row")).toHaveCount(4);
  await expect(agents.getByRole("row").filter({ hasText: "notes-agent" })).toContainText("Principal Not Effective");
  await server.getByLabel("Gateway now").selectOption("ALLOWED");
  await expect(agents.getByRole("row")).toHaveCount(2);
  await expect(agents.getByRole("row").nth(1)).toContainText("Access grew after approval");
  await expectAccessible(page);
  await server.getByRole("link", { name: "Show paths of billing-agent" }).click();

  // Person, agent, tool, server, declared identity, policy: and how each step is known.
  await expect(page.getByRole("heading", { name: "Declared exposure: billing-agent" })).toBeVisible();
  const agent = new URL(page.url()).searchParams.get("subject")!;
  const path = page.locator(".access-path").first();
  for (const step of ["gina Is accountable for billing-agent", "billing-agent Was delegated billing-mcp/list_invoices", "billing-mcp Is configured to use (declared, not verified) arn:aws:iam::222222222222:role/billing-mcp", "No successful call through the gateway is recorded for this delegation."]) await expect(path).toContainText(step);
  // The role's second policy could not be read, so that step is unknown and never observed.
  const unread = page.locator(".access-path").nth(1);
  await unread.locator("summary").first().click();
  await expect(unread).toContainText("4 observed, 1 declared, 1 unknown");
  await expectAccessible(page);

  await page.goto("/risk");
  const uncertified = finding("Agent has access that its approved certification did not include");
  await uncertified.locator("summary").first().click();
  await expect(uncertified).toContainText("Next step, for the campaign admin: Create a certification batch.");
  await expect(uncertified.getByRole("link", { name: "Open Certification" })).toHaveCount(0); // an analyst cannot
  await expectAccessible(page);

  await signIn(page, baseURL, "cara", "campaign-admins", messyAccount);
  await page.goto("/certifications");
  await page.getByLabel("Batch name").fill("New access");
  await page.getByLabel("Agent reviewer (sign-in subject)").fill("rita");
  await page.getByLabel("Due", { exact: true }).fill("2099-01-01T09:00");
  await page.getByRole("button", { name: "Create batch" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Batch created" })).toBeVisible();

  await signIn(page, baseURL, "rita", "agent-reviewers", messyAccount);
  await page.goto("/certifications");
  await page.getByRole("row").filter({ hasText: "Agent Ownership" }).filter({ hasText: agent }).getByRole("link", { name: "Open item" }).click();
  await expect(page.locator(".access-path").first()).toContainText("1 declared");
  await page.getByLabel(/declared, not verified/).check();
  await page.getByLabel(/Reason/).fill("The billing role should not have full access");
  await page.getByRole("button", { name: "Reject" }).click();
  await page.getByRole("button", { name: "Suspend agent" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Your decision is recorded." })).toBeVisible();

  // The question is settled, and what is left says why the agent can no longer call anything.
  await signIn(page, baseURL, "bea", "analysts", messyAccount);
  await page.goto("/risk");
  await expect(page.getByText(/findings match/)).toBeVisible();
  await expect(uncertified).toHaveCount(0);
  await trace(page, "E1", agent);
  await expect(page.locator(".access-path").first()).toContainText("Principal Not Effective");
});
