import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AgentWorkspace } from "./workspace-pages";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock("@/lib/api/client", async (load) => ({
  ...await load<typeof import("@/lib/api/client")>(), apiFetch,
}));

afterEach(cleanup);

it("disables other actions until the current one has saved and refreshed", async () => {
  let refresh: Promise<void> = Promise.resolve();
  let refreshed = () => {};
  const replies: Record<string, unknown> = {
    me: { subject: "sam", permissions: [], account_scopes: ["111111111111"] },
    "agents/a1": { principal_id: "a1", status: "ACTIVE", owner_sub: "sam", effective: { effective: true } },
    "agents/a1/delegations": { delegations: [{ delegation_id: "d1", state: "ACTIVE", credentials: [] }] },
    "agents/a1/approvals": { approvals: [{ approval_id: "p1", status: "PENDING", tool_name: "delete" }] },
  };
  apiFetch.mockImplementation(async (path: string, init?: RequestInit) => {
    if (init?.method === "POST") {
      refresh = new Promise((resolve) => { refreshed = resolve; }); // the reads that follow hang until released
      return { token: "secret" };
    }
    await refresh;
    return replies[path] ?? {};
  });
  const approvals = () => apiFetch.mock.calls.filter(([path]) => path === "agents/a1/approvals/p1/approve").length;
  render(<QueryClientProvider client={new QueryClient()}><AgentWorkspace principalId="a1" /></QueryClientProvider>);

  const approve = await screen.findByRole("button", { name: "Approve this call" });
  expect(approve).toBeEnabled();
  fireEvent.click(await screen.findByRole("button", { name: "Issue credential" }));
  expect(await screen.findByText("Saving changes…")).toBeInTheDocument();
  expect(approve).toBeDisabled();

  await act(async () => refreshed());
  await waitFor(() => expect(approve).toBeEnabled());
  fireEvent.click(approve);
  await waitFor(() => expect(approvals()).toBe(1));
  await act(async () => refreshed());
});
