import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api/client";
import { CampaignWorkspace } from "./workspace-pages";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock("@/lib/api/client", async (load) => ({
  ...await load<typeof import("@/lib/api/client")>(), apiFetch,
}));

afterEach(cleanup);

it("sends one atomic assignment and retains the selection on conflict", async () => {
  const review = (review_id: string) => ({ review_id, status: "PENDING", principal: "Alex" });
  let rejectAssignment: (error: ApiError) => void = () => undefined;
  apiFetch.mockImplementation((path: string) => {
    if (path === "campaigns/c1/assignments") {
      return new Promise((_resolve, reject) => { rejectAssignment = reject; });
    }
    if (path === "me") {
      return Promise.resolve({ reviewer_assignment_available: true, reviewer_assignment_mode: "directory" });
    }
    if (path.startsWith("campaigns/c1/reviews?")) {
      return Promise.resolve({ reviews: [review("r1"), review("r2")], total: 2 });
    }
    return Promise.resolve({});
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><CampaignWorkspace campaignId="c1" /></QueryClientProvider>);
  await screen.findByText("Assignments require active reviewer membership for this AWS account.");
  fireEvent.click(await screen.findByRole("checkbox", { name: "Select all pending reviews on this page" }));
  fireEvent.change(screen.getByLabelText("Assign selected pending reviews to"), { target: { value: "reviewer" } });
  fireEvent.click(screen.getByRole("button", { name: "Assign selected (2)" }));
  const dialog = screen.getByRole("dialog");
  const confirm = within(dialog).getByRole("button", { name: "Confirm change" });
  fireEvent.click(confirm);
  fireEvent.click(confirm);
  expect(apiFetch.mock.calls.filter(([path]) => path === "campaigns/c1/assignments")).toEqual([
    ["campaigns/c1/assignments", {
      method: "POST",
      body: JSON.stringify({ review_ids: ["r1", "r2"], reviewer_sub: "reviewer" }),
    }],
  ]);
  expect(within(dialog).getByRole("button", { name: "Saving…" })).toBeDisabled();
  rejectAssignment(new ApiError("A review changed", 409, "CONFLICT", "request-example"));
  expect(await screen.findByRole("alert")).toHaveTextContent("A review changed");
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("checkbox", { name: "Select review r1" })).toBeChecked();
  expect(screen.getByRole("checkbox", { name: "Select review r2" })).toBeChecked();
});

it("offers to cancel only when the campaign's scan was invalidated", async () => {
  let campaign = { state: "OPEN", evidence_invalidated: false };
  apiFetch.mockReset();
  apiFetch.mockImplementation((path: string) => {
    if (path === "campaigns/c1/state") campaign = { ...campaign, state: "CANCELLED" };
    return Promise.resolve(path === "campaigns/c1" ? campaign : {});
  });
  const show = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><CampaignWorkspace campaignId="c1" /></QueryClientProvider>);
  show();
  await waitFor(() => expect(screen.getByLabelText("Lifecycle state")).toHaveValue("OPEN"));
  expect(screen.queryByRole("button", { name: "Cancel campaign" })).not.toBeInTheDocument();
  cleanup();

  campaign = { state: "OPEN", evidence_invalidated: true };
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Cancel campaign" }));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Confirm change" }));
  await waitFor(() => expect(screen.getByLabelText("Lifecycle state")).toHaveValue("CANCELLED"));
  expect(apiFetch).toHaveBeenCalledWith("campaigns/c1/state", { method: "POST", body: JSON.stringify({ state: "CANCELLED" }) });
  expect(screen.queryByRole("button", { name: "Cancel campaign" })).not.toBeInTheDocument();
});
