import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Finding } from "./governance-pages";

vi.mock("@/lib/api/client", () => ({ apiFetch: vi.fn(() => new Promise(() => {})), toApiError: (error: unknown) => error }));

const row = (table: string, known: object) => ({ table, key: "k", as_of: "2026-12-30T00:00:00Z", ...known });
const finding = {
  finding_key: "f", type: "HIGH_RISK_GRANT", title: "High-risk grant", account_id: "111111111111", claim_status: "CURRENT",
  subject: { type: "IAM_ROLE", ref: "r", label: "deploy" }, objects: [], non_current_hops: [], detail: {},
};

describe("Finding", () => {
  afterEach(cleanup);
  const show = (value: object) => render(<QueryClientProvider client={new QueryClient()}><Finding finding={value as never}/></QueryClientProvider>);

  it("repeats how the API says each row is known, whatever table it comes from", () => {
    show({ ...finding, evidence_basis: "DECLARED", evidence_summary: { unknown: 0, declared: 1, observed: 1, verified: 0 }, sources: [
      row("ai_assets", { evidence_basis: "DECLARED", confirmation: "ONE_PERSON" }), row("ai_assets", { evidence_basis: "OBSERVED", confirmation: null }),
    ] });
    const [, typed, collected] = within(screen.getByRole("table")).getAllByRole("row");
    expect(typed).toHaveTextContent("Declared");
    expect(typed).toHaveTextContent("entered by one person, confirmed by nobody");
    expect(collected).toHaveTextContent("Observed");
    expect(screen.getByText(/^Declared evidence\./)).toBeInTheDocument();
    expect(screen.getByText("1 observed, 1 declared")).toBeInTheDocument();
  });

  it("claims nothing when the API does not say", () => {
    show({ ...finding, sources: [row("grant_observations", {})] });
    expect(within(screen.getByRole("table")).getAllByRole("row")[1]).toHaveTextContent("Unknown");
    expect(screen.getByText(/^Unknown evidence\./)).toBeInTheDocument();
  });
});
