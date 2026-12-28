import { render } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { Providers } from "./providers";

const intervals = vi.hoisted(() => [] as Array<number | undefined>);

vi.mock("next-auth/react", () => ({
  SessionProvider: ({ refetchInterval, children }: { refetchInterval?: number; children: React.ReactNode }) => {
    intervals.push(refetchInterval);
    return children;
  },
}));

it("checks the sign-in more often than the 60 seconds in which auth.ts renews it", () => {
  render(<Providers>page</Providers>);
  expect(intervals[0]).toBeGreaterThan(0);
  expect(intervals[0]).toBeLessThan(60);
});
