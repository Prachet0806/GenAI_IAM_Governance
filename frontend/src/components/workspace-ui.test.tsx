import { describe, expect, it } from "vitest";
import { localInput, serverDate } from "./workspace-ui";

describe("times from the API", () => {
  it.each(["2027-01-05 10:00:00", "2027-01-05T10:00:00.000", "2027-01-05T10:00:00Z", "2027-01-05T10:00:00+00:00", "2027-01-05T15:30:00+05:30"])(
    "reads %s as the same moment", (value) => {
      expect(serverDate(value).toISOString()).toBe("2027-01-05T10:00:00.000Z");
    });

  it("fills a local date field with a value that saves back unchanged", () => {
    expect(new Date(localInput("2027-01-05 10:00:00")).toISOString()).toBe("2027-01-05T10:00:00.000Z");
  });
});
