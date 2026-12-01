import { trimTrailingSlashes } from "./trimTrailingSlashes.js";

describe("trimTrailingSlashes", () => {
  it.each([
    ["", ""],
    ["///", ""],
    ["https://example.com/path", "https://example.com/path"],
    ["https://example.com//path/", "https://example.com//path"],
    ["https://example.com///\n", "https://example.com///\n"],
    ["https://example.com" + "/".repeat(100_000), "https://example.com"],
  ])("trims only trailing slashes (case %#)", (value, expected) => {
    expect(trimTrailingSlashes(value)).toBe(expected);
  });
});
