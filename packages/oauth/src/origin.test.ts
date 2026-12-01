import { isLoopbackHostname, urlOrigin } from "./origin.js";

describe("urlOrigin", () => {
  it.each([
    ["https://API.example/x", "https://api.example"],
    ["https://api.example:443/y", "https://api.example"],
    ["https://api.example:8443/y", "https://api.example:8443"],
    ["http://[0:0::1]:3000/", "http://[::1]:3000"],
    ["urn:example:api", "null"],
    ["api.example", undefined],
    ["/relative", undefined],
  ])("%s has origin %p", (href, expected) => {
    expect(urlOrigin(href)).toBe(expected);
  });
});

describe("isLoopbackHostname", () => {
  it.each([
    ["http://localhost", true],
    ["http://LOCALHOST:8080", true],
    ["http://127.0.0.1", true],
    ["http://127.1", true],
    ["http://0x7f.0.0.1", true],
    ["http://127.255.255.254", true],
    ["http://[::1]:3000", true],
    ["http://[0:0:0:0:0:0:0:1]", true],
    ["http://foo.localhost", false],
    ["http://localhost.example", false],
    ["http://127.0.0.1.example", false],
    ["http://128.0.0.1", false],
    ["http://[::2]", false],
    ["http://api.example", false],
  ])("%s is loopback: %p", (url, expected) => {
    expect(isLoopbackHostname(new URL(url).hostname)).toBe(expected);
  });
});
