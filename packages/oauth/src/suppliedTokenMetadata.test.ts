import { afterEach, describe, expect, it, jest } from "@jest/globals";
import { ClientCredentialsClient } from "./clientCredentials.js";
import { ConfigurationError } from "./errors.js";
import { TokenExchangeClient } from "./tokenExchange.js";

const ISSUER = "https://zone.example";
const TOKEN_ENDPOINT = "https://token.example/custom";
const DISCOVERY = `${ISSUER}/.well-known/oauth-authorization-server`;
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const metadata = { issuer: ISSUER, token_endpoint: TOKEN_ENDPOINT };
const token = () => Response.json({ access_token: "token", token_type: "Bearer" });

function assertionCredential() {
  return {
    getAuth: () => null,
    clientAuthentication: jest.fn(async () => ({
      headers: {},
      form: { client_assertion: "assertion", client_assertion_type: ASSERTION_TYPE },
    })),
    prepareTokenExchangeRequest: jest.fn(async () => ({
      subjectToken: "subject",
      clientAssertion: "assertion",
      clientAssertionType: ASSERTION_TYPE,
    })),
  };
}

afterEach(() => jest.restoreAllMocks());

describe.each([
  ["Token exchange", [32, 33, 34, 35, 36], TokenExchangeClient],
  ["Client credentials", [13, 14, 15, 16, 17], ClientCredentialsClient],
] as const)("%s pre-discovered metadata", (_name, rows, Client) => {
  const [authenticate, mismatch, missing, discovery, insecure] = rows;

  function grant(client: TokenExchangeClient | ClientCredentialsClient) {
    return client instanceof TokenExchangeClient
      ? client.exchangeToken({ subjectToken: "subject" })
      : client.requestToken();
  }

  it.each([undefined, `${ISSUER}/`])(`row ${authenticate}: authenticates against supplied metadata with issuer %s`, async issuer => {
    const fetch = jest.spyOn(globalThis, "fetch").mockImplementation(async () => token());
    const credential = assertionCredential();
    const options = { metadata, credential, discoveryTtlMs: 0, negativeTtlMs: 0 };
    const client = issuer === undefined ? new Client(options) : new Client({ ...options, issuer });
    for (let step = 0; step < 2; step++) await grant(client);
    expect(fetch.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([
      [TOKEN_ENDPOINT, "POST"], [TOKEN_ENDPOINT, "POST"],
    ]);
    if (client instanceof TokenExchangeClient) {
      expect(credential.prepareTokenExchangeRequest).toHaveBeenCalledTimes(2);
      expect(credential.prepareTokenExchangeRequest).toHaveBeenLastCalledWith(
        "subject", "", { issuer: issuer ?? ISSUER, tokenEndpoint: TOKEN_ENDPOINT },
      );
    } else {
      expect(credential.clientAuthentication).toHaveBeenCalledTimes(2);
      expect(credential.clientAuthentication).toHaveBeenLastCalledWith(issuer ?? ISSUER, TOKEN_ENDPOINT);
    }
  });

  it.each([
    [mismatch, "https://other.example", metadata],
    [missing, ISSUER, { issuer: ISSUER }],
    [insecure, ISSUER, { issuer: ISSUER, token_endpoint: "http://token.example/custom" }],
  ] as const)("row %s: rejects invalid metadata before a request", (_row, issuer, supplied) => {
    const fetch = jest.spyOn(globalThis, "fetch");
    expect(() => new Client(issuer, { metadata: supplied })).toThrow(ConfigurationError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it(`row ${discovery}: issuer-only clients discover once`, async () => {
    const fetch = jest.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(metadata))
      .mockImplementation(async () => token());
    const client = new Client(ISSUER);
    await grant(client);
    await grant(client);
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([DISCOVERY, TOKEN_ENDPOINT, TOKEN_ENDPOINT]);
  });

  it(`row ${insecure}a: allows a loopback token endpoint`, async () => {
    const fetch = jest.spyOn(globalThis, "fetch").mockResolvedValueOnce(token());
    const endpoint = "http://127.0.0.1:8080/custom";
    await grant(new Client({ metadata: { issuer: ISSUER, token_endpoint: endpoint } }));
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(endpoint, expect.objectContaining({ method: "POST" }));
  });

  it(`row ${insecure}b: reports the redirect without following it`, async () => {
    const fetch = jest.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      Response.json({ error: "invalid_request" }, {
        status: 302, headers: { location: "https://other.example/target" },
      }),
    );
    const result = grant(new Client({ metadata }));
    await expect(result).rejects.toMatchObject({ errorCode: "invalid_response", status: 302, retryable: false });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(
      TOKEN_ENDPOINT, expect.objectContaining({ method: "POST", redirect: "manual" }),
    );
  });
});
