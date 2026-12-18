import type { TokenResponse } from "../tokenExchange.js";
import { ResourceAccessError, type ErrorDetail } from "../errors.js";
import { accessContextFetch, type AccessContextFetchOptions } from "./accessContextFetch.js";

export type { ErrorDetail } from "../errors.js";
export type { AccessContextFetchOptions } from "./accessContextFetch.js";

export type AccessContextStatus = "success" | "partial_error" | "error";

export class AccessContext {
  #accessTokens: Map<string, TokenResponse>;
  #resourceErrors: Map<string, ErrorDetail>;
  #error: ErrorDetail | null;
  #fetch?: typeof fetch;

  constructor(accessTokens?: Record<string, TokenResponse>) {
    this.#accessTokens = new Map(accessTokens ? Object.entries(accessTokens) : []);
    this.#resourceErrors = new Map();
    this.#error = null;
  }

  setToken(resource: string, token: TokenResponse): void {
    this.#accessTokens.set(resource, token);
    this.#resourceErrors.delete(resource);
  }

  setBulkTokens(tokens: Record<string, TokenResponse>): void {
    for (const [resource, token] of Object.entries(tokens)) {
      this.#accessTokens.set(resource, token);
    }
  }

  setResourceError(resource: string, error: ErrorDetail): void {
    this.#resourceErrors.set(resource, error);
    this.#accessTokens.delete(resource);
  }

  setError(error: ErrorDetail): void {
    this.#error = error;
  }

  /**
   * Merge another context's tokens and errors into this one. Used when
   * multiple grants stack on the same request: later results accumulate
   * alongside earlier ones instead of replacing them. Per-resource entries
   * from `other` win on conflict; a global error on `other` overwrites
   * this context's global error.
   */
  merge(other: AccessContext): void {
    for (const [resource, token] of other.#accessTokens) {
      this.setToken(resource, token);
    }
    for (const [resource, error] of other.#resourceErrors) {
      this.setResourceError(resource, error);
    }
    if (other.#error) {
      this.#error = other.#error;
    }
  }

  access(resource: string): TokenResponse {
    if (this.#error) {
      throw new ResourceAccessError(undefined, {
        resource,
        errorType: "global_error",
        errorDetails: this.#error,
      });
    }
    const resourceError = this.#resourceErrors.get(resource);
    if (resourceError) {
      throw new ResourceAccessError(undefined, {
        resource,
        errorType: "resource_error",
        errorDetails: resourceError,
      });
    }
    const token = this.#accessTokens.get(resource);
    if (!token) {
      throw new ResourceAccessError(undefined, {
        resource,
        errorType: "missing_token",
        availableResources: [...this.#accessTokens.keys()],
      });
    }
    return token;
  }

  /**
   * A `fetch` that sends each token in this context to the resource it was
   * granted for, with the default options of {@link httpClient}. It works
   * when read off the context and called alone.
   */
  get fetch(): typeof fetch {
    return (this.#fetch ??= accessContextFetch(this));
  }

  /**
   * Returns a `fetch` that sends each token in this context to the resource
   * it was granted for, by the Credential Placement rules.
   *
   * A request gets a token when it goes to an `https` or `http` resource's
   * origin and its path falls under the resource's path. The longest path
   * wins. A first request under no resource is sent unchanged except for
   * setting the base `fetch` to manual redirect mode. The client reads the
   * token with `access(resource)` at send time and throws its errors.
   *
   * The client follows redirects itself. A hop keeps the token only while
   * every hop stays under the original resource. A redirect hop without
   * the token has no Authorization header. The client calls
   * `allowRedirect` before each hop of a request with the token, and removes
   * placed query parameters from the `Location` header of every response and
   * from `response.url`. To follow a redirect, the client uses the first
   * `Location` header.
   *
   * The client reads a credentialed request's body into memory to replay it
   * on a redirect. An abort or timeout on the request's `signal` stops the
   * read. Under no resource, the client sends the first body as given and
   * rejects a redirect that would need to replay a streaming body.
   *
   * When the base `fetch` fails on a hop with the token, the client throws
   * a `TypeError` that names only the host and has no cause, or
   * `signal.reason` when the request's signal has aborted. A failure on a hop
   * without the token is thrown unchanged.
   *
   * @throws {CredentialPlacementError} when a placement, origin, path or
   *   redirect rule fails. The request or hop is not sent.
   * @throws {ResourceAccessError} what `access(resource)` throws, and the
   *   global error for every request.
   */
  httpClient(options?: AccessContextFetchOptions): typeof fetch {
    return accessContextFetch(this, options);
  }

  hasError(): boolean {
    return this.#error !== null;
  }

  hasResourceError(resource: string): boolean {
    return this.#resourceErrors.has(resource);
  }

  hasErrors(): boolean {
    return this.hasError() || this.#resourceErrors.size > 0;
  }

  getError(): ErrorDetail | null {
    return this.#error;
  }

  getResourceError(resource: string): ErrorDetail | null {
    return this.#resourceErrors.get(resource) ?? null;
  }

  getErrors(): { resources: Record<string, ErrorDetail>; error: ErrorDetail | null } {
    return {
      resources: Object.fromEntries(this.#resourceErrors),
      error: this.#error,
    };
  }

  getStatus(): AccessContextStatus {
    if (this.#error) return "error";
    if (this.#resourceErrors.size > 0) return "partial_error";
    return "success";
  }

  getSuccessfulResources(): string[] {
    return Array.from(this.#accessTokens.keys());
  }

  getFailedResources(): string[] {
    return Array.from(this.#resourceErrors.keys());
  }
}
