import { OAuthError, ResponseBodyTooLargeError, isPermanentErrorCode } from "./errors.js";
import { discardResponseBody, readResponseText } from "./responseBody.js";

export function isRedirectStatus(status: number | undefined): boolean {
  return status !== undefined && status >= 300 && status < 400;
}

export async function tokenEndpointError(response: Response, operation: string, bodyText?: string): Promise<OAuthError> {
  const status = response.status;
  if (isRedirectStatus(status)) {
    discardResponseBody(response);
    return new OAuthError("invalid_response", `${operation} failed (HTTP ${status})`, undefined, {
      retryable: false, status,
    });
  }
  const transient = status === 429 || status >= 500;
  let text: string;
  if (bodyText !== undefined) {
    text = bodyText;
  } else {
    try {
      text = await readResponseText(response);
    } catch (e) {
      if (e instanceof ResponseBodyTooLargeError) return e;
      return new OAuthError("invalid_response", `${operation} failed (HTTP ${status})`, undefined, {
        retryable: transient, status,
      });
    }
  }
  return parseOAuthError(text, status) ?? new OAuthError("invalid_response", `${operation} failed (HTTP ${status})`, undefined, {
    retryable: transient, status,
  });
}

export function parseOAuthError(text: string, status: number): OAuthError | undefined {
  if (isRedirectStatus(status)) {
    return undefined;
  }
  let body: Record<string, unknown> | null = null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      body = parsed as Record<string, unknown>;
    }
  } catch {
    // non-JSON: fall through
  }
  if (typeof body?.error === "string") {
    const errorDescription = typeof body.error_description === "string" ? body.error_description : undefined;
    const reason = typeof body.reason === "string" ? body.reason : undefined;
    const errorUri = typeof body.error_uri === "string" ? body.error_uri : undefined;
    return new OAuthError(body.error, errorDescription ?? body.error, errorUri, {
      errorDescription, reason, retryable: status === 429 || status >= 500 || !isPermanentErrorCode(body.error), status,
    });
  }
  return undefined;
}
