import { getSession } from "next-auth/react";
import type { ApiErrorBody } from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    readonly requestId?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

// Parallel queries share one session read, so a near-expiry token is refreshed
// once; identity providers may revoke a session when a refresh token is reused.
let sessionRequest: ReturnType<typeof getSession> | null = null;
function sharedSession() {
  sessionRequest ??= getSession().finally(() => { sessionRequest = null; });
  return sessionRequest;
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const session = await sharedSession();
  if (!session || session.error) {
    throw new ApiError("Your organization session has expired. Sign in again.", 401, "AUTHENTICATION_REQUIRED");
  }
  const response = await fetch(`/api/backend/${path.replace(/^\//, "")}`, {
    ...init,
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      accept: "application/json",
      ...(init.body ? { "content-type": "application/json" } : {}),
      ...init.headers,
    },
  });
  const body = (await response.json().catch(() => ({}))) as T & ApiErrorBody;
  if (!response.ok) {
    throw new ApiError(
      body.error?.message ?? "The request could not be completed.",
      response.status,
      body.error?.code ?? "REQUEST_FAILED",
      body.error?.request_id,
    );
  }
  return body;
}
