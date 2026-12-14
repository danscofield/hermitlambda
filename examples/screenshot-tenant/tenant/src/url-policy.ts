import { isIP } from "node:net";

export class UrlPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UrlPolicyError";
  }
}

/**
 * Validates the caller-supplied target URL. This is a first filter for clear errors; the egress
 * proxy's domain allowlist is the enforcement point for where Chrome may actually connect.
 */
export function validateTargetUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UrlPolicyError("url is not parseable");
  }
  if (url.protocol !== "https:") throw new UrlPolicyError("only https URLs are allowed");
  if (url.username !== "" || url.password !== "") throw new UrlPolicyError("credentials in URL are not allowed");
  if (url.port !== "" && url.port !== "443") throw new UrlPolicyError("only port 443 is allowed");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) !== 0) throw new UrlPolicyError("IP literal hosts are not allowed");
  if (!host.includes(".")) throw new UrlPolicyError("single-label hosts are not allowed");
  return url;
}

const ALLOWED_REQUEST_PROTOCOLS = new Set(["https:", "wss:", "data:", "blob:", "about:"]);

/**
 * Filter applied to every request Chrome makes (top-level navigation and subresources).
 * file:, ftp:, chrome:, view-source:, plain http: and anything else is aborted.
 */
export function isAllowedRequestUrl(raw: string): boolean {
  try {
    return ALLOWED_REQUEST_PROTOCOLS.has(new URL(raw).protocol);
  } catch {
    return false;
  }
}
