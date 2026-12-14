import { isIP } from "node:net";

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Normalizes a hostname for comparison: lowercase, one trailing dot removed, strict DNS syntax.
 * Returns null for anything that is not a plain ASCII DNS hostname (including IP literals).
 * Internationalized names must be supplied in punycode (xn--).
 */
export function normalizeHost(input: string): string | null {
  if (typeof input !== "string" || input.length === 0 || input.length > 254) return null;
  let host = input.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.length === 0 || host.length > 253) return null;
  if (isIP(host) !== 0) return null; // IP literal
  if (host.startsWith("[") || host.includes(":")) return null; // IPv6 literal or port
  const labels = host.split(".");
  if (labels.length < 2) return null; // no single-label names
  for (const label of labels) {
    if (!LABEL.test(label)) return null;
  }
  // An all-numeric final label means this is not a real TLD (blocks octal/hex IPv4 tricks).
  const tld = labels[labels.length - 1]!;
  if (/^[0-9]+$/.test(tld) || /^0x[0-9a-f]*$/.test(tld)) return null;
  return host;
}

/**
 * Domain allowlist. Entries are either an exact hostname ("example.com") or a wildcard
 * ("*.example.com") that matches any subdomain of example.com but not example.com itself.
 */
export class DomainAllowlist {
  private readonly exact = new Set<string>();
  private readonly suffixes: string[] = [];

  constructor(patterns: readonly string[]) {
    for (const raw of patterns) {
      const pattern = raw.trim().toLowerCase();
      if (pattern.length === 0) continue;
      if (pattern.startsWith("*.")) {
        const suffix = normalizeHost(pattern.slice(2));
        if (suffix === null || suffix.split(".").length < 2) {
          throw new Error(`invalid wildcard allowlist entry: ${JSON.stringify(raw)}`);
        }
        this.suffixes.push("." + suffix);
      } else {
        const host = normalizeHost(pattern);
        if (host === null) throw new Error(`invalid allowlist entry: ${JSON.stringify(raw)}`);
        this.exact.add(host);
      }
    }
    if (this.exact.size === 0 && this.suffixes.length === 0) {
      throw new Error("allowlist is empty");
    }
  }

  /** `host` must already be normalized with normalizeHost(). */
  matches(host: string): boolean {
    if (this.exact.has(host)) return true;
    return this.suffixes.some((suffix) => host.endsWith(suffix));
  }
}
