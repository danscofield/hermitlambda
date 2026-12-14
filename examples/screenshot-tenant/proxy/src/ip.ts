import { BlockList, isIP } from "node:net";

/**
 * Addresses the proxy must never connect to, even if an allowlisted hostname resolves to them
 * (DNS rebinding / SSRF defense). Everything not listed here is considered public.
 */
const blocked = new BlockList();

const v4: Array<[string, number]> = [
  ["0.0.0.0", 8], // "this" network
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, includes instance metadata endpoints
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // documentation
  ["192.88.99.0", 24], // 6to4 relay (deprecated)
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved, includes broadcast
];
for (const [net, prefix] of v4) blocked.addSubnet(net, prefix, "ipv4");

const v6: Array<[string, number]> = [
  ["::", 128], // unspecified
  ["::1", 128], // loopback
  ["64:ff9b::", 96], // NAT64
  ["100::", 64], // discard-only
  ["2001::", 23], // IETF protocol assignments incl. Teredo
  ["2001:db8::", 32], // documentation
  ["2002::", 16], // 6to4
  ["fc00::", 7], // unique local
  ["fe80::", 10], // link-local
  ["fec0::", 10], // site-local (deprecated)
  ["ff00::", 8], // multicast
];
for (const [net, prefix] of v6) blocked.addSubnet(net, prefix, "ipv6");

/** True only for syntactically valid, globally routable IP addresses. */
export function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 0) return false;
  // Node's BlockList treats IPv4 as IPv4-mapped IPv6, so an explicit ::ffff:0:0/96 rule would block
  // all IPv4. Refuse mapped IPv6 spellings by prefix instead (a resolver never needs to return them).
  if (family === 6 && /^(0{0,4}:){2,5}ffff:/i.test(ip)) return false;
  return !blocked.check(ip, family === 4 ? "ipv4" : "ipv6");
}
