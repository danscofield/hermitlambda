import { DomainAllowlist } from "./allowlist";
import { createProxyServer } from "./proxy";

function intEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}

const domains = (process.env.ALLOWED_DOMAINS ?? "").split(",");
const allowlist = new DomainAllowlist(domains); // throws on empty or invalid entries (fail closed)
const allowedPorts = (process.env.ALLOWED_PORTS ?? "443").split(",").map((p) => Number(p.trim()));
if (allowedPorts.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
  throw new Error("ALLOWED_PORTS must be a comma-separated list of ports");
}
const port = intEnv("PORT", 3128);

const server = createProxyServer({
  allowlist,
  allowedPorts,
  limits: {
    maxConnections: intEnv("MAX_CONNECTIONS", 512),
    idleTimeoutMs: intEnv("IDLE_TIMEOUT_MS", 60_000),
    maxDurationMs: intEnv("MAX_DURATION_MS", 5 * 60_000),
    maxBytesPerConnection: intEnv("MAX_BYTES_PER_CONNECTION", 256 * 1024 * 1024),
  },
});

server.listen(port, "0.0.0.0", () => {
  process.stdout.write(
    JSON.stringify({ ts: new Date().toISOString(), event: "listening", port, domains }) + "\n",
  );
});

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 10_000).unref();
  });
}
