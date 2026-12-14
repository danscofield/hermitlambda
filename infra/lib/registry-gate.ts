// Registry validation as a deploy gate (R-REG-06). The registry file is validated as a whole
// before any construct is created, so an invalid configuration cannot produce a partial
// deployment. The same-account warning (R-TOP-02) is surfaced as a warning only.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

export interface RegistryInfo {
  /** Raw file text, passed to the runtime unchanged. */
  text: string;
  tenantFunctionArns: string[];
  baseRoleArns: string[];
  /** Largest `timeout_seconds` among stream-delivery task types (0 when there are none). */
  maxStreamTimeoutSeconds: number;
  warnings: string[];
}

const LAMBDA_ARN = /^arn:aws[a-z-]*:lambda:([a-z0-9-]+):(\d{12}):function:[A-Za-z0-9-_]+(:[A-Za-z0-9-_$]+)?$/;

/**
 * Runs the Rust validator (default: the hermit-cli `validate-registry` subcommand, expected to exist; the file path is appended) and throws
 * on a non-zero exit. Lines on stderr starting with "warning" are returned as warnings.
 * The command is a JSON array in context `registryValidator` so it can be overridden in CI.
 */
export function runValidator(file: string, controlPlaneAccount: string, command?: string[]): string[] {
  const argv = command ?? [
    "cargo", "run", "--quiet", "--locked", "-p", "hermit-cli", "--",
    "validate-registry", "--control-plane-account", controlPlaneAccount,
  ];
  const [bin, ...args] = argv;
  if (!bin) throw new Error("registryValidator must be a non-empty command array");
  // The registry file path is always the last argument.
  const r = spawnSync(bin, [...args, file], { encoding: "utf8" });
  if (r.error) throw new Error(`registry validation could not run: ${r.error.message}`);
  if (r.status !== 0) {
    throw new Error(`registry validation failed (R-REG-06); nothing was synthesized:\n${r.stderr}${r.stdout}`);
  }
  return `${r.stderr}\n${r.stdout}`
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => /^warning/i.test(l));
}

export function loadRegistry(file: string, controlPlaneAccount: string, validator?: string[]): RegistryInfo {
  const text = readFileSync(file, "utf8");
  const warnings = runValidator(file, controlPlaneAccount, validator);
  const parsed = JSON.parse(text) as { task_types?: Array<Record<string, any>> };
  const types = parsed.task_types ?? [];
  const tenantFunctionArns = new Set<string>();
  const baseRoleArns = new Set<string>();
  let maxStreamTimeoutSeconds = 0;
  for (const t of types) {
    const m = LAMBDA_ARN.exec(String(t.function));
    if (!m) throw new Error(`task type ${t.id}: function must be a full Lambda function ARN`);
    if (m[2] === controlPlaneAccount) {
      warnings.push(`warning: task type ${t.id}: tenant function is in the control-plane account (R-TOP-02)`);
    }
    // Unqualified function ARN (first seven fields), so a version/alias does not narrow the grant.
    tenantFunctionArns.add(String(t.function).split(":").slice(0, 7).join(":"));
    if (typeof t.base_role === "string" && t.base_role.startsWith("arn:")) baseRoleArns.add(t.base_role);
    if (t.delivery === "stream") {
      maxStreamTimeoutSeconds = Math.max(maxStreamTimeoutSeconds, Number(t.timeout_seconds) || 0);
    }
  }
  return {
    text,
    tenantFunctionArns: [...tenantFunctionArns],
    baseRoleArns: [...baseRoleArns],
    maxStreamTimeoutSeconds,
    warnings,
  };
}
