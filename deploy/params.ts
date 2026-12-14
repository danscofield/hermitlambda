// Deployment parameter file loader for CDK apps (R-TOP-01). The same JSON file is read by
// deploy/preflight.py. Copy params.example.json to params.json (git-ignored) and edit.
// Usage in a CDK app: loadDeployParams(app.node.tryGetContext("paramsFile"))
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const DEFAULT_REGION = "us-west-2";
export const ACCOUNT_ROLES = ["hermit", "sandbox", "client"] as const;
export type AccountRole = (typeof ACCOUNT_ROLES)[number];

export interface AccountParams {
  accountId: string;
  profile: string;
}

export interface DeployParams {
  region: string;
  accounts: Record<AccountRole, AccountParams>;
  preflight: { probeAccount: AccountRole; probeRoleArn?: string };
}

export function parseDeployParams(raw: unknown, regionOverride?: string): DeployParams {
  const o = (raw ?? {}) as Record<string, any>;
  const accounts = {} as Record<AccountRole, AccountParams>;
  for (const role of ACCOUNT_ROLES) {
    const a = o.accounts?.[role];
    if (!a || !/^\d{12}$/.test(String(a.accountId)) || !a.profile) {
      throw new Error(`accounts.${role} needs a 12-digit accountId and a profile`);
    }
    accounts[role] = { accountId: String(a.accountId), profile: String(a.profile) };
  }
  const probeAccount = (o.preflight?.probeAccount ?? "sandbox") as AccountRole;
  if (!ACCOUNT_ROLES.includes(probeAccount)) {
    throw new Error(`preflight.probeAccount must be one of ${ACCOUNT_ROLES.join(", ")}`);
  }
  return {
    region: regionOverride || o.region || DEFAULT_REGION,
    accounts,
    preflight: { probeAccount, probeRoleArn: o.preflight?.probeRoleArn },
  };
}

export function loadDeployParams(path?: string): DeployParams {
  const file = path ?? process.env.DEPLOY_PARAMS ?? join(__dirname, "params.json");
  return parseDeployParams(JSON.parse(readFileSync(file, "utf8")), process.env.DEPLOY_REGION);
}
