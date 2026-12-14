// A-2 test function (Node). Bundles the REAL screenshot-tenant harness (createHandler and its
// default tenantIdFrom) with a fake output sink whose claim always loses. A task that passes the
// R-FN-02 check therefore ends as DUPLICATE with no AWS call; a refused one ends as TENANT_MISMATCH.
// Event: { probe: true } returns the context property names; otherwise the event is an envelope.
import { createHandler, defaultDeps } from "../../../examples/screenshot-tenant/tenant/src/handler";

const real = createHandler({
  ...defaultDeps,
  createOutput: () =>
    ({
      claim: async () => false,
      putScreenshot: async () => {},
      putStatus: async () => {},
    }) as never,
  launchBrowser: async () => {
    throw new Error("not used");
  },
});

export const handler = async (event: any, context: any) => {
  if (event && event.probe === true) {
    const keys = Object.keys(context).sort();
    const proto = Object.getOwnPropertyNames(Object.getPrototypeOf(context) ?? {}).sort();
    return {
      runtime: process.version,
      keys,
      proto,
      tenantId: context.tenantId ?? null,
      tenant_id: context.tenant_id ?? null,
      awsRequestId: context.awsRequestId,
    };
  }
  return real(event, context);
};
