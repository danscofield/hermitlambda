# A-3/A-4 measurement function. Module-level state exists once per execution environment, so the
# environment id and init time identify the environment that served an invocation.
import time
import uuid

ENV_ID = str(uuid.uuid4())
INIT_AT = time.time()
CALLS = 0


def handler(event, context):
    global CALLS
    CALLS += 1
    print(f"INIT_ENV env={ENV_ID} calls={CALLS}")
    return {"env": ENV_ID, "init_at": INIT_AT, "calls": CALLS, "tenant": getattr(context, "tenant_id", None)}
