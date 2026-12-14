#!/usr/bin/env python3
"""Deployed measurement for Assumptions A-3 and A-4 (task 13.8; R-LIM-01, R-TEN-07).

Target: PER_TENANT function of stack A34EnvProbe (sandbox, us-west-2; infra/verify/a34-app.ts).
It reports a per-environment id (module-level uuid), so every response says which execution
environment served it.

Modes
  (default)   run phases 1-4 below, save state to deploy/verify/a34_state.json, print results
  --recheck   re-invoke the tenants saved in the state file once each and report which
              environments survived and how old they are (run this later: 1 h, 6 h, 24 h, 25 h)

Phases (default mode), invocation count in brackets:
  1 create   N distinct tenant IDs, one sequential invoke each            [N]
             -> every tenant gets its own environment (no sharing across tenants)
  2 reuse    the same N tenants again, sequentially                       [N]
             -> same tenant reuses its idle environment
  3 cap      set reserved concurrency to 1 (documented cap: 2,500 environments per 1,000
             concurrent executions, so 2.5 per unit), invoke CAP_TENANTS new tenants, then
             re-invoke the phase-1 tenants to see which environments were evicted. The
             reservation is removed afterwards.                           [CAP_TENANTS + N]
  4 retire   update the function configuration (retires all existing environments), invoke
             RETIRE_TENANTS of the phase-1 tenants and confirm they get new environments; then
             one more call per tenant to record the current environment [RETIRE_TENANTS + N]

Default volume: N=40, CAP_TENANTS=8, RETIRE_TENANTS=10 -> 40+40+8+40+10+40 = 178 invocations of a
128 MB / ~1 ms function (well under a cent), plus 1 per saved tenant per --recheck.
What cannot be measured here: Lambda emits no signal when it tears an environment down, so
teardown of a retired environment (A-4) is not directly observable. --recheck measures aging of
idle *current* environments by survival; retired environments can never be invoked again.
Nothing is torn down; the stack and the state file are left in place.
"""
import json
import os
import sys
import time
import uuid
import boto3
from botocore.exceptions import ClientError

N, CAP_TENANTS, RETIRE_TENANTS = 40, 8, 10
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
STATE = os.path.join(os.path.dirname(__file__), "a34_state.json")
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
sess = boto3.Session(profile_name=params["accounts"]["sandbox"]["profile"], region_name=params["region"])
cfn, lam = sess.client("cloudformation"), sess.client("lambda")
FN = {o["OutputKey"]: o["OutputValue"] for o in
      cfn.describe_stacks(StackName="A34EnvProbe")["Stacks"][0]["Outputs"]}["Function"]
count = 0


def invoke(tenant):
    """Return ('ok', body) or ('err', code)."""
    global count
    count += 1
    try:
        r = lam.invoke(FunctionName=FN, TenantId=tenant, Payload=b"{}")
    except ClientError as e:
        return "err", e.response["Error"]["Code"]
    if r.get("FunctionError"):
        return "err", "FunctionError"
    return "ok", json.loads(r["Payload"].read())


def now():
    return time.time()


def run():
    state = {"function": FN, "started": now(), "tenants": {}}
    tenants = [str(uuid.uuid4()) for _ in range(N)]

    # 1 create
    envs = {}
    t_cold = []
    for t in tenants:
        s, b = invoke(t)
        assert s == "ok", b
        envs[t] = b["env"]
        t_cold.append(b["calls"])
    distinct = len(set(envs.values()))
    print(f"phase1 create : {N} tenants -> {distinct} distinct environments; first-call counters all 1: {all(c == 1 for c in t_cold)}")
    # 2 reuse
    reused = 0
    for t in tenants:
        s, b = invoke(t)
        if s == "ok" and b["env"] == envs[t]:
            reused += 1
    print(f"phase2 reuse  : {reused}/{N} tenants served by the same environment on a second sequential call")
    for t in tenants:
        state["tenants"][t] = {"env": envs[t], "created": state["started"]}

    # 3 cap
    lam.put_function_concurrency(FunctionName=FN, ReservedConcurrentExecutions=1)
    time.sleep(5)
    outcomes = []
    cap_envs = {}
    try:
        for _ in range(CAP_TENANTS):
            t = str(uuid.uuid4())
            s, b = invoke(t)
            outcomes.append(b if s == "err" else "ok")
            if s == "ok":
                cap_envs[t] = b["env"]
        evicted = 0
        reinv = []
        for t in tenants:
            s, b = invoke(t)
            if s == "ok":
                same = b["env"] == envs[t]
                evicted += (not same)
                reinv.append("same" if same else "new")
            else:
                reinv.append(b)
    finally:
        lam.delete_function_concurrency(FunctionName=FN)
    errs = [o for o in outcomes if o != "ok"]
    print(f"phase3 cap    : reserved concurrency 1 (documented env cap 2.5 per unit; {N} idle envs already existed)")
    print(f"                {CAP_TENANTS} new tenants: {CAP_TENANTS - len(errs)} ok, errors {sorted(set(errs)) or 'none'}")
    from collections import Counter
    print(f"                re-invoke of the {N} phase-1 tenants: {dict(Counter(reinv))}")

    # 4 retire
    cfg = lam.get_function_configuration(FunctionName=FN)
    env_vars = dict((cfg.get("Environment") or {}).get("Variables", {}))
    env_vars["RETIRE_MARK"] = str(int(now()))
    lam.update_function_configuration(FunctionName=FN, Environment={"Variables": env_vars})
    lam.get_waiter("function_updated_v2").wait(FunctionName=FN)
    t_retired = now()
    fresh = 0
    for t in tenants[:RETIRE_TENANTS]:
        s, b = invoke(t)
        if s == "ok" and b["env"] != envs[t]:
            fresh += 1
    print(f"phase4 retire : after a configuration update {fresh}/{RETIRE_TENANTS} sampled tenants got a new environment "
          f"(old ones retired; teardown not observable)")
    state["retired_at"] = t_retired
    state["note"] = "phase-4 sampled tenants now run on new environments; --recheck compares against the env in 'env' only for unsampled tenants"
    # track the current env for each tenant for later --recheck
    for t in tenants:
        s, b = invoke(t)
        state["tenants"][t]["env_now"] = b["env"] if s == "ok" else None
        state["tenants"][t]["env_now_seen"] = now()
    json.dump(state, open(STATE, "w"), indent=1)
    print(f"total invocations: {count}; state saved to {STATE}")


def recheck():
    state = json.load(open(STATE))
    survived = lost = err = 0
    idle = []
    for t, v in state["tenants"].items():
        if not v.get("env_now"):
            continue
        s, b = invoke(t)
        if s != "ok":
            err += 1
            continue
        if b["env"] == v["env_now"]:
            survived += 1
            idle.append(now() - v["env_now_seen"])
        else:
            lost += 1
        v["env_now"], v["env_now_seen"] = b["env"], now()  # baseline for the next recheck
    since = (now() - state["retired_at"]) / 3600
    print(f"recheck {time.strftime('%Y-%m-%d %H:%M:%S')}: {since:.2f} h after the last retirement; idle gap since last "
          f"invoke {(min(idle) if idle else 0) / 3600:.2f}-{(max(idle) if idle else 0) / 3600:.2f} h; "
          f"{survived} environments survived, {lost} replaced, {err} errors ({count} invocations)")
    json.dump(state, open(STATE, "w"), indent=1)


if __name__ == "__main__":
    recheck() if "--recheck" in sys.argv else run()
