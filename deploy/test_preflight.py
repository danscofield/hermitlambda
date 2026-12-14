import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import preflight as pf  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
IDS = {"hermit": "111111111111", "sandbox": "222222222222", "default": "333333333333"}


class FakeErr(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.response = {"Error": {"Code": code, "Message": msg}}


class FakeSts:
    def __init__(self, acct):
        self.acct = acct

    def get_caller_identity(self):
        if isinstance(self.acct, Exception):
            raise self.acct
        return {"Account": self.acct}


class FakeLambda:
    def __init__(self, create_error=None, mode="PER_TENANT"):
        self.create_error, self.mode = create_error, mode
        self.created, self.deleted, self.kwargs = [], [], None

    def create_function(self, **kw):
        if self.create_error:
            raise self.create_error
        self.kwargs = kw
        self.created.append(kw["FunctionName"])

    def get_function_configuration(self, FunctionName):
        return {"TenancyConfig": {"TenantIsolationMode": self.mode}}

    def delete_function(self, FunctionName):
        self.deleted.append(FunctionName)


def params(**over):
    raw = json.load(open(os.path.join(HERE, "params.example.json")))
    raw.update(over)
    return pf.parse_params(raw)


def sts_ok(profile, region):
    return FakeSts(IDS[profile])


class Tests(unittest.TestCase):
    def test_example_file_parses_and_defaults_region(self):
        p = params()
        self.assertEqual(p["region"], "us-west-2")
        raw = json.load(open(os.path.join(HERE, "params.example.json")))
        del raw["region"]
        self.assertEqual(pf.parse_params(raw)["region"], "us-west-2")
        self.assertEqual(pf.parse_params(raw, "eu-west-1")["region"], "eu-west-1")

    def test_bad_account_id_rejected(self):
        raw = json.load(open(os.path.join(HERE, "params.example.json")))
        raw["accounts"]["hermit"]["accountId"] = "123"
        with self.assertRaises(pf.ParamError):
            pf.parse_params(raw)

    def test_accounts_match(self):
        self.assertEqual(pf.check_accounts(params(), sts_ok), [])

    def test_profile_resolving_to_wrong_account_fails(self):
        def sts(profile, region):
            return FakeSts("111111111111" if profile == "sandbox" else IDS[profile])
        errs = pf.check_accounts(params(), sts)
        self.assertEqual(len(errs), 1)
        self.assertIn("sandbox", errs[0])
        self.assertIn("111111111111", errs[0])

    def test_unresolvable_profile_fails(self):
        errs = pf.check_accounts(params(), lambda p, r: FakeSts(RuntimeError("no creds")))
        self.assertEqual(len(errs), 3)

    def test_supported_region_passes_and_cleans_up(self):
        lam = FakeLambda()
        self.assertEqual(pf.check_region_tenant_isolation(params(), lambda p, r: lam), [])
        self.assertEqual(lam.created, lam.deleted)
        self.assertEqual(lam.kwargs["TenancyConfig"], {"TenantIsolationMode": "PER_TENANT"})

    def test_unsupported_region_fails_including_override(self):
        raw = json.load(open(os.path.join(HERE, "params.example.json")))
        p = pf.parse_params(raw, "ap-nowhere-1")
        err = FakeErr("ValidationException", "TenancyConfig is not supported in this Region")
        lam = FakeLambda(create_error=err)
        errs = pf.check_region_tenant_isolation(p, lambda prof, r: lam)
        self.assertEqual(len(errs), 1)
        self.assertIn("ap-nowhere-1", errs[0])
        self.assertIn("does not support", errs[0])
        self.assertEqual(lam.deleted, [])

    def test_mode_not_applied_fails_and_deletes(self):
        lam = FakeLambda(mode=None)
        errs = pf.check_region_tenant_isolation(params(), lambda p, r: lam)
        self.assertEqual(len(errs), 1)
        self.assertEqual(lam.created, lam.deleted)

    def test_other_error_is_inconclusive_failure(self):
        lam = FakeLambda(create_error=FakeErr("AccessDeniedException", "denied"))
        errs = pf.check_region_tenant_isolation(params(), lambda p, r: lam)
        self.assertIn("inconclusive", errs[0])

    def test_missing_probe_role_fails_without_aws_call(self):
        p = params()
        p["probeRoleArn"] = None
        called = []
        errs = pf.check_region_tenant_isolation(p, lambda *a: called.append(a))
        self.assertEqual(len(errs), 1)
        self.assertEqual(called, [])

    def test_dry_run_makes_no_aws_calls(self):
        path = os.path.join(HERE, "params.example.json")
        self.assertEqual(pf.main(["--params", path]), 0)


if __name__ == "__main__":
    unittest.main()
