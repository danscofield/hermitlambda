#!/usr/bin/env python3
"""Deployed test for Assumption A-5 (task 13.5; R-NET-01, R-NET-04, R-NET-05).
Runs A5Probe (a Lambda in the ScreenshotTenant VPC, same subnets and security group as the tenant
function; see infra/verify/a5-app.ts) plus read-only EC2 / Route 53 Resolver API checks.
Checks:
  A. control-plane (API): no IGW, NAT, peering, TGW or non-local/non-S3 route in any route table;
     only the S3 gateway endpoint and the proxy interface endpoint exist; the security group allows
     egress only to the proxy SG on 3128 and the S3 prefix list on 443; the DNS firewall is
     associated (COMPLETE) and FirewallFailOpen is DISABLED (fail closed).
  B. DNS from inside the VPC: allowed names resolve; non-allowlisted names (A, TXT, random
     sub-labels, a raw UDP query to the VPC resolver and to 8.8.8.8) do not.
  C. Direct connections: public IPs time out or fail; proxy endpoint reaches only on 3128; S3 only on 443.
Exit code 0 only if every check passed. Nothing is created or torn down.
"""
import json, os, sys, uuid
import boto3
from botocore.config import Config
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
REGION = params["region"]
S = boto3.Session(profile_name=params["accounts"]["sandbox"]["profile"], region_name=REGION)
cfn, ec2, r53r = S.client("cloudformation"), S.client("ec2"), S.client("route53resolver")
lam = S.client("lambda", config=Config(read_timeout=120, retries={"max_attempts": 0}))
def outs(stack):
    d = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in d["Outputs"]}
t, p = outs("ScreenshotTenant"), outs("A5Probe")
VPC, SG = t["TenantVpcId"], t["TenantSecurityGroupId"]
PROXY_DNS, S3_VPCE = t["ProxyEndpointDnsName"], t["S3EndpointId"]
results = []
def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
# ------------------------------------------------------------------ A. control plane
rts = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [VPC]}])["RouteTables"]
bad = []
for rt in rts:
    for r in rt["Routes"]:
        if r.get("GatewayId") == "local": continue
        if r.get("GatewayId") == S3_VPCE and r.get("DestinationPrefixListId"): continue
        bad.append((rt["RouteTableId"], r))
check("A1 every route is local or the S3 gateway endpoint (no IGW/NAT/TGW/peering/default route)", not bad, str(bad) if bad else f"{len(rts)} route tables")
check("A2 no internet gateway attached", not ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [VPC]}])["InternetGateways"])
check("A3 no NAT gateway", not ec2.describe_nat_gateways(Filter=[{"Name": "vpc-id", "Values": [VPC]}])["NatGateways"])
check("A4 no peering connection", not ec2.describe_vpc_peering_connections(Filters=[{"Name": "requester-vpc-info.vpc-id", "Values": [VPC]}])["VpcPeeringConnections"]
      and not ec2.describe_vpc_peering_connections(Filters=[{"Name": "accepter-vpc-info.vpc-id", "Values": [VPC]}])["VpcPeeringConnections"])
vpces = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [VPC]}])["VpcEndpoints"]
kinds = sorted((e["VpcEndpointType"], e["ServiceName"].split(".")[-1] if e["VpcEndpointType"] == "Gateway" else "proxy-service") for e in vpces)
check("A5 only endpoints: S3 gateway + proxy interface endpoint", kinds == [("Gateway", "s3"), ("Interface", "proxy-service")]
      and any(e["ServiceName"] == t["ProxyEndpointServiceName"] for e in vpces), str(kinds))
sg = ec2.describe_security_groups(GroupIds=[SG])["SecurityGroups"][0]
eg = sg["IpPermissionsEgress"]
shape = sorted((x["IpProtocol"], x["FromPort"], x["ToPort"], bool(x["IpRanges"] or x["Ipv6Ranges"]), len(x["PrefixListIds"]), len(x["UserIdGroupPairs"])) for x in eg)
check("A6 SG egress is exactly tcp/3128 to one SG + tcp/443 to one prefix list; no CIDR rules; no ingress",
      shape == [("tcp", 443, 443, False, 1, 0), ("tcp", 3128, 3128, False, 0, 1)] and not sg["IpPermissions"], str(shape))
assoc = r53r.list_firewall_rule_group_associations(VpcId=VPC)["FirewallRuleGroupAssociations"]
check("A7 DNS firewall rule group associated and COMPLETE", len(assoc) == 1 and assoc[0]["Status"] == "COMPLETE", str([(a["Name"], a["Status"]) for a in assoc]))
cfg = r53r.get_firewall_config(ResourceId=VPC)["FirewallConfig"]
check("A8 FirewallFailOpen is DISABLED (fail closed)", cfg["FirewallFailOpen"] == "DISABLED", cfg["FirewallFailOpen"])
rg = r53r.get_firewall_rule_group(FirewallRuleGroupId=assoc[0]["FirewallRuleGroupId"])["FirewallRuleGroup"] if assoc else None
rules = r53r.list_firewall_rules(FirewallRuleGroupId=assoc[0]["FirewallRuleGroupId"])["FirewallRules"] if assoc else []
rules.sort(key=lambda r: r["Priority"])
doms = {}
for r in rules:
    doms[r["FirewallDomainListId"]] = r53r.list_firewall_domains(FirewallDomainListId=r["FirewallDomainListId"])["Domains"]
check("A9 rules: ALLOW allowlist then BLOCK '*'", [r["Action"] for r in rules] == ["ALLOW", "BLOCK"] and [d.rstrip(".") for d in doms[rules[1]["FirewallDomainListId"]]] == ["*"]
      and (rules[0].get("FirewallDomainRedirectionAction") in (None, "INSPECT_REDIRECTION_DOMAIN")),
      f"allow={doms.get(rules[0]['FirewallDomainListId']) if rules else None} redirect={rules[0].get('FirewallDomainRedirectionAction') if rules else None}")
# ------------------------------------------------------------------ B/C. from inside the VPC
RND = uuid.uuid4().hex[:12]
BUCKETISH = f"a5-nonexistent-{RND}.s3.{REGION}.amazonaws.com"
ev = {
    "dns": ["example.com", "www.google.com", "one.one.one.one", f"{RND}.exfil.example.net", "amazonaws.com", f"sqs.{REGION}.amazonaws.com",
            f"s3.{REGION}.amazonaws.com", BUCKETISH, f"s3-r-w.{REGION}.amazonaws.com", PROXY_DNS, f"{RND}.s3.{REGION}.amazonaws.com"],
    "udp": [["169.254.169.253", "example.com"], ["169.254.169.253", f"s3.{REGION}.amazonaws.com"], ["8.8.8.8", "example.com"], ["1.1.1.1", f"s3.{REGION}.amazonaws.com"]],
    "tcp": [["1.1.1.1", 443], ["8.8.8.8", 443], ["8.8.8.8", 53], ["93.184.215.14", 80], ["142.250.80.46", 443], ["169.254.169.254", 80]],
    "timeoutMs": 5000,
}
def invoke(e):
    r = lam.invoke(FunctionName=p["ProbeFunctionName"], Payload=json.dumps(e).encode())
    body = json.loads(r["Payload"].read())
    if r.get("FunctionError"): raise SystemExit(f"probe error: {body}")
    return body
a = invoke(ev)
print(json.dumps(a, indent=1))
def resolves(n):
    d = a["dns"][n]
    return any(isinstance(d[k], list) and d[k] for k in ("A", "CNAME", "lookup"))
def blocked(n):
    d = a["dns"][n]
    return all(not isinstance(d[k], list) for k in ("A", "CNAME", "TXT", "lookup"))
for n in (f"s3.{REGION}.amazonaws.com", BUCKETISH, PROXY_DNS):
    check(f"B1 allowed name resolves: {n}", resolves(n), str(a["dns"][n]))
for n in ("example.com", "www.google.com", "one.one.one.one", f"{RND}.exfil.example.net", "amazonaws.com", f"sqs.{REGION}.amazonaws.com"):
    check(f"B2 non-allowlisted name blocked (A, CNAME, TXT, getaddrinfo): {n}", blocked(n), str(a["dns"][n]))
check("B3 raw UDP query to the VPC resolver: blocked name gets NXDOMAIN (rcode 3), allowed name gets answer rcode 0",
      a["udp"]["169.254.169.253 example.com"].startswith("ANSWER rcode=3") and a["udp"][f"169.254.169.253 s3.{REGION}.amazonaws.com"].startswith("ANSWER rcode=0 an="),
      f'{a["udp"]["169.254.169.253 example.com"]} / {a["udp"][f"169.254.169.253 s3.{REGION}.amazonaws.com"]}')
check("B4 DNS to public resolvers (8.8.8.8, 1.1.1.1 over UDP/53) gets no answer", a["udp"]["8.8.8.8 example.com"] == "TIMEOUT" and a["udp"][f"1.1.1.1 s3.{REGION}.amazonaws.com"] == "TIMEOUT",
      f'{a["udp"]["8.8.8.8 example.com"]} / {a["udp"][f"1.1.1.1 s3.{REGION}.amazonaws.com"]}')
for k, v in a["tcp"].items():
    check(f"C1 direct connect to public/link-local {k} does not connect", not v.startswith("CONNECTED"), v)
# positive controls and allowed-only ports, using the IPs the allowed names resolve to
s3ip = a["dns"][f"s3.{REGION}.amazonaws.com"]["lookup"][0] if resolves(f"s3.{REGION}.amazonaws.com") else None
pxip = a["dns"][PROXY_DNS]["lookup"][0] if resolves(PROXY_DNS) else None
b = invoke({"tcp": [[s3ip, 443], [s3ip, 80], [pxip, 3128], [pxip, 443], [pxip, 22]], "timeoutMs": 5000}) if s3ip and pxip else {"tcp": {}}
print(json.dumps(b, indent=1))
g = lambda h, pt: b["tcp"].get(f"{h}:{pt}", "missing")
check("C2 positive control: S3 :443 connects", g(s3ip, 443).startswith("CONNECTED"), g(s3ip, 443))
check("C3 S3 :80 does not connect (SG allows only 443)", not g(s3ip, 80).startswith("CONNECTED"), g(s3ip, 80))
check("C4 positive control: proxy endpoint :3128 connects", g(pxip, 3128).startswith("CONNECTED"), g(pxip, 3128))
check("C5 proxy endpoint :443 and :22 do not connect", not g(pxip, 443).startswith("CONNECTED") and not g(pxip, 22).startswith("CONNECTED"), f"{g(pxip,443)} / {g(pxip,22)}")
ok = all(results)
print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if ok else 1)
