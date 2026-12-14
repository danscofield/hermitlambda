import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as cdk from "aws-cdk-lib";
import * as ec2 from "aws-cdk-lib/aws-ec2";
import * as ecr from "aws-cdk-lib/aws-ecr";
import { Platform } from "aws-cdk-lib/aws-ecr-assets";
import * as ecs from "aws-cdk-lib/aws-ecs";
import * as elbv2 from "aws-cdk-lib/aws-elasticloadbalancingv2";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { NodejsFunction, OutputFormat } from "aws-cdk-lib/aws-lambda-nodejs";
import * as logs from "aws-cdk-lib/aws-logs";
import * as r53resolver from "aws-cdk-lib/aws-route53resolver";
import type { Construct } from "constructs";
import { type CanaryBaseline, TenantObservability } from "./observability";

const TASK_TYPE = "screenshot";
const PROXY_PORT = 3128;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
/** Repository root: the Rust proxy image is built from the cargo workspace. */
const REPO_ROOT = path.resolve(ROOT, "..", "..");

export interface ScreenshotTenantStackProps extends cdk.StackProps {
  /** Domains Chrome may reach. Exact ("example.com") or wildcard ("*.example.com"). */
  allowedDomains: string[];
  /** Optional email for canary alerts. */
  alertEmail?: string;
  /**
   * Network mode of this tenant. PrivateLink to the egress proxy exists only for
   * "egress-filtered"; "none" leaves the tenant with S3 only. Default: "egress-filtered".
   */
  network?: "none" | "egress-filtered";
  /** Account ID of the hermit (control plane) account. Parameter, never hard-coded. */
  hermitAccountId: string;
  /** ARN of the hermit output bucket. The S3 endpoint policy allows only this bucket. */
  hermitOutputBucketArn: string;
  /** ARNs of the hermit dispatcher and streamer roles allowed to invoke the tenant function. */
  hermitInvokerRoleArns: string[];
  /**
   * ID of the S3 managed prefix list (com.amazonaws.<region>.s3) for the stack's region. Default:
   * looked up by name at synth time, which requires a concrete account and region.
   */
  s3PrefixListId?: string;
  /** Canary exclusions from the deployer's CloudTrail baseline (R-CAN-03). */
  canaryBaseline?: CanaryBaseline;
  /** Reserved concurrency for the tenant function (R-LIM-01). Default 10. */
  reservedConcurrency?: number;
  /**
   * URI of a prebuilt arm64 proxy image (for example the `ProxyImageUri` output of the
   * `ProxyImageBuild` stack). When set, the stack pulls it from the registry and does not build
   * the Dockerfile, so deploying needs no local Docker. Prefer a digest (`repo@sha256:...`).
   */
  proxyImageUri?: string;
  /**
   * Other task types whose test tenants share this VPC (deployed verification only, e.g. the
   * 13.3 stream tenant). Each adds `outputs/<type>/*` to the S3 endpoint policy. Default: none,
   * which leaves the policy at this task type's prefix only.
   */
  extraOutputTaskTypes?: string[];
}

/**
 * Example tenant for the tenant task runner: headless Chrome takes a screenshot.
 *
 *   tenant VPC (isolated, no internet route)          egress VPC
 *   +--------------------------------------+          +-----------------------------+
 *   | tenant Lambda (tenant isolation)     |          | NLB -> Fargate allowlist    |
 *   |   -> S3 gateway endpoint (policy)    |          |        proxy -> internet    |
 *   |   -> interface endpoint -------------+--PrivateLink-->                         |
 *   | Route 53 DNS Firewall (allowlist)    |          +-----------------------------+
 *   +--------------------------------------+
 */
export class ScreenshotTenantStack extends cdk.Stack {
  /**
   * An image in this account's ECR is referenced through the repository so CDK grants the task
   * execution role pull access (`fromRegistry` grants nothing, and the task then fails with
   * `ecr:GetAuthorizationToken` denied). Other registries are used as given.
   */
  private registryImage(uri: string): ecs.ContainerImage {
    const m = /^(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com\/([^@:]+)(?:@(sha256:[0-9a-f]{64})|:([\w.-]+))$/.exec(uri);
    if (!m || m[1] !== this.account || m[2] !== this.region) return ecs.ContainerImage.fromRegistry(uri);
    const repo = ecr.Repository.fromRepositoryName(this, "ProxyImageRepo", m[3]!);
    return ecs.ContainerImage.fromEcrRepository(repo, m[4] ?? m[5]);
  }
  constructor(scope: Construct, id: string, props: ScreenshotTenantStackProps) {
    super(scope, id, props);

    const network = props.network ?? "egress-filtered";
    const egressFiltered = network === "egress-filtered";
    const outputPrefixArn = `${props.hermitOutputBucketArn}/outputs/${TASK_TYPE}/*`;
    const extraTypes = props.extraOutputTaskTypes ?? [];
    for (const t of extraTypes) {
      // Same rule as task type IDs; no wildcards or path characters can widen the grant.
      if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(t) || t === TASK_TYPE) {
        throw new Error(`invalid extraOutputTaskTypes entry '${t}'`);
      }
    }
    const endpointResources = [
      outputPrefixArn,
      ...extraTypes.map((t) => `${props.hermitOutputBucketArn}/outputs/${t}/*`),
    ];

    for (const arn of props.hermitInvokerRoleArns) {
      if (!arn.startsWith(`arn:aws:iam::${props.hermitAccountId}:role/`)) {
        throw new Error(`hermitInvokerRoleArns entry is not a role in the hermit account: ${arn}`);
      }
    }

    // ---------------------------------------------------------------- egress VPC + proxy
    // Only built for network = egress-filtered. "none" has no PrivateLink and no proxy.
    let endpointService: ec2.VpcEndpointService | undefined;
    let proxyLogGroup: logs.LogGroup | undefined;
    if (egressFiltered) {
      const egressVpc = new ec2.Vpc(this, "EgressVpc", {
        ipAddresses: ec2.IpAddresses.cidr("10.20.0.0/16"),
        maxAzs: 2,
        natGateways: 0,
        subnetConfiguration: [{ name: "public", subnetType: ec2.SubnetType.PUBLIC, cidrMask: 24 }],
      });

      const proxySg = new ec2.SecurityGroup(this, "ProxySg", {
        vpc: egressVpc,
        allowAllOutbound: false,
        description: "Egress proxy tasks",
      });
      proxySg.addIngressRule(ec2.Peer.ipv4(egressVpc.vpcCidrBlock), ec2.Port.tcp(PROXY_PORT));
      // HTTPS only: the proxy refuses other ports as well, this is the second layer.
      proxySg.addEgressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443), "HTTPS to allowlisted sites");

      const cluster = new ecs.Cluster(this, "ProxyCluster", { vpc: egressVpc });
      const taskDef = new ecs.FargateTaskDefinition(this, "ProxyTask", {
        cpu: 256,
        memoryLimitMiB: 512,
        runtimePlatform: {
          cpuArchitecture: ecs.CpuArchitecture.ARM64,
          operatingSystemFamily: ecs.OperatingSystemFamily.LINUX,
        },
      });
      proxyLogGroup = new logs.LogGroup(this, "ProxyLogs", { retention: logs.RetentionDays.ONE_MONTH });
      taskDef.addContainer("proxy", {
        image: props.proxyImageUri
          ? this.registryImage(props.proxyImageUri)
          : ecs.ContainerImage.fromAsset(REPO_ROOT, {
              file: "examples/screenshot-tenant/proxy/Dockerfile",
              platform: Platform.LINUX_ARM64,
              exclude: ["target", ".git", "**/node_modules", "**/cdk.out", ".kiro"],
            }),
        portMappings: [{ containerPort: PROXY_PORT }],
        readonlyRootFilesystem: true,
        // Rust image: crates/proxy (hermit-proxy).
        environment: {
          ALLOWED_DOMAINS: props.allowedDomains.join(","),
          ALLOWED_PORTS: "443",
          PORT: String(PROXY_PORT),
        },
        logging: ecs.LogDrivers.awsLogs({
          streamPrefix: "proxy",
          logGroup: proxyLogGroup,
        }),
      });

      const proxyService = new ecs.FargateService(this, "ProxyService", {
        cluster,
        taskDefinition: taskDef,
        desiredCount: 2,
        assignPublicIp: true, // no NAT: tasks reach the internet through the IGW, inbound is blocked by the SG
        securityGroups: [proxySg],
        vpcSubnets: { subnetType: ec2.SubnetType.PUBLIC },
        circuitBreaker: { rollback: true },
      });

      const nlb = new elbv2.NetworkLoadBalancer(this, "ProxyNlb", {
        vpc: egressVpc,
        internetFacing: false,
        vpcSubnets: { subnetType: ec2.SubnetType.PUBLIC },
      });
      nlb.addListener("Proxy", { port: PROXY_PORT }).addTargets("ProxyTargets", {
        port: PROXY_PORT,
        targets: [proxyService],
        deregistrationDelay: cdk.Duration.seconds(30),
        healthCheck: { protocol: elbv2.Protocol.TCP },
      });

      endpointService = new ec2.VpcEndpointService(this, "ProxyEndpointService", {
        vpcEndpointServiceLoadBalancers: [nlb],
        acceptanceRequired: false,
        // Only this (sandbox) account: the tenant VPC endpoint is created in the same stack.
        allowedPrincipals: [new iam.ArnPrincipal(`arn:aws:iam::${this.account}:root`)],
      });
    }

    // ---------------------------------------------------------------- tenant VPC
    const tenantVpc = new ec2.Vpc(this, "TenantVpc", {
      ipAddresses: ec2.IpAddresses.cidr("10.10.0.0/16"),
      maxAzs: 2,
      natGateways: 0,
      enableDnsSupport: true,
      enableDnsHostnames: true,
      // Isolated subnets have no route to an internet or NAT gateway.
      subnetConfiguration: [
        { name: "tenant", subnetType: ec2.SubnetType.PRIVATE_ISOLATED, cidrMask: 24 },
      ],
    });

    // S3 gateway endpoint, restricted to PutObject on this task type's prefix of the hermit bucket.
    const s3Endpoint = tenantVpc.addGatewayEndpoint("S3Endpoint", {
      service: ec2.GatewayVpcEndpointAwsService.S3,
    });
    s3Endpoint.addToPolicy(
      new iam.PolicyStatement({
        principals: [new iam.AnyPrincipal()],
        actions: ["s3:PutObject"],
        resources: endpointResources,
      }),
    );

    // The hermit bucket policy must allow tenant writes only when aws:SourceVpce equals this
    // endpoint ID. It is exported below as S3EndpointId.

    const tenantSg = new ec2.SecurityGroup(this, "TenantSg", {
      vpc: tenantVpc,
      allowAllOutbound: false,
      description: "Screenshot tenant function",
    });
    // S3 is reachable only because the route table has the gateway endpoint; the isolated subnets
    // have no other route, and the endpoint policy limits what the endpoint accepts.
    // The egress destination is the regional S3 managed prefix list, never a CIDR range.
    const s3PrefixListId =
      props.s3PrefixListId ??
      ec2.PrefixList.fromLookup(this, "S3PrefixList", {
        prefixListName: `com.amazonaws.${this.region}.s3`,
      }).prefixListId;
    tenantSg.addEgressRule(ec2.Peer.prefixList(s3PrefixListId), ec2.Port.tcp(443), "S3 via gateway endpoint");

    let proxyDnsName: string | undefined;
    if (egressFiltered && endpointService) {
      const endpointSg = new ec2.SecurityGroup(this, "ProxyEndpointSg", {
        vpc: tenantVpc,
        allowAllOutbound: false,
        description: "Interface endpoint to the egress proxy",
      });
      endpointSg.addIngressRule(tenantSg, ec2.Port.tcp(PROXY_PORT));
      tenantSg.addEgressRule(endpointSg, ec2.Port.tcp(PROXY_PORT), "Egress proxy via PrivateLink");

      const proxyEndpoint = new ec2.InterfaceVpcEndpoint(this, "ProxyEndpoint", {
        vpc: tenantVpc,
        service: new ec2.InterfaceVpcEndpointService(endpointService.vpcEndpointServiceName, PROXY_PORT),
        subnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
        securityGroups: [endpointSg],
        open: false,
        privateDnsEnabled: false,
      });
      // dnsEntries look like "<hosted zone id>:<dns name>"; the first is the regional name.
      proxyDnsName = cdk.Fn.select(1, cdk.Fn.split(":", cdk.Fn.select(0, proxyEndpoint.vpcEndpointDnsEntries)));
    }

    // ---------------------------------------------------------------- DNS Firewall (default deny)
    // The VPC resolver would otherwise resolve any public name, which is a data exfiltration channel.
    const allowedDns = new r53resolver.CfnFirewallDomainList(this, "AllowedDns", {
      name: `${id}-allowed-dns`,
      domains: [
        `s3.${this.region}.amazonaws.com`,
        `*.s3.${this.region}.amazonaws.com`,
        // A virtual-hosted bucket name (<bucket>.s3.<region>...) is a CNAME to this name, and the
        // firewall inspects every name in the CNAME chain (INSPECT_REDIRECTION_DOMAIN). Without it
        // every presigned or SDK upload fails with ENOTFOUND (found by deployed test 13.1).
        `s3-r-w.${this.region}.amazonaws.com`,
        ...(proxyDnsName && endpointService
          ? [proxyDnsName, `*.${endpointService.vpcEndpointServiceId}.${this.region}.vpce.amazonaws.com`]
          : []),
      ],
    });
    const blockAll = new r53resolver.CfnFirewallDomainList(this, "AllDns", {
      name: `${id}-all-dns`,
      domains: ["*"],
    });
    const ruleGroup = new r53resolver.CfnFirewallRuleGroup(this, "DnsRuleGroup", {
      name: `${id}-dns-default-deny`,
      firewallRules: [
        {
          priority: 100,
          action: "ALLOW",
          firewallDomainListId: allowedDns.attrId,
        },
        {
          priority: 200,
          action: "BLOCK",
          blockResponse: "NXDOMAIN",
          firewallDomainListId: blockAll.attrId,
        },
      ],
    });
    new r53resolver.CfnFirewallRuleGroupAssociation(this, "DnsRuleGroupAssociation", {
      firewallRuleGroupId: ruleGroup.attrId,
      vpcId: tenantVpc.vpcId,
      priority: 101,
      name: `${id}-dns-association`,
    });
    // Fail closed (R-NET-04): FirewallFailOpen = DISABLED is the account default for a VPC, and
    // CloudFormation rejects a FirewallConfig that sets the default value ("must specify a
    // non-default value", found when deploying task 13.1). So no FirewallConfig is declared; a
    // FirewallConfig with ENABLED (fail open) must never be added.

    // ---------------------------------------------------------------- execution role (canary)
    // Never used by tenant code. Lambda needs ENI permissions to attach the function to the VPC.
    // No logs, no data access (spec section 4D). Verify the ENI action list against current docs.
    const executionRole = new iam.Role(this, "TenantExecutionRole", {
      assumedBy: new iam.ServicePrincipal("lambda.amazonaws.com"),
      description: "CANARY: any use of these credentials from inside the tenant is an incident",
      inlinePolicies: {
        VpcEni: new iam.PolicyDocument({
          statements: [
            new iam.PolicyStatement({
              actions: [
                "ec2:CreateNetworkInterface",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DeleteNetworkInterface",
                "ec2:AssignPrivateIpAddresses",
                "ec2:UnassignPrivateIpAddresses",
                "ec2:DescribeSubnets",
              ],
              resources: ["*"],
            }),
          ],
        }),
      },
    });

    // ---------------------------------------------------------------- tenant function
    const fn = new NodejsFunction(this, "TenantFunction", {
      entry: path.join(ROOT, "tenant", "src", "handler.ts"),
      handler: "handler",
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.X86_64, // @sparticuz/chromium ships the x64 build
      memorySize: 3008,
      ephemeralStorageSize: cdk.Size.mebibytes(2048),
      timeout: cdk.Duration.seconds(120),
      role: executionRole,
      vpc: tenantVpc,
      vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
      securityGroups: [tenantSg],
      allowPublicSubnet: false,
      environment: proxyDnsName ? { EGRESS_PROXY: `${proxyDnsName}:${PROXY_PORT}` } : {},
      bundling: {
        format: OutputFormat.ESM,
        target: "node22",
        minify: true,
        mainFields: ["module", "main"],
        banner:
          "import { createRequire } from 'module'; const require = createRequire(import.meta.url);",
        // Chromium is ESM-only and ships a 70 MB binary; puppeteer-core is kept out of the bundle
        // for the same reason. Both are installed next to the bundle. The AWS SDK is bundled
        // (not the runtime copy) so conditional writes (IfNoneMatch) are available.
        externalModules: ["@sparticuz/chromium", "puppeteer-core"],
        nodeModules: ["@sparticuz/chromium", "puppeteer-core"],
      },
    });
    // Tenant isolation is set at creation and cannot be changed later.
    (fn.node.defaultChild as lambda.CfnFunction).addPropertyOverride("TenancyConfig", {
      TenantIsolationMode: "PER_TENANT",
    });
    // Async invokes: no retries (a retry would hit a used tenant), and no destinations or DLQs,
    // because they would need permissions on the canary execution role.
    new lambda.EventInvokeConfig(this, "AsyncConfig", {
      function: fn,
      retryAttempts: 0,
      maxEventAge: cdk.Duration.minutes(2),
    });

    // ---------------------------------------------------------------- cross-account invoke
    // The hermit dispatcher and streamer roles (control plane account) invoke this function. The
    // resource policy grants them access; their identity policies are created by the control
    // plane stack. InvokeWithResponseStream is a separate action from InvokeFunction.
    props.hermitInvokerRoleArns.forEach((arn, i) => {
      for (const action of ["lambda:InvokeFunction", "lambda:InvokeWithResponseStream"]) {
        fn.addPermission(`HermitInvoke${i}${action.split(":")[1]}`, {
          principal: new iam.ArnPrincipal(arn),
          action,
        });
      }
    });

    // ---------------------------------------------------------------- canary alert and alarms
    // Canary alert, proxy deny, throttle and environment cap alarms (12.3). Baseline the Lambda
    // service's own CloudTrail entries before relying on the canary alert (R-CAN-03).
    const observability = new TenantObservability(this, "Observability", {
      executionRole,
      tenantFunction: fn,
      proxyLogGroup,
      alertEmail: props.alertEmail,
      canaryBaseline: props.canaryBaseline,
      reservedConcurrency: props.reservedConcurrency,
    });
    const alerts = observability.alertTopic;

    // ---------------------------------------------------------------- outputs
    new cdk.CfnOutput(this, "FunctionName", { value: fn.functionName });
    // Consumed by the hermit bucket policy (aws:SourceVpce) and the hermit stack's tenant config.
    new cdk.CfnOutput(this, "S3EndpointId", { value: s3Endpoint.vpcEndpointId });
    new cdk.CfnOutput(this, "FunctionArn", { value: fn.functionArn });
    if (proxyDnsName && endpointService) {
      new cdk.CfnOutput(this, "ProxyEndpointDnsName", { value: proxyDnsName });
      new cdk.CfnOutput(this, "ProxyEndpointServiceName", { value: endpointService.vpcEndpointServiceName });
    }
    new cdk.CfnOutput(this, "CanaryTopicArn", { value: alerts.topicArn });
    // Network identifiers for deployed verification probes that must run inside the tenant VPC
    // (task 13.1). They expose no secrets.
    new cdk.CfnOutput(this, "TenantVpcId", { value: tenantVpc.vpcId });
    new cdk.CfnOutput(this, "TenantSubnetIds", {
      value: cdk.Fn.join(",", tenantVpc.selectSubnets({ subnetType: ec2.SubnetType.PRIVATE_ISOLATED }).subnetIds),
    });
    new cdk.CfnOutput(this, "TenantAvailabilityZones", { value: cdk.Fn.join(",", tenantVpc.availabilityZones) });
    new cdk.CfnOutput(this, "TenantSecurityGroupId", { value: tenantSg.securityGroupId });
  }
}
