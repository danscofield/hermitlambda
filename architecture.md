# hermitlambda architecture

Diagrams of how the framework fits together. Prose and rules are in `design.md`. The screenshot
tenant's own diagrams are in `examples/screenshot-tenant/docs/architecture.md`.

## 1. Accounts and trust

```mermaid
flowchart LR
    subgraph Client["Client account"]
        Caller["Caller principal"]
    end
    subgraph Hermit["Hermit account (control plane)"]
        CallerRole["Caller role\n(per-task-type submit/read grants)"]
        API["API Gateway + ApiHandler"]
        CP["Control-plane Lambdas"]
        Bucket[("Output bucket")]
        BaseRole["Base role\n(trusts CVM role only)"]
    end
    subgraph Sandbox["Sandbox account (tenants)"]
        Tenant["Tenant function\nPER_TENANT"]
        VPC["Tenant VPC\nS3 gateway endpoint"]
    end

    Caller -->|"sts:AssumeRole"| CallerRole
    CallerRole -->|"SigV4"| API
    API --> CP
    CP -->|"InvokeFunction /\nInvokeWithResponseStream\n(tenant resource policy)"| Tenant
    CP -->|"AssumeRole"| BaseRole
    Tenant --- VPC
    VPC -->|"aws:SourceVpce allowed"| Bucket
```

The task owner is the caller role's ARN without the session name. Nothing assumes the accounts are
different, and a tenant in the hermit account only raises a warning.

## 2. Components and data

```mermaid
flowchart TB
    Caller(["Caller"]) -->|"POST /tasks/{type}\nGET /tasks/{id}"| API["ApiHandler\ncrates/api"]

    API --> Registry["Registry\n(SSM parameter)"]
    API <--> Store[("Task store\nDynamoDB, status-index GSI, TTL")]
    API -->|"sync invoke"| Dispatcher["Dispatcher\ncrates/dispatcher"]
    API -->|"InvokeWithResponseStream"| Streamer["Streamer\ncrates/streamer"]

    Dispatcher --> CVM["CVM\ncrates/cvm"]
    Streamer --> CVM
    CVM --> Hook["Hook Lambda\ncrates/hooks"]
    CVM -->|"AssumeRole + session policy + tags"| STS["STS / base role"]

    Dispatcher -->|"async Invoke, TenantId = task_id"| Tenant["Tenant function"]
    Streamer -->|"InvokeWithResponseStream"| Tenant

    Tenant -->|"claim, output, marker"| Out[("Output bucket\noutputs/type/task_id/")]
    Tenant -.->|"egress-filtered"| Proxy["Egress proxy\ncrates/proxy"]
    Proxy -.-> Net(("Internet"))

    Out -->|"S3 ObjectCreated\n_status.json"| SU["Status updater"]
    SU --> Store
    SU --> Fin["Finalizer"]
    Sweeper["Sweeper\n(schedule)"] --> Store
    Sweeper --> Fin
    Fin -->|"bounded copy"| Res[("results/ prefix\nfinalizer-only writes")]
    Fin --> Store
    API -->|"presigned GET"| Res
    Streamer -->|"bytes"| Caller
    Streamer --> Fin
```

| Box | Crate | Handler binary |
|-----|-------|----------------|
| ApiHandler | `crates/api` | `crates/handlers/src/bin/api.rs` |
| Dispatcher | `crates/dispatcher` | `dispatcher.rs` |
| Streamer | `crates/streamer` | `streamer.rs` |
| CVM | `crates/cvm` | `cvm.rs` |
| Hook | `crates/hooks` | `hook.rs` |
| Status updater, Finalizer, Sweeper | `crates/finalization` | `status-updater.rs`, `finalizer.rs`, `sweeper.rs` |
| Registry | `crates/registry` | read by the handlers |
| Task store | `crates/store` | adapter in `crates/lambda-common` |
| Egress proxy | `crates/proxy` | runs on Fargate, not Lambda |

## 3. Crate dependencies

```mermaid
flowchart BT
    core["core\ntypes, schemas, bounded parsing"]
    store --> core
    hooks --> core
    cvm --> core
    cvm --> hooks
    dispatcher --> core
    dispatcher --> cvm
    dispatcher --> store
    finalization --> core
    finalization --> store
    streamer --> core
    streamer --> cvm
    streamer --> store
    streamer --> finalization
    registry["registry\n(no hermit deps)"]
    api["api\n(no hermit deps)"]
    common["lambda-common\nSDK adapters, config, logging"] --> core
    common --> store
    common --> cvm
    common --> hooks
    common --> finalization
    common --> dispatcher
    common --> streamer
    common --> registry
    handlers --> common
    handlers --> core
    handlers --> cvm
    handlers --> hooks
    handlers --> api
    handlers --> registry
    handlers --> store
    handlers --> finalization
    handlers --> dispatcher
    handlers --> streamer
    cli --> core
    cli --> hooks
    cli --> cvm
    cli --> registry
    proxy["proxy\nstandalone"]
```

The library crates hold logic and take AWS access through traits. Only `lambda-common` and
`handlers` depend on the AWS SDK, so the logic is tested against fakes. `api` and `registry` depend
on no other framework crate, and `handlers` is where `api` is joined to the rest. Edges are taken
from each crate's `Cargo.toml` `[dependencies]`.

## 4. Task states

```mermaid
stateDiagram-v2
    [*] --> PENDING: API records task
    PENDING --> RUNNING: Lambda accepts invoke (202)
    PENDING --> FAILED: dispatch or vend failed
    RUNNING --> SUCCEEDED: ok marker + finalizer copy done
    RUNNING --> FAILED: error marker, copy failed, or stream error
    RUNNING --> TIMED_OUT: sweeper, past timeout + margin
    RUNNING --> UNKNOWN: sweeper, cause unclear
    RUNNING --> CLIENT_DISCONNECTED: streamer detects disconnect (optional)
    SUCCEEDED --> [*]
    FAILED --> [*]
    TIMED_OUT --> [*]
    UNKNOWN --> [*]
    CLIENT_DISCONNECTED --> [*]
```

Transitions are conditional writes that only move forward. A terminal state never changes, so a late
marker or stream event is dropped.

## 5. S3 delivery, step by step

```mermaid
sequenceDiagram
    participant C as Caller
    participant A as ApiHandler
    participant D as Dispatcher
    participant V as CVM
    participant H as Hook
    participant T as Tenant
    participant S as Output bucket
    participant U as Status updater
    participant F as Finalizer

    C->>A: POST /tasks/{type}
    A->>A: type, authz, size, rate limit
    A->>A: task_id = UUIDv4, record PENDING
    A->>D: dispatch
    A-->>C: 202 task_id
    opt session or presigned targets needed
        D->>V: vend
        V->>H: hook request
        H-->>V: policy + tags
        V->>V: lint, add output grant, size duration
        V-->>D: session or presigned targets
    end
    D->>T: async Invoke (TenantId = task_id)
    D->>D: RUNNING on 202
    T->>S: PUT _started (If-None-Match)
    T->>S: PUT output objects
    T->>S: PUT _status.json
    S-->>U: ObjectCreated
    U->>U: validate marker
    U->>F: finalize
    F->>S: copy to results/
    F->>F: SUCCEEDED
    C->>A: GET /tasks/{id}
    A-->>C: state + presigned result URLs
```

## 6. Stream delivery, step by step

```mermaid
sequenceDiagram
    participant C as Caller
    participant G as REST API
    participant A as ApiHandler (29 s)
    participant R as Streamer
    participant T as Tenant

    C->>G: POST /tasks/{stream type}
    G->>A: invoke
    A->>R: InvokeWithResponseStream
    R->>R: record RUNNING
    R->>T: InvokeWithResponseStream (TenantId = task_id)
    R-->>A: task_id line
    T-->>R: bytes
    R-->>A: bytes (fixed buffer, limits)
    Note over A: buffers the whole stream
    T-->>R: end of stream
    R->>R: SUCCEEDED (after finalizer copy if output)
    A-->>G: full response
    G-->>C: full response
    Note over A,G: past 29 s the ApiHandler times out
```

## 7. Credential vending

```mermaid
flowchart TD
    Start(["vend(task, config)"]) --> Need{"output_access != none\nor credentials = scoped?"}
    Need -->|no| None(["no CVM call, no credentials"])
    Need -->|yes| Hook["call hook\n(2 s bound, input only if pass_input)"]
    Hook -->|error or timeout| Fail
    Hook --> Lint{"lint passes?"}
    Lint -->|no| Fail
    Lint -->|yes| Merge["add mandatory grant:\ns3:PutObject on outputs/type/task_id/*"]
    Merge --> Dur{"duration fits\n900 s .. base max?"}
    Dur -->|no| Fail
    Dur -->|yes| Assume["AssumeRole base role\nRoleSessionName = task_id\ntags tenant_id, task_type"]
    Assume -->|STS error| Fail
    Assume --> Mode{"output_access"}
    Mode -->|scoped| Creds["return credentials\nin envelope"]
    Mode -->|presigned| Sign["sign claim PUT + POST policies\nsession stays in the CVM reply, not the tenant"]
    Fail(["fail closed:\nno tenant invocation"])
```

## 8. Output bucket layout and who writes where

```mermaid
flowchart LR
    Tenant["Tenant\n(via VPC endpoint only)"] -->|"PutObject"| O["outputs/type/task_id/\n_started, objects, _status.json"]
    Fin["Finalizer role"] -->|"reads"| O
    Fin -->|"copies, excluding\n_started and _status.json"| R["results/type/task_id/"]
    API["ApiHandler"] -->|"presigned GET"| R
    Caller(["Caller"]) -->|"downloads"| R
    Tenant -. "denied" .-> R
```

Bucket policy highlights: `PutObject` under `outputs/*` is denied unless it arrives through the
tenant VPC endpoint, `_started` writes without `If-None-Match` are denied, and only the finalizer
may write `results/`.

## 9. Deployment units

```mermaid
flowchart LR
    Build["scripts/build.sh\ngates + bundles"] --> Bundles["target/lambda/&lt;name&gt;/bootstrap x8"]
    Img["deploy/build-proxy-image.sh\nCodeBuild"] --> ECR[("ECR proxy image")]
    ECR --> TenantStack["Tenant stack (sandbox)\nexamples/screenshot-tenant/infra"]
    TenantStack -->|"FunctionArn, S3EndpointId,\nProxyEndpointServiceName"| CPStack
    Bundles --> CPStack["HermitControlPlane (hermit)\ninfra/"]
    CPStack --> Callers["HermitCallerRoles (hermit)"]
    Params["deploy/params.json"] --> TenantStack
    Params --> CPStack
```

The first install has a circular dependency: the control plane needs the tenant's S3 endpoint ID,
and the tenant stack needs the control plane's bucket ARN and invoker roles. See `docs/deployment.md`
for the order that was exercised.
