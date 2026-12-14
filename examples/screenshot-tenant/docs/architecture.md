# Screenshot tenant architecture

Diagrams of how the screenshot service works. Rules and rationale are in `design.md` and
`proxy-design.md` in this folder. The framework's diagrams are in `/architecture.md`.

## 1. Where the pieces run

```mermaid
flowchart LR
    CP["Control plane\n(hermit account)"] -->|"async Invoke\nTenantId = task_id"| Fn

    subgraph Sandbox["Sandbox account"]
        subgraph TenantVpc["Tenant VPC: isolated subnets, no IGW, no NAT"]
            Fn["Tenant function\nnodejs22.x, PER_TENANT\n(handler.ts)"]
            S3EP["S3 gateway endpoint\nPutObject on outputs/screenshot/* only"]
            PLEP["Interface endpoint\n(PrivateLink)"]
            DNS["Route 53 DNS Firewall\nallow S3 + proxy names, block *"]
        end
        subgraph ProxyVpc["Proxy VPC"]
            NLB["Network load balancer"]
            Proxy["hermit-proxy\nFargate x2, 2 AZs"]
        end
    end

    Fn -->|"presigned PUT / POST"| S3EP
    S3EP -->|"aws:SourceVpce"| Bucket[("Hermit output bucket")]
    Fn -->|"TCP 3128"| PLEP
    PLEP --> NLB --> Proxy -->|"allowlisted https only"| Web(("Internet"))
    Fn -. "name lookups" .-> DNS
```

The tenant's security group allows TCP 443 to the S3 prefix list and TCP 3128 to the proxy endpoint
and nothing else.

## 2. Inside one invocation

```mermaid
flowchart TB
    Event["Invoke event: envelope\nTenantId = task_id"] --> Used{"environment\nalready used?"}
    Used -->|yes| R1["ALREADY_USED\nno marker"]
    Used -->|no| Parse["parse + validate whole envelope"]
    Parse -->|invalid| R2["INVALID_ENVELOPE\nno marker"]
    Parse --> Ctx{"context tenant ID\n== task_id?"}
    Ctx -->|no| R3["TENANT_MISMATCH\nno marker"]
    Ctx -->|yes| Claim["claim _started\n(PUT If-None-Match: *)"]
    Claim -->|lost| R4["DUPLICATE\nno marker"]
    Claim -->|ok| Input["decode request,\nURL policy"]
    Input -->|bad| M1["marker: INVALID_INPUT / INVALID_URL"]
    Input --> Launch["start forwarder,\nlaunch Chrome"]
    Launch --> Nav["navigate, wait, capture PNG"]
    Nav -->|"net::ERR_*"| M2["marker: NAVIGATION_FAILED"]
    Nav -->|deadline| M3["marker: TIMEOUT"]
    Nav -->|"> 20 MiB"| M4["marker: OUTPUT_TOO_LARGE"]
    Nav --> Put["PUT screenshot.png"]
    Put --> Ok["marker: ok"]
    M1 --> End(["close browser + forwarder"])
    M2 --> End
    M3 --> End
    M4 --> End
    Ok --> End
```

Every marker write is the last write of the invocation. The marker holds only a fixed code. A failure
before the claim writes no marker, and the sweeper ends the task.

## 3. Request, step by step

```mermaid
sequenceDiagram
    participant C as Caller
    participant API as Control plane
    participant T as Tenant handler
    participant S as Output bucket
    participant F as Forwarder (in tenant)
    participant X as hermit-proxy
    participant W as Web server

    C->>API: POST /tasks/screenshot {url, width, ...}
    API->>API: validate, task_id, presigned targets
    API->>T: async Invoke envelope (claim + 2 POST targets)
    T->>T: validate envelope, tenant ID
    T->>S: PUT _started (If-None-Match)
    T->>T: decode input, URL policy
    T->>F: start (127.0.0.1)
    T->>T: launch Chrome, proxy = forwarder
    T->>F: CONNECT example.com:443
    F->>X: CONNECT example.com:443
    X->>X: allowlist, port, resolve, public IPs
    X-->>F: 200
    F->>X: TLS ClientHello (SNI = host, no ECH)
    X->>X: SNI == CONNECT host
    X->>W: TCP to vetted address
    F->>W: TLS handshake, verify certificate
    T->>W: page request (via forwarder, inside TLS)
    W-->>T: page
    T->>T: capture PNG
    T->>S: POST screenshot.png
    T->>S: POST _status.json {"status":"ok"}
    C->>API: GET /tasks/{id}
    API-->>C: SUCCEEDED + presigned URL
```

## 4. The forwarder between Chrome and the proxy

```mermaid
flowchart LR
    Chrome["Chrome\nheadless shell\nsends GREASE ECH"] -->|"TLS 1: trusts only\nthe forwarder's key"| Fwd
    subgraph Tenant["tenant process"]
        Fwd["TLS forwarder\n127.0.0.1\nephemeral P-256 key"]
    end
    Fwd -->|"CONNECT host:443"| Proxy["hermit-proxy"]
    Fwd -->|"TLS 2: SNI = host, no ECH\nverifies origin cert"| Proxy
    Proxy --> Origin["Origin server"]
```

Chrome's TLS ends at the forwarder, which opens its own TLS session to the origin through the proxy.
The proxy still sees a plain SNI it can check, and it decrypts nothing.

## 5. Proxy check order

```mermaid
flowchart TD
    A["CONNECT host:port"] --> B{"header within\nsize + time?"}
    B -->|no| D
    B --> C{"method CONNECT,\nhost allowlisted,\nnot an IP literal?"}
    C -->|no| D
    C --> E{"port allowed\n(443)?"}
    E -->|no| D
    E --> F["resolve name itself"]
    F --> G{"every address\npublic?"}
    G -->|no| D
    G --> H["send 200"]
    H --> I{"ClientHello parses,\nSNI == host,\nno ECH?"}
    I -->|no| D
    I --> J["connect to the vetted address"]
    J --> K["relay bytes both ways\nidle / duration / byte limits"]
    D(["close + log deny reason\nno upstream connection"])
```

## 6. What each layer stops

```mermaid
flowchart LR
    Evil["Compromised Chrome\nor tenant code"] --> L1["Chrome flags:\nresolves no names,\nonly the forwarder"]
    L1 --> L2["Request filter:\nhttps, wss, data, blob, about only"]
    L2 --> L3["Security group:\n443 to S3, 3128 to proxy"]
    L3 --> L4["DNS Firewall:\nblocks every other name"]
    L4 --> L5["No route out of the VPC\nexcept endpoints"]
    L5 --> L6["Proxy: allowlist, public IPs,\nSNI match"]
    L6 --> L7["S3 endpoint policy +\nbucket policy: one task prefix,\nvia this VPC only"]
```

Each layer is separate. Chrome and the filter are tenant code and can be bypassed by a compromised
browser. The security group, DNS Firewall, routing, proxy and S3 policies are outside the tenant.

## 7. Output

```mermaid
flowchart LR
    T["Tenant"] -->|"1 claim"| A["outputs/screenshot/task_id/_started"]
    T -->|"2 result"| B["outputs/screenshot/task_id/screenshot.png"]
    T -->|"3 marker, last"| C["outputs/screenshot/task_id/_status.json"]
    C -->|"S3 event"| U["Status updater"] --> F["Finalizer"]
    F -->|"copy screenshot.png"| R["results/screenshot/task_id/screenshot.png"]
    R -->|"presigned GET,\nattachment"| Caller(["Caller"])
```
