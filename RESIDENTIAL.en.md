# Residential Egress

> 中文版：[家宽出口说明](RESIDENTIAL.md)。

Residential egress is an optional input to SWCC Node Selector. The project does not provide proxy accounts, exit IPs, credentials, or a shared node pool. Each operator supplies their own configuration to their own deployment.

The integration organizes exits by two dimensions: `tier` and `region`.

| Tier | Intended use | Selection behavior |
| --- | --- | --- |
| `premium` | Operator-selected fixed exits for services with strict IP requirements | Every exit that passes connectivity and expected-IP checks is kept; it is not limited by `standard_max_exits` or purity-ranked with the dynamic pool. Only configure exits you independently trust. |
| `standard` | Dynamic or larger pools | Probed, purity-screened, ranked, deduplicated by observed egress IP, and limited to `standard_max_exits` (default `5`). |

The premium/standard distinction is configuration supplied by the operator. It is not inferred from a provider name or a proxy's self-description.

## Group layout

Exits are grouped by tier and region. A single region can directly serve as the tier's top-level group. With multiple regions, the generator creates a top-level `url-test` group that selects among regional groups; each regional group selects among exits in that region.

```text
One region
└─ tier group
   └─ exits

Multiple regions
└─ tier auto group (url-test across regions)
   ├─ region A group (url-test)
   │  └─ exits in region A
   └─ region B group (url-test)
      └─ exits in region B
```

## Service routing and fallback

An operator assigns services through `premium_services` and `standard_services`. A service can use both tiers. The generated fallback order is:

1. Its configured premium group, when assigned and available.
2. Its configured standard group, when assigned and available.
3. The service's original node-selection strategy.

If no residential exit passes probing, the generator leaves the original service groups unchanged. Domestic direct routing, ad blocking, and FCM routing remain independent of residential egress.

The integration also contains dedicated routing for services whose rules must be checked before broader domain matches. See the Mihomo and sing-box builders for the current rule order.

## Configuration

The tracked [`server/config/residential.example.json`](server/config/residential.example.json) is a template. The populated configuration is supplied at runtime through the `GNS_RESIDENTIAL_JSON` GitHub Actions secret. Keep real endpoints, credentials, fixed IPs, and private profile URLs out of the repository.

| Field | Meaning |
| --- | --- |
| `enabled` | Enables or disables residential egress. |
| `relay_group` | General relay group used to test the proxy chain. |
| `premium_relay_group` | Dedicated relay group for premium exits. |
| `premium_relay_groups` | Source groups allowed to supply premium relays. |
| `standard_max_exits` | Maximum number of selected standard exits per generated configuration; defaults to `5`. |
| `probe_url` | Endpoint used to retrieve the observed egress IP. |
| `probe_timeout_ms` | Per-target proxy probe timeout in milliseconds; defaults to `15000`. |
| `connectivity_min_targets` | Minimum number of successful connectivity targets; defaults to `2`. |
| `exits` | Operator-supplied proxy definitions. |
| `premium_services` | Services assigned to the premium tier. |
| `standard_services` | Services assigned to the standard tier. |

Each exit has an ID, host, port, tier, and region. Depending on the proxy scheme, it may also need a username and password. `scheme` accepts `http` or `https`; consult the proxy operator's documentation for the correct authentication method. Never paste working credentials into issues, examples, or commits.

`expected_ip` is optional. When set, it is a hard check: a different observed IP rejects that exit. Use it for stable exits. For dynamic exits, leave it unset and let CI identify the actual egress IP during each run.

## Connectivity checks

Before generating client configuration, CI probes every configured exit through its proxy. The default targets are:

1. An IP-echo endpoint, which must return a valid public IP.
2. A neutral HTTPS status endpoint, which must return the expected status.
3. A public API endpoint, which must contain an expected response-body marker.

By default, at least two of the three targets must pass. The exit must also return an egress IP; if `expected_ip` is set, it must match exactly. A TCP connection alone is not sufficient proof of usable proxy connectivity.

Probe concurrency is bounded (default `8`) and each exit receives a limited number of attempts (default `3`). This avoids dropping slow gateways due to one cold handshake and prevents the workflow from overwhelming the exit service. Failed exits are omitted from the generated configuration.

## Purity and abuse-risk screening

Connectivity and IP reputation answer different questions. Passing a proxy probe proves that traffic can pass; it does not prove that the exit is residential or suitable for a sensitive service.

For the standard tier, the workflow combines locally loaded, checksum-verified community datasets with PTR and ASN/organization evidence:

- [OpenASN](https://github.com/openasn/openasn) provides ASN and network-classification data.
- [open-anonymous-ip](https://github.com/davidscarth/open-anonymous-ip) provides hosting, public proxy, VPN, Tor, and residential-proxy indicators.
- [Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data) combines additional proxy, Tor, private-relay, and CDN indicators.
- PTR lookups and ASN/organization names provide independent network and naming evidence.

Dataset versions and SHA-256 values are recorded in the [deployment workflow](.github/workflows/deploy-gns-container.yml). A failed or missing lookup is not treated as positive proof of cleanliness.

The current scoring model starts at 100 and applies these rules:

| Evidence | Effect |
| --- | --- |
| Residential proxy, VPN, Tor, or CDN/anycast flag | Score becomes `0`. |
| Hosting provider indicator | Subtracts `50`. |
| Public proxy indicator | Subtracts `30`. |
| Mobile-carrier indicator | Subtracts `10`. |
| Recognized data-center ASN or organization | Score becomes `0`. |
| PTR contains `compute`, `vps`, `server`, `hosting`, or `datacenter` | Score becomes `0`. |
| PTR contains `.static.` | Score is capped at `50`. |
| No usable ASN/organization or PTR evidence | Subtracts `50`. |
| Multiple configured exits share one observed IP | Additional penalty of `20` per duplicate, capped at `40`. |

Standard exits with explicit hosting, proxy, mobile, residential-proxy, VPN, Tor, CDN/anycast, data-center ASN, or data-center PTR signals are excluded. Remaining exits are sorted by purity score (descending), then probe latency (ascending), deduplicated by observed egress IP, and truncated to `standard_max_exits`.

This is a conservative heuristic, not a guarantee of permanent IP reputation. Databases can be incomplete or disagree. A single `residential` classification never overrides conflicting PTR, ASN, hosting, or proxy evidence. Operators should review the generated probe report and choose their own acceptance threshold.

## Configure your fork

1. Fork this repository and configure GitHub Actions for your own deployment.
2. Start from `server/config/residential.example.json`; replace all example endpoints and credentials with exits you control or are authorized to use.
3. Save the populated JSON as the `GNS_RESIDENTIAL_JSON` Actions secret. Configure the other required secrets for your own source feeds, deployment endpoint, and authentication.
4. Keep private upstream sources and deployment credentials in Actions secrets. Do not commit populated configuration files or generated subscriptions.
5. Run the workflow and review its generated probe results before distributing subscriptions.

Every fork owns its own exit inventory and CI inputs. No maintainer's local node pool, proxy credentials, or personal subscription is required or published by this project.

## Local tests

With Node.js 24 installed:

```bash
cd server
npm ci
node --test
```

The generation script additionally requires the residential JSON and the offline intelligence databases named by the deployment workflow. Native Mihomo and sing-box validation uses binaries supplied by the CI workflow or the corresponding environment variables.
