<!-- SPDX-License-Identifier: Apache-2.0 -->

# Logging API comparison — December 8, 2026

Five-minute logging correctness check on GKE, with two sandboxes in each of two isolated namespaces. This was not a scale test; no Locust or service-exposure load generator ran.

## Revisions and deployment

- Main: `8f381a8ac3698cc4fc1c78ad1ee5711259721265`.
- Candidate: `e02621e193763619efb39bd09fece1b8ae12c79f` plus the frozen logging implementation; source archive SHA256 `0d0413c52a6d440298b03f15871422cb95b06e005fe31c28422e4de6cd2e410f`.
- Each namespace used one gateway, one shared supervisor, its own SQLite volume, CA/operator credentials and RuntimeClass. Workload images and commands matched. App-listener ingress was disabled on both.
- These results precede the subsequent parent restack. The rebased stack has not been redeployed.

## Results

All 120 commands completed across four sandboxes in 300.0 seconds. Each corresponding sandbox received 30 commands, spaced ten seconds apart.

| Controlled records | Main | Candidate | Normalized content |
| --- | ---: | ---: | --- |
| DNS policy decisions and observations | 60 | 60 | Match |
| TCP policy denials | 30 | 30 | Match |

- All 30 expected DNS policy-denial decisions and all 30 TCP-denial decisions appeared on each deployment.
- All 90 controlled records per deployment were also present in history, with exact payload equality to the streamed records; none were outside the retained history tail.
- Resume returned the expected later records with unique, ordered cursors and no gap warnings. Source and future-time filters passed.
- Pod identities, readiness and restart counts were unchanged throughout measurement.
- All candidate records carried LIVE provenance; main omitted provenance, as expected.

## Comparison rules

Sandbox identity was checked against each deployment before cross-deployment comparison. Timestamps were preserved for history/stream equality checks, then excluded across deployments. Actor PIDs and allocated policy-DNS synthetic IPs were normalized. Cursor values were validated within their issuing deployment. Source, level, target, denial reason, requested destination and other rendered message fields were compared.

Examples of matching normalized records:

```text
NET:REFUSE [MED] DENIED ab-dns-000.invalid [reason:policy_dns_ineligible]
NET:OPEN [MED] DENIED /usr/local/bin/python3.12(<pid>) -> 203.0.113.9:20000 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
```

## Limits and setup

This validates controlled rendered OCSF records and public log-API behavior, not native OCSF schema conformance, exhaustive event-class parity, retention under sustained load, cross-gateway failover, or performance. Startup history was captured separately and was not required to be byte-identical.

Before measurement, a fixture encryption-key encoding error was corrected, creation waited for main’s supervisor attachment, and a client request-field mistake was fixed. No controlled workload ran during those setup failures.
