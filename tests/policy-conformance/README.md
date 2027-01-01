# Policy conformance

Runs equivalent YAML/Rego and Cedar scenarios through policy authorization,
provider credential selection, DNS, destination validation, and protocol relays.
The package is a workspace member, so normal workspace tests and CI include it.

```shell
cargo test --locked -p openshell-policy-conformance
```

`src/conformance/expected.json` records each scenario's expected outcome. A string
applies to both backends; an object records explicit `yaml` and `cedar` outcomes
for a documented difference. Each backend is checked independently, so both
engines returning the same wrong decision still fails. The initial expectations
preserve the passing suite's behavior, including its original explicit assertions.
Review expectation changes as policy behavior changes; tests never regenerate them.

The `ported_*` modules retain the source tests' names and behavior. Cedar language
rejection checks remain where they explain a conformance difference. The separate
`cedar_integration` module checks cross-layer endpoint identity and query decoding.
Cedar implementation tests remain in the Cedar crates, and network unit tests
remain in networking.

All dependencies are test-only. Networking's `test-support` feature exposes
engine-neutral probes without exposing internal DNS stores or credential fields.
No product crate depends on this package.

## HEAD under a GET rule

YAML matches `HEAD` against `GET` in both allow and deny rules. Cedar compares
the method literally. The REST scenarios record both directions of the difference.

| Rule translated with `context.method == "GET"` | YAML decision for `HEAD` | Cedar decision for `HEAD` |
| --- | --- | --- |
| Allow rule with no other permit | Allow | Deny (stricter) |
| Deny rule with a matching permit | Deny | Allow (weaker) |

To match YAML, use `["GET", "HEAD"].contains(context.method)` in the Cedar
`permit` or `forbid`. In `rest_get_deny_rule`, the corrected `forbid` blocks
both methods under `/admin/**` and still allows `HEAD /public/x`.
