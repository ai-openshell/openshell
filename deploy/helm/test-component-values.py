#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the chart's public migration contract across complete rendered resources."""

import copy
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

import yaml

CHART = Path(__file__).parent / "openshell"


def render(values, chart=CHART, *, notes=False, succeeds=True):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "values.yaml"
        path.write_text(yaml.safe_dump(values))
        command = [
            "helm",
            "template",
            "migration",
            str(chart),
            "-n",
            "migration",
            "--set",
            "agentSandbox.preflight.enabled=false",
            "-f",
            str(path),
        ]
        if notes:
            command += ["--render-subchart-notes"]
        result = subprocess.run(command, capture_output=True, text=True)
        if succeeds and result.returncode:
            raise AssertionError(result.stderr)
        if not succeeds:
            if not result.returncode:
                raise AssertionError("expected rendering to fail")
            return result.stderr
        return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def resource(docs, kind, suffix=""):
    return next(
        d for d in docs if d["kind"] == kind and d["metadata"]["name"].endswith(suffix)
    )


def config(docs):
    return tomllib.loads(resource(docs, "ConfigMap", "-config")["data"]["gateway.toml"])


def comparable(docs):
    docs = copy.deepcopy(docs)
    for doc in docs:
        # Helm intentionally generates bootstrap keys when lookup has no live cluster.
        if doc["kind"] == "Secret":
            doc.pop("data", None)
            doc.pop("stringData", None)
    return sorted(docs, key=lambda d: (d["kind"], d["metadata"]["name"]))


def subprocess_render(extra):
    command = [
        "helm",
        "template",
        "migration",
        str(CHART),
        "-n",
        "migration",
        "--set",
        "agentSandbox.preflight.enabled=false",
        *extra,
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise AssertionError(result.stderr)
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


class ComponentValues(unittest.TestCase):
    def test_explicit_false_zero_and_empty_string_override_legacy_values(self):
        docs = render(
            {
                "priorityClassName": "legacy-priority",
                "podLifecycle": {"terminationGracePeriodSeconds": 45},
                "server": {"tls": {"enableMtls": True}},
                "gateway": {
                    "priorityClassName": "",
                    "podLifecycle": {"terminationGracePeriodSeconds": 0},
                    "tls": {"enableMtls": False},
                },
            }
        )
        pod = resource(docs, "StatefulSet")["spec"]["template"]["spec"]
        self.assertNotIn("priorityClassName", pod)
        self.assertEqual(pod["terminationGracePeriodSeconds"], 0)
        self.assertNotIn("client_ca_path", config(docs)["openshell"]["gateway"]["tls"])

    def test_install_notes_explain_legacy_paths_without_exposing_values(self):
        result = subprocess.run(
            [
                "helm",
                "install",
                "migration",
                str(CHART),
                "--dry-run=client",
                "--set",
                "agentSandbox.preflight.enabled=false",
                "--set",
                "nodeSelector.pool=legacy-pool",
                "--set",
                "gateway.nodeSelector.pool=canonical-pool",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        notes = result.stdout.split("NOTES:", 1)[1]
        self.assertIn("nodeSelector -> gateway.nodeSelector", notes)
        self.assertIn("0.2.0", notes)
        self.assertIn("canonical values take precedence", notes)
        self.assertNotIn("legacy-pool", notes)

    def test_equivalent_legacy_and_component_overrides(self):
        for kind in ["statefulset", "deployment"]:
            with self.subTest(kind=kind):
                legacy = {
                    "workload": {"kind": kind},
                    "nodeSelector": {"pool": "gateway"},
                    "resources": {"requests": {"cpu": "300m", "memory": "256Mi"}},
                    "serviceAccount": {"create": False, "name": "gateway-existing"},
                    "sandboxServiceAccount": {
                        "create": False,
                        "name": "sandbox-existing",
                    },
                    "sandboxRuntime": {
                        "image": {"repository": "custom/runtime", "tag": "v1"}
                    },
                    "networkPolicy": {"enabled": False},
                    "server": {
                        "externalDbSecret": "database",
                        "dataStorageClass": "fast",
                        "sandboxNamespace": "workspaces",
                        "extraEnv": [{"name": "CUSTOM", "value": "true"}],
                    },
                }
                canonical = {
                    "gateway": {
                        k: legacy[k]
                        for k in [
                            "workload",
                            "nodeSelector",
                            "resources",
                            "serviceAccount",
                        ]
                    },
                    "sandbox": {
                        "serviceAccount": legacy["sandboxServiceAccount"],
                        "runtime": legacy["sandboxRuntime"],
                        "networkPolicy": legacy["networkPolicy"],
                        "namespace": "workspaces",
                    },
                }
                canonical["gateway"].update(
                    {
                        k: v
                        for k, v in legacy["server"].items()
                        if k != "sandboxNamespace"
                    }
                )
                self.assertEqual(
                    comparable(render(legacy)), comparable(render(canonical))
                )

    def test_incremental_migration_and_explicit_empty_values(self):
        docs = render(
            {
                "nodeSelector": {"old": "pool"},
                "tolerations": [{"operator": "Exists"}],
                "resources": {"requests": {"cpu": "200m", "memory": "256Mi"}},
                "server": {"telemetryEnabled": True},
                "gateway": {
                    "nodeSelector": {},
                    "tolerations": [],
                    "telemetryEnabled": False,
                    "resources": {"requests": {"cpu": "400m"}},
                },
            }
        )
        pod = resource(docs, "StatefulSet")["spec"]["template"]["spec"]
        self.assertNotIn("nodeSelector", pod)
        self.assertNotIn("tolerations", pod)
        container = pod["containers"][0]
        self.assertEqual(
            container["resources"]["requests"], {"cpu": "400m", "memory": "256Mi"}
        )
        self.assertEqual(
            next(
                e["value"]
                for e in container["env"]
                if e["name"] == "OPENSHELL_TELEMETRY_ENABLED"
            ),
            "false",
        )

    def test_components_schedule_and_identify_independently(self):
        values = {
            "gatewayConfig": {
                "openshell.drivers.kubernetes": {"supervisor_topology": "gateway"}
            }
        }
        for component in ["gateway", "supervisor"]:
            values[component] = {
                "nodeSelector": {"pool": component},
                "tolerations": [
                    {
                        "key": "pool",
                        "operator": "Equal",
                        "value": component,
                        "effect": "NoSchedule",
                    }
                ],
                "schedulerName": component + "-scheduler",
                "priorityClassName": component + "-priority",
                "topologySpreadConstraints": [
                    {
                        "maxSkew": 1,
                        "topologyKey": "zone",
                        "whenUnsatisfiable": "ScheduleAnyway",
                    }
                ],
                "resources": {
                    "requests": {"cpu": "200m", "memory": "256Mi"},
                    "limits": {"memory": "1Gi"},
                },
                "podLabels": {"custom": component},
                "podAnnotations": {"custom": component},
                "podLifecycle": {"terminationGracePeriodSeconds": 75},
                "serviceAccount": {
                    "create": True,
                    "name": component + "-account",
                    "labels": {"custom": component},
                    "annotations": {"identity": component},
                    "automountServiceAccountToken": False,
                },
            }
        values["sandbox"] = {
            "serviceAccount": {"create": False, "name": "workload-account"}
        }
        docs = render(values)
        for component, kind in [
            ("gateway", "StatefulSet"),
            ("supervisor", "Deployment"),
        ]:
            pod_template = resource(docs, kind)["spec"]["template"]
            pod = pod_template["spec"]
            self.assertEqual(pod["nodeSelector"], {"pool": component})
            self.assertEqual(pod["tolerations"], values[component]["tolerations"])
            self.assertEqual(pod["schedulerName"], component + "-scheduler")
            self.assertEqual(pod["priorityClassName"], component + "-priority")
            self.assertEqual(
                pod["topologySpreadConstraints"],
                values[component]["topologySpreadConstraints"],
            )
            self.assertEqual(pod["terminationGracePeriodSeconds"], 75)
            self.assertEqual(
                pod["containers"][0]["resources"], values[component]["resources"]
            )
            self.assertEqual(pod["serviceAccountName"], component + "-account")
            self.assertFalse(pod["automountServiceAccountToken"])
            self.assertEqual(pod_template["metadata"]["labels"]["custom"], component)
            account = resource(docs, "ServiceAccount", component + "-account")
            self.assertEqual(account["metadata"]["annotations"]["identity"], component)
            self.assertEqual(account["metadata"]["labels"]["custom"], component)
        subjects = [
            s["name"]
            for d in docs
            if d["kind"] in ["RoleBinding", "ClusterRoleBinding"]
            for s in d["subjects"]
        ]
        self.assertIn("gateway-account", subjects)
        self.assertNotIn("supervisor-account", subjects)
        self.assertEqual(
            config(docs)["openshell"]["drivers"]["kubernetes"]["service_account_name"],
            "workload-account",
        )

    def test_component_image_pull_secrets_override_global(self):
        docs = render(
            {
                "imagePullSecrets": [{"name": "global"}],
                "gateway": {"imagePullSecrets": []},
                "supervisor": {"imagePullSecrets": [{"name": "supervisor-only"}]},
                "gatewayConfig": {
                    "openshell.drivers.kubernetes": {"supervisor_topology": "gateway"}
                },
            }
        )
        self.assertNotIn(
            "imagePullSecrets",
            resource(docs, "StatefulSet")["spec"]["template"]["spec"],
        )
        self.assertEqual(
            resource(docs, "Deployment")["spec"]["template"]["spec"][
                "imagePullSecrets"
            ],
            [{"name": "supervisor-only"}],
        )

    def test_runtime_configuration_controls_chart_dependencies(self):
        docs = render(
            {
                "server": {
                    "hostGatewayIP": "192.0.2.1",
                    "grpcEndpoint": "https://old.invalid:8080",
                },
                "gatewayConfig": {
                    "openshell.drivers.kubernetes": {
                        "host_gateway_ip": "192.0.2.2",
                        "grpc_endpoint": "https://new.invalid:8080",
                    }
                },
            }
        )
        self.assertEqual(
            resource(docs, "StatefulSet")["spec"]["template"]["spec"]["hostAliases"][0][
                "ip"
            ],
            "192.0.2.2",
        )
        self.assertEqual(
            config(docs)["openshell"]["drivers"]["kubernetes"]["grpc_endpoint"],
            "https://new.invalid:8080",
        )

    def test_existing_supervisor_identity_and_sandbox_boundary_preserved(self):
        docs = render(
            {
                "supervisor": {
                    "serviceAccount": {"create": False, "name": "existing-supervisor"}
                },
                "gatewayConfig": {
                    "openshell.drivers.kubernetes": {"supervisor_topology": "gateway"}
                },
            }
        )
        pod = resource(docs, "Deployment")["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "existing-supervisor")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn(
            "existing-supervisor",
            [d["metadata"]["name"] for d in docs if d["kind"] == "ServiceAccount"],
        )
        self.assertIn(
            "must remain false",
            render(
                {"sandbox": {"serviceAccount": {"automountServiceAccountToken": True}}},
                succeeds=False,
            ),
        )

    def test_shared_supervisor_identity_matches_the_component_account(self):
        for topology, kind in [("gateway", "Deployment"), ("node", "DaemonSet")]:
            with self.subTest(topology=topology):
                docs = render(
                    {
                        "supervisor": {
                            "serviceAccount": {
                                "name": "supervisor-identity",
                                "labels": {"app.kubernetes.io/component": "custom"},
                            }
                        },
                        "gatewayConfig": {
                            "openshell.drivers.kubernetes": {
                                "supervisor_topology": topology
                            }
                        },
                    }
                )
                pod = resource(docs, kind)["spec"]["template"]["spec"]
                self.assertEqual(pod["serviceAccountName"], "supervisor-identity")
                self.assertFalse(pod["automountServiceAccountToken"])
                token = next(v for v in pod["volumes"] if v["name"] == "identity")
                self.assertEqual(
                    token["projected"]["sources"][0]["serviceAccountToken"]["audience"],
                    "openshell-supervisor",
                )
                account = resource(docs, "ServiceAccount", "supervisor-identity")
                self.assertFalse(account["automountServiceAccountToken"])
                self.assertEqual(
                    account["metadata"]["labels"]["app.kubernetes.io/component"],
                    "supervisor",
                )
                shared = config(docs)["openshell"]["drivers"]["kubernetes"][
                    "shared_supervisor"
                ]
                self.assertEqual(shared["service_account_name"], "supervisor-identity")
                self.assertNotIn(
                    "supervisor-identity",
                    [
                        s["name"]
                        for d in docs
                        if d["kind"] in ["RoleBinding", "ClusterRoleBinding"]
                        for s in d["subjects"]
                    ],
                )
        self.assertIn(
            "must remain false",
            render(
                {
                    "supervisor": {
                        "serviceAccount": {"automountServiceAccountToken": True}
                    }
                },
                succeeds=False,
            ),
        )


    def test_partial_legacy_oidc_issuer_keeps_base_audience_and_jwks_defaults(self):
        oidc = config(render({"server": {"oidc": {"issuer": "https://issuer.example.com"}}}))[
            "openshell"
        ]["gateway"]["oidc"]
        self.assertEqual(oidc["issuer"], "https://issuer.example.com")
        self.assertEqual(oidc["audience"], "openshell-cli")
        self.assertEqual(oidc["jwks_ttl_secs"], 3600)
        self.assertIs(oidc["dangerously_allow_insecure_http"], False)
        self.assertEqual(oidc["jwks_allowed_origins"], [])
        self.assertNotIn("roles_claim", oidc)

    def test_canonical_oidc_issuer_gets_the_same_defaults_and_canonical_audience_wins(self):
        defaults = config(
            render(
                {
                    "gatewayConfig": {
                        "openshell.gateway.oidc": {"issuer": "https://issuer.example.com"}
                    }
                }
            )
        )["openshell"]["gateway"]["oidc"]
        self.assertEqual(defaults["audience"], "openshell-cli")
        self.assertEqual(defaults["jwks_ttl_secs"], 3600)
        overridden = config(
            render(
                {
                    "server": {"oidc": {"issuer": "https://legacy.example.com"}},
                    "gatewayConfig": {
                        "openshell.gateway.oidc": {
                            "issuer": "https://canonical.example.com",
                            "audience": "custom-audience",
                            "jwks_ttl_secs": 15,
                        }
                    },
                }
            )
        )["openshell"]["gateway"]["oidc"]
        self.assertEqual(overridden["issuer"], "https://canonical.example.com")
        self.assertEqual(overridden["audience"], "custom-audience")
        self.assertEqual(overridden["jwks_ttl_secs"], 15)

    def test_oidc_defaults_are_omitted_when_oidc_is_inactive(self):
        gateway = config(render({}))["openshell"]["gateway"]
        self.assertNotIn("oidc", gateway)

    def test_partial_legacy_vault_keeps_mount_kv_and_auth_defaults(self):
        rendered = config(
            render(
                {
                    "server": {
                        "credentialDrivers": {
                            "vault": {
                                "enabled": True,
                                "address": "https://vault.example:8200",
                                "role": "openshell-gateway",
                            }
                        }
                    }
                }
            )
        )
        self.assertEqual(
            rendered["openshell"]["gateway"]["credential_drivers"], ["vault"]
        )
        vault = rendered["openshell"]["credential_drivers"]["vault"]
        self.assertEqual(vault["address"], "https://vault.example:8200")
        self.assertEqual(vault["role"], "openshell-gateway")
        self.assertEqual(vault["auth_method"], "kubernetes")
        self.assertEqual(vault["mount"], "secret")
        self.assertEqual(vault["kv_version"], "2")
        self.assertEqual(vault["kubernetes_auth_mount"], "kubernetes")
        self.assertEqual(
            vault["service_account_token_path"],
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        )

    def test_vault_defaults_only_when_selected_and_canonical_mount_wins(self):
        inactive = config(render({}))["openshell"]
        self.assertNotIn("credential_drivers", inactive.get("gateway", {}))
        self.assertNotIn("vault", inactive.get("credential_drivers", {}))
        overridden = config(
            render(
                {
                    "server": {
                        "credentialDrivers": {
                            "vault": {
                                "enabled": True,
                                "address": "https://legacy.example:8200",
                                "role": "legacy-role",
                                "mount": "legacy-kv",
                            }
                        }
                    },
                    "gatewayConfig": {
                        "openshell.gateway": {"credential_drivers": ["vault"]},
                        "openshell.credential_drivers.vault": {
                            "address": "https://canonical.example:8200",
                            "mount": "canonical-kv",
                            "role": "canonical-role",
                        },
                    },
                }
            )
        )["openshell"]["credential_drivers"]["vault"]
        self.assertEqual(overridden["address"], "https://canonical.example:8200")
        self.assertEqual(overridden["mount"], "canonical-kv")
        self.assertEqual(overridden["role"], "canonical-role")
        self.assertEqual(overridden["kv_version"], "2")
        self.assertEqual(overridden["auth_method"], "kubernetes")

    def test_gateway_credential_driver_enabled_does_not_select_a_backend(self):
        rendered = config(
            render(
                {
                    "gateway": {
                        "credentialDrivers": {
                            "vault": {"enabled": True},
                            "kubernetesSecrets": {"enabled": True},
                        }
                    }
                }
            )
        )
        self.assertNotIn("credential_drivers", rendered["openshell"].get("gateway", {}))
        self.assertNotIn("vault", rendered["openshell"].get("credential_drivers", {}))
        self.assertIn(
            "credential_storage", rendered["openshell"]["gateway"]
        )

    def test_legacy_empty_pod_security_context_keeps_base_fsgroup(self):
        spec = resource(render({"podSecurityContext": {}}), "StatefulSet")["spec"][
            "template"
        ]["spec"]
        self.assertEqual(spec["securityContext"], {"fsGroup": 1000})

    def test_canonical_empty_pod_security_context_clears_fsgroup(self):
        spec = resource(
            render({"gateway": {"podSecurityContext": {}}}), "StatefulSet"
        )["spec"]["template"]["spec"]
        self.assertNotIn("securityContext", spec)

    def test_removal_boundary_and_retained_top_level_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "chart"
            shutil.copytree(CHART, chart)
            metadata = yaml.safe_load((chart / "Chart.yaml").read_text())
            metadata["version"] = "0.2.0"
            (chart / "Chart.yaml").write_text(yaml.safe_dump(metadata))
            for values, replacement in [
                ({"nodeSelector": {}}, "gateway.nodeSelector"),
                ({"server": {"logLevel": "debug"}}, "gatewayConfig"),
                ({"sandboxRuntime": {}}, "sandbox.runtime"),
                ({"storageClass": {}}, "gateway.storageClass"),
            ]:
                with self.subTest(values=values):
                    error = render(values, chart, succeeds=False)
                    self.assertIn("removed in chart 0.2.0", error)
                    self.assertIn(replacement, error)
            render(
                {
                    "gateway": {"nodeSelector": {"pool": "gateway"}},
                    "pkiInitJob": {"enabled": False},
                    "certManager": {"enabled": False},
                    "grpcRoute": {"enabled": False},
                    "openshiftRoute": {"enabled": False},
                    "gatewayConfig": {"openshell.gateway": {"log_level": "debug"}},
                },
                chart,
            )



    def test_default_render_keeps_schema_v2_and_routing_off(self):
        cfg = config(render({}))
        self.assertEqual(cfg["openshell"]["version"], 2)
        self.assertFalse(cfg["openshell"]["gateway"]["enable_gateway_service_routing"])
        self.assertNotIn("auth", cfg["openshell"]["gateway"])

    def test_explicit_empty_alias_tables_skip_legacy_fallbacks(self):
        absent = config(render({"server": {"auth": {"allowUnauthenticatedUsers": True}}}))[
            "openshell"
        ]["gateway"]
        self.assertTrue(absent["auth"]["allow_unauthenticated_users"])

        partial = config(
            render(
                {
                    "server": {"auth": {"allowUnauthenticatedUsers": True}},
                    "gatewayConfig": {"openshell.gateway": {"log_level": "debug"}},
                }
            )
        )["openshell"]["gateway"]
        self.assertEqual(partial["log_level"], "debug")
        self.assertTrue(partial["auth"]["allow_unauthenticated_users"])

        table = config(
            render(
                {
                    "server": {"auth": {"allowUnauthenticatedUsers": True}},
                    "gatewayConfig": {"openshell.gateway.auth": {}},
                }
            )
        )["openshell"]["gateway"]
        self.assertNotIn("auth", table)

        oidc = config(
            render(
                {
                    "server": {"oidc": {"issuer": "https://issuer.example.com"}},
                    "gatewayConfig": {"openshell.gateway.oidc": {}},
                }
            )
        )["openshell"]["gateway"]
        self.assertNotIn("oidc", oidc)

        ocsf = config(
            render(
                {
                    "server": {
                        "ocsfLog": {
                            "enabled": True,
                            "path": "/tmp/gateway-ocsf.jsonl",
                        }
                    },
                    "gatewayConfig": {"openshell.gateway.ocsf_log": {}},
                }
            )
        )["openshell"]["gateway"]
        self.assertNotIn("ocsf_log", ocsf)

        vault = config(
            render(
                {
                    "server": {
                        "credentialDrivers": {
                            "vault": {"enabled": True, "address": "https://vault.example"}
                        }
                    },
                    "gatewayConfig": {"openshell.credential_drivers.vault": {}},
                }
            )
        )
        vault_table = vault.get("openshell", {}).get("credential_drivers", {}).get("vault", {})
        self.assertNotIn("address", vault_table)

    def test_legacy_k3s_upgrade_fixture_translates_and_preserves_overrides(self):
        fixture = yaml.safe_load(
            (
                Path(__file__).resolve().parents[2]
                / "tests/tmachine/ansible/playbooks/files/k3s-values-legacy-baseline.yaml"
            ).read_text()
        )
        values = {
            "gateway": {
                "listenAddress": "0.0.0.0",
                "image": {"tag": "tmachine", "pullPolicy": "Never"},
            },
            "sandboxRuntime": fixture["sandboxRuntime"],
            "supervisor": {
                "listenAddress": "0.0.0.0",
                "image": {"tag": "tmachine", "pullPolicy": "never"},
            },
            "server": {**fixture["server"], "hostGatewayIP": "10.0.2.15"},
            "podAnnotations": fixture["podAnnotations"],
            "pkiInitJob": fixture["pkiInitJob"],
        }
        docs = render(values)
        cfg = config(docs)
        self.assertEqual(
            cfg["openshell"]["drivers"]["kubernetes"]["host_gateway_ip"],
            "10.0.2.15",
        )
        self.assertTrue(cfg["openshell"]["gateway"]["auth"]["allow_unauthenticated_users"])
        annotations = resource(docs, "StatefulSet")["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual(annotations["openshell.ai/component-values-upgrade"], "baseline")
        self.assertEqual(
            resource(docs, "Job", "-certgen")["spec"]["activeDeadlineSeconds"],
            120,
        )
        gw_images = [
            c["image"]
            for c in resource(docs, "StatefulSet")["spec"]["template"]["spec"]["containers"]
        ]
        self.assertTrue(any(image.endswith(":tmachine") for image in gw_images))
        self.assertTrue(
            cfg["openshell"]["drivers"]["kubernetes"]["supervisor_image"].endswith(":tmachine")
        )

    def test_legacy_ocsf_and_rate_limit_numeric_strings_cast_without_coercing_canonical(self):
        legacy = config(
            render(
                {
                    "server": {
                        "ocsfLog": {
                            "enabled": True,
                            "path": "/tmp/gateway-ocsf.jsonl",
                            "queueCapacity": "20000",
                            "queueMaxBytes": "33554432",
                            "maxFiles": "14",
                        },
                        "grpcRateLimit": {"requests": "120", "windowSeconds": "60"},
                    }
                }
            )
        )["openshell"]["gateway"]
        self.assertEqual(legacy["ocsf_log"]["queue_capacity"], 20000)
        self.assertEqual(legacy["ocsf_log"]["queue_max_bytes"], 33554432)
        self.assertEqual(legacy["ocsf_log"]["max_files"], 14)
        self.assertEqual(legacy["grpc_rate_limit_requests"], 120)
        self.assertEqual(legacy["grpc_rate_limit_window_seconds"], 60)

        canonical = config(
            render(
                {
                    "gatewayConfig": {
                        "openshell.gateway": {
                            "grpc_rate_limit_requests": "120",
                            "grpc_rate_limit_window_seconds": "60",
                        },
                        "openshell.gateway.ocsf_log": {
                            "path": "/tmp/gateway-ocsf.jsonl",
                            "rotation": "daily",
                            "queue_capacity": "20000",
                            "queue_max_bytes": "33554432",
                            "max_files": "14",
                        },
                    }
                }
            )
        )["openshell"]["gateway"]
        self.assertEqual(canonical["ocsf_log"]["queue_capacity"], "20000")
        self.assertEqual(canonical["ocsf_log"]["queue_max_bytes"], "33554432")
        self.assertEqual(canonical["ocsf_log"]["max_files"], "14")
        self.assertEqual(canonical["grpc_rate_limit_requests"], "120")
        self.assertEqual(canonical["grpc_rate_limit_window_seconds"], "60")

    def test_oidc_ca_without_issuer_does_not_activate_oidc(self):
        docs = render({"gateway": {"oidc": {"caConfigMapName": "openshell-oidc-ca"}}})
        self.assertNotIn("oidc", config(docs)["openshell"]["gateway"])
        volumes = resource(docs, "StatefulSet")["spec"]["template"]["spec"].get("volumes") or []
        self.assertFalse(any(v.get("name") == "oidc-ca" for v in volumes))

    def test_oidc_issuer_and_ca_still_mounts(self):
        docs = render(
            {
                "server": {
                    "oidc": {
                        "issuer": "https://issuer.example.com",
                        "caConfigMapName": "openshell-oidc-ca",
                    }
                }
            }
        )
        oidc = config(docs)["openshell"]["gateway"]["oidc"]
        self.assertEqual(oidc["issuer"], "https://issuer.example.com")
        self.assertEqual(oidc["ca_bundle"], "/etc/openshell-tls/oidc-ca/ca.crt")
        volumes = resource(docs, "StatefulSet")["spec"]["template"]["spec"]["volumes"]
        self.assertTrue(any(v.get("name") == "oidc-ca" for v in volumes))

    def test_scc_overlay_omits_gateway_fsgroup(self):
        overlay = yaml.safe_load((CHART / "ci/values-openshift-scc.yaml").read_text())
        spec = resource(render(overlay), "StatefulSet")["spec"]["template"]["spec"]
        self.assertNotIn("fsGroup", (spec.get("securityContext") or {}))

    def test_escaped_dotted_gatewayconfig_set_flags(self):
        hostname = config(
            subprocess_render(
                [
                    "--set",
                    r"gatewayConfig.openshell\.gateway.service_hostname_format=hashed",
                ]
            )
        )["openshell"]["gateway"]
        self.assertEqual(hostname["service_hostname_format"], "hashed")
        host_ip = config(
            subprocess_render(
                [
                    "--set",
                    r"gatewayConfig.openshell\.drivers\.kubernetes.host_gateway_ip=192.0.2.8",
                ]
            )
        )["openshell"]["drivers"]["kubernetes"]
        self.assertEqual(host_ip["host_gateway_ip"], "192.0.2.8")


class InactiveLegacyAliases(unittest.TestCase):
    def test_canonical_runtime_settings_are_not_removed(self):
        values = {
            "gatewayConfig": {
                "openshell.gateway": {"name": "", "service_hostname_format": ""},
                "openshell.gateway.oidc": {"audience": "openshell-cli"},
                "openshell.gateway.otlp": {
                    "service_name": "production-gateway",
                    "agent": {"endpoint": "https://collector.example"},
                },
                "openshell.credential_drivers.vault": {
                    "address": "https://vault.example:8200",
                    "mount": "secret",
                },
            }
        }
        current = config(render(values))
        gateway = current["openshell"]["gateway"]
        self.assertEqual(gateway["name"], "")
        self.assertEqual(gateway["service_hostname_format"], "")
        self.assertEqual(gateway["oidc"]["audience"], "openshell-cli")
        self.assertEqual(gateway["otlp"], values["gatewayConfig"]["openshell.gateway.otlp"])
        self.assertEqual(current["openshell"]["credential_drivers"]["vault"]["mount"], "secret")

    def test_inactive_legacy_runtime_settings_are_omitted(self):
        values = {
            "server": {
                "name": "",
                "serviceHostnameFormat": "",
                "otlp": {"endpoint": "", "serviceName": "production-gateway"},
                "oidc": {
                    "issuer": "",
                    "audience": "openshell-cli",
                    "dangerouslyAllowInsecureHttp": False,
                    "jwksTtl": 3600,
                },
                "credentialDrivers": {
                    "vault": {
                        "enabled": False,
                        "mount": "secret",
                        "authMethod": "kubernetes",
                        "kvVersion": "2",
                    }
                },
            }
        }
        current = config(render(values))
        self.assertNotIn("oidc", current["openshell"]["gateway"])
        self.assertNotIn("otlp", current["openshell"]["gateway"])
        self.assertNotIn("vault", current["openshell"].get("credential_drivers", {}))
        self.assertNotIn("service_hostname_format", current["openshell"]["gateway"])


    def test_old_chart_defaults_reuse_values_shared_and_node_supervisor(self):
        # --reuse-values can supply defaults that predate the component fields.
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        for field in ("serviceAccount", "podLifecycle", "securityContext"):
            defaults["supervisor"].pop(field)
        old_values = yaml.safe_dump(defaults)
        examples = REPO / "examples/istio-sidecar"
        sidecar = yaml.safe_load((examples / "values.yaml").read_text())
        shared = yaml.safe_load((examples / "values-shared.yaml").read_text())
        node = merge_values(
            shared,
            {
                "gatewayConfig": {
                    "openshell.drivers.kubernetes": {"supervisor_topology": "node"}
                }
            },
        )
        expected_sc = {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        }
        expected_pod_sc = {
            "runAsNonRoot": True,
            "runAsUser": 65534,
            "runAsGroup": 65534,
            "fsGroup": 65534,
            "seccompProfile": {"type": "RuntimeDefault"},
        }
        for topology, overlay, kind in [
            ("gateway", merge_values(sidecar, shared), "Deployment"),
            ("node", merge_values(sidecar, node), "DaemonSet"),
        ]:
            with self.subTest(topology=topology):
                docs = render_replaced_values(old_values, overlay)
                workload = resource(docs, kind)
                pod = workload["spec"]["template"]["spec"]
                account = resource(docs, "ServiceAccount", "-supervisor")
                name = workload["metadata"]["name"]
                self.assertTrue(name.endswith("-supervisor"), name)
                self.assertEqual(pod["serviceAccountName"], name)
                self.assertEqual(account["metadata"]["name"], name)
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertFalse(account["automountServiceAccountToken"])
                self.assertEqual(pod["terminationGracePeriodSeconds"], 60)
                self.assertEqual(pod["securityContext"], expected_pod_sc)
                self.assertEqual(pod["containers"][0]["securityContext"], expected_sc)
                self.assertIsNotNone(pod["containers"][0]["securityContext"])
                shared_cfg = config(docs)["openshell"]["drivers"]["kubernetes"][
                    "shared_supervisor"
                ]
                self.assertEqual(shared_cfg["service_account_name"], name)
                self.assertTrue(shared_cfg["require_identity_token"])




    def test_legacy_and_canonical_keda_scaledobjects_match(self):
        keda = {
            "prometheus": {
                "serverAddress": "http://prometheus.monitoring.svc:9090"
            }
        }
        autoscaling = {
            "enabled": True,
            "provider": "keda",
            "minReplicas": 2,
            "maxReplicas": 4,
            "targetCPUUtilizationPercentage": 80,
            "targetMemoryAverageValue": "768Mi",
            "targetCapacityUtilizationPercentage": 75,
        }
        supervisor_as = {
            "enabled": True,
            "provider": "keda",
            "minReplicas": 2,
            "maxReplicas": 4,
            "targetMemoryAverageValue": "512Mi",
            "targetCapacityUtilizationPercentage": 75,
        }
        resources = {"requests": {"cpu": "250m", "memory": "512Mi"}}
        topology = {
            "gatewayConfig": {
                "openshell.drivers.kubernetes": {"supervisor_topology": "gateway"}
            }
        }
        legacy = {
            **topology,
            "workload": {"kind": "deployment"},
            "server": {"externalDbSecret": "pg", "disableTls": False},
            "resources": resources,
            "autoscaling": autoscaling,
            "supervisor": {"resources": resources, "autoscaling": supervisor_as},
            "keda": keda,
        }
        canonical = {
            **topology,
            "gateway": {
                "workload": {"kind": "deployment"},
                "externalDbSecret": "pg",
                "disableTls": False,
                "resources": resources,
                "autoscaling": autoscaling,
            },
            "supervisor": {"resources": resources, "autoscaling": supervisor_as},
            "keda": keda,
        }

        def scalers(docs):
            return comparable(
                [
                    d
                    for d in docs
                    if d.get("kind") in ("ScaledObject", "HorizontalPodAutoscaler")
                ]
            )

        self.assertEqual(scalers(render(legacy)), scalers(render(canonical)))
        self.assertEqual(len(scalers(render(canonical))), 2)
        self.assertTrue(
            all(d["kind"] == "ScaledObject" for d in scalers(render(canonical)))
        )

        mixed = dict(canonical)
        mixed["autoscaling"] = {"enabled": False, "provider": "hpa"}
        self.assertEqual(scalers(render(mixed)), scalers(render(canonical)))

        canonical_off = dict(canonical)
        canonical_off["gateway"] = dict(canonical["gateway"])
        canonical_off["gateway"]["autoscaling"] = {**autoscaling, "enabled": False}
        canonical_off["autoscaling"] = {**autoscaling, "enabled": True}
        kinds = {d["kind"] for d in scalers(render(canonical_off))}
        self.assertEqual(kinds, {"ScaledObject"})
        self.assertEqual(len(scalers(render(canonical_off))), 1)

        default_scalers = scalers(render({}))
        self.assertEqual(default_scalers, [])

        node = dict(canonical)
        node["gatewayConfig"] = {
            "openshell.drivers.kubernetes": {"supervisor_topology": "node"}
        }
        err = render(node, succeeds=False)
        self.assertIn(
            "supervisor.autoscaling.enabled requires supervisor_topology = gateway",
            err,
        )

        node_gateway = dict(canonical)
        node_gateway["gatewayConfig"] = node["gatewayConfig"]
        node_gateway["supervisor"] = {
            **canonical["supervisor"],
            "autoscaling": {**supervisor_as, "enabled": False},
        }
        node_scalers = scalers(render(node_gateway))
        self.assertEqual(len(node_scalers), 1)
        self.assertEqual(node_scalers[0]["kind"], "ScaledObject")
        self.assertEqual(
            node_scalers[0]["metadata"]["labels"]["app.kubernetes.io/component"],
            "gateway",
        )
        trigger_names = [
            t.get("name") for t in node_scalers[0]["spec"]["triggers"]
        ]
        self.assertIn("capacity", trigger_names)
        self.assertIn("membership-guard", trigger_names)


OLD_SHA = "90520bd80"
REPO = Path(__file__).resolve().parents[2]


def git_show(path):
    return subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{OLD_SHA}:{path}"],
        text=True,
    )


def merge_values(base, overlay):
    if isinstance(base, dict) and isinstance(overlay, dict):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = merge_values(merged[key], value) if key in merged else value
        return merged
    return overlay


def render_replaced_values(values_yaml, overlay):
    with tempfile.TemporaryDirectory() as directory:
        chart = Path(directory) / "chart"
        shutil.copytree(CHART, chart)
        (chart / "values.yaml").write_text(values_yaml)
        merged = merge_values(yaml.safe_load(values_yaml), overlay)
        return render(merged, chart=chart)


if __name__ == "__main__":
    unittest.main()
