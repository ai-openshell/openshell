# SPDX-License-Identifier: Apache-2.0
"""Local checks for log stream framing and cross-sandbox response validation."""

import unittest

from logging_probe import check_stream_history, decode_messages, dns_denials, history


class LogFramingTests(unittest.TestCase):
    def denial(self):
        return {
            "sandboxId": "expected",
            "source": "sandbox",
            "target": "ocsf",
            "level": "OCSF",
            "provenance": "SANDBOX_LOG_PROVENANCE_LIVE",
            "eventTime": "2026-12-08T12:00:00Z",
            "message": "NET:REFUSE [MED] DENIED probe.invalid [reason:policy_dns_ineligible]",
        }

    def test_ocsf_marker_alone_does_not_establish_the_expected_decision(self):
        unrelated = self.denial() | {"message": "CONFIG:OBSERVATION probe.invalid"}
        with self.assertRaisesRegex(AssertionError, "policy denial missing"):
            dns_denials([unrelated], "expected", "probe")
        expected = self.denial()
        self.assertEqual(
            dns_denials([unrelated, expected], "expected", "probe"), [expected]
        )

    def test_expected_decision_must_have_trusted_identity_and_ocsf_envelope(self):
        for changed in (
            {"sandboxId": "other"},
            {"target": "ordinary-tracing"},
            {"level": "INFO"},
            {"provenance": "SANDBOX_LOG_PROVENANCE_RECOVERED_UNVERIFIED"},
        ):
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                dns_denials([self.denial() | changed], "expected", "probe")

    def test_history_stream_consistency_rejects_changed_event_fields(self):
        record = self.denial()

        class Client:
            def __init__(self, logs):
                self.logs = logs

            def request(self, *_args):
                return [{"logs": self.logs}], 0.1

        check_stream_history(Client([record]), {}, [record])
        with self.assertRaisesRegex(AssertionError, "record mismatch"):
            check_stream_history(
                Client([record | {"eventTime": "2026-12-08T12:00:01Z"}]), {}, [record]
            )

    def test_legacy_baseline_allows_absent_provenance_only_when_explicit(self):
        from logging_probe import is_live

        self.assertFalse(is_live({}))
        self.assertTrue(is_live({}, legacy_provenance=True))
        self.assertFalse(
            is_live(
                {"provenance": "SANDBOX_LOG_PROVENANCE_RECOVERED_UNVERIFIED"},
                legacy_provenance=True,
            )
        )
        record = {
            "sandboxId": "expected",
            "source": "sandbox",
            "eventTime": "2026-12-08T12:00:00Z",
        }

        class Client:
            endpoint = "fixture"

            def request(self, *_args):
                return [{"logs": [record]}], 0.1

        with self.assertRaisesRegex(AssertionError, "Unexpected log provenance"):
            history(Client(), "team-a/sandbox", "expected")
        result = history(Client(), "team-a/sandbox", "expected", legacy_provenance=True)
        self.assertEqual(result["provenance_counts"], {"ABSENT_LEGACY": 1})

    def test_concatenated_messages_with_escaped_newlines(self):
        self.assertEqual(
            decode_messages(' {"log":{"message":"one\\ntwo"}}\n\n{"cursor":"c"} '),
            [{"log": {"message": "one\ntwo"}}, {"cursor": "c"}],
        )

    def test_partial_message_is_rejected(self):
        with self.assertRaises(ValueError):
            decode_messages('{"log":')

    def test_history_rejects_another_sandbox(self):
        record = {
            "sandboxId": "different",
            "source": "sandbox",
            "provenance": "SANDBOX_LOG_PROVENANCE_LIVE",
            "eventTime": "2026-12-07T12:00:00Z",
        }

        class Client:
            endpoint = "fixture"

            def request(self, *_args):
                return [{"logs": [record]}], 0.1

        with self.assertRaisesRegex(AssertionError, "Cross-sandbox"):
            history(Client(), "team-a/sandbox", "expected")

    def test_history_compares_fractional_timestamps_chronologically(self):
        record = {
            "sandboxId": "expected",
            "source": "sandbox",
            "provenance": "SANDBOX_LOG_PROVENANCE_LIVE",
        }

        class Client:
            endpoint = "fixture"

            def request(self, *_args):
                return [
                    {
                        "logs": [
                            record | {"eventTime": timestamp}
                            for timestamp in (
                                "2026-12-07T12:00:00.100Z",
                                "2026-12-07T12:00:00.100001Z",
                            )
                        ]
                    }
                ], 0.1

        self.assertEqual(
            history(Client(), "team-a/sandbox", "expected")["event_time_regressions"], 0
        )

    def test_recovered_history_requires_explicit_opt_in_and_keeps_its_label(self):
        record = {
            "sandboxId": "expected",
            "source": "sandbox",
            "provenance": "SANDBOX_LOG_PROVENANCE_RECOVERED_UNVERIFIED",
            "eventTime": "2026-12-07T12:00:00Z",
        }

        class Client:
            endpoint = "fixture"

            def request(self, *_args):
                return [{"logs": [record]}], 0.1

        with self.assertRaisesRegex(AssertionError, "Unexpected log provenance"):
            history(Client(), "team-a/sandbox", "expected")
        result = history(Client(), "team-a/sandbox", "expected", allow_recovered=True)
        self.assertEqual(
            result["provenance_counts"],
            {"SANDBOX_LOG_PROVENANCE_RECOVERED_UNVERIFIED": 1},
        )


class LoggingAggregateTests(unittest.TestCase):
    def test_legacy_counter_report_ignores_prometheus_type_metadata(self):
        from logging_report import counters

        self.assertEqual(
            counters(
                [
                    "# TYPE openshell_log_forward_submitted_total counter",
                    'openshell_log_forward_submitted_total{kind="log"} 42',
                    "# TYPE openshell_supervisor_log_append_duration_seconds histogram",
                    "openshell_supervisor_log_append_duration_seconds_count 42",
                    "openshell_supervisor_sandboxes_managed 25",
                ]
            ),
            {'openshell_log_forward_submitted_total{kind="log"}': 42},
        )

    def test_replica_totals_preserve_histogram_buckets_and_managed_counts(self):
        from logging_metrics import summarize

        def sample(at, a, b):
            def lines(value):
                return [
                    "# TYPE openshell_log_forward_records_total counter",
                    f'openshell_log_forward_records_total{{kind="log",outcome="acknowledged"}} {value}',
                    "# TYPE openshell_log_forward_duration_seconds histogram",
                    f'openshell_log_forward_duration_seconds_bucket{{le="1"}} {value}',
                    f"openshell_log_forward_duration_seconds_count {value}",
                    f"openshell_log_forward_duration_seconds_sum {value / 2}",
                    "# TYPE openshell_supervisor_sandboxes_managed gauge",
                    "openshell_supervisor_sandboxes_managed 125",
                ]

            return {"at": at, "logging": {"a": lines(a), "b": lines(b)}}

        summary = summarize([sample(10, 20, 10), sample(20, 50, 30)])
        counters = summary["counter_totals"]
        self.assertEqual(
            counters['openshell_log_forward_duration_seconds_bucket{le="1"}'], 50
        )
        self.assertEqual(counters["openshell_log_forward_duration_seconds_sum"], 25)
        self.assertEqual(
            summary["counter_rates_per_second"][
                "openshell_log_forward_duration_seconds_count"
            ],
            5,
        )
        self.assertEqual(
            summary["gauge_totals"]["openshell_supervisor_sandboxes_managed"]["last"],
            250,
        )

    def test_counter_resets_are_rejected_and_summary_quantiles_are_not_summed(self):
        from logging_metrics import parse, summarize

        _, gauges = parse(["# TYPE old summary", 'old{quantile="0.95"} 2'])
        self.assertEqual(gauges, {})
        with self.assertRaisesRegex(ValueError, "counter reset"):
            summarize(
                [
                    {"at": 1, "logging": {"a": ["counter_total 5"]}},
                    {"at": 2, "logging": {"a": ["counter_total 2"]}},
                ]
            )

    def test_metric_targets_include_gateway_and_supervisor_with_named_ports(self):
        from telemetry import logging_metric_lines, logging_targets

        def pod(name, container, port):
            return {
                "metadata": {"name": name},
                "spec": {
                    "containers": [
                        {
                            "name": container,
                            "ports": [{"name": "metrics", "containerPort": port}],
                        }
                    ]
                },
            }

        self.assertEqual(
            logging_targets(
                [pod("gw", "openshell-gateway", 9090), pod("sup", "supervisor", 9091)]
            ),
            {"gw": 9090, "sup": 9091},
        )
        self.assertEqual(
            logging_metric_lines(
                "# TYPE openshell_log_forward_duration_seconds histogram\nopenshell_log_forward_duration_seconds_count 2\nother 5"
            ),
            [
                "# TYPE openshell_log_forward_duration_seconds histogram",
                "openshell_log_forward_duration_seconds_count 2",
            ],
        )


if __name__ == "__main__":
    unittest.main()
