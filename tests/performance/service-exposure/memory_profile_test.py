# SPDX-License-Identifier: Apache-2.0
"""Check paired memory measurement arithmetic and rejection gates."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

import memory_profile as memory


class MemoryProfileTests(unittest.TestCase):
    def fixture(self, root, scale=1):
        root.mkdir()
        contract = dict.fromkeys(memory.CONDITIONS, 1)
        contract.update(
            instrumentation="none",
            source_archive_sha256="a" * 64,
            gateway_image_digest="sha256:" + "b" * 64,
            supervisor_image_digest="sha256:" + "c" * 64,
        )
        self.save(root / "memory-run.json", contract)
        records = [
            {
                "component": component,
                "pod": component,
                "container": container,
                "uid": component + "-uid",
                "restarts": 0,
                "resources": {"limits": {"memory": "4Gi"}},
                "image_id": contract[component + "_image_digest"],
            }
            for container, component in memory.COMPONENTS.items()
        ]
        self.save(root / "memory-steady.json", {"phase": "steady", "records": records})
        summary = {
            "measurement_errors": [],
            "measurement_window": {"start": 0, "end": 2},
            "resources": {
                f"{component}/total/cpu_cores": {"p95": 1}
                for component in memory.COMPONENTS.values()
            },
        }
        self.save(root / "logging-summary.json", summary)
        self.save(root / "qualification-checks.json", {"qualified": True})
        samples = []
        for at in range(3):
            pods = [
                {
                    "name": r["pod"],
                    "uid": r["uid"],
                    "containers": [
                        {
                            "name": r["container"],
                            "restarts": 0,
                            "imageID": r["image_id"],
                            "resources": r["resources"],
                        }
                    ],
                }
                for r in records
            ]
            lines = []
            for index, r in enumerate(records):
                for metric in (
                    "container_memory_rss",
                    "container_memory_working_set_bytes",
                    "container_memory_cache",
                ):
                    # Peaks alternate: combined is always 110, not 100 + 100.
                    value = (100 if (at + index) % 2 else 10) * scale * 1048576
                    lines.append(
                        f'{metric}{{pod="{r["pod"]}",container="{r["container"]}"}} {value}'
                    )
            samples.append({"at": at, "pods": pods, "nodes": [{"metrics": lines}]})
        (root / "resource-series.jsonl").write_text(
            "".join(json.dumps(s) + "\n" for s in samples)
        )
        return contract

    @staticmethod
    def save(path, value):
        path.write_text(json.dumps(value))

    def test_kernel_memory_units_are_bytes(self):
        self.assertEqual(
            memory.parse_kib("Name:\tgateway\nRss:\t12 kB\nPss: 7 kB\n"),
            {"Rss_bytes": 12288, "Pss_bytes": 7168},
        )
        with self.assertRaises(ValueError):
            memory.parse_kib("permission denied")

    def test_combined_memory_uses_each_sample_and_keeps_both_components(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "a", Path(directory) / "b"
            self.fixture(a)
            self.fixture(b, 2)
            result = memory.compare(a, b)
            self.assertTrue(result["qualified"])
            self.assertEqual(set(result["components"]), {"gateway", "supervisor"})
            self.assertEqual(result["combined_memory"]["rss_mib"]["before"]["p95"], 110)
            self.assertEqual(result["combined_memory"]["rss_mib"]["p95_change"], 110)

    def test_mismatched_conditions_and_profiler_overhead_are_rejected(self):
        for field, value in [
            ("clients_per_sandbox", 2),
            ("instrumentation", "heaptrack"),
        ]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                a, b = Path(directory) / "a", Path(directory) / "b"
                contract = self.fixture(a)
                self.fixture(b)
                if field == "instrumentation":
                    contract[field] = value
                    self.save(b / "memory-run.json", contract)
                contract[field] = value
                self.save(a / "memory-run.json", contract)
                with self.assertRaises(ValueError):
                    memory.compare(a, b)

    def test_replica_resources_and_image_mismatch_are_rejected(self):
        for change in ("resources", "image_id", "replica"):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                a, b = Path(directory) / "a", Path(directory) / "b"
                self.fixture(a)
                self.fixture(b)
                snapshot = memory.read(b / "memory-steady.json")
                if change == "replica":
                    snapshot["records"].append(copy.deepcopy(snapshot["records"][0]))
                else:
                    snapshot["records"][0][change] = (
                        {} if change == "resources" else "sha256:" + "d" * 64
                    )
                self.save(b / "memory-steady.json", snapshot)
                with self.assertRaises(ValueError):
                    memory.compare(a, b)

    def test_restarts_and_missing_samples_are_rejected(self):
        for change in (
            "restart",
            "missing",
            "replacement",
            "resources",
            "nan",
            "negative",
        ):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                a, b = Path(directory) / "a", Path(directory) / "b"
                self.fixture(a)
                self.fixture(b)
                path = b / "resource-series.jsonl"
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                if change == "restart":
                    rows[1]["pods"][0]["containers"][0]["restarts"] = 1
                elif change == "missing":
                    rows[1]["nodes"] = []
                elif change == "replacement":
                    rows[1]["pods"][0]["uid"] = "replacement"
                elif change == "resources":
                    rows[1]["pods"][0]["containers"][0]["resources"] = {}
                else:
                    line = rows[1]["nodes"][0]["metrics"][0]
                    rows[1]["nodes"][0]["metrics"][0] = line.rsplit(" ", 1)[0] + (
                        " NaN" if change == "nan" else " -1"
                    )
                path.write_text("".join(json.dumps(r) + "\n" for r in rows))
                with self.assertRaises(ValueError):
                    memory.compare(a, b)

    def test_failed_logging_gate_and_uncontrolled_logs_do_not_qualify(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "a", Path(directory) / "b"
            contract = self.fixture(a)
            self.fixture(b)
            self.save(
                b / "qualification-checks.json",
                {"qualified": False, "failed_gate": "drops"},
            )
            self.assertFalse(memory.compare(a, b)["qualified"])
            self.save(b / "qualification-checks.json", {"qualified": True})
            contract["log_rate_per_sandbox"] = None
            self.save(a / "memory-run.json", contract)
            self.save(b / "memory-run.json", contract)
            result = memory.compare(a, b)
            self.assertFalse(result["qualified"])
            self.assertFalse(result["log_input_controlled"])


if __name__ == "__main__":
    unittest.main()
