# SPDX-License-Identifier: Apache-2.0
"""Conformance and live read-only invocation tests for standard/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STD_DIR = ROOT / "standard"
MANIFEST_PATH = STD_DIR / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


class StatusDockuriManifestTests(unittest.TestCase):
    def _assert_closed_schema(self, schema: object, path: str) -> None:
        self.assertIsInstance(schema, dict, f"{path}: schema must be an object")
        assert isinstance(schema, dict)
        stype = schema.get("type")
        if stype == "object":
            additional = schema.get("additionalProperties")
            self.assertIsNot(additional, True, f"{path}: additionalProperties=true is open")
            props = schema.get("properties")
            if isinstance(props, dict) and props:
                for key, sub in props.items():
                    self._assert_closed_schema(sub, f"{path}.properties.{key}")
            else:
                self.assertTrue(
                    additional is False or (isinstance(additional, dict) and bool(additional)),
                    f"{path}: object schema needs closed properties or typed additionalProperties",
                )
        elif stype == "array":
            items = schema.get("items")
            self.assertIsInstance(items, dict, f"{path}: array schema requires items object")
            self._assert_closed_schema(items, f"{path}.items")
        else:
            self.assertIsNotNone(stype, f"{path}: schema must declare type")

    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-status")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/status")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 3)
        self.assertEqual(len({op["id"] for op in ops}), 3)
        self.assertEqual(len({op["uri"] for op in ops}), 3)

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-status/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self._assert_closed_schema(op["outputSchema"], f"{op['id']}.outputSchema")

    def test_all_three_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        if str(STD_DIR) not in sys.path:
            sys.path.insert(0, str(STD_DIR))
        manifest = _load_strict(MANIFEST_PATH)
        ops_by_id = {op["id"]: op for op in manifest["operations"]}
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            mod_name = rel_path.removeprefix("standard/").removesuffix(".py")
            module = importlib.import_module(mod_name)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            self.assertTrue(set(op["inputSchema"]["required"]).issubset(params))
            self.assertTrue(set(op["inputSchema"]["properties"]).issubset(params))
            resolved[op["id"]] = target

        self.assertIsNone(resolved["status_self_test"]())
        res = resolved["status_validate_json"](
            {"schema": "wellmanifest.status/v1", "system_status": "operational"}
        )
        json_schema = ops_by_id["status_validate_json"]["outputSchema"]
        self.assertEqual(set(res), set(json_schema["required"]))
        self.assertIs(res["valid"], True)
        self.assertIn(res["system_status"], json_schema["properties"]["system_status"]["enum"])

        sample = {
            "schema": "wellmanifest.jsonl/candidate/v1",
            "recordType": "status.transition",
            "sequence": 1,
            "dsl": {
                "manifestId": "wellmanifest.status",
                "schemaRef": "schema://status",
                "grammarRef": "grammar://status",
            },
            "correlationId": "cycle:dockuri",
            "payload": {
                "cycleId": "cycle:dockuri",
                "profile": "autonomy-cycle/v1",
                "subjectRef": "task:demo",
                "from": "queued",
                "to": "running",
                "reasonCode": "WORK_STARTED",
                "summary": "started",
                "evidenceRefs": [],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            stream = Path(tmp) / "cycle.jsonl"
            stream.write_text(json.dumps(sample) + "\n", encoding="utf-8")
            out = resolved["status_validate_stream"](stream)
            self.assertEqual(out["cycle:dockuri|task:demo"], "running")
            self.assertTrue(all(isinstance(k, str) and isinstance(v, str) for k, v in out.items()))


if __name__ == "__main__":
    unittest.main()
