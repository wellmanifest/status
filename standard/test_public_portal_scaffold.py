from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from standard.public_portal_scaffold import (
    CONFIG_SCHEMA,
    PORTAL_SCHEMA,
    build_anonflow_incident_payload,
    evaluate_status_portals_for_incidents,
    main as scaffold_main,
    probe_status_portal_health,
    render_portal_files,
    validate_config,
    write_portal,
)


def _sample_config() -> dict:
    return {
        "schema": CONFIG_SCHEMA,
        "service": "example-public-status",
        "brand": "Example",
        "eyebrow": "EXAMPLE PLATFORM",
        "title": "Status usług",
        "intro": "Publiczny widok dostępności usług Example.",
        "domain": "status.example.org",
        "parent_domain": "example.org",
        "accent_color": "#22d3c5",
        "footer_links": [
            {"label": "Portal główny", "url": "https://example.org/"},
        ],
        "targets": [
            {
                "id": "example-org",
                "repository": "example/web",
                "label": "Example Web",
                "domain": "example.org",
                "url": "https://example.org/",
            },
            {
                "id": "status-example-org",
                "repository": "example/status",
                "label": "Status",
                "domain": "status.example.org",
                "url": "https://status.example.org/health.php",
                "self": True,
                "verification": {"mode": "json_subset"},
            },
        ],
    }


class PublicPortalScaffoldTests(unittest.TestCase):
    def test_valid_render_headers_and_check_mode(self) -> None:
        cfg = _sample_config()
        files, fp = render_portal_files(cfg)
        self.assertEqual(len(fp), 64)

        index_html = files["index.php"].decode("utf-8")
        self.assertIn("default-src 'self'", index_html)
        self.assertIn("frame-ancestors 'none'", index_html)
        self.assertIn("X-Frame-Options: DENY", index_html)
        self.assertIn("Strict-Transport-Security: max-age=31536000", index_html)
        self.assertNotIn("<script>", index_html)

        htaccess = files[".htaccess"].decode("utf-8")
        self.assertIn("RewriteRule ^status\\.json$ health.php [L]", htaccess)
        self.assertIn('Header always set Strict-Transport-Security "max-age=31536000"', htaccess)
        self.assertNotIn("expr=%{HTTPS}", htaccess)

        health_php = files["health.php"].decode("utf-8")
        self.assertIn("CURLOPT_SSL_VERIFYPEER => true", health_php)
        self.assertIn("CURLOPT_PROTOCOLS => CURLPROTO_HTTPS", health_php)
        self.assertIn("Strict-Transport-Security: max-age=31536000", health_php)
        self.assertIn(PORTAL_SCHEMA, health_php)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "targets.json"
            out_dir = root / "out"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            written_fp = write_portal(cfg_path, out_dir)
            self.assertEqual(written_fp, fp)
            self.assertEqual(write_portal(cfg_path, out_dir, check_only=True), fp)

            if shutil.which("php"):
                for php_file in ("index.php", "health.php"):
                    proc = subprocess.run(
                        ["php", "-l", str(out_dir / php_file)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_rejects_ssrf_and_invalid_targets(self) -> None:
        for bad_url in (
            "http://example.org/",
            "https://127.0.0.1/",
            "https://localhost/health",
            "https://user:pass@example.org/",
            "https://example.org/#frag",
        ):
            cfg = _sample_config()
            cfg["targets"][0]["url"] = bad_url
            with self.assertRaises(ValueError, msg=bad_url):
                validate_config(cfg)

        cfg_no_self = _sample_config()
        cfg_no_self["targets"][1]["self"] = False
        with self.assertRaises(ValueError):
            validate_config(cfg_no_self)

    def test_anonflow_incident_payload_redacts_secrets_and_sets_no_authority(self) -> None:
        payload = build_anonflow_incident_payload(
            recipient="local.operator",
            title="Wykryto braki nagłówków bezpieczeństwa",
            message="Raport pasywny pentests wykazał ostrzeżenia HSTS/CSP na domenach testowych.",
            affected_domains=["onitok.com", "onitok.net"],
            report_sha256="0" * 64,
            severity="medium",
            vault_refs=["plesk-runtime"],
        )
        self.assertEqual(payload["purpose"], "tellmesh")
        self.assertEqual(payload["context"]["source_ref"], "wellmanifest.status/public-portal/v1")
        self.assertEqual(payload["context"]["snapshot_ref"], "sha256:" + "0" * 64)
        self.assertEqual(len(payload["prompt"]["choices"]), 3)
        self.assertTrue(
            set(payload["context"].keys()).issubset(
                {"ticket_ref", "flow_ref", "operation_ref", "resource_ref", "protected_owner_ref", "source_ref", "snapshot_ref"}
            )
        )

        with self.assertRaises(ValueError):
            build_anonflow_incident_payload(
                recipient="local.operator",
                title="Leak test",
                message="token ghp_1234567890abcdefghij",
                affected_domains=["example.org"],
                report_sha256="0" * 64,
            )

    def test_probe_status_portal_health_rejects_non_https(self) -> None:
        for bad_url in ("http://status.example.org/health.php", "file:///etc/passwd"):
            with self.assertRaises(ValueError, msg=bad_url):
                probe_status_portal_health(bad_url)

    def test_watch_health_all_ok_emits_no_alert(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        body = json.dumps(
            {
                "ok": True,
                "status": "healthy",
                "release_fingerprint": "a" * 64,
                "summary": {"healthy": 2, "total": 2},
                "services": [
                    {"id": "web", "domain": "example.org", "status": 200, "ok": True, "error": None},
                    {"id": "self", "domain": "status.example.org", "status": 200, "ok": True, "error": None},
                ],
            }
        ).encode("utf-8")
        res = evaluate_status_portals_for_incidents(
            ["https://status.example.org/health.php"],
            fetcher=lambda _url, _timeout: (200, body),
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["healthy_portals"], 1)
        self.assertEqual(res["total_portals"], 1)
        self.assertIsNone(res["anonflow_alert"])

        buf = io.StringIO()
        with mock.patch("standard.public_portal_scaffold._default_https_fetcher", return_value=(200, body)):
            with redirect_stdout(buf):
                rc = scaffold_main(["--watch-health", "https://status.example.org/health.php"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "ok")

    def test_watch_health_degraded_target_builds_secret_free_anonflow_alert(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        degraded_body = json.dumps(
            {
                "ok": False,
                "status": "degraded",
                "release_fingerprint": "b" * 64,
                "summary": {"healthy": 1, "total": 2},
                "services": [
                    {"id": "web", "domain": "example.org", "status": 502, "ok": False, "error": "bad gateway"},
                    {"id": "self", "domain": "status.example.org", "status": 200, "ok": True, "error": None},
                ],
            }
        ).encode("utf-8")

        def fake_fetch(url: str, _timeout: float) -> tuple[int, bytes]:
            if "down.example.net" in url:
                return 503, b'{"ok":false,"status":"degraded","summary":{"healthy":0,"total":1},"services":[]}'
            return 200, degraded_body

        res = evaluate_status_portals_for_incidents(
            ["https://status.example.org/health.php", "https://status.down.example.net/health.php"],
            fetcher=fake_fetch,
        )
        self.assertEqual(res["status"], "incident")
        self.assertEqual(res["healthy_portals"], 0)
        self.assertEqual(len(res["incidents"]), 2)
        alert = res["anonflow_alert"]
        self.assertIsNotNone(alert)
        self.assertEqual(alert["purpose"], "tellmesh")
        self.assertEqual(alert["context"]["source_ref"], "wellmanifest.status/public-portal/v1")
        self.assertIn("example.org", alert["prompt"]["message"])
        self.assertIn("status.down.example.net", alert["prompt"]["message"])

        with tempfile.TemporaryDirectory() as tmp:
            alert_path = Path(tmp) / "alert.json"
            buf = io.StringIO()
            with mock.patch("standard.public_portal_scaffold._default_https_fetcher", side_effect=fake_fetch):
                with redirect_stdout(buf):
                    rc = scaffold_main(
                        [
                            "--watch-health",
                            "https://status.example.org/health.php",
                            "https://status.down.example.net/health.php",
                            "--alert-out",
                            str(alert_path),
                        ]
                    )
            self.assertEqual(rc, 2)
            self.assertTrue(alert_path.is_file())
            saved = json.loads(alert_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["purpose"], "tellmesh")
            self.assertEqual(alert_path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
