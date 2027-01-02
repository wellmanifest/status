#!/usr/bin/env python3
"""Reusable generator and verifier for hardened public status.* portals.

Generalizes https://status.subactor.com/ (subactor.public-project-status/v2) into
the wellmanifest.status/public-portal/v1 profile with:
- fixed-allowlist SSRF-safe GET-only HTTPS probing
- deterministic SHA-256 release_fingerprint over the 5 deployed files
- strict browser security headers (HSTS, CSP default-src 'self', nosniff, DENY)
- dual /health.php and /status.json endpoints (via Apache rewrite)
- secret-free anonflow.interaction/v2 incident alert builder (authority: false)
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import html
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import uuid

PORTAL_SCHEMA = "wellmanifest.status/public-portal/v1"
CONFIG_SCHEMA = "wellmanifest.status/public-portal-targets/v1"
RELEASE_FILES = (".htaccess", "app.js", "health.php", "index.php", "style.css")

_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_SECRET_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{16,}|pa_at_[A-Za-z0-9_-]{8,}|lk_svc_[A-Za-z0-9_-]{8,}|"
    r"sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]{12,})",
    re.IGNORECASE,
)


def _validate_public_https_url(raw_url: str, *, field_name: str) -> str:
    url = str(raw_url or "").strip()
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"{field_name}: only https:// URLs are allowed: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name}: embedded credentials are forbidden: {url!r}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(f"{field_name}: missing hostname in {url!r}")
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".invalid")):
        raise ValueError(f"{field_name}: non-public hostname rejected: {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"{field_name}: IP literal targets are rejected (use public DNS): {host!r}")
    if not _DOMAIN_RE.match(host):
        raise ValueError(f"{field_name}: invalid DNS hostname: {host!r}")
    if parsed.fragment:
        raise ValueError(f"{field_name}: URL fragments are not allowed: {url!r}")
    return url


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(config, dict):
        raise ValueError("config root must be a JSON object")
    if config.get("schema") != CONFIG_SCHEMA:
        raise ValueError(f"schema must be {CONFIG_SCHEMA!r}")
    service = str(config.get("service") or "")
    if not _SERVICE_RE.match(service):
        raise ValueError(f"invalid service identifier: {service!r}")
    for key in ("brand", "eyebrow", "title", "intro"):
        val = str(config.get(key) or "").strip()
        if not val:
            raise ValueError(f"missing required text field: {key}")
    domain = str(config.get("domain") or "").lower()
    parent_domain = str(config.get("parent_domain") or "").lower()
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"invalid domain: {domain!r}")
    if not _DOMAIN_RE.match(parent_domain):
        raise ValueError(f"invalid parent_domain: {parent_domain!r}")
    accent = str(config.get("accent_color") or "#62a8ff")
    if not _HEX_COLOR_RE.match(accent):
        raise ValueError(f"invalid accent_color: {accent!r}")

    raw_footer = config.get("footer_links") or []
    if not isinstance(raw_footer, list):
        raise ValueError("footer_links must be a list")
    footer_links: list[dict[str, str]] = []
    for idx, item in enumerate(raw_footer):
        if not isinstance(item, dict):
            raise ValueError(f"footer_links[{idx}] must be an object")
        label = str(item.get("label") or "").strip()
        url = _validate_public_https_url(str(item.get("url") or ""), field_name=f"footer_links[{idx}].url")
        if not label:
            raise ValueError(f"footer_links[{idx}].label must be non-empty")
        footer_links.append({"label": label, "url": url})

    raw_targets = config.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("targets must be a non-empty list")

    seen_ids: set[str] = set()
    self_count = 0
    targets: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_targets):
        if not isinstance(item, dict):
            raise ValueError(f"targets[{idx}] must be an object")
        tid = str(item.get("id") or "")
        if not _ID_RE.match(tid):
            raise ValueError(f"targets[{idx}].id invalid: {tid!r}")
        if tid in seen_ids:
            raise ValueError(f"duplicate target id: {tid!r}")
        seen_ids.add(tid)
        t_domain = str(item.get("domain") or "").lower()
        if not _DOMAIN_RE.match(t_domain):
            raise ValueError(f"targets[{idx}].domain invalid: {t_domain!r}")
        t_url = _validate_public_https_url(str(item.get("url") or ""), field_name=f"targets[{idx}].url")
        t_label = str(item.get("label") or "").strip()
        if not t_label:
            raise ValueError(f"targets[{idx}].label must be non-empty")
        is_self = bool(item.get("self", False))
        if is_self:
            self_count += 1
        entry: dict[str, Any] = {
            "id": tid,
            "repository": str(item.get("repository") or tid).strip(),
            "label": t_label,
            "domain": t_domain,
            "url": t_url,
            "self": is_self,
        }
        if "accepted_statuses" in item and item["accepted_statuses"] is not None:
            statuses = item["accepted_statuses"]
            if not isinstance(statuses, list) or not statuses or not all(
                isinstance(s, int) and not isinstance(s, bool) and 100 <= s <= 599 for s in statuses
            ):
                raise ValueError(f"targets[{idx}].accepted_statuses must be ints 100..599")
            entry["accepted_statuses"] = list(statuses)
        if "verification" in item and item["verification"] is not None:
            ver = item["verification"]
            if not isinstance(ver, dict) or ver.get("mode") not in ("status", "json_subset"):
                raise ValueError(f"targets[{idx}].verification.mode must be 'status' or 'json_subset'")
            ver_out: dict[str, Any] = {"mode": ver["mode"]}
            if "expected" in ver and ver["expected"] is not None:
                if not isinstance(ver["expected"], dict):
                    raise ValueError(f"targets[{idx}].verification.expected must be an object")
                ver_out["expected"] = dict(ver["expected"])
            entry["verification"] = ver_out
        targets.append(entry)

    if self_count != 1:
        raise ValueError(f"targets must declare exactly one self=true entry (got {self_count})")

    return {
        "schema": CONFIG_SCHEMA,
        "service": service,
        "brand": str(config["brand"]).strip(),
        "eyebrow": str(config["eyebrow"]).strip(),
        "title": str(config["title"]).strip(),
        "intro": str(config["intro"]).strip(),
        "domain": domain,
        "parent_domain": parent_domain,
        "accent_color": accent,
        "footer_links": footer_links,
        "targets": targets,
    }


def _php_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        return f"'{escaped}'"
    if isinstance(value, list):
        return "[" + ", ".join(_php_scalar(v) for v in value) + "]"
    if isinstance(value, dict):
        items = [f"{_php_scalar(str(k))} => {_php_scalar(v)}" for k, v in value.items()]
        return "[" + ", ".join(items) + "]"
    raise TypeError(f"Unsupported PHP literal type: {type(value).__name__}")


def _render_htaccess() -> str:
    return """DirectoryIndex index.php

<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteRule ^status\\.json$ health.php [L]
</IfModule>

<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "no-referrer"
  Header always set X-Frame-Options "DENY"
  Header always set X-Robots-Tag "noindex, nofollow"
  Header always set Strict-Transport-Security "max-age=31536000"
  Header always unset X-Powered-By
</IfModule>
"""


def _render_health_php(cfg: dict[str, Any]) -> str:
    targets_php = ",\n".join(f"    {_php_scalar(t)}" for t in cfg["targets"])
    service_php = _php_scalar(cfg["service"])
    schema_php = _php_scalar(PORTAL_SCHEMA)
    return f"""<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
header('Strict-Transport-Security: max-age=31536000');
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
header_remove('X-Powered-By');

$releaseFiles = ['.htaccess', 'app.js', 'health.php', 'index.php', 'style.css'];

function releaseFingerprint(string $directory, array $files): ?string
{{
    $context = hash_init('sha256');
    foreach ($files as $relativePath) {{
        $path = $directory . DIRECTORY_SEPARATOR . $relativePath;
        if (!is_file($path)) {{
            return null;
        }}
        $fileHash = hash_file('sha256', $path);
        if ($fileHash === false) {{
            return null;
        }}
        hash_update($context, $relativePath . "\\0" . $fileHash . "\\n");
    }}
    return hash_final($context);
}}

$releaseFingerprint = releaseFingerprint(__DIR__, $releaseFiles);

// Fixed public HTTPS allowlist only. Request parameters are ignored (SSRF-safe).
$targets = [
{targets_php}
];

function normalizedError(int $errno, int $status, ?array $acceptedStatuses = null): ?string
{{
    if ($errno === 0) {{
        $accepted = $acceptedStatuses === null
            ? $status >= 200 && $status < 400
            : in_array($status, $acceptedStatuses, true);
        return $accepted ? null : 'http_' . $status;
    }}
    if ($errno === 28) {{
        return 'timeout';
    }}
    if (in_array($errno, [35, 58, 60], true)) {{
        return 'tls_error';
    }}
    return 'unreachable';
}}

function sameHostTrailingSlashUrl(string $originalUrl, int $status, ?string $locationHeader): ?string
{{
    if (!in_array($status, [301, 308], true) || !$locationHeader) {{
        return null;
    }}
    $base = parse_url($originalUrl);
    if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {{
        return null;
    }}
    $resolved = parse_url(str_starts_with($locationHeader, 'http')
        ? $locationHeader
        : ($base['scheme'] . '://' . $base['host']
            . (isset($base['port']) ? ':' . $base['port'] : '')
            . (str_starts_with($locationHeader, '/')
                ? $locationHeader
                : (rtrim(dirname($base['path'] ?? '/'), '/') . '/' . $locationHeader))));
    if (!is_array($resolved) || ($resolved['host'] ?? '') !== $base['host']) {{
        return null;
    }}
    if (($resolved['scheme'] ?? '') !== 'https') {{
        return null;
    }}
    $fromPath = $base['path'] ?? '';
    $toPath = $resolved['path'] ?? '';
    if ($toPath !== $fromPath . '/' && $toPath !== rtrim($fromPath, '/') . '/') {{
        return null;
    }}
    return $base['scheme'] . '://' . $base['host']
        . (isset($base['port']) ? ':' . $base['port'] : '')
        . $toPath
        . (isset($resolved['query']) ? '?' . $resolved['query'] : '');
}}

function probeUrl(string $url): array
{{
    $handle = curl_init($url);
    curl_setopt_array($handle, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_NOBODY => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HEADER => true,
        CURLOPT_CONNECTTIMEOUT_MS => 2500,
        CURLOPT_TIMEOUT_MS => 4000,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_USERAGENT => 'WellManifest Public Status/1.0',
    ]);
    $raw = curl_exec($handle);
    $errno = curl_errno($handle);
    $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
    $headerSize = (int) curl_getinfo($handle, CURLINFO_HEADER_SIZE);
    $latencyMs = (int) round(((float) curl_getinfo($handle, CURLINFO_TOTAL_TIME)) * 1000);
    $headerBlob = is_string($raw) ? substr($raw, 0, $headerSize) : '';
    $body = is_string($raw) ? substr($raw, $headerSize) : null;
    $location = null;
    if (preg_match('/^Location:\\s*(.+)$/mi', $headerBlob, $match) === 1) {{
        $location = trim($match[1]);
    }}
    curl_close($handle);

    $follow = sameHostTrailingSlashUrl($url, $status, $location);
    if ($follow !== null && $errno === 0) {{
        $second = probeUrl($follow);
        if (($second['errno'] ?? 1) === 0) {{
            return $second;
        }}
    }}

    return [
        'status' => $status,
        'errno' => $errno,
        'latency_ms' => $latencyMs,
        'body' => $body,
    ];
}}

$probes = [];
if (!function_exists('curl_init')) {{
    foreach ($targets as $target) {{
        $self = (bool) ($target['self'] ?? false);
        $probes[$target['id']] = [
            'status' => $self ? 200 : 0,
            'ok' => $self,
            'latency_ms' => 0,
            'body' => null,
            'error' => $self ? null : 'probe_unavailable',
        ];
    }}
}} else {{
    foreach ($targets as $target) {{
        if ((bool) ($target['self'] ?? false)) {{
            $probes[$target['id']] = ['status' => 200, 'ok' => true, 'latency_ms' => 0, 'body' => null, 'error' => null];
            continue;
        }}
        $probe = probeUrl($target['url']);
        $error = normalizedError((int) $probe['errno'], (int) $probe['status'], $target['accepted_statuses'] ?? null);
        $probes[$target['id']] = [
            'status' => (int) $probe['status'],
            'ok' => $error === null,
            'latency_ms' => (int) $probe['latency_ms'],
            'body' => $probe['body'],
            'error' => $error,
        ];
    }}
}}

$results = array_map(static function (array $target) use ($probes): array {{
    $probe = $probes[$target['id']];
    $verification = $target['verification'] ?? null;
    $publicationState = $probe['ok'] ? 'unknown' : 'not_verified';
    $verificationError = null;
    if ($probe['ok'] && is_array($verification)) {{
        if (($verification['mode'] ?? '') === 'status' || (bool) ($target['self'] ?? false)) {{
            $publicationState = 'verified';
        }} elseif (($verification['mode'] ?? '') === 'json_subset') {{
            try {{
                $payload = json_decode((string) $probe['body'], true, 32, JSON_THROW_ON_ERROR);
                foreach (($verification['expected'] ?? []) as $key => $expected) {{
                    if (!array_key_exists($key, $payload) || $payload[$key] !== $expected) {{
                        throw new RuntimeException('json_subset_mismatch');
                    }}
                }}
                $publicationState = 'verified';
            }} catch (Throwable $error) {{
                $publicationState = 'not_verified';
                $verificationError = $error->getMessage() === 'json_subset_mismatch' ? 'json_subset_mismatch' : 'invalid_json';
            }}
        }}
    }}
    return [
        'id' => $target['id'],
        'project_id' => $target['id'],
        'repository' => $target['repository'] ?? $target['id'],
        'label' => $target['label'],
        'domain' => $target['domain'],
        'hostname' => $target['domain'],
        'state' => $probe['ok'] ? 'reachable' : 'unreachable',
        'availability_state' => $probe['ok'] ? 'reachable' : 'unreachable',
        'publication_state' => $publicationState,
        'verification_mode' => $verification['mode'] ?? null,
        'status' => $probe['status'],
        'ok' => $probe['ok'],
        'latency_ms' => $probe['latency_ms'],
        'error' => $probe['error'] ?? $verificationError,
    ];
}}, $targets);

$healthy = count(array_filter($results, static fn(array $row): bool => $row['ok']));
$publicationVerified = count(array_filter($results, static fn(array $row): bool => $row['publication_state'] === 'verified'));
$publicationNotVerified = count(array_filter($results, static fn(array $row): bool => $row['publication_state'] === 'not_verified'));
$total = count($results);
$status = $healthy === $total ? 'healthy' : ($healthy > 0 ? 'degraded' : 'unhealthy');

echo json_encode([
    'ok' => true,
    'service' => {service_php},
    'schema' => {schema_php},
    'release_fingerprint' => $releaseFingerprint,
    'status' => $status,
    'timestamp' => gmdate('c'),
    'summary' => [
        'total' => $total,
        'healthy' => $healthy,
        'failed' => $total - $healthy,
        'health_percentage' => $total > 0 ? (int) round(($healthy / $total) * 100) : 0,
        'reachable' => $healthy,
        'unreachable' => $total - $healthy,
        'publication_verified' => $publicationVerified,
        'publication_not_verified' => $publicationNotVerified,
        'publication_unknown' => $total - $publicationVerified - $publicationNotVerified,
    ],
    'services' => $results,
], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
"""


def _render_index_php(cfg: dict[str, Any]) -> str:
    brand_esc = html.escape(cfg["brand"], quote=True)
    eyebrow_esc = html.escape(cfg["eyebrow"], quote=True)
    title_esc = html.escape(cfg["title"], quote=True)
    intro_esc = html.escape(cfg["intro"], quote=True)
    footer_html = ""
    if cfg["footer_links"]:
        links = " ".join(
            f'<a href="{html.escape(link["url"], quote=True)}" rel="noopener noreferrer">{html.escape(link["label"], quote=True)}</a>'
            for link in cfg["footer_links"]
        )
        footer_html = f'\n    <footer class="footer">\n      <nav aria-label="Powiązane portale">{links}</nav>\n    </footer>'
    return f"""<?php
declare(strict_types=1);
header('Content-Type: text/html; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('X-Frame-Options: DENY');
header('X-Robots-Tag: noindex, nofollow');
header('Strict-Transport-Security: max-age=31536000');
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
header_remove('X-Powered-By');
?><!doctype html>
<html lang="pl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>{title_esc} — {brand_esc}</title>
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/style.css">
  <script src="/app.js" defer></script>
</head>
<body>
  <main class="shell">
    <header class="header">
      <div>
        <p class="eyebrow">{eyebrow_esc}</p>
        <h1>{title_esc}</h1>
        <p class="intro">{intro_esc}</p>
      </div>
      <div class="actions">
        <button id="copy-json" type="button" disabled>Kopiuj JSON</button>
        <button id="refresh" type="button">Odśwież</button>
      </div>
    </header>

    <section class="summary" aria-live="polite">
      <div class="state"><span id="dot" class="dot pending"></span><strong id="state">Sprawdzanie…</strong></div>
      <div class="metrics">
        <span><b id="healthy">—</b> osiągalnych</span>
        <span><b id="failed">—</b> nieosiągalnych</span>
        <span><b id="percentage">—</b> dostępności</span>
        <span><b id="verified">—</b> publikacji potwierdzonych</span>
      </div>
    </section>

    <section aria-labelledby="projects-heading">
      <div class="section-heading">
        <h2 id="projects-heading">Monitorowane usługi</h2>
        <p id="copy-status" class="copy-status" role="status" aria-live="polite"></p>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Usługa</th>
              <th scope="col">Domena</th>
              <th scope="col">Dostępność</th>
              <th scope="col">Publikacja</th>
              <th scope="col">HTTP</th>
              <th scope="col">Czas</th>
              <th scope="col">Szczegóły</th>
            </tr>
          </thead>
          <tbody id="projects">
            <tr><td colspan="7" class="empty">Pobieranie stanu…</td></tr>
          </tbody>
        </table>
      </div>
      <p id="updated" class="updated">Pobieranie stanu…</p>
    </section>{footer_html}
  </main>
</body>
</html>
"""


def _render_app_js() -> str:
    return """const projects = document.querySelector("#projects");
const refresh = document.querySelector("#refresh");
const copyJson = document.querySelector("#copy-json");
const copyStatus = document.querySelector("#copy-status");
let currentSnapshot = null;

function text(value) {
  return document.createTextNode(String(value));
}

function cell(value, className = "") {
  const element = document.createElement("td");
  element.className = className;
  element.append(text(value));
  return element;
}

function projectRow(row) {
  const tr = document.createElement("tr");
  const identity = document.createElement("td");
  const label = document.createElement("strong");
  label.append(text(row.label));
  const repository = document.createElement("small");
  repository.append(text(row.repository));
  identity.append(label, repository);

  const status = document.createElement("td");
  const badge = document.createElement("span");
  badge.className = `badge ${row.ok ? "online" : "offline"}`;
  badge.append(text(row.ok ? "Działa" : "Problem"));
  status.append(badge);

  const publication = document.createElement("td");
  const publicationBadge = document.createElement("span");
  publicationBadge.className = `badge publication-${row.publication_state}`;
  const pubText = row.publication_state === "verified"
    ? "Potwierdzona"
    : row.publication_state === "not_verified"
      ? "Niepotwierdzona"
      : "Brak dowodu";
  publicationBadge.append(text(pubText));
  publication.append(publicationBadge);

  const details = row.error === null ? "—" : row.error;
  tr.append(
    identity,
    cell(row.domain, "domain"),
    status,
    publication,
    cell(row.status || "—", "numeric"),
    cell(`${row.latency_ms} ms`, "numeric"),
    cell(details, row.error === null ? "details" : "details error"),
  );
  return tr;
}

function exportSnapshot(data) {
  return {
    schema: data.schema,
    service: data.service,
    release_fingerprint: data.release_fingerprint,
    generated_at: data.timestamp,
    summary: data.summary,
    projects: data.services.map((row) => ({
      project_id: row.project_id,
      repository: row.repository,
      label: row.label,
      domain: row.domain,
      state: row.state,
      availability_state: row.availability_state,
      publication_state: row.publication_state,
      verification_mode: row.verification_mode,
      http_status: row.status,
      latency_ms: row.latency_ms,
      error: row.error,
    })),
  };
}

async function writeClipboard(value) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.setAttribute("readonly", "");
  textarea.className = "clipboard-fallback";
  document.body.append(textarea);
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.remove();
  if (!copied) throw new Error("clipboard_unavailable");
}

async function load() {
  refresh.disabled = true;
  try {
    const response = await fetch(`/health.php?t=${Date.now()}`, {cache: "no-store"});
    if (!response.ok) throw new Error("status_http_error");
    const data = await response.json();
    currentSnapshot = exportSnapshot(data);
    projects.replaceChildren(...data.services.map(projectRow));
    copyJson.disabled = false;
    copyStatus.textContent = "";
    document.querySelector("#healthy").textContent = data.summary.healthy;
    document.querySelector("#failed").textContent = data.summary.failed;
    document.querySelector("#percentage").textContent = `${data.summary.health_percentage}%`;
    document.querySelector("#verified").textContent = data.summary.publication_verified;
    const state = document.querySelector("#state");
    state.textContent = data.status === "healthy"
      ? "Wszystkie usługi są osiągalne"
      : data.status === "degraded"
        ? "Część usług jest nieosiągalna"
        : "Usługi są nieosiągalne";
    document.querySelector("#dot").className = `dot ${data.status}`;
    document.querySelector("#updated").textContent = `Ostatnia aktualizacja: ${new Date(data.timestamp).toLocaleString("pl-PL")}`;
  } catch {
    currentSnapshot = null;
    copyJson.disabled = true;
    const unavailable = document.createElement("tr");
    const message = cell("Nie udało się pobrać danych usług.", "empty");
    message.colSpan = 7;
    unavailable.append(message);
    projects.replaceChildren(unavailable);
    document.querySelector("#state").textContent = "Nie udało się pobrać stanu";
    document.querySelector("#dot").className = "dot unhealthy";
    document.querySelector("#updated").textContent = "Spróbuj ponownie za chwilę.";
  } finally {
    refresh.disabled = false;
  }
}

refresh.addEventListener("click", load);
copyJson.addEventListener("click", async () => {
  if (!currentSnapshot) return;
  try {
    await writeClipboard(JSON.stringify(currentSnapshot, null, 2));
    copyStatus.textContent = "Skopiowano raport JSON.";
  } catch {
    copyStatus.textContent = "Nie udało się skopiować JSON.";
  }
});
load();
"""


def _render_style_css(cfg: dict[str, Any]) -> str:
    accent = cfg["accent_color"]
    return f""":root {{ color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, sans-serif; background: #07101f; color: #edf4ff; --accent: {accent}; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; background: radial-gradient(circle at 80% 0%, #123058 0, transparent 36rem), #07101f; }}
.shell {{ width: min(960px, calc(100% - 32px)); margin: 0 auto; padding: 64px 0; }}
.header {{ display: flex; align-items: end; justify-content: space-between; gap: 32px; margin-bottom: 36px; }}
.eyebrow {{ color: var(--accent); letter-spacing: .16em; font-size: .75rem; font-weight: 800; }}
h1 {{ margin: 8px 0 12px; font-size: clamp(2rem, 5vw, 3.5rem); letter-spacing: -.04em; }}
.intro {{ color: #a8b8cc; max-width: 650px; line-height: 1.65; margin: 0; }}
button {{ border: 1px solid #355071; background: #10233d; color: #edf4ff; border-radius: 10px; padding: 11px 16px; cursor: pointer; font-weight: 700; }}
button:hover {{ background: #173152; }} button:disabled {{ opacity: .55; cursor: wait; }}
.actions {{ display: flex; gap: 10px; flex: 0 0 auto; }}
.summary {{ display: flex; justify-content: space-between; gap: 24px; padding: 22px; border: 1px solid #243a57; border-radius: 16px; background: rgba(12, 27, 48, .86); margin-bottom: 20px; }}
.state {{ display: flex; align-items: center; gap: 12px; }}
.dot {{ width: 12px; height: 12px; border-radius: 50%; background: #7c8aa0; box-shadow: 0 0 16px currentColor; }}
.dot.healthy {{ background: #35d49a; }}.dot.degraded {{ background: #ffb74d; }}.dot.unhealthy {{ background: #ff647c; }}
.metrics {{ display: flex; flex-wrap: wrap; gap: 24px; color: #a8b8cc; }}.metrics b {{ color: #fff; margin-right: 4px; }}
.section-heading {{ display: flex; align-items: baseline; justify-content: space-between; gap: 20px; margin: 28px 0 12px; }}
.section-heading h2 {{ margin: 0; font-size: 1.1rem; }}
.copy-status {{ min-height: 1.25em; margin: 0; color: #74dcb6; font-size: .82rem; text-align: right; }}
.table-wrap {{ overflow-x: auto; border: 1px solid #1d324e; border-radius: 12px; background: rgba(9, 23, 42, .8); }}
table {{ width: 100%; border-collapse: collapse; min-width: 790px; }}
th, td {{ padding: 14px 16px; border-bottom: 1px solid #1d324e; text-align: left; vertical-align: middle; }}
th {{ color: #7f94ae; font-size: .72rem; letter-spacing: .06em; text-transform: uppercase; }}
tbody tr:last-child td {{ border-bottom: 0; }}
td strong {{ display: block; font-size: .92rem; }}
td small {{ display: block; margin-top: 4px; color: #71849d; font-family: ui-monospace, monospace; }}
.domain, .numeric, .details {{ color: #a8b8cc; font-family: ui-monospace, monospace; font-size: .78rem; }}
.numeric {{ white-space: nowrap; }}
.details.error {{ color: #ff8396; }}
.empty {{ padding: 28px; color: #7f94ae; text-align: center; }}
.badge {{ flex: 0 0 auto; padding: 7px 10px; border-radius: 999px; font-size: .75rem; font-weight: 800; }}
.badge.online {{ color: #58e4b1; background: rgba(53, 212, 154, .12); }}.badge.offline {{ color: #ff8396; background: rgba(255, 100, 124, .12); }}
.badge.publication-verified {{ color: #58e4b1; background: rgba(53, 212, 154, .12); }}
.badge.publication-not_verified {{ color: #ff8396; background: rgba(255, 100, 124, .12); }}
.badge.publication-unknown {{ color: #ffd180; background: rgba(255, 183, 77, .12); }}
.updated {{ color: #71849d; font-size: .8rem; text-align: right; margin-top: 16px; }}
.footer {{ margin-top: 32px; padding-top: 18px; border-top: 1px solid #1d324e; }}
.footer nav {{ display: flex; flex-wrap: wrap; gap: 16px; }}
.footer a {{ color: #a8b8cc; text-decoration: none; font-size: .85rem; }}
.footer a:hover {{ color: #edf4ff; text-decoration: underline; }}
.clipboard-fallback {{ position: fixed; left: -9999px; top: 0; }}
@media (max-width: 680px) {{ .shell {{ padding: 36px 0; }}.header, .summary {{ align-items: stretch; flex-direction: column; }}.actions {{ width: 100%; }}.actions button {{ flex: 1; }}.metrics {{ justify-content: space-between; }}.section-heading {{ align-items: flex-start; flex-direction: column; }}.copy-status {{ text-align: left; }} }}
"""


def _render_favicon_svg(cfg: dict[str, Any]) -> str:
    brand_esc = html.escape(cfg["brand"], quote=True)
    accent = cfg["accent_color"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" role="img" aria-labelledby="title">
<title id="title">{brand_esc} status</title>
<rect width="512" height="512" rx="112" fill="#07111F"/>
<rect x="88" y="88" width="336" height="336" rx="72" fill="none" stroke="#FFFFFF" stroke-width="24"/>
<path d="M156 264 H212 L240 202 L278 314 L306 254 H356" fill="none" stroke="{accent}" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>
<circle cx="356" cy="254" r="20" fill="#35d49a"/>
</svg>
"""


def compute_release_fingerprint(files: dict[str, bytes]) -> str:
    ctx = hashlib.sha256()
    for rel in RELEASE_FILES:
        file_sha = hashlib.sha256(files[rel]).hexdigest()
        ctx.update(f"{rel}\0{file_sha}\n".encode("utf-8"))
    return ctx.hexdigest()


def render_portal_files(config: dict[str, Any]) -> tuple[dict[str, bytes], str]:
    cfg = validate_config(config)
    files: dict[str, bytes] = {
        ".htaccess": _render_htaccess().encode("utf-8"),
        "app.js": _render_app_js().encode("utf-8"),
        "health.php": _render_health_php(cfg).encode("utf-8"),
        "index.php": _render_index_php(cfg).encode("utf-8"),
        "style.css": _render_style_css(cfg).encode("utf-8"),
        "favicon.svg": _render_favicon_svg(cfg).encode("utf-8"),
    }
    fingerprint = compute_release_fingerprint(files)
    return files, fingerprint


ANONFLOW_PURPOSES = frozenset(("question", "admission", "credentials", "personauth", "tellmesh", "cotutorial"))


def build_anonflow_incident_payload(
    *,
    recipient: str,
    title: str,
    message: str,
    affected_domains: list[str],
    report_sha256: str,
    severity: str = "high",
    vault_refs: list[str] | None = None,
    purpose: str = "tellmesh",
    ticket_ref: str = "",
    request_id: str | None = None,
    deadline_hours: int = 4,
) -> dict[str, Any]:
    """Build a secret-free anonflow.interaction/v2 alert command (strict context schema).

    Matches anonflow 0.5.0 PURPOSES and CONTEXT_FIELDS so `anonflow create --input`
    accepts the payload directly while anonflow attaches non-authoritative flags.
    """
    if purpose not in ANONFLOW_PURPOSES:
        raise ValueError(f"Unsupported anonflow purpose: {purpose!r} (expected one of {sorted(ANONFLOW_PURPOSES)})")
    combined = " ".join([title, message, " ".join(affected_domains), " ".join(vault_refs or [])])
    if _SECRET_RE.search(combined):
        raise ValueError("Refusing to emit Anonflow alert containing secret-like pattern")
    now = datetime.now(timezone.utc)
    context: dict[str, str] = {
        "source_ref": "wellmanifest.status/public-portal/v1",
        "snapshot_ref": f"sha256:{report_sha256}",
        "flow_ref": f"security-incident:{severity}",
        "resource_ref": f"domains/{'/'.join(affected_domains)}"[:199],
    }
    if ticket_ref:
        context["ticket_ref"] = ticket_ref[:199]
    if vault_refs:
        context["operation_ref"] = f"vault:{vault_refs[0]}"[:199]
    domains_line = ", ".join(affected_domains)
    full_message = f"{message.strip()} Dotyczy: {domains_line}. Raport: sha256:{report_sha256[:16]}..."
    return {
        "request_id": request_id or f"incident-{uuid.uuid4().hex}",
        "purpose": purpose,
        "recipient": recipient,
        "prompt": {
            "title": title.strip()[:160],
            "message": full_message[:1600],
            "choices": [
                {"id": "freeze_autonomy", "label": "Zamroź automatyzację i eskaluj"},
                {"id": "rotate_credentials", "label": "Zleć rotację sekretów w Lockerless"},
                {"id": "acknowledge_investigating", "label": "Potwierdzam analizę incydentu"},
            ],
        },
        "deadline": (now + timedelta(hours=max(1, min(168, int(deadline_hours))))).isoformat(),
        "context": context,
    }


def write_portal(config_path: Path, out_dir: Path, *, check_only: bool = False) -> str:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    files, fingerprint = render_portal_files(config)
    manifest = {
        "schema": PORTAL_SCHEMA,
        "service": config["service"],
        "domain": config["domain"],
        "release_files": list(RELEASE_FILES),
        "release_fingerprint": fingerprint,
        "file_sha256": {
            name: hashlib.sha256(content).hexdigest()
            for name, content in sorted(files.items())
        },
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if check_only:
        for name, expected in files.items():
            target = out_dir / name
            if not target.is_file() or target.read_bytes() != expected:
                raise SystemExit(f"MISMATCH: {target}")
        manifest_path = out_dir / "release-manifest.json"
        if not manifest_path.is_file():
            raise SystemExit(f"MISSING: {manifest_path}")
        actual_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if actual_manifest.get("release_fingerprint") != fingerprint:
            raise SystemExit(
                f"FINGERPRINT MISMATCH: expected {fingerprint}, got {actual_manifest.get('release_fingerprint')}"
            )
        return fingerprint

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out_dir / name).write_bytes(content)
    (out_dir / "release-manifest.json").write_bytes(manifest_bytes)
    return fingerprint


def _default_https_fetcher(url: str, timeout: float) -> tuple[int, bytes]:
    req = Request(url, method="GET", headers={"Accept": "application/json", "User-Agent": "wellmanifest-status-watch/1"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(1024 * 1024)
    except HTTPError as exc:
        body = exc.read(65536) if exc.fp is not None else b""
        return int(exc.code), body


def probe_status_portal_health(
    url: str,
    *,
    timeout: float = 10.0,
    fetcher: Callable[[str, float], tuple[int, bytes]] | None = None,
) -> dict[str, Any]:
    validated = _validate_public_https_url(url, field_name="watch_health.url")
    domain = (urlsplit(validated).hostname or "").lower().rstrip(".")
    fetch = fetcher or _default_https_fetcher
    try:
        http_status, raw = fetch(validated, timeout)
    except (URLError, TimeoutError, OSError) as exc:
        return {
            "url": validated,
            "domain": domain,
            "ok": False,
            "http_status": None,
            "status": "unreachable",
            "healthy_count": 0,
            "total_count": 0,
            "release_fingerprint": None,
            "degraded_targets": [],
            "error": str(exc)[:240],
        }
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "url": validated,
            "domain": domain,
            "ok": False,
            "http_status": http_status,
            "status": "invalid_json",
            "healthy_count": 0,
            "total_count": 0,
            "release_fingerprint": None,
            "degraded_targets": [],
            "error": str(exc)[:240],
        }
    if not isinstance(payload, dict):
        return {
            "url": validated,
            "domain": domain,
            "ok": False,
            "http_status": http_status,
            "status": "invalid_json",
            "healthy_count": 0,
            "total_count": 0,
            "release_fingerprint": None,
            "degraded_targets": [],
            "error": "health payload must be a JSON object",
        }
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    services = payload.get("services") if isinstance(payload.get("services"), list) else []
    degraded: list[dict[str, Any]] = []
    for svc in services:
        if isinstance(svc, dict) and not bool(svc.get("ok")):
            degraded.append(
                {
                    "id": str(svc.get("id") or "unknown"),
                    "domain": str(svc.get("domain") or domain),
                    "status": svc.get("status"),
                    "error": svc.get("error"),
                }
            )
    healthy_count = int(summary.get("healthy") if "healthy" in summary else payload.get("healthy_count", 0))
    total_count = int(summary.get("total") if "total" in summary else payload.get("total_count", len(services)))
    status_text = str(payload.get("status") or ("healthy" if payload.get("ok") else "degraded"))
    is_ok = (
        http_status == 200
        and bool(payload.get("ok"))
        and status_text == "healthy"
        and len(degraded) == 0
    )
    return {
        "url": validated,
        "domain": domain,
        "ok": is_ok,
        "http_status": http_status,
        "status": status_text,
        "healthy_count": healthy_count,
        "total_count": total_count,
        "release_fingerprint": payload.get("release_fingerprint"),
        "degraded_targets": degraded,
        "error": None if is_ok else (f"HTTP {http_status}" if http_status != 200 else None),
    }


def evaluate_status_portals_for_incidents(
    urls: list[str],
    *,
    recipient: str = "local.operator",
    timeout: float = 10.0,
    fetcher: Callable[[str, float], tuple[int, bytes]] | None = None,
) -> dict[str, Any]:
    if not urls:
        raise ValueError("at least one status portal health URL is required")
    portals = [probe_status_portal_health(url, timeout=timeout, fetcher=fetcher) for url in urls]
    incidents = [p for p in portals if not p["ok"]]
    canonical = json.dumps(portals, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report_sha256 = hashlib.sha256(canonical).hexdigest()
    anonflow_alert: dict[str, Any] | None = None
    if incidents:
        affected: set[str] = set()
        has_unreachable = False
        for inc in incidents:
            affected.add(str(inc["domain"]))
            if inc["http_status"] != 200:
                has_unreachable = True
            for svc in inc["degraded_targets"]:
                if svc.get("domain"):
                    affected.add(str(svc["domain"]))
        severity = "high" if has_unreachable else "medium"
        summary_lines = ", ".join(
            f"{inc['domain']} ({inc['status']}, {inc['healthy_count']}/{inc['total_count']})"
            for inc in incidents
        )
        anonflow_alert = build_anonflow_incident_payload(
            recipient=recipient,
            title=f"Alert statusu usług ({len(incidents)}/{len(portals)} portali)",
            message=f"Wykryto degradację monitorowanych portali statusowych: {summary_lines}.",
            affected_domains=sorted(affected),
            report_sha256=report_sha256,
            severity=severity,
            purpose="tellmesh",
        )
    return {
        "schema": PORTAL_SCHEMA,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "incident" if incidents else "ok",
        "healthy_portals": len(portals) - len(incidents),
        "total_portals": len(portals),
        "report_sha256": report_sha256,
        "portals": portals,
        "incidents": incidents,
        "anonflow_alert": anonflow_alert,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Path to targets.json")
    parser.add_argument("--out", type=Path, help="Output portal directory")
    parser.add_argument("--check", action="store_true", help="Verify rendered output matches config and release_fingerprint")
    parser.add_argument(
        "--watch-health",
        nargs="+",
        metavar="URL",
        help="Probe one or more live https://status.*/health.php endpoints and emit anonflow alert payload on incident",
    )
    parser.add_argument("--recipient", default="local.operator", help="Anonflow recipient for incident alerts")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTPS probe timeout in seconds")
    parser.add_argument("--alert-out", type=Path, help="Write anonflow_alert JSON (mode 0600) when an incident occurs")
    args = parser.parse_args(argv)
    if args.watch_health:
        result = evaluate_status_portals_for_incidents(
            args.watch_health,
            recipient=args.recipient,
            timeout=args.timeout,
        )
        if args.alert_out and result["anonflow_alert"] is not None:
            args.alert_out.parent.mkdir(parents=True, exist_ok=True)
            args.alert_out.write_text(json.dumps(result["anonflow_alert"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            args.alert_out.chmod(0o600)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 2 if result["status"] == "incident" else 0
    if args.config is None or args.out is None:
        parser.error("--config and --out are required unless --watch-health is given")
    fingerprint = write_portal(args.config, args.out, check_only=args.check)
    action = "OK" if args.check else "WROTE"
    print(f"{action} {args.out} release_fingerprint={fingerprint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
