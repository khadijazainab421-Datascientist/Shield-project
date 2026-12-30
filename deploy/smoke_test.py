#!/usr/bin/env python3
"""Smoke test of deploy/compose.yaml on throwaway containers.

    docker compose -f deploy/compose.yaml --env-file deploy/.env.example build
    python3 deploy/smoke_test.py            # add --keep to leave the containers running

It needs Docker and the Python standard library, and uses images that already
exist. It starts two Compose projects of its own (`cybershield-smoke-<id>-a` and
`-b`) with generated passwords, checks them, and removes exactly those two
projects with their volumes. It never touches another project, contacts no
assessment target, and sends mail only to a sink container that it starts.

Checked: the production start with every service healthy; mail over SMTP;
non-root users, read-only filesystems, dropped capabilities; which networks and
credentials each container holds; no secret in the logs or the images; the caller's
address behind a proxy; a report generated, downloaded, and removed with its
asset; and a backup restored into the second cluster, verified through its API.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import quopri
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from pathlib import Path

DEPLOY = Path(__file__).resolve().parent
PASSWORDS = ("POSTGRES_PASSWORD", "DB_APP_PASSWORD", "DB_WORKER_PASSWORD", "DB_RETENTION_PASSWORD", "REDIS_PASSWORD")
PASSWORDS += ("ANTHROPIC_API_KEY",)  # a random value; no request is made with it
APP_SERVICES = ("api", "worker-scans", "worker-reports", "worker-ai", "beat")
SERVICES = ("postgres", "redis", *APP_SERVICES, "frontend")
# Which generated passwords each long-running service may hold.
ALLOWED_SECRETS = {
    "postgres": {"POSTGRES_PASSWORD"},
    "redis": {"REDIS_PASSWORD"},
    "api": {"DB_APP_PASSWORD", "REDIS_PASSWORD"},
    "worker-scans": {"DB_WORKER_PASSWORD", "REDIS_PASSWORD"},
    "worker-reports": {"DB_WORKER_PASSWORD", "REDIS_PASSWORD"},
    "worker-ai": {"DB_WORKER_PASSWORD", "REDIS_PASSWORD", "ANTHROPIC_API_KEY"},
    "beat": {"REDIS_PASSWORD"},
    "frontend": set(),
}
NETWORKS = {
    "postgres": {"data"},
    "redis": {"data"},
    "api": {"app", "data", "egress"},
    "worker-scans": {"data", "egress"},
    "worker-reports": {"data"},
    "worker-ai": {"data", "egress"},
    "beat": {"data"},
    "frontend": {"web", "app"},
}
# The mail sink runs the backend image; `smtpd` is part of its Python 3.11.
MAIL_OVERRIDE = """
services:
  mail:
    image: cybershield-backend:${IMAGE_TAG:-latest}
    command: [python, -u, -W, ignore, -m, smtpd, -n, -c, DebuggingServer, "0.0.0.0:2525"]
    networks: [egress]
"""

failures: list[str] = []


def check(name: str, passed: bool, detail: str = "") -> None:
    print(f"{'PASS' if passed else 'FAIL'}  {name}{f': {detail}' if detail and not passed else ''}", flush=True)
    if not passed:
        failures.append(name)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Stack:
    """One disposable Compose project."""

    def __init__(self, name: str, directory: Path) -> None:
        self.name = name
        self.port = free_port()
        self.secrets = {key: secrets.token_hex(24) for key in PASSWORDS}
        values = {
            **self.secrets,
            "APP_BASE_URL": "https://console.example.com",
            "SMTP_HOST": "mail",
            "SMTP_PORT": "2525",
            "SMTP_STARTTLS": "false",
            "SMTP_FROM_EMAIL": "noreply@example.com",
            "TRUSTED_PROXY": "true",
            "COMPOSE_PROFILES": "ai",
            "AI_MODEL": "smoke-model",
            "FRONTEND_PORT": str(self.port),
        }
        env_file = directory / f"{name}.env"
        env_file.touch(mode=0o600)
        env_file.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
        override = directory / "mail.yaml"
        override.write_text(MAIL_OVERRIDE)
        self._base = ["docker", "compose", "-p", name, "--env-file", str(env_file)]
        self._base += ["-f", str(DEPLOY / "compose.yaml"), "-f", str(override)]

    def compose(self, *arguments: str, stdin: bytes | None = None, checked: bool = True) -> bytes:
        result = subprocess.run([*self._base, *arguments], input=stdin, capture_output=True, timeout=300, check=False)
        if checked and result.returncode != 0:
            raise RuntimeError(f"{self.name}: compose {arguments[0]} failed: {result.stderr.decode()[-2000:]}")
        return result.stdout

    def up(self) -> None:
        # `mail` first: it is not a dependency of the API.
        self.compose("up", "-d", "--no-build", "mail")
        self.compose("up", "-d", "--no-build", "--wait", *SERVICES)

    def down(self) -> None:
        self.compose("down", "--volumes", "--timeout", "5", checked=False)

    def sql(self, statement: str) -> str:
        command = ("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "cybershield", "-v", "ON_ERROR_STOP=1")
        return self.compose(*command, "-qAt", stdin=statement.encode()).decode().strip()

    def inspect(self, service: str) -> dict:
        container = self.compose("ps", "-aq", service).decode().strip()
        return json.loads(subprocess.run(["docker", "inspect", container], capture_output=True, check=True).stdout)[0]


class Browser:
    """A cookie-keeping client that behaves as if TLS ended in front of the console."""

    def __init__(self, port: int, address: str) -> None:
        self.port, self.address, self.cookies = port, address, {}
        self.cookie_attributes = ""

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
        headers = {"X-Forwarded-For": self.address, "Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())}
        if "cybershield_csrf" in self.cookies:
            headers["X-CSRF-Token"] = self.cookies["cybershield_csrf"]
        payload = None
        if body is not None:
            payload, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            content = response.read()
            for header in response.headers.get_all("Set-Cookie") or []:
                self.cookie_attributes += header + "\n"
                for name, morsel in SimpleCookie(header).items():
                    self.cookies[name] = morsel.value
            return response.status, content
        finally:
            connection.close()

    def json(self, method: str, path: str, body: dict | None = None, expect: int = 200) -> dict:
        status, content = self.call(method, path, body)
        if status != expect:
            raise RuntimeError(f"{method} {path}: {status}, expected {expect}: {content[:500]!r}")
        return json.loads(content) if content else {}


def check_containers(stack: Stack) -> None:
    published = {}
    for service in SERVICES:
        data = stack.inspect(service)
        host = data["HostConfig"]
        problems = []
        if not host["ReadonlyRootfs"]:
            problems.append("writable filesystem")
        if host["CapDrop"] != ["ALL"] or host["CapAdd"]:
            problems.append("capabilities")
        if "no-new-privileges:true" not in (host["SecurityOpt"] or []):
            problems.append("privilege escalation")
        if host["RestartPolicy"]["Name"] != "unless-stopped":
            problems.append("restart policy")
        uid = stack.compose("exec", "-T", service, "id", "-u").decode().strip()
        if uid == "0":
            problems.append("runs as root")
        check(f"{service}: hardened, non-root (uid {uid})", not problems, ", ".join(problems))

        networks = {name.removeprefix(f"{stack.name}_") for name in data["NetworkSettings"]["Networks"]}
        check(f"{service}: networks {sorted(NETWORKS[service])}", networks == NETWORKS[service], str(sorted(networks)))
        environment = "\n".join(data["Config"]["Env"])
        held = {key for key, value in stack.secrets.items() if value in environment}
        check(f"{service}: holds only its own credentials", held == ALLOWED_SECRETS[service], str(sorted(held)))
        for bindings in data["NetworkSettings"]["Ports"].values():
            for binding in bindings or []:
                published.setdefault(service, set()).add(binding["HostIp"])
    check("only the console is published, on loopback", published == {"frontend": {"127.0.0.1"}}, str(published))

    # A container on internal networks only has no default route.
    for service in ("worker-reports", "beat"):
        routes = stack.compose("exec", "-T", service, "cat", "/proc/net/route").decode().splitlines()[1:]
        check(f"{service}: no route to the internet", not any(line.split()[1] == "00000000" for line in routes))
    probe = "require('net').connect(5432,'postgres').on('connect',()=>process.exit(1)).on('error',()=>process.exit(0))"
    result = subprocess.run(
        ["docker", "exec", stack.inspect("frontend")["Id"], "node", "-e", probe],
        capture_output=True,
        timeout=30,
        check=False,
    )
    check("console cannot reach PostgreSQL", result.returncode == 0)


def seed_completed_assessment(stack: Stack, organization: str, user: str, asset: str) -> str:
    """A completed assessment with one finding, written directly: no target is contacted."""
    scan = str(uuid.uuid4())
    stack.sql(f"""
        BEGIN;
        UPDATE assets SET verification_status = 'verified', verification_method = 'dns_txt', verified_at = now()
          WHERE id = '{asset}';
        INSERT INTO scans (id, organization_id, asset_id, requested_by_user_id, status, summary,
            started_at, finished_at)
          VALUES ('{scan}', '{organization}', '{asset}', '{user}', 'completed', '{{"posture_score": 90}}',
            now(), now());
        INSERT INTO scan_scope (scan_id, asset_id, organization_id, role, hostname)
          VALUES ('{scan}', '{asset}', '{organization}', 'primary', 'smoke.example.com');
        INSERT INTO findings (organization_id, asset_id, first_scan_id, last_scan_id, rule_id, rule_version, severity,
            evidence_status, title, description, remediation, verification_steps, fingerprint, evidence_hash)
          VALUES ('{organization}', '{asset}', '{scan}', '{scan}', 'HDR-001', '1', 'medium', 'evidence_confirmed',
            'Smoke test finding', 'Synthetic', 'None', 'None', 'smoke', 'smoke');
        COMMIT;""")
    return scan


def exercise_application(stack: Stack, browser: Browser, account: dict) -> dict:
    status, _ = browser.call("GET", "/login")
    check("console serves the sign-in page", status == 200)
    health = browser.json("GET", "/health/ready")
    check("readiness through the console", health["checks"] == {"database": "ok", "redis": "ok"}, str(health))
    status, _ = browser.call("GET", "/api/docs")
    check("API documentation is off", status == 404, str(status))

    browser.json("POST", "/api/v1/auth/register", account, expect=201)
    attributes = [line for line in browser.cookie_attributes.splitlines() if line.startswith("cybershield_session=")]
    check("session cookie is Secure and HttpOnly", all("Secure" in a and "HttpOnly" in a for a in attributes))
    # The mail sink prints each line of the message as a bytes literal.
    mail = stack.compose("logs", "--no-log-prefix", "mail").decode()
    mail = quopri.decodestring("\n".join(re.findall(r"^b['\"](.*)['\"]$", mail, re.MULTILINE))).decode()
    link = re.search(r"https://console\.example\.com/verify-email\?token=([A-Za-z0-9_-]{20,})", mail)
    check("verification mail arrives over SMTP", link is not None)
    if link:
        status, _ = browser.call("POST", "/api/v1/auth/verify-email", {"token": link.group(1)})
        check("verification link works", status == 200, str(status))
    me = browser.json("GET", "/api/v1/auth/me")
    entries = browser.json("GET", "/api/v1/audit-logs")["items"]
    check("audit log records the caller's address", {e["ip_address"] for e in entries} == {browser.address})

    asset = browser.json("POST", "/api/v1/assets", ASSET, expect=201)["id"]
    organization = stack.sql("SELECT id FROM organizations")
    scan = seed_completed_assessment(stack, organization, stack.sql("SELECT id FROM users"), asset)
    report = browser.json("POST", "/api/v1/reports", {"scan_id": scan}, expect=202)["id"]
    deadline = time.monotonic() + 60
    while (row := browser.json("GET", f"/api/v1/reports/{report}"))["status"] in {"queued", "generating"}:
        if time.monotonic() > deadline:
            break
        time.sleep(1)
    check("report worker generates the PDF", row["status"] == "ready", f"{row['status']} {row['error']}")
    status, pdf = browser.call("GET", f"/api/v1/reports/{report}/download")
    matches = pdf.startswith(b"%PDF") and hashlib.sha256(pdf).hexdigest() == row["sha256"]
    check("API serves the stored PDF unchanged", status == 200 and matches, str(status))
    check("signed in as the registered user", me["user"]["email"] == account["email"])
    return {"asset": asset, "report": report, "sha256": row["sha256"]}


ASSET = {
    "type": "website",
    "name": "Smoke",
    "hostname": "smoke.example.com",
    "scheme": "https",
    "authorization_attestation": True,
}
REPORTS_DIR = "/var/lib/cybershield/reports"


def report_files(stack: Stack) -> int:
    return len(stack.compose("exec", "-T", "worker-reports", "find", REPORTS_DIR, "-type", "f").splitlines())


COUNTS = """SELECT string_agg(format('%s=%s', relname,
    (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I', relname), false, true, '')))[1]), ' '
    ORDER BY relname) FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace"""


def restore_into(source: Stack, target: Stack, account: dict, expected: dict) -> None:
    """The runbook's backup and restore, into another cluster with other passwords."""
    writers = ("api", "worker-scans", "worker-reports", "worker-ai", "beat")
    dump = source.compose("exec", "-T", "postgres", "pg_dump", "-U", "postgres", "--format=custom", "cybershield")
    files = source.compose("exec", "-T", "api", "tar", "-C", REPORTS_DIR, "-czf", "-", ".")
    counts = source.sql(COUNTS)

    target.compose("stop", *writers)
    restore = ("pg_restore", "-U", "postgres", "--clean", "--if-exists", "--exit-on-error", "-d", "cybershield")
    target.compose("exec", "-T", "postgres", *restore, stdin=dump)
    target.compose("run", "--rm", "-T", "--no-deps", "api", "tar", "-C", REPORTS_DIR, "-xzf", "-", stdin=files)
    # Starting again runs `migrate` once more, against the restored database.
    target.up()
    check("restore: every table has the same number of rows", target.sql(COUNTS) == counts)

    browser = Browser(target.port, "198.51.100.9")
    browser.json("POST", "/api/v1/auth/login", {"email": account["email"], "password": account["password"]})
    status, pdf = browser.call("GET", f"/api/v1/reports/{expected['report']}/download")
    check("restore: the report downloads unchanged", hashlib.sha256(pdf).hexdigest() == expected["sha256"], str(status))
    # The restored grants still apply: without a tenant the application role sees nothing.
    visible = target.sql("SET ROLE cybershield_app; SELECT count(*) FROM assets")
    check("restore: row-level security still applies", visible.splitlines()[-1] == "0", visible)
    browser.json("DELETE", f"/api/v1/assets/{expected['asset']}")
    check("deleting the asset removes its report file", report_files(target) == 0)


def check_retention(stack: Stack) -> None:
    """The retention job removes an old assessment and an old audit entry, and its file."""
    stack.sql(
        "UPDATE scans SET finished_at = now() - interval '13 months';"
        "INSERT INTO audit_logs (action, metadata, created_at) VALUES ('smoke.old', '{}', now() - interval '25 months')"
    )
    before = report_files(stack)
    output = stack.compose("run", "--rm", "-T", "retention").decode()
    left = stack.sql("SELECT (SELECT count(*) FROM scans) + (SELECT count(*) FROM reports)").strip()
    check("retention: the old assessment, its report, and the file are gone", (before, left) == (1, "0"), output)
    check("retention: no report file is left", report_files(stack) == 0)
    old = stack.sql("SELECT count(*) FROM audit_logs WHERE action = 'smoke.old'").strip()
    check("retention: the old audit entry is gone", old == "0" and "1 removed" in output, output)


def check_monitoring(stack: Stack) -> None:
    """Beat and the worker start a scheduled assessment that is due, without anybody asking for it."""
    stack.sql(
        "INSERT INTO asset_monitors (organization_id, asset_id, created_by_user_id, frequency, next_run_at) "
        "SELECT organization_id, id, attestation_user_id, 'daily', now() FROM assets"
    )
    query = "SELECT count(*) FROM scans WHERE configuration->>'trigger' = 'schedule' AND status <> 'queued'"
    deadline = time.monotonic() + 100  # the sweep runs once a minute
    while (started := stack.sql(query)) != "1" and time.monotonic() < deadline:
        time.sleep(1)
    monitor = stack.sql("SELECT last_outcome, next_run_at > now() + interval '23 hours' FROM asset_monitors")
    check("monitoring: beat and the worker ran the due assessment", (started, monitor) == ("1", "queued|t"), monitor)


def check_secrets(stacks: list[Stack], account: dict) -> None:
    for stack in stacks:
        logs = stack.compose("logs", *SERVICES, "migrate").decode()
        leaked = [key for key, value in stack.secrets.items() if value in logs]
        check(f"no secret in the logs of {stack.name[-1]}", not leaked and account["password"] not in logs, str(leaked))
    for image in ("cybershield-backend", "cybershield-frontend"):
        command = ["docker", "run", "--rm", "--user", "0", "--entrypoint", "find", image, "/srv", "/opt"]
        names = ["(", "-name", ".env*", "-o", "-name", "*.key", "-o", "-name", "*.p12", ")", "-type", "f"]
        found = subprocess.run([*command, *names], capture_output=True, text=True, check=True).stdout.split()
        check(f"no environment or key file in {image}", not found, str(found[:5]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keep", action="store_true", help="leave the containers running")
    arguments = parser.parse_args()

    run = secrets.token_hex(3)
    account = {
        "email": f"owner-{run}@example.com",
        "password": secrets.token_urlsafe(24),
        "full_name": "Smoke Test",
        "organization_name": f"Smoke {run}",
    }
    with tempfile.TemporaryDirectory(prefix="cybershield-smoke-") as directory:
        stacks = [Stack(f"cybershield-smoke-{run}-{suffix}", Path(directory)) for suffix in "ab"]
        try:
            with ThreadPoolExecutor() as pool:
                list(pool.map(Stack.up, stacks))
            check("production start: every service is healthy", True)
            check_containers(stacks[0])
            expected = exercise_application(stacks[0], Browser(stacks[0].port, "203.0.113.7"), account)
            restore_into(stacks[0], stacks[1], account, expected)
            check_retention(stacks[0])
            check_monitoring(stacks[0])
            check_secrets(stacks, account)
        except (RuntimeError, OSError, subprocess.SubprocessError, KeyError, ValueError) as error:
            check("smoke test ran to the end", False, str(error))
            for stack in stacks:
                print(stack.compose("logs", "--tail", "40", checked=False).decode(), file=sys.stderr)
        finally:
            if arguments.keep:
                print("Kept: " + ", ".join(stack.name for stack in stacks))
            else:
                with ThreadPoolExecutor() as pool:
                    list(pool.map(Stack.down, stacks))
    print(f"\n{len(failures)} failed" if failures else "\nAll checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
