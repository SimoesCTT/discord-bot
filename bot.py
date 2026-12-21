"""SimoesCTT Discord bot — one bot, six slash-command groups.

ferrilint · Tesseract · Riemann · Watchtower · UniC (check-only) ·
Constantine (read-only). Logic lives in simoesctt_logic.py, ported from
the Mattermost plugins. Token and webhook secrets come from the
environment only; nothing secret is committed.

Run:  DISCORD_TOKEN=... python3 bot.py     (see .env.example / README)
"""
from __future__ import annotations

import asyncio
import hmac
import json
import math
import os
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import discord
from discord import app_commands

import simoesctt_logic as L

MAX_INPUT = 32 * 1024
DISCORD_MSG_LIMIT = 1900  # stay under Discord's 2000-char message cap


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def env_float(name: str, default: float) -> float:
    try:
        return float(env(name) or default)
    except ValueError:
        return default


def truncate(text: str, limit: int = DISCORD_MSG_LIMIT) -> str:
    return text if len(text) <= limit else text[: limit - 20] + "\n… (truncated)"


# --------------------------------------------------------------------- state
class State:
    """JSON-file state: Riemann series, last Watchtower/Constantine reports."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.data = {"riemann": {}, "watchtower": {}, "constantine": {}}
        if path.exists():
            try:
                loaded = json.loads(path.read_text())
                for k in self.data:
                    if isinstance(loaded.get(k), dict):
                        self.data[k] = loaded[k]
            except (ValueError, OSError):
                pass  # corrupt state must not stop the bot starting

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data))
        tmp.replace(self.path)


STATE = State(Path(env("DATA_DIR", "./data")) / "state.json")


# ----------------------------------------------------------------------- bot
class SimoesBot(discord.Client):
    def __init__(self) -> None:
        # Slash commands only: no privileged intents (no message content,
        # no members, no presence) — nothing to justify in intent review.
        super().__init__(intents=discord.Intents.none())
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self) -> None:
        guild_id = env("DISCORD_GUILD_ID")
        if guild_id:  # instant sync while developing in one server
            guild = discord.Object(id=int(guild_id))
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)
        else:
            await self.tree.sync()

    async def on_ready(self) -> None:
        print(f"Logged in as {self.user} ({len(self.guilds)} servers)")


bot = SimoesBot()


async def reply(interaction: discord.Interaction, text: str) -> None:
    await interaction.response.send_message(truncate(text))


# ----------------------------------------------------------------- ferrilint
ferrilint = app_commands.Group(name="ferrilint",
                               description="Audit RPM spec text (ferrilint subset)")


@ferrilint.command(name="audit", description="Audit pasted RPM spec text")
@app_commands.describe(spec="RPM spec text (Discord caps options at 6000 chars)")
async def ferrilint_audit(interaction: discord.Interaction, spec: str) -> None:
    spec = L.strip_code_fence(spec)[:MAX_INPUT]
    await reply(interaction, L.format_spec_report(L.audit_spec(spec)))


bot.tree.add_command(ferrilint)

# ----------------------------------------------------------------- tesseract
tesseract = app_commands.Group(name="tesseract",
                               description="Offline SQL-injection pattern analysis")


@tesseract.command(name="analyze", description="Analyse SQL / URL query text offline")
@app_commands.describe(text="SQL fragment or URL query string — never fetched")
async def tesseract_analyze(interaction: discord.Interaction, text: str) -> None:
    await reply(interaction, L.format_sql_report(L.analyze_sql(text[:MAX_INPUT])))


bot.tree.add_command(tesseract)

# ------------------------------------------------------------------- riemann
riemann = app_commands.Group(name="riemann",
                             description="EWMA anomaly detector status")


@riemann.command(name="status", description="Detector settings and tracked metrics")
async def riemann_status(interaction: discord.Interaction) -> None:
    with STATE.lock:
        series = dict(STATE.data["riemann"])
    lines = ["**Riemann EWMA detector**",
             f"- alpha {L.EWMA_ALPHA}, warmup {L.WARMUP_COUNT} samples, "
             f"z-threshold {env_float('RIEMANN_Z_THRESHOLD', 4):g}"]
    if not series:
        lines.append("- no metrics tracked yet (POST /webhook/riemann)")
    for name, s in sorted(series.items()):
        lines.append(f"- `{name}`: last {s.get('last', 0):.4g}, "
                     f"mean {s.get('mean', 0):.4g}, samples {s.get('count', 0)}")
    lines.append("\n_EWMA residual detector; not the full Riemann-CTT Reservoir model._")
    await reply(interaction, "\n".join(lines))


@riemann.command(name="test", description="Run a synthetic spike through the detector")
async def riemann_test(interaction: discord.Interaction) -> None:
    s = L.Series()
    obs = None
    for v in [10.0] * 12 + [40.0]:
        obs = L.observe(s, v, env_float("RIEMANN_Z_THRESHOLD", 4))
    assert obs is not None
    await reply(interaction, L.format_riemann_alert("synthetic", 40.0, obs)
                if obs.alert else "Synthetic spike did not alert (unexpected).")


bot.tree.add_command(riemann)

# ---------------------------------------------------------------- watchtower
watchtower = app_commands.Group(name="watchtower",
                                description="Server health reports and alerts")


@watchtower.command(name="status", description="Last report per host")
async def watchtower_status(interaction: discord.Interaction) -> None:
    with STATE.lock:
        reports = dict(STATE.data["watchtower"])
    if not reports:
        await reply(interaction, "No host reports yet (POST /webhook/watchtower).")
        return
    parts = []
    for host, d in sorted(reports.items()):
        r = L.HostReport.from_dict(d)
        age = int(time.time()) - r.received_at if r.received_at else 0
        parts.append(L.format_host_report(r, L.evaluate_host(r)) + f"\n- reported {age}s ago")
    await reply(interaction, "\n\n".join(parts))


@watchtower.command(name="test", description="Evaluate a synthetic unhealthy report")
async def watchtower_test(interaction: discord.Interaction) -> None:
    r = L.HostReport(host="synthetic", disk_used_percent=97,
                     memory_used_percent=55, load1=12, cpu_count=4,
                     failed_services=["example.service"])
    await reply(interaction, L.format_host_report(r, L.evaluate_host(r)))


bot.tree.add_command(watchtower)

# ---------------------------------------------------------------------- unic
unic = app_commands.Group(name="unic",
                          description="UniC snippet check (check-only, never executes)")


def unic_binary_check(source: str) -> tuple[list[str], str] | None:
    """Run admin-configured `unic check` only. Returns None when the admin
    has not enabled it. There is deliberately no `run` mode on Discord."""
    binary = env("UNIC_BINARY")
    if env("UNIC_ENABLE_CHECK") != "1" or not binary:
        return None
    path = Path(binary)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        return (["admin-configured UniC binary is missing or not executable"],
                "unic check")
    with tempfile.TemporaryDirectory(prefix="unic-discord-") as td:
        f = Path(td) / "main.uni"
        f.write_text(source)
        try:
            proc = subprocess.run(
                [binary, "check", str(f)], cwd=td, timeout=10,
                capture_output=True, text=True, stdin=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "HOME": td})
        except subprocess.TimeoutExpired:
            return (["unic check timed out after 10s"], "unic check")
    output = (proc.stdout + proc.stderr).strip()[:4000]
    if proc.returncode == 0:
        return ([], "unic check")
    return ([output or f"unic check exited {proc.returncode}"], "unic check")


@unic.command(name="check", description="Check a Uni snippet (never executed)")
@app_commands.describe(code="Uni source, e.g. fn main() -> int { print(6 * 7); return 0; }")
async def unic_check(interaction: discord.Interaction, code: str) -> None:
    source = L.strip_code_fence(code)
    result = unic_binary_check(source)
    if result is None:
        problems, mode = L.unic_static_check(source), "static check, no binary enabled"
    else:
        problems, mode = result
    await reply(interaction, L.format_unic_check(source, problems, mode))


@unic.command(name="status", description="Whether binary check is enabled")
async def unic_status(interaction: discord.Interaction) -> None:
    enabled = env("UNIC_ENABLE_CHECK") == "1" and bool(env("UNIC_BINARY"))
    await reply(interaction,
                f"**UniC status**\n- execution: never on Discord (check-only)\n"
                f"- admin binary check enabled: {str(enabled).lower()}\n"
                f"- otherwise: built-in static check")


bot.tree.add_command(unic)

# --------------------------------------------------------------- constantine
constantine = app_commands.Group(
    name="constantine",
    description="Read-only robot fleet status (never controls a robot)")


@constantine.command(name="status", description="Last report per robot (read-only)")
async def constantine_status(interaction: discord.Interaction) -> None:
    with STATE.lock:
        reports = dict(STATE.data["constantine"])
    if not reports:
        await reply(interaction, "No robot reports yet (POST /webhook/constantine).")
        return
    parts = []
    for robot_id, d in sorted(reports.items()):
        r = L.RobotReport.from_dict(d)
        age = int(time.time()) - r.received_at if r.received_at else 0
        parts.append(L.format_robot_report(r, L.evaluate_robot(r)) + f"\n- reported {age}s ago")
    await reply(interaction, "\n\n".join(parts))


@constantine.command(name="test", description="Synthetic fault report (read-only)")
async def constantine_test(interaction: discord.Interaction) -> None:
    r = L.RobotReport(robot_id="synthetic-01", state="fault",
                      battery_percent=12, fault_codes=["E_MOTOR_STALL"])
    await reply(interaction, L.format_robot_report(r, L.evaluate_robot(r)))


bot.tree.add_command(constantine)


# ------------------------------------------------------------ webhook intake
# POST /webhook/riemann | /webhook/watchtower | /webhook/constantine
# Auth: X-<Name>-Secret header or Authorization: Bearer <secret>, compared
# in constant time. A receiver with no secret configured is disabled (503).
# Alerts post to <NAME>_CHANNEL_ID, falling back to ALERT_CHANNEL_ID.
def alert_channel_id(name: str) -> int:
    raw = env(f"{name.upper()}_CHANNEL_ID") or env("ALERT_CHANNEL_ID")
    return int(raw) if raw.isdigit() else 0


def post_alert(name: str, text: str) -> bool:
    channel_id = alert_channel_id(name)
    if not channel_id or bot.loop is None:
        return False

    async def _send() -> None:
        channel = bot.get_channel(channel_id) or await bot.fetch_channel(channel_id)
        await channel.send(truncate(text))  # type: ignore[union-attr]

    try:
        asyncio.run_coroutine_threadsafe(_send(), bot.loop).result(timeout=15)
        return True
    except Exception as exc:  # never leak secrets; class name only
        print(f"alert post failed for {name}: {type(exc).__name__}")
        return False


def handle_riemann(payload: dict) -> tuple[int, dict]:
    metric = str(payload.get("metric", "")).strip()
    value = payload.get("value")
    if not metric or len(metric) > 128 or not isinstance(value, (int, float)) \
            or isinstance(value, bool) or not math.isfinite(value):
        return 400, {"error": "invalid metric/value"}
    threshold = payload.get("threshold") or 0
    with STATE.lock:
        series = L.Series.from_dict(STATE.data["riemann"].get(metric, {}))
        obs = L.observe(series, float(value),
                        env_float("RIEMANN_Z_THRESHOLD", 4),
                        env_float("RIEMANN_MIN_RESIDUAL", 0),
                        float(threshold) if isinstance(threshold, (int, float)) else 0)
        if len(STATE.data["riemann"]) >= 500 and metric not in STATE.data["riemann"]:
            return 429, {"error": "metric limit reached"}
        STATE.data["riemann"][metric] = series.to_dict()
        STATE.save()
    posted = post_alert("riemann", L.format_riemann_alert(metric, float(value), obs)) \
        if obs.alert else False
    return 200, {"alert": obs.alert, "reason": obs.reason, "posted": posted,
                 "warmup": obs.warmup}


def handle_watchtower(payload: dict) -> tuple[int, dict]:
    try:
        report = L.HostReport.from_dict(payload)
    except (TypeError, ValueError):
        return 400, {"error": "invalid report fields"}
    if not report.valid():
        return 400, {"error": "invalid report fields"}
    report.received_at = int(time.time())
    breaches = L.evaluate_host(report, env_float("WATCHTOWER_DISK_PERCENT", 90),
                               env_float("WATCHTOWER_MEMORY_PERCENT", 90),
                               env_float("WATCHTOWER_LOAD_PER_CPU", 8))
    with STATE.lock:
        if len(STATE.data["watchtower"]) >= 500 \
                and report.host not in STATE.data["watchtower"]:
            return 429, {"error": "host limit reached"}
        STATE.data["watchtower"][report.host] = report.to_dict()
        STATE.save()
    posted = post_alert("watchtower", L.format_host_report(report, breaches)) \
        if breaches else False
    return 200, {"healthy": not breaches, "breaches": breaches, "posted": posted}


def handle_constantine(payload: dict) -> tuple[int, dict]:
    try:
        report = L.RobotReport.from_dict(payload)
    except (TypeError, ValueError):
        return 400, {"error": "invalid report fields"}
    if not report.valid():
        return 400, {"error": "invalid report fields"}
    report.received_at = int(time.time())
    alerts = L.evaluate_robot(report, env_float("CONSTANTINE_BATTERY_LOW", 20))
    with STATE.lock:
        if len(STATE.data["constantine"]) >= 500 \
                and report.robot_id not in STATE.data["constantine"]:
            return 429, {"error": "robot limit reached"}
        STATE.data["constantine"][report.robot_id] = report.to_dict()
        STATE.save()
    posted = post_alert("constantine", L.format_robot_report(report, alerts)) \
        if alerts else False
    return 200, {"nominal": not alerts, "alerts": alerts, "posted": posted,
                 "mode": "read-only"}


HANDLERS = {"riemann": handle_riemann, "watchtower": handle_watchtower,
            "constantine": handle_constantine}


class WebhookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # keep secrets/headers out of logs
        pass

    def _json(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._json(200, {"status": "ok"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        name = self.path.removeprefix("/webhook/")
        if name not in HANDLERS or self.path != f"/webhook/{name}":
            self._json(404, {"error": "not found"})
            return
        configured = env(f"{name.upper()}_WEBHOOK_SECRET")
        if not configured:
            self._json(503, {"error": f"{name} webhook disabled: no secret configured"})
            return
        presented = self.headers.get(f"X-{name.capitalize()}-Secret", "")
        if not presented:
            auth = self.headers.get("Authorization", "")
            presented = auth[7:] if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(configured, presented):
            self._json(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 16 * 1024:
            self._json(400, {"error": "body must be 1..16384 bytes of JSON"})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError
        except ValueError:
            self._json(400, {"error": "invalid JSON"})
            return
        status, body = HANDLERS[name](payload)
        self._json(status, body)


def start_webhooks() -> None:
    port = int(env("WEBHOOK_PORT", "8080") or 8080)
    server = ThreadingHTTPServer(("0.0.0.0", port), WebhookHandler)
    threading.Thread(target=server.serve_forever, daemon=True,
                     name="webhooks").start()
    print(f"Webhook receivers on :{port} (/webhook/riemann|watchtower|constantine)")


def main() -> None:
    token = env("DISCORD_TOKEN")
    if not token:
        raise SystemExit("DISCORD_TOKEN is not set (see .env.example / SUBMISSION.md)")
    start_webhooks()
    bot.run(token)


if __name__ == "__main__":
    main()
