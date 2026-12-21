"""Pure logic for the SimoesCTT Discord bot.

Ported from the Mattermost plugins in ~/workspace/mattermost-plugins/
(server/logic.go for ferrilint, tesseract, riemann, watchtower, unic,
constantine). No Discord imports here, so every rule is unit-testable
with the standard library alone.

Safety invariants:
- Nothing pasted by a user is ever executed. UniC is check-only, and
  even that only runs an admin-configured binary when the admin has
  explicitly enabled it; there is no `run` path at all on Discord.
- Constantine is read-only fleet status. There is no control path.
- Tesseract is offline pattern analysis; it never fetches a URL.
"""
from __future__ import annotations

import math
import re
import time
import urllib.parse
from dataclasses import dataclass, field

ICONS = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}


def strip_code_fence(s: str) -> str:
    s = s.strip()
    if s.startswith("```"):
        s = s[3:]
        nl = s.find("\n")
        if nl != -1:
            s = s[nl + 1:]
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3]
    return s.strip()


# ---------------------------------------------------------------- ferrilint
@dataclass
class Finding:
    severity: str
    code: str
    line: int  # 1-based, 0 = whole file
    message: str


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEVERITY_COST = {"critical": 25, "high": 12, "medium": 5, "low": 2}
_RE_FIELD = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$")
_RE_SECTION = re.compile(
    r"^%(prep|build|install|check|clean|files|changelog|description|pre|post|"
    r"preun|postun|pretrans|posttrans|verifyscript|triggerin|triggerun)\b")
_RE_ATTR = re.compile(r"%attr\(\s*([0-7]{3,4}|-)\s*,")
_RE_INSTALL_MODE = re.compile(r"install\s+[^|;&]*-m\s*([0-7]{3,4})")
_RE_CHMOD_MODE = re.compile(r"chmod\s+(?:-R\s+)?([0-7]{3,4})\b")
_RECOGNISED_LICENCE = re.compile(
    r"(mit|apache|gpl|lgpl|bsd|mpl|isc|zlib|cc0|unlicense|epl|artistic|"
    r"python|boost|openssl|public domain|source-available|proprietary)")


def audit_spec(spec: str) -> list[Finding]:
    """Spec-text rule set ported from ferrilint's Mattermost logic.go.

    Focused subset of ferrilint; never executes anything from the spec.
    """
    out: list[Finding] = []

    def add(sev: str, code: str, line: int, msg: str) -> None:
        out.append(Finding(sev, code, line, msg))

    fields: dict[str, str] = {}
    sections: dict[str, int] = {}
    section = ""
    hardening = False
    for i, raw in enumerate(spec.split("\n")):
        ln = i + 1
        line = raw.strip()
        lower = line.lower()
        if line.startswith("#") or line == "":
            continue
        m = _RE_SECTION.match(line)
        if m:
            section = m.group(1)
            sections[section] = ln
            continue
        if section == "":
            m = _RE_FIELD.match(line)
            if m:
                fields[m.group(1).lower()] = m.group(2).strip()
                if m.group(1).lower().startswith("source"):
                    v = m.group(2).strip()
                    if v.startswith("http://"):
                        add("high", "FL001", ln, "Source fetched over plain HTTP; use HTTPS so the tarball cannot be swapped in transit.")
                    if "://" not in v and not v.startswith("%{"):
                        add("low", "FL002", ln, "Source has no URL; reviewers cannot verify provenance.")
                continue
        if any(s in lower for s in ("_hardened_build", "-fstack-protector",
                                     "_fortify_source", "-wl,-z,relro",
                                     "%set_build_flags", "%{build_cflags}")):
            hardening = True
        if section in ("prep", "build", "install"):
            if re.search(r"\b(curl|wget)\b", lower) or "git clone" in lower:
                add("high", "FL010", ln, "Network fetch during build; builds must be hermetic and use declared Sources.")
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)\b", lower):
            add("critical", "FL020", ln, "Pipes downloaded code into a shell; never do this.")
        if section in ("pre", "post", "preun", "postun", "pretrans",
                       "posttrans", "verifyscript", "install"):
            if "setenforce 0" in lower:
                add("critical", "FL021", ln, "Disables SELinux enforcement from a package scriptlet.")
            elif re.search(r"\brm\s+-rf\s+(/|\$\{?buildroot\}?/\s*$|/\*)", lower) and "%{buildroot}" not in lower:
                add("critical", "FL022", ln, "Recursive force-delete of an absolute path in a scriptlet.")
            elif "chmod 777" in lower or "chmod -r 777" in lower:
                add("high", "FL023", ln, "chmod 777 makes files world-writable; set exact modes instead.")
            elif "chmod +s" in lower or "chmod u+s" in lower:
                add("high", "FL024", ln, "Sets the setuid bit; justify it or drop it.")
            elif re.search(r"\buseradd\b", lower) and "-r" not in lower and "--system" not in lower:
                add("medium", "FL025", ln, "useradd without --system creates a regular login-capable account; use sysusers.d or useradd -r.")
            elif "systemctl enable" in lower and section != "post":
                add("low", "FL026", ln, "systemctl enable outside %post; prefer %systemd_post macros.")
            elif "eval " in lower:
                add("medium", "FL027", ln, "eval in a scriptlet makes behaviour hard to audit.")
        for rx in (_RE_ATTR, _RE_INSTALL_MODE, _RE_CHMOD_MODE):
            if rx is _RE_CHMOD_MODE and "chmod 777" in lower:
                continue  # already reported as FL023
            m = rx.search(line)
            if m and m.group(1) != "-":
                mode = int(m.group(1), 8)
                if mode & 0o002:
                    add("high", "FL030", ln, f"Mode {m.group(1)} is world-writable.")
                if mode & 0o4000 or mode & 0o2000:
                    add("high", "FL031", ln, f"Mode {m.group(1)} sets setuid/setgid.")
        if section == "files" and ("/etc/cron" in line or "cron.d/" in line):
            add("medium", "FL032", ln, "Installs a cron entry; confirm the schedule and user are intended.")
    for fname, sev in (("name", "high"), ("version", "high"),
                       ("summary", "medium"), ("license", "high")):
        if not fields.get(fname):
            add(sev, "FL040", 0, f"Missing {fname} field.")
    if "%{" in fields.get("name", ""):
        add("low", "FL041", 0, f"Name is macro-valued ({fields['name']}); literal identity fields audit more cleanly.")
    if "%{" in fields.get("version", ""):
        add("low", "FL042", 0, f"Version is macro-valued ({fields['version']}); literal identity fields audit more cleanly.")
    lic = fields.get("license", "").lower()
    if lic and not _RECOGNISED_LICENCE.search(lic):
        add("medium", "FL043", 0, f'License value "{fields["license"]}" is not a recognised SPDX-style identifier.')
    if "check" not in sections:
        add("low", "FL050", 0, "No %check section; upstream tests never run at build time.")
    if "changelog" not in sections:
        add("low", "FL051", 0, "No %changelog section.")
    if "description" not in sections:
        add("low", "FL052", 0, "No %description section.")
    if not hardening:
        add("medium", "FL060", 0, "No compiler-hardening signals found (_hardened_build, stack-protector, FORTIFY, RELRO, %set_build_flags).")
    out.sort(key=lambda f: (_SEVERITY_RANK[f.severity], f.line))
    return out


def spec_score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(_SEVERITY_COST[f.severity] for f in findings))


def format_spec_report(findings: list[Finding]) -> str:
    lines = [f"**ferrilint spec audit — hygiene score {spec_score(findings)}/100**"]
    if not findings:
        lines.append("No findings. Clean spec text by this rule set.")
    for f in findings:
        where = f"line {f.line}" if f.line > 0 else "file"
        lines.append(f"- {ICONS[f.severity]} **{f.severity}** `{f.code}` ({where}): {f.message}")
    lines.append("\n_Spec-text subset of ferrilint; built RPM/ELF artifact auditing is the full product._")
    return "\n".join(lines)


# ---------------------------------------------------------------- tesseract
@dataclass
class SqlFinding:
    severity: str
    code: str
    message: str


def _rule(sev: str, code: str, msg: str, pattern: str):
    return (sev, code, msg, re.compile(pattern, re.IGNORECASE))


_SQL_RULES = [
    _rule("critical", "TS001", "UNION SELECT — classic data-extraction injection.", r"\bunion\s+(all\s+)?select\b"),
    _rule("critical", "TS002", "Stacked query with destructive statement.", r";\s*(drop|delete|update|insert|truncate|alter)\b"),
    _rule("critical", "TS003", "xp_cmdshell — OS command execution via SQL Server.", r"\bxp_cmdshell\b"),
    _rule("critical", "TS004", "INTO OUTFILE/DUMPFILE — file write via SQL.", r"\binto\s+(outfile|dumpfile)\b"),
    _rule("high", "TS010", "Tautology (OR 1=1 style) — authentication/logic bypass probe.", r"\b(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?"),
    _rule("high", "TS011", "information_schema access — schema enumeration.", r"\binformation_schema\b"),
    _rule("high", "TS012", "Time-delay function — blind injection probe.", r"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b"),
    _rule("high", "TS013", "LOAD_FILE — file read via SQL.", r"\bload_file\s*\("),
    _rule("high", "TS014", "Error-based extraction function.", r"\b(extractvalue|updatexml)\s*\("),
    _rule("medium", "TS020", "Comment truncation after a quote (-- or #).", r"['\"]\s*(--|#)"),
    _rule("medium", "TS021", "Boolean-blind probe shape (AND SUBSTRING/ASCII comparison).", r"\band\s+(substring|substr|ascii|ord|length)\s*\("),
    _rule("medium", "TS022", "Hex literal, often used to smuggle strings past filters.", r"\b0x[0-9a-f]{4,}\b"),
    _rule("medium", "TS023", "CHAR() string construction, often used to evade keyword filters.", r"\bchar\s*\(\s*\d+\s*(,\s*\d+\s*)+\)"),
    _rule("low", "TS030", "SQL comment sequence present.", r"(/\*|\*/|--\s)"),
    _rule("low", "TS031", "CAST/CONVERT present; benign alone, common in extraction payloads.", r"\b(cast|convert)\s*\("),
]


def _decode_layers(s: str) -> tuple[str, int]:
    layers = 0
    for _ in range(3):
        d = urllib.parse.unquote_plus(s)
        if d == s:
            break
        s = d
        layers += 1
    return s, layers


def analyze_sql(text: str) -> list[SqlFinding]:
    """Pure offline pattern analysis. Never fetches anything."""
    decoded, layers = _decode_layers(text)
    norm = re.sub(r"/\*.*?\*/", " ", decoded, flags=re.DOTALL)
    norm = " ".join(norm.split())
    out: list[SqlFinding] = []
    if layers >= 2:
        out.append(SqlFinding("medium", "TS040",
                              f"Input was URL-encoded {layers} times; double-encoding is a filter-evasion signal."))
    for sev, code, msg, rx in _SQL_RULES:
        if rx.search(norm):
            out.append(SqlFinding(sev, code, msg))
    if norm.count("'") % 2 == 1:
        out.append(SqlFinding("low", "TS050",
                              "Odd number of single quotes; the fragment may break out of a string literal."))
    return out


def sql_verdict(findings: list[SqlFinding]) -> str:
    worst = ""
    for f in findings:
        if f.severity == "critical":
            return "looks like an injection payload"
        if f.severity == "high":
            worst = "suspicious — likely injection syntax"
        elif not worst:
            worst = "some injection-adjacent patterns"
    return worst or "no injection patterns found"


def format_sql_report(findings: list[SqlFinding]) -> str:
    lines = [f"**Tesseract analysis — {sql_verdict(findings)}**"]
    if not findings:
        lines.append("No known injection patterns in the pasted text.")
    for f in findings:
        lines.append(f"- {ICONS[f.severity]} **{f.severity}** `{f.code}`: {f.message}")
    lines.append("\n_Offline pattern triage only; nothing was fetched or executed. Parameterised queries are the fix._")
    return "\n".join(lines)


# ------------------------------------------------------------------ riemann
EWMA_ALPHA = 0.2
WARMUP_COUNT = 8


@dataclass
class Series:
    mean: float = 0.0
    var: float = 0.0
    count: int = 0
    last: float = 0.0
    updated: int = 0

    def to_dict(self) -> dict:
        return {"mean": self.mean, "var": self.var, "count": self.count,
                "last": self.last, "updated": self.updated}

    @classmethod
    def from_dict(cls, d: dict) -> "Series":
        return cls(float(d.get("mean", 0)), float(d.get("var", 0)),
                   int(d.get("count", 0)), float(d.get("last", 0)),
                   int(d.get("updated", 0)))


@dataclass
class Observation:
    alert: bool = False
    reason: str = ""
    expected: float = 0.0
    residual: float = 0.0
    z: float = 0.0
    warmup: bool = False


def observe(s: Series, value: float, z_threshold: float = 4.0,
            min_residual: float = 0.0, abs_threshold: float = 0.0) -> Observation:
    """Fold one sample into the EWMA series; judge before folding so a
    spike does not mask itself. Ported from riemann logic.go."""
    if z_threshold <= 0:
        z_threshold = 4.0
    obs = Observation(expected=s.mean, residual=value - s.mean,
                      warmup=s.count < WARMUP_COUNT)
    sigma = math.sqrt(s.var)
    if sigma > 0:
        obs.z = obs.residual / sigma
    if abs_threshold != 0 and value > abs_threshold:
        obs.alert = True
        obs.reason = f"value {value:.4g} exceeds absolute threshold {abs_threshold:.4g}"
    elif (not obs.warmup and sigma > 0 and abs(obs.z) >= z_threshold
          and abs(obs.residual) >= min_residual):
        obs.alert = True
        obs.reason = f"residual {obs.residual:.4g} is {obs.z:.1f}σ from expected {obs.expected:.4g}"
    if s.count == 0:
        s.mean, s.var = value, 0.0
    else:
        delta = value - s.mean
        s.mean += EWMA_ALPHA * delta
        s.var = (1 - EWMA_ALPHA) * (s.var + EWMA_ALPHA * delta * delta)
    s.count += 1
    s.last = value
    s.updated = int(time.time())
    return obs


def format_riemann_alert(metric: str, value: float, obs: Observation) -> str:
    return (f"🚨 **Riemann anomaly: `{metric}`**\n"
            f"- value: **{value:.4g}**\n- expected: {obs.expected:.4g}\n"
            f"- residual: {obs.residual:.4g} ({obs.z:.1f}σ)\n"
            f"- reason: {obs.reason}\n"
            f"\n_EWMA residual detector (alpha 0.2); not the full Riemann-CTT Reservoir model._")


# ---------------------------------------------------------------- watchtower
@dataclass
class HostReport:
    host: str
    disk_used_percent: float = 0.0
    memory_used_percent: float = 0.0
    load1: float = 0.0
    cpu_count: int = 0
    failed_services: list = field(default_factory=list)
    uptime_seconds: int = 0
    timestamp: int = 0
    received_at: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "HostReport":
        return cls(
            host=str(d.get("host", "")).strip(),
            disk_used_percent=float(d.get("disk_used_percent", 0)),
            memory_used_percent=float(d.get("memory_used_percent", 0)),
            load1=float(d.get("load1", 0)),
            cpu_count=int(d.get("cpu_count", 0) or 0),
            failed_services=[str(s) for s in (d.get("failed_services") or [])],
            uptime_seconds=int(d.get("uptime_seconds", 0) or 0),
            timestamp=int(d.get("timestamp", 0) or 0),
            received_at=int(d.get("received_at", 0) or 0),
        )

    def to_dict(self) -> dict:
        return vars(self).copy()

    def valid(self) -> bool:
        return bool(self.host) and len(self.host) <= 128 \
            and 0 <= self.disk_used_percent <= 100 \
            and 0 <= self.memory_used_percent <= 100 \
            and self.load1 >= 0 and len(self.failed_services) <= 50 \
            and all(0 < len(s) <= 128 for s in self.failed_services)


def evaluate_host(r: HostReport, disk: float = 90, memory: float = 90,
                  load: float = 8) -> list[str]:
    disk = disk if disk > 0 else 90
    memory = memory if memory > 0 else 90
    load_t = load if load > 0 else 8
    breaches: list[str] = []
    if r.disk_used_percent >= disk:
        breaches.append(f"disk {r.disk_used_percent:.1f}% ≥ {disk:.0f}%")
    if r.memory_used_percent >= memory:
        breaches.append(f"memory {r.memory_used_percent:.1f}% ≥ {memory:.0f}%")
    load_v, label = r.load1, "load1"
    if r.cpu_count > 0:
        load_v, label = r.load1 / r.cpu_count, "load1/cpu"
    if load_v >= load_t:
        breaches.append(f"{label} {load_v:.2f} ≥ {load_t:.2f}")
    breaches += [f"failed service: {s}" for s in r.failed_services]
    return breaches


def format_host_report(r: HostReport, breaches: list[str]) -> str:
    icon = "🚨" if breaches else "✅"
    lines = [f"{icon} **Watchtower: `{r.host}`**",
             f"- disk {r.disk_used_percent:.1f}% · memory {r.memory_used_percent:.1f}% · load1 {r.load1:.2f}"
             + (f" ({r.cpu_count} CPUs)" if r.cpu_count > 0 else "")]
    if not breaches:
        lines.append("- healthy: no threshold breaches")
    lines += [f"- ⚠️ {b}" for b in breaches]
    return "\n".join(lines)


# --------------------------------------------------------------- constantine
VALID_ROBOT_STATES = {"idle", "running", "paused", "charging", "fault",
                      "estop", "offline", "maintenance"}


@dataclass
class RobotReport:
    robot_id: str
    state: str
    battery_percent: float = 0.0
    fault_codes: list = field(default_factory=list)
    estop: bool = False
    timestamp: int = 0
    received_at: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "RobotReport":
        return cls(
            robot_id=str(d.get("robot_id", "")).strip(),
            state=str(d.get("state", "")).strip().lower(),
            battery_percent=float(d.get("battery_percent", 0)),
            fault_codes=[str(f) for f in (d.get("fault_codes") or [])],
            estop=bool(d.get("estop", False)),
            timestamp=int(d.get("timestamp", 0) or 0),
            received_at=int(d.get("received_at", 0) or 0),
        )

    def to_dict(self) -> dict:
        return vars(self).copy()

    def valid(self) -> bool:
        return bool(self.robot_id) and len(self.robot_id) <= 128 \
            and self.state in VALID_ROBOT_STATES \
            and 0 <= self.battery_percent <= 100 \
            and len(self.fault_codes) <= 50 \
            and all(0 < len(f) <= 64 for f in self.fault_codes)


def evaluate_robot(r: RobotReport, battery_low: float = 20) -> list[str]:
    """Read-only alert evaluation. Never produces a control command."""
    battery_low = battery_low if battery_low > 0 else 20
    alerts: list[str] = []
    if r.estop or r.state == "estop":
        alerts.append("E-STOP ACTIVE")
    if r.state == "fault":
        alerts.append("robot in fault state")
    if r.state == "offline":
        alerts.append("robot offline")
    alerts += [f"fault code: {f}" for f in r.fault_codes]
    if r.battery_percent <= battery_low and r.state != "charging":
        alerts.append(f"battery {r.battery_percent:.0f}% ≤ {battery_low:.0f}%")
    return alerts


def format_robot_report(r: RobotReport, alerts: list[str]) -> str:
    icon = "🚨" if alerts else "✅"
    lines = [f"{icon} **Constantine: `{r.robot_id}`**",
             f"- state: {r.state} · battery {r.battery_percent:.0f}% · estop: {str(r.estop).lower()}"]
    if not alerts:
        lines.append("- nominal: no alerts")
    lines += [f"- ⚠️ {a}" for a in alerts]
    lines.append("- Read-only status only. This bot never controls a robot; safety interlocks stay on the robot.")
    return "\n".join(lines)


# --------------------------------------------------------------------- unic
MAX_SOURCE_BYTES = 16 * 1024


def unic_static_check(source: str) -> list[str]:
    """Static sanity check used when no admin UniC binary is enabled.

    This is NOT the UniC type checker and it executes nothing; it only
    catches empty/oversized input, unbalanced delimiters (outside
    strings/comments) and a missing `fn main`.
    """
    problems: list[str] = []
    if not source.strip():
        return ["source is empty"]
    if len(source.encode()) > MAX_SOURCE_BYTES:
        problems.append("source too large (16 KiB cap)")
    # Blank out string literals and // comments before delimiter counting.
    scrubbed = re.sub(r'"(?:\\.|[^"\\])*"', '""', source)
    scrubbed = re.sub(r"//[^\n]*", "", scrubbed)
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    for ch in scrubbed:
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                problems.append(f"unbalanced delimiter: unexpected `{ch}`")
                break
            stack.pop()
    else:
        if stack:
            problems.append(f"unbalanced delimiter: unclosed `{stack[-1]}`")
    if not re.search(r"\bfn\s+main\s*\(", scrubbed):
        problems.append("no `fn main(...)` entry point found")
    return problems


def format_unic_check(source: str, problems: list[str], mode: str) -> str:
    if problems:
        body = "\n".join(f"- ⚠️ {p}" for p in problems)
        return f"**UniC check ({mode}) — problems found**\n{body}"
    return (f"**UniC check ({mode}) — no problems found**\n"
            "_Check-only on Discord: snippets are never executed here. "
            "Run them locally with the full UniC compiler._")
