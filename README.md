# SimoesCTT Discord Bot

One Discord bot carrying six SimoesCTT tools as slash-command groups:
**ferrilint** (RPM spec audit), **Tesseract** (offline SQL-injection pattern
analysis), **Riemann** (EWMA anomaly alerts), **Watchtower** (server health
alerts), **UniC** (snippet check — check-only, never executes) and
**Constantine** (read-only robot fleet status — never controls a robot).

Ported from the Mattermost plugins; the rule sets in `simoesctt_logic.py`
match the Go `server/logic.go` of each plugin.

## Why one bot, not six

Discord verification, App Directory discovery and privileged-intent review
are per-application. Six bots would mean six applications, six tokens, six
verification checklists, six support listings and six chances to hit the
100-server unverified cap separately — for tools that share one operator,
one alert channel model and one licence. One bot with six command groups
(`/ferrilint`, `/tesseract`, `/riemann`, `/watchtower`, `/unic`,
`/constantine`) is one application to verify, one invite, one process to
host, and server admins enable only the groups they want via Discord's
per-command permissions. Nothing is lost: each group keeps its own webhook
secret and alert channel.

## Commands

| Command | What it does |
|---|---|
| `/ferrilint audit <spec>` | Audit pasted RPM spec text: identity fields, plain-HTTP sources, build-time network fetches, dangerous scriptlets, world-writable/setuid modes, hardening flags. Findings with severity + line, 0–100 hygiene score. Discord caps a slash option at 6000 characters, so paste the relevant spec (or its head) — full artifact auditing is the ferrilint product. |
| `/tesseract analyze <text>` | Offline SQLi pattern triage of SQL or a URL query string. Nothing is fetched or executed. |
| `/riemann status` · `/riemann test` | EWMA detector settings/tracked metrics; synthetic spike demo. Real samples arrive via webhook. |
| `/watchtower status` · `/watchtower test` | Last host report per host; synthetic unhealthy report. Real reports arrive via webhook. |
| `/unic check <code>` · `/unic status` | Check a Uni snippet. **Check-only: snippets are never executed on Discord.** With an admin-configured UniC binary (`UNIC_ENABLE_CHECK=1` + `UNIC_BINARY`) it runs `unic check` (parse/type-check, 10 s timeout, no shell); otherwise a built-in static check (delimiters, `fn main`, size) that is labelled as such and is not the UniC type checker. |
| `/constantine status` · `/constantine test` | Last robot report per robot; synthetic fault report. **Read-only: this bot never sends commands to a robot.** |

The bot uses **no privileged intents** (no message content, members or
presence) — slash commands and webhook posts only.

## Webhook alert receivers

`POST /webhook/riemann`, `POST /webhook/watchtower`,
`POST /webhook/constantine` (port `WEBHOOK_PORT`, default 8080;
`GET /health` for liveness). Auth: `X-Riemann-Secret` /
`X-Watchtower-Secret` / `X-Constantine-Secret` header, or
`Authorization: Bearer <secret>`. A receiver with no secret configured is
disabled (503). Alerts post to `<NAME>_CHANNEL_ID`, falling back to
`ALERT_CHANNEL_ID`; healthy/nominal reports update status without posting.
Payload shapes match the Mattermost plugins — see `examples/`.

```bash
curl -X POST https://your-host/webhook/watchtower \
  -H 'X-Watchtower-Secret: …' -H 'Content-Type: application/json' \
  -d @examples/watchtower.json
```

Put the webhook port behind HTTPS (reverse proxy) before exposing it;
secrets travel in headers.

## Self-host

```bash
cp .env.example .env   # fill in DISCORD_TOKEN etc. — never commit .env
docker compose up -d --build
```

or without Docker: `pip install -r requirements.txt && python3 bot.py`
(token and secrets from the environment). State (Riemann series, last
reports) persists as JSON under `DATA_DIR`.

Creating the Discord application, bot token, invite URL and App Directory
submission are account steps for the owner — exact walkthrough in
[SUBMISSION.md](SUBMISSION.md).

## Tests

```bash
python3 -m unittest discover -s tests   # stdlib only, no discord.py needed
```

## Original packages

This bot is the in-chat first pass / alert surface. The full products:

- **ferrilint** — Rust RPM/spec/CPIO/ELF security auditor:
  https://github.com/SimoesCTT/ferrilint ·
  [Buy on Payhip](https://payhip.com/b/UzBgk)
- **Tesseract CTT** — evidence-driven SQLi verifier:
  https://github.com/SimoesCTT/Tesseract-CTT-Rust ·
  [Buy on Payhip](https://payhip.com/b/25RIu)
- **Riemann-CTT Reservoir** — the full model (this bot's EWMA detector is
  not it): https://github.com/SimoesCTT/Riemann-CTT-Reservoir ·
  [Payhip](https://payhip.com/b/6zHrs)
- **Watchtower / Server Audit** — Simoes CTT Systems managed service:
  [Watchtower — S$299/month per server](https://buy.stripe.com/cNi3co6aze4p7ZL1rlbbG06) ·
  [Server Audit — S$499](https://buy.stripe.com/aFa3co0Qf3pL1BnfibbbG05)
- **UniC** — pure-Rust compiler/language, 7 back ends:
  https://github.com/SimoesCTT/UniC ·
  [Buy on Payhip](https://payhip.com/b/OZlFm)
- **Constantine** — robotics platform:
  https://github.com/SimoesCTT/Constantine-Rust-Platform ·
  [Buy on Payhip](https://payhip.com/b/A96nj) (US$29.99)

Mattermost originals: `ferrilint-mattermost-plugin`,
`tesseract-mattermost-plugin`, `riemann-mattermost-plugin`,
`watchtower-mattermost-plugin`, `unic-mattermost-plugin`,
`constantine-mattermost-plugin` under https://github.com/SimoesCTT.

## Licence

Source-Available Licence 1.0 (see LICENSE). Individual and organisational
use inside a Discord server is permitted; Linux distributions may not
package or redistribute it without prior written permission.

## Support

Issues: https://github.com/SimoesCTT/discord-bot/issues · amexsimoes@gmail.com
