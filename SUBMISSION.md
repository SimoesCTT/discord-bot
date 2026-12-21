# Discord submission — exact steps for Americo

Everything below needs **your** Discord account. No account was created for
you, no token exists yet, and nothing has been submitted. The bot code is
finished and tested; these steps connect it to Discord.

## Gate-check summary (Discord official docs, checked 2026-12-22)

- **Account/application**: a Discord account is required to create an
  application in the Developer Portal. Creating an application/bot is free;
  Discord charges no listing or submission fee.
  Portal: https://discord.com/developers/applications
- **100-server cap**: an unverified app cannot join more than 100 servers.
  App Verification (Developer Portal → your app → App Verification) is
  required to scale past 100, and the developer-team owner must complete
  identity verification through Stripe. Verification is also required
  before App Directory discovery and before monetization.
  https://docs.discord.com/developers/discovery/enabling-discovery
- **Privileged intents**: this bot requests none (slash commands only), so
  no privileged-intent review applies to it. (Discord reviews Presence /
  Server Members / Message Content access separately at large scale.)
- **App Directory**: after verification, opt in via Developer Portal →
  Discovery → Discovery Status → **Enable Discovery**. Required: support
  server (a Community server), description, at least one tag, install
  link, public Privacy Policy and Terms of Service URLs. It can take up to
  24 hours to appear; Discord can remove apps that break its rules.
  https://docs.discord.com/developers/discovery/enabling-discovery
  https://support-dev.discord.com/hc/en-us/articles/6378525413143-App-Directory-App-profile-pages
  https://support-dev.discord.com/hc/en-us/articles/9489299950487-App-Discovery-Content-Requirements-Policy
- **Monetization / licence constraints**: Premium Apps (paid features sold
  through Discord) is only available to developers based in the US, UK or
  EU, requires a verified app owned by a developer team, and takes a
  platform fee (15% of gross less processing fees on the first US$1M,
  then 30%). In regions where Premium Apps is supported, paid app features
  must also be offered through Discord at no higher price than elsewhere.
  This bot is free and sells nothing in-app; the README links the separate
  full products on Payhip/Stripe, which is outside the app. Do not add
  paid in-bot features without re-checking these terms first.
  https://docs.discord.com/developers/monetization/enabling-monetization
  https://support-dev.discord.com/hc/en-us/articles/8563934450327-Discord-Developer-Policy
  https://support-dev.discord.com/hc/en-us/articles/17299902720919-Premium-Apps-Payout
- **Rules that bind the bot**: Discord Developer Terms of Service and
  Developer Policy (no spam, no selling API data, respect rate limits,
  provide a way for users to report problems). This bot posts only command
  replies and webhook alerts to a channel the operator configured.
  https://support-dev.discord.com/hc/en-us/articles/8563934450327-Discord-Developer-Policy

## Step 1 — Create the application (your account)

1. Sign in at https://discord.com/developers/applications with your
   Discord account (create one first if you do not have one; enable 2FA —
   verification and team ownership expect it).
2. **New Application** → name it e.g. `SimoesCTT` → Create.
3. Optional but recommended before verification: create a **Team**
   (left sidebar → Teams) and transfer the app to it
   (app page → Transfer App to Team). The team owner is whose identity
   Stripe verifies later; ownership cannot be casually moved after
   verification, so do this before verifying.
4. On **General Information**: set description, icon, and these URLs
   (public, from this repo):
   - Terms of Service URL:
     `https://github.com/SimoesCTT/discord-bot/blob/main/TERMS.md`
   - Privacy Policy URL:
     `https://github.com/SimoesCTT/discord-bot/blob/main/PRIVACY.md`
5. Note the **Application ID** on that page (needed for the invite URL).

## Step 2 — Bot user and token

1. Left sidebar → **Bot** → **Add Bot** (if not already created).
2. **Reset Token** → copy the token once. It is shown only at reset.
3. Put it in the host's environment as `DISCORD_TOKEN` (see
   `.env.example`). Never paste it in chat, commit it, or put it in the
   repo. If it ever leaks, Reset Token again — the old one dies instantly.
4. Leave **Privileged Gateway Intents** (Presence, Server Members, Message
   Content) all **off** — this bot needs none.
5. **Public Bot**: leave on if other servers should invite it; turn off
   while testing if you want it private. (Once verified it must stay
   public.)

## Step 3 — Invite URL (scopes and permissions)

Scopes: `bot` + `applications.commands`. Permissions integer `84992`
= View Channel (1024) + Send Messages (2048) + Embed Links (16384) +
Read Message History (65536). Nothing else — no Administrator, no
Manage Server.

```
https://discord.com/oauth2/authorize?client_id=<APPLICATION_ID>&scope=bot%20applications.commands&permissions=84992
```

Replace `<APPLICATION_ID>` with the ID from Step 1. Open it, pick your
test server, authorize. Also set this as the app's install link
(Developer Portal → Installation → Discord Provided Link with the same
scopes/permissions) — an install link is required for the App Directory.

## Step 4 — Run the bot

```bash
cp .env.example .env   # DISCORD_TOKEN=…, ALERT_CHANNEL_ID=…, webhook secrets
docker compose up -d --build
```

- `ALERT_CHANNEL_ID`: right-click the alert channel in Discord (Developer
  Mode on: Settings → Advanced) → Copy Channel ID. Per-tool overrides:
  `RIEMANN_CHANNEL_ID`, `WATCHTOWER_CHANNEL_ID`, `CONSTANTINE_CHANNEL_ID`.
- While testing in one server, set `DISCORD_GUILD_ID` to that server's ID
  for instant slash-command sync; remove it for global sync (can take up
  to an hour to propagate).
- Expose webhooks only behind HTTPS (reverse proxy to `WEBHOOK_PORT`).

Then test in Discord: `/ferrilint audit`, `/tesseract analyze`,
`/riemann test`, `/watchtower test`, `/unic check`, `/constantine test`.

## Step 5 — Verification (only when approaching 100 servers, or for the Directory)

1. Developer Portal → your app → **App Verification**: complete every
   checklist item (team ownership, verified email, 2FA, Terms/Privacy
   URLs from Step 1, description).
2. Team owner completes identity verification through Stripe when
   prompted. Start this well before 100 servers — an unverified bot
   simply stops joining new servers at 100.
3. Click **Verify App** and wait for Discord's review.

## Step 6 — App Directory (after verification)

1. Create a support server, enable **Community** in its settings, and
   make an invite link for it.
2. Developer Portal → **Discovery → Discovery Settings**: support server,
   description, tags (e.g. `developer-tools`, `security`, `monitoring`),
   install link (Step 3), screenshots of the six command groups.
3. **Discovery → Discovery Status**: when every item is green, click
   **Enable Discovery**. Allow up to 24 hours to appear in the App
   Directory and App Launcher. Preview at
   `https://discord.com/application-directory/<APPLICATION_ID>`.

## Blocked on you

Steps 1–4 need your Discord account and a host for the bot process; Step 5
needs your ID through Stripe; Step 6 needs your support server. Nothing
else is outstanding — code, tests, Docker self-host and this walkthrough
are done.
