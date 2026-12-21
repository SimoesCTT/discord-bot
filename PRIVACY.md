# Privacy Policy — SimoesCTT Discord Bot

Effective 2026-12-22. Operator: A. Simões (SimoesCTT), amexsimoes@gmail.com.

## What the bot processes
- Slash-command inputs you submit (RPM spec text, SQL text, Uni snippet).
  These are processed in memory to produce the reply and are not stored,
  logged, sold, or shared. Uni snippets are never executed.
- Webhook reports sent by the server operator's own agents (metric values,
  host health, robot fleet status). The last report per host/robot and
  per-metric EWMA baselines are stored in a JSON file on the operator's
  host so `/riemann status`, `/watchtower status` and
  `/constantine status` can answer. Constantine data is read-only status;
  the bot never sends commands to a robot.

## What the bot does not do
- No message-content reading: the bot requests no privileged intents and
  does not read ordinary channel messages.
- No advertising, analytics, tracking, data brokers, or sale of data.
- No telemetry to the developer. Self-hosted instances report nothing.

## Retention and removal
Stored webhook state lives on the operator's host under `DATA_DIR`;
deleting that file erases it. Removing the bot from a server stops all
processing for that server. Questions or deletion requests:
amexsimoes@gmail.com.
