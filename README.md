# IOC Triage Bot

[![CI](https://github.com/Jait-123/ioc-triage-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/Jait-123/ioc-triage-bot/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

🇪🇸 [Versión en español](README.es.md)

A Telegram bot for **fast triage of indicators of compromise (IOCs)**. Send it an IP address, a domain, a URL or a hash and within seconds you get a verdict backed by evidence from **VirusTotal** and **AbuseIPDB**, without opening several websites.

A personal portfolio project focused on **Tier 1 SOC** tasks: IOC enrichment, triage and false-positive handling.

> The bot's replies and commands are in Spanish (`/ayuda`, `/historial`, "Malicioso", "Sospechoso"…). This document translates them where they appear.

<p align="center">
  <img src="docs/img/eicar.png" width="32%" alt="Malicious hash">
  <img src="docs/img/ip.png" width="32%" alt="Allowlisted IP">
  <img src="docs/img/url-desconocida.png" width="32%" alt="Unknown URL with domain context">
</p>

---

## What it does

- Automatically detects the IOC type: **IPv4/IPv6, domain, URL, MD5, SHA1, SHA256**.
- Accepts **defanged** IOCs (`hxxp://bad[.]com`) and always replies defanged, to prevent accidental clicks.
- Queries **VirusTotal** (all types) and **AbuseIPDB** (IPs only).
- Issues a verdict based on **explicit rules**: 🔴 Malicious · 🟠 Suspicious · 🟢 No relevant detections · ⚪ Unknown.
- If a URL has never been analysed, it looks up its **domain** for context.
- **SQLite cache** to save API quota, plus a **query history** (`/historial`).
- Does not query private or reserved IPs (`10.x`, `192.168.x`, `127.x`…), because they have no public reputation.

## Architecture

```
Telegram message
  └─ authorised chat_id?  ── no → ignored and logged
      └─ parser: refang + type detection + normalisation
          └─ private IP?  ── yes → not queried
              └─ cached?  ── yes → stored result
                  └─ VirusTotal (+ AbuseIPDB if IP)
                      └─ unknown URL? → domain lookup
                          └─ verdict rules → cache + history → reply
```

| Module | Responsibility |
|---|---|
| `ioc/parser.py` | Refang/defang, IOC type detection and validation |
| `ioc/sources.py` | VirusTotal (API v3) and AbuseIPDB (API v2) clients, with rate limiting |
| `ioc/verdict.py` | Verdict rules and their thresholds |
| `ioc/cache.py` | TTL cache and history (SQLite) |
| `ioc/service.py` | Orchestrates the full flow; does not depend on Telegram |
| `ioc/formatter.py` | Builds the reply (escaped HTML, defanged IOCs) |
| `bot.py` | Telegram layer: commands, allowlist, logging |
| `consulta.py` | Same logic from the command line, useful for debugging |

The logic (`service.py`) is separate from the interface (`bot.py`), so it can be tested without Telegram or internet access.

## Verdict rules

Each source produces its own verdict and **the most severe one wins**.

| Verdict | Condition |
|---|---|
| 🔴 Malicious | VirusTotal ≥ 3 engines **or** AbuseIPDB ≥ 51 (if the IP is not allowlisted) |
| 🟠 Suspicious | VirusTotal = 2 engines **or** AbuseIPDB between 25 and 50 |
| 🟢 No relevant detections | Everything else. A single isolated detection is shown as a note. |
| ⚪ Unknown | VirusTotal does not know the IOC |

**These thresholds are a design decision, not an industry standard.** They live in constants at the top of `ioc/verdict.py` so they can be tuned.

- **AbuseIPDB ≥ 51 = malicious:** sensitivity was prioritised because this is a *triage* tool with an analyst reviewing the output, not an automatic block. The accepted cost is more false positives on shared or reused IPs (VPNs, hosting, mobile carrier CGNAT).
- **"No detections" does not mean "safe":** the bot says so explicitly in every clean reply.

## Calibration with real data

The rules were adjusted after observing real API responses:

| Case | Observation | Decision |
|---|---|---|
| `google.com` and `8.8.8.8` | **1 VirusTotal engine** flagged them as malicious | The initial rule ("1 or 2 engines = suspicious") produced **false positives on legitimate sites**. With more than 90 engines, an isolated detection is noise: it is now shown as a note and does not change the verdict. |
| `8.8.8.8` | **200 reports** on AbuseIPDB, but a score of 0 and allowlisted | The report count is not a good indicator on its own; the score is used and the allowlist is respected. |
| EICAR test file | 60 detections one day and 66 the next | Reputation changes over time, so the cache expires (24 h TTL). |
| AliExpress affiliate link | VirusTotal returned 404. Sharing the same product twice produced different tracking parameters (`aff_trace_key`), so every URL is unique. | Before changing any code the hypothesis was verified: the API recognised `http://google.com` with and without a trailing slash, so the URL identifier was correct. **Domain lookup for context** was added, along with a **1 h TTL for unknown results**. |

On the domain lookup: a clean domain does **not** make the URL clean, because a legitimate domain can host phishing. That is why the domain can only **raise** the verdict (if it has 2 or more detections), never lower it.

## Security decisions

| Measure | Reason |
|---|---|
| `chat_id` allowlist | Only authorised users can use the bot and spend API quota. Unknown users get no reply (the bot's existence is not confirmed), but they are logged. |
| Replies without link previews | With previews enabled, Telegram's servers would visit the analysed URL, which can tip off the attacker or trigger the link. |
| Defanged IOCs in output | Prevents accidental clicks on malicious links inside the chat |
| HTML escaping of all external text | API data (ISP name, etc.) cannot alter the message formatting |
| Token kept out of logs | `httpx` logs URLs, and Telegram's URL contains the token; that logger is silenced. |
| Secrets in `.env` (excluded from Git) | The repo only contains a `.env.example` with no values |
| Parameterised SQL queries | Prevent SQL injection; a test checks this |
| Hash lookups only, never file uploads | Anything uploaded to VirusTotal becomes available to its community |
| Unknown URLs are not submitted for analysis | The URL would be shared, and it may contain parameters that identify a person. |
| Polling, not webhook | No port is exposed to the internet |

## Quota control

The VirusTotal public API allows 4 requests per minute and 500 per day; the free AbuseIPDB account allows 1,000 per day. Therefore:

- A `RateLimiter` throttles **before** calling VirusTotal if 4 requests were already made in the last minute.
- The cache avoids repeating queries.
- Errors (for example, quota exceeded) are **not** cached.
- If one source fails, the verdict is computed from the other and the error is shown.

## Installation

Requirements: Python 3.10 or later, a bot created with [@BotFather](https://t.me/BotFather), and free API keys from [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com).

```bash
git clone https://github.com/Jait-123/ioc-triage-bot.git
cd ioc-triage-bot
python -m venv .venv
# Windows (cmd):  .venv\Scripts\activate.bat
# Linux/macOS:    source .venv/bin/activate
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in the values:

```
TELEGRAM_TOKEN=
VT_API_KEY=
ABUSEIPDB_API_KEY=
ALLOWED_CHAT_IDS=        # one or more, comma-separated
```

Check the configuration (it prints only the length of each value, never the value itself) and start the bot:

```bash
python check_env.py
python bot.py
```

To test without Telegram: `python consulta.py <IOC>`.

## Tests

```bash
python -m pytest -q
```

69 tests, all **offline**: the APIs are simulated with `httpx.MockTransport` and fake clients, so hard-to-reproduce cases (quota exceeded, invalid key, outages) are tested without spending quota. Several cases use real responses observed during calibration.

## Limitations

- One IOC per message.
- Only two sources; the verdict depends on their coverage.
- Designed for a single user or a small team: SQLite and the free API tiers do not scale to real SOC volume.
- Runs in polling mode from a personal machine; there is no continuous deployment.
- The VirusTotal public API may not be used in commercial products or workflows; this project is personal and educational.

## Next steps

- Multiple IOCs per message, for example extracted from a suspicious email.
- More sources: abuse.ch (URLhaus, MalwareBazaar) and AlienVault OTX.
- Docker deployment inside a lab VM.
- Integration as an alert channel for a lab SIEM (Wazuh).

## Author

Luis Jair Santa Cruz, Computer Systems Engineering student (Universidad Privada del Norte, Lima, Peru).

## License

[MIT](LICENSE) © 2026 Luis Jair Santa Cruz
