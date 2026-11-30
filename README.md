<div align="center">

# OSINTrix

**Follow every thread.**

A private investigation workspace for OSINT, threat research and incident response.
It runs entirely in your browser: no server, no account, no tracking.

[**Launch the app →**](https://w3bcooki3.github.io/osintrix/) &nbsp;·&nbsp; [What it does](#what-it-does) &nbsp;·&nbsp; [Privacy](#privacy) &nbsp;·&nbsp; [Run it locally](#run-it-locally)

![OSINTrix dashboard](docs/dashboard.png)

</div>

## What it does

**Cases.** Each investigation has a vault of typed entries (people, accounts, domains, IPs, wallets…), the evidence you captured, a link graph, places, media, open questions and a report.

**Capture.** Paste a log line, a post, a WHOIS record or a whole report. Indicators and times are pulled out and checked against every case, your verdicts and your watchlist. Logs (JSON, CEF, Windows event XML, Zeek, firewall formats and more), `.evtx` files, saved web pages, mailboxes, chat exports and follower lists can be dropped in directly.

**Timeline.** Every timed record in one place. **Explorer** reads the case as episodes, days and bursts, with any time range (presets, exact from/to, or dragged on the chart), a search language (`host:`, `verdict:`, `sev:`, `stage:`, any log field) and insights worked out from what is in view. Patterns, the attack chain, process trees, movement between hosts and your detection rules sit beside it.

**Graph and analysis.** Relations stated by the evidence become links with their reason. Suggested links, shortest paths, a time slider, hypotheses rated against the evidence, and personas that share an identifier across cases.

**Research.** A toolbox of curated tools, a query library that fills `{{BLANKS}}` from your entries, one-click pivots for every indicator, 55 playbooks, and an offline reference of 1,200+ entries.

**Security work.** Detection rules (Sigma), a forensics kit (PCAP, SQLite and browser history, images, documents), a cloud field guide with a misconfiguration scanner and audit-log hunting, threat-intel news and the CISA KEV catalogue.

**Lab.** CTF tracker with write-ups and cheatsheets, and a notebook with flashcards.

## Privacy

- **Your data stays in this browser** (IndexedDB). Nothing is uploaded; there is no backend and no analytics.
- **Network access is opt-in.** The Content Security Policy blocks every outside host except a short, named list, and each source is switched on by you. A live lookup sends only the indicator you investigate.
- **Optional encryption:** AES-256-GCM with a key from your passphrase. API keys are kept encrypted and never put in backups.
- **Chain of custody:** every record is hashed (SHA-256); a tamper-evident audit log and signed custody reports show what changed and when.
- **Back up regularly** from Help → Export everything. Clearing site data erases the workspace. Data belongs to one browser profile and one address: the copy opened from disk and the hosted copy each keep their own.

## Run it locally

No install, no build step, no dependencies:

```bash
git clone https://github.com/w3bcooki3/osintrix.git
# then open osintrix/index.html in a modern browser
```

The scripts are ordinary `<script>` tags, so it also works straight from disk (`file://`).

**One-file copy** for a USB stick or an air-gapped machine: `python tools/bundle.py` writes `dist/osintrix-offline.html`.

**Tests** (Playwright, opening the real app from disk):

```bash
npm install
npx playwright install chromium
npm test
```

**Release steps** after a change: bump the version in `js/brand.js`, add an entry to `js/data/changelog.js`, then run `python tools/changelog.py`, `python tools/stamp.py`, `python tools/bundle.py` and `python tools/lint.py`.

## Keyboard shortcuts

| Keys | Action |
|---|---|
| `Ctrl` `K` or `/` | Search everything |
| `N` / `E` | Capture evidence / add a vault entry |
| `1` – `8` | Switch case tabs |
| `J` / `K` | Next / previous event on the timeline |
| `[` / `]` / `-` | Explorer: earlier, later, zoom out |
| `Esc` | Close a panel or dialog |

## Built with

Vanilla JavaScript and CSS, bundled to run offline: [Cytoscape.js](https://js.cytoscape.org/) (MIT), [Lucide](https://lucide.dev/) icons (ISC), [jsQR](https://github.com/cozmo/jsQR) (Apache-2.0), [sql.js](https://sql.js.org/) (MIT), Geist, Inter and JetBrains Mono (OFL 1.1), Natural Earth outlines (public domain), and public lists for cloud IP ranges, Tor exits, disposable e-mail domains and MAC vendors.

The sample cases are synthetic and use reserved documentation addresses (`203.0.113.0/24`, `.example`). The full change history is in [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

For lawful research, security operations and education. You are responsible for how you use it and for the terms of any site or tool you reach through it.

## License

Not yet licensed. All rights reserved until a LICENSE file is added.
