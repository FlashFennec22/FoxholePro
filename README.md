# Foxhole Pro DNS Ad Blocker

A system-wide DNS ad blocker for Windows 11 (and 10, version 2004 or later), and an expansion upon
[Foxhole](https://github.com/FlashFennec22/Foxhole). Like Foxhole it blocks ads, trackers and
malware for every app on the PC by answering DNS itself, and sends everything else upstream
encrypted with DNS-over-HTTPS. Unlike Foxhole, you can choose where those queries go and what gets
blocked, from a window instead of a config file:

- **Resolvers**: pick from 20 popular DNS-over-HTTPS services (Cloudflare, Quad9, AdGuard DNS,
  DNSBunker, Google, Control D, DNS4EU, OpenDNS, CIRA…), add any DoH URL of your own, or paste a
  DNS stamp (`sdns://…`). Order them, test them, see how each is doing.
- **Blocklists**: Hagezi Pro++ by default; add other well-known lists, any AdGuard-style, hosts
  or domain list by URL, or import one from a file.
- **My rules**: your own block/allow rules in AdGuard syntax, which beat every list.
- **Query log**: recent lookups with which rule and list blocked each one, and one-click Allow /
  Block to fix false positives.

Foxhole Pro is a bit heavier on system resources than the original, so I've elected to keep the projects separate. If you just want a light set-it-and-forget-it solution, that version will still be supported.

## How to install

Download the latest EXE from the [releases page.](https://github.com/FlashFennec22/FoxholePro/releases)

Alternatively, see build instructions below.

## How it works

| | runs as | does |
|---|---|---|
| `foxholepro.exe` | Windows service (LocalSystem) | the resolver; points every network adapter at `127.0.0.1` / `::1` and restores them on stop; command line |
| `foxholepro-app.exe` | the signed-in user | notification-area icon; with `--window`, the Foxhole Pro window |

1. The service listens on `127.0.0.1:53` and `[::1]:53` (UDP and TCP). Blocked names get `0.0.0.0`
   / `::` (or an empty answer for other record types). Everything else goes to the first resolver
   in your list that answers, over DNS-over-HTTPS; one that fails 3 times in a row is skipped for
   30 s. If none answer, it can fall back to plain DNS (off by default, can be turned on).
   Fallback answers are never cached.
2. Resolver addresses are pinned (every preset ships with its IPs) so reaching DNS never needs
   DNS. A custom resolver given only by URL is looked up through the *bootstrap servers*
   (9.9.9.9 and 1.1.1.1 by default) over plain DNS, and remembered for its TTL.
3. Answers are cached in memory (2 MB, TTL-bound, emptied on network changes).
4. Blocklists are re-downloaded every 24 h (configurable) through the encrypted upstream; the last
   good copy is kept if a download fails. They're held in a compact matcher: Hagezi Pro++ plus
   Hagezi TIF and the Steven Black hosts list (1.1 million domains) take about 41 MB and load in
   0.3 s.
5. Settings changes are applied without restarting anything or dropping queries.
6. If the service can't start (bad config, port 53 taken), it restores your DNS settings so the
   PC stays online, retries after 10, 30, 60 and 120 s, then gives up and the tray icon says why.

### Permissions

Anyone signed in can open the window, see status, read the query log, update the blocklists and
turn protection on or off (as with Foxhole). **Changing resolvers, blocklists or rules needs an
administrator**: clicking *Apply* shows a UAC prompt, and the service checks the caller's token
again on its side. Otherwise any program running as any user could point the whole PC's DNS at a
server of its choosing.

The app talks to the service over the named pipe `\\.\pipe\FoxholePro`: interactive users may
connect but not serve it, remote clients are refused, clients connect at identification level,
and the app checks that the pipe really belongs to the service's process before trusting it.
Settings live in `%ProgramData%\FoxholePro`, which only SYSTEM and Administrators can write; the
service removes anything else that appears there (Foxhole's hardening, carried over).

### Rule syntax

The DNS-level subset of AdGuard's syntax:

| rule | meaning |
|---|---|
| `\|\|example.com^` | block example.com and all its subdomains |
| `@@\|\|example.com^` | exception: never block them |
| `\|example.com^` | block example.com only |
| `0.0.0.0 example.com` | hosts style: block example.com only (other addresses are rewrites and are skipped) |
| `example.com` | block example.com and its subdomains |
| `$important` | beats non-important rules of the opposite kind |
| `$badfilter` | cancels the identical rule, in every list |

Precedence: your own rules, then `$important` list rules, then other list rules; at each level an
exception beats a block. Cosmetic rules, regexes, wildcards and other modifiers mean nothing at
the DNS level and are skipped.

### Coming from Foxhole

The installer removes Foxhole first and imports its
settings: allow/block entries become *My rules*; changed blocklists and DoH servers carry over.
Foxhole's folder `%ProgramData%\Foxhole` is left in place; delete it once you're happy.

## In the terminal (Optional)

    foxholepro on           turn protection on (also applies hand edits to config.toml)
    foxholepro off          restore your DNS settings; stays off across reboots
    foxholepro status       state, counters, resolver health, list status
    foxholepro refresh      download all blocklists again now
    foxholepro uninstall    open the uninstaller
    foxholepro run --no-system-dns --port 5390    run in the foreground for testing

The tray icon's "Turn protection off" lasts until the next restart; `foxholepro off` until
`foxholepro on`.

## Build

    cargo test
    cargo build --release          # target\release\foxholepro.exe and foxholepro-app.exe
    ISCC.exe installer\foxholepro.iss  # installer\Output\FoxholePro-Setup-<version>.exe

`ISCC.exe` comes with [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`).

The workspace has three crates:

- `crates/core`: the engine (config, presets, rules and matcher, lists, DoH upstream and bootstrap,
  cache, query log, DNS server, control channel), plus Windows helpers (`sysdns`, `win`).
- `crates/service`: `foxholepro.exe` (service, CLI, installer commands, data-folder hardening,
  Foxhole import).
- `crates/app`: `foxholepro-app.exe` (tray icon, egui window, updater).

Everything except the Windows-specific parts builds and runs on Linux too, which is handy for
development: start `foxholepro run --no-system-dns --port 5390` with `FOXHOLEPRO_DATA` pointing
at a scratch folder, then `foxholepro-app` in the same environment opens the window against it.
To type-check the Windows code from Linux:

    rustup target add x86_64-pc-windows-msvc
    FOXHOLEPRO_SKIP_RESOURCES=1 cargo check --workspace --target x86_64-pc-windows-msvc

Debug builds of the app take screenshots of every page with
`FOXHOLEPRO_SCREENSHOTS=<folder> foxholepro-app` (handy for checking layout changes).

## Updates

The tray checks GitHub's latest release once a day (this can be turned off in the window's
settings, and "Check for updates" in the tray menu checks at once). If it is newer than the
installed version, the tray offers to open the release page; nothing is downloaded or installed
automatically.

To publish a release if you fork:

1. Bump `version` in the workspace `Cargo.toml` first; the installer reads it from the exe.
2. Build the exes and the installer.
3. Tag it `vX.Y.Z` (the checker reads the version from the tag) and attach
   `FoxholePro-Setup-X.Y.Z.exe` from `installer\Output\`. The release notes are shown in the
   update prompt. Pre-releases and drafts are never offered.

The checker expects releases at `github.com/FlashFennec22/FoxholePro` (`crates/app/src/update.rs`) so adjust accordingly.

## A note on the query logging function

Foxhole Pro has a query logging function which can be toggled off if the user wishes. The log is only written to RAM and clears at service restart. Max log size can be adjusted in the UI and everything stays on your PC.

## Thanks

To RocketKnight1 for his work on the original Foxhole, and to the people behind the blocklists:
[Hagezi](https://github.com/hagezi/dns-blocklists), [OISD](https://oisd.nl),
[AdGuard](https://github.com/AdguardTeam/AdGuardSDNSFilter),
[Steven Black](https://github.com/StevenBlack/hosts), [1Hosts](https://github.com/badmojr/1Hosts)
and [Peter Lowe](https://pgl.yoyo.org/adservers/).
