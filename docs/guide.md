# CS-TOOL: full guide

A cross-platform CLI framework for running and orchestrating security testing
tools. It downloads prebuilt release binaries from GitHub, checks the platform
and runs them through one interface.

Windows, Linux and macOS on x64 and ARM64 are supported.

## Quick start

After cloning, run the launcher from the repository root.

### Windows

```powershell
.\cstool.bat
```

### Linux / macOS

```bash
./cstool
```

The launcher automatically:

1. installs `uv` if it is missing;
2. syncs the Python dependencies without asking for confirmation;
3. downloads the missing tools for the current OS and architecture, and a portable
   Chromium for the screenshots when there is no Chrome (some 650 MB in all);
4. opens the interactive menu **in a clean window**.

Installation and checks run in the launch window, and the interface opens
without their output. On Windows this is a **new Windows Terminal window**
(120×36, titled "CS-TOOL"): there the interface is drawn as intended —
truecolor, Unicode, smooth animations — while the old cmd window (conhost)
renders it noticeably worse. The installation window then closes. If the
launcher already runs inside Windows Terminal, the interface opens in it, on a
cleared screen; if Windows Terminal is not installed, it also opens in the
current window, with a hint `winget install Microsoft.WindowsTerminal`. To turn
off the switch to a new window, `set CYBERFW_NO_WT=1`. On Linux/macOS the
interface starts in the same terminal on a cleared screen.

The screen stays clean in the menu: after an action (a scan, a tool run) the
result stays on screen until Enter, then the screen is cleared together with
the scrollback (nothing stays above) and the menu is "typed in" again from the
top with the same animation as at startup; on exit "Goodbye." emerges from
noise. Every wait is live too: while a tool downloads, or mail, subdomain
takeover, CVE rating or VirusTotal checks run, the screen shows an activity
line — a spinner, a running bar (or a filling one with a `7/20` counter where
the total is known) and a stopwatch; when the step is done, a regular result
line takes its place. All of this is turned off by the `animations` setting
(key `a` in the menu) and is off by itself in a pipe and CI — the output there
is the same as before, word for word.
Ctrl+C in the menu is a normal exit. Commands with arguments
(`.\cstool.bat status`, `./cstool pipeline …`) still run right in the current
window, without a new window or clearing — nothing changes for scripts and CI.

### How to call the commands

`uv sync` installs the `cstool`, `cs-tool` and `cyberfw` commands **inside the
project environment** (`.venv\Scripts` / `.venv/bin`). That directory is not in
`PATH`, so a plain `cyberfw status` in PowerShell answers "the term is not
recognized".

To make the command work like a regular one, run once:

```bash
uv tool install --editable .
```

uv puts `cyberfw`, `cstool` and `cs-tool` into its command directory
(`~/.local/bin`) and warns if that is not in `PATH` — then
`uv tool update-shell` (and a new terminal session) adds it. `--editable` means
the command runs the code from this repository: code changes apply at once, no
reinstall is needed after each change. To remove it, `uv tool uninstall cyberfw`.

The exception is **new dependencies**: `uv tool` keeps them in its isolated
environment and does not install them by itself when they change. If after
`git pull` the command fails with `ModuleNotFoundError`, rebuild the
environment with the current dependencies:

```bash
uv tool install --editable . --force
```

Running through the launcher (`.\cstool.bat` / `./cstool`) does not need this —
it runs `uv sync` in the project environment.

These calls also work without installing, from the repository root:

| Call | Windows | Linux / macOS |
|---|---|---|
| Launcher (prepares the environment itself) | `.\cstool.bat status` | `./cstool status` |
| Through uv | `uv run cyberfw status` | `uv run cyberfw status` |

The launcher passes the arguments on unchanged, so `.\cstool.bat status` is the
same `cyberfw status`, with the environment prepared automatically. A bare
`cstool` without `.\` in `cmd.exe` is found only where cmd looks for commands in
the current directory; with `NoDefaultCurrentDirectoryInExePath=1` (a common
security setting) it is not. `.\cstool.bat` always works.

Where you run it **from** matters: the directory with `registry.yaml` is the
workspace, and tools are taken from its `tools_bin/`. From an unrelated
directory `cyberfw` works, but looks into the user data directory, where there
are no tools yet (`0/8 ready`). To use a specific workspace from anywhere, set
`CYBERFW_ROOT_DIR=C:\path\to\CS-TOOL_main`.

### Installing as a package

Running from a clone is optional: cyberfw is on PyPI, and
`uv tool install cyberfw` (or `pip install cyberfw`) gives a `cyberfw` command
that works from any directory; from a clone, `uv tool install .` does the same.
The wheel includes
`registry.yaml` and `pipelines/` (as `cyberfw/data/`), while `tools_bin/`,
`reports/` and `logs/` are created in the user data directory —
`%LOCALAPPDATA%\cyberfw` on Windows, `~/Library/Application Support/cyberfw`
on macOS, `$XDG_DATA_HOME/cyberfw` (by default `~/.local/share/cyberfw`) on
Linux — not in the current folder. A directory with `registry.yaml` is treated
as a workspace: everything is still kept next to it. The root can be set
explicitly: `CYBERFW_ROOT_DIR=/path`.

## Interactive menu

The whole interface is built from one "instrument panel" frame: a double line
colored with the banner gradient (green → teal), section names as labels right
in the frame (`╔═ Tools ═══`), tables with a gradient header bar. That is how
the menu, the tool card, `status`, the live run table, the summary panel and
the records table look. A failed run gets a red-orange frame.

Startup begins with the banner: logos, a gradient line and a status bar — a
`■` square for each registered tool (green `ready`, red `blocked`, yellow
`not installed`), a count of ready tools, what needs attention
(`1 blocked · 2 not installed`), the platform and the version. You can see at
once whether the toolkit is ready without running `status`.

If the window is shorter than the banner with the menu (a typical 120×30 window,
a terminal panel in an IDE), a compact three-line header is shown instead of the
big banner — `CS TOOL │ UTM`, readiness and platform next to it, a gradient line
below. The same header opens `cyberfw status`.

In a terminal the start screen appears with a short intro: the logo "emerges"
from noise left to right with a glowing edge, the line is drawn, the tool
squares light up one by one, the ready counter counts up, and the menu lines
are "typed in" top to bottom. The intro plays at any window height (in a very
short one, only the header). Animations are turned off by the
`animations: false` setting (or the `a` key in the menu); when output goes to a
file, a pipe or a CI log there are none at all — the final frame is printed at
once.

```text
   (CS-TOOL logo)
▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
╔═══════════════════════════════════════════════════════════════════════════════╗
║  ■■■■■■■■   5/8 ready   1 blocked · 2 not installed   windows/amd64   v2.0.3  ║
╚═══════════════════════════════════════════════════════════════════════════════╝
   (university logo)
```

Below the banner is the working panel: the tools table (with a `capability`
column — what the tool does — if the window is wider than 100 columns), a keys
line and a settings line, each setting behind its own key. Unavailable tools
are dimmed.

```text
╔═ Tools ══════════════════════════════════════════════════════════════════════════════════════════╗
║   #  tool        capability               version   state             source                     ║
║   1  ffuf        Web fuzzing              2.1.0     ■ ready           ffuf/ffuf                  ║
║   2  gitleaks    Secret scanning          8.21.2    ■ blocked         gitleaks/gitleaks          ║
║   3  gowitness   Web screenshots          3.0.5     ■ ready           sensepost/gowitness        ║
║   4  httpx       HTTP probing             1.6.9     ■ ready           projectdiscovery/httpx     ║
║   5  naabu       Port scanning            —         ■ not installed   projectdiscovery/naabu     ║
║   6  nuclei      Vulnerability scanning   3.3.7     ■ ready           projectdiscovery/nuclei    ║
║   7  rustscan    Fast port discovery      —         ■ not installed   RustScan/RustScan          ║
║   8  subfinder   Subdomain discovery      2.6.7     ■ ready           projectdiscovery/subfinder ║
╠═ Keys ═══════════════════════════════════════════════════════════════════════════════════════════╣
║  1-8  select tool    r    run pipeline    0   q  exit    Tab  list    ?    help                  ║
╠═ Settings ═══════════════════════════════════════════════════════════════════════════════════════╣
║  p  parse ■ on    l  log level INFO    f  log file ■ on    a  animations ■ on                    ║
╚═══════════════════════════════════════════════════════════════ type a key or a name, then Enter ═╝
» Select tool or action:
```

`state` answers the question "will it run": `ready` — the binary is in place
and executes, `blocked` — the file is downloaded but cannot be read (usually an
antivirus quarantine), `not installed` — not downloaded. `version` comes from
the install record `tools_bin/.<tool>.install.json`; a dash means the tool
works but there is no record of its installation. The same table and the same
`N/M ready` summary are shown in `cyberfw status`.

The range of numbers follows `registry.yaml` (a ninth tool gets number `9`),
the pipeline starts with the `r` key, exit is `0` or `q`. The `?` key opens a
cheat-sheet card: the menu keys, what each setting does and the commands to run
from a terminal (`cstool status`, `cstool pipeline …`, `diff`, `vt`, `mute`) —
what the menu does not show. The card stays on screen until Enter, then the
menu is redrawn.
The same prompt accepts the settings toggles:

- `p` — turn schema parsing on/off (off = raw stdout/stderr, like `--no-parse`);
- `l` — cycle the log level (DEBUG → INFO → WARNING → ERROR);
- `f` — turn writing logs to `logs/cyberfw.log` on/off;
- `a` — turn terminal animations on/off.

A toggle applies to all later runs in this session (implemented through the
`CYBERFW_*` variables) and shows up in the Settings line at once: after pressing
`p`/`l`/`f`/`a` the panel is printed again with the new value. When a tool or a
pipeline is chosen, the command output follows as a regular stream under the
panel.

Instead of a key you can type a name: of a tool (`nuclei`) or an action
(`pipeline`, `exit`, `parse`, `log-level`, `log-file`, `animations`). It need
not be typed in full: **Tab** completes the name from the first letters
(`nu` → `nuclei`), and on an empty line or with several matches opens a list —
tools with their number and purpose, then actions with their keys. The list is
navigated with Tab / Shift+Tab and the arrows, Enter runs the selection. The
`» Pipeline` question works the same way: `r` + Tab completes `recon-to-vuln`,
and the list shows each pipeline's chain of stages next to it
(`subfinder → httpx → nuclei`, then the ones it can do without). The list opens only on Tab, so "key + Enter"
works as before. Without a terminal (a pipe, CI) input is as before: names are
accepted, Tab is not.

Before running the chosen tool, the UI shows its card: the purpose, the state,
version and source on the right, an example command below. All questions are
asked in one form: `» Target (domain, URL or host):`.

## Tools

| Tool | Purpose | Target |
|---|---|---|
| `dnsx` | DNS records of each name: addresses, aliases, mail and name servers, TXT, CAA | Host name or a list |
| `ffuf` | Fuzzing directories, files and parameters | URL with `FUZZ` or a plain URL |
| `gitleaks` | Finding secrets and keys | Local repository directory |
| `gowitness` | Web page screenshots | URL or a list of web targets |
| `httpx` | HTTP probing and technology detection | Domain, URL or a list of hosts |
| `katana` | Crawling a site: pages, forms, API addresses in its scripts | URL or a list of sites |
| `naabu` | Finding open ports | Domain, IP or a list of hosts |
| `nmap` | Service and version detection on open ports (`-sV`) | `host:port`, host or URL |
| `nuclei` | Template-based vulnerability checks | Domain or URL |
| `rustscan` | Fast open port discovery | Domain, IP or URL |
| `subfinder` | Passive subdomain discovery | Domain |
| `tlsx` | TLS versions and ciphers a server accepts, on any port | `host:port`, host or URL |
| `trufflehog` | Finding keys and passwords in files | Local file or directory |
| `urlfinder` | Addresses of a domain that web archives remember | Domain |

Other tools come as plugins — see "Plugins".

`gitleaks` does not scan web addresses. It needs an existing local folder, for
example `C:\Projects\app` or `/home/user/app`. In the `full-scan` pipeline that is the
folder of the pages katana downloaded, and a finding names the page's address.

The keys and passwords that `gitleaks` and `trufflehog` find are **shown and saved as they
are**: in the closing summary (the first five), in `report.html` and `report.json`, and in the
session's JSONL files. Whoever gets such a report gets the keys, so think before you send
one, and keep `reports/` out of a repository. The SARIF and CSV exports have the rule and the
place, never the value.

To have `REDACTED` in their place, pass `--hide-secrets` to `pipeline` or `run`, or set
`redact_secrets: true` / `CYBERFW_REDACT_SECRETS=true`; `--show-secrets` overrides that for
one run. The value is then replaced before a line is shown or kept, and cannot be had back.

`trufflehog` always runs with `--no-verification`. Without it, it would log in with
every key it finds, at the service the key belongs to. So a key in the report may be
a sample or already revoked: check it with its owner.

A repository is read twice: its files, then its whole git history. A key that was
committed and removed is still in every clone.

`subfinder` asks all of its sources, the slow ones too: a minute or so longer, half as
many names again.

`naabu` tries the 1,000 most common ports. `nmap` runs its default scripts and `vulners`,
which sends the name and version of the software it found to vulners.com and lists the
CVEs known for it.

`katana` follows links and reads scripts on the hosts it is given and no others, and
fills in no form. It also notes the email addresses and the other hosts the pages mention. How far it goes is set in `registry.yaml`: links three deep, at most
300 pages and 10 minutes per site, 50 requests per second in all.

`ffuf` sends 100 requests per second to a site (`--rate-limit` changes that): at full speed
a small server turns connections away, and the words behind them are lost. When some still
get no answer, the console and the report say how many.

`tlsx` tries TLS 1.0 to 1.3. SSL 3.0 is not tried, and the ciphers of TLS 1.3 are not
listed: they are fixed by the protocol.

`urlfinder` asks the Wayback Machine, Common Crawl and AlienVault, never the target. An
archive that does not answer is asked up to four times, and is then named in the report,
so an empty list is not mistaken for "nothing there". At most 5,000 addresses are kept; images, styles and fonts are not.

`rustscan` passes the scanner a hostname instead of a URL and only discovers
open ports, all 65,535 of them. Service and version detection is done by a separate
tool, `nmap`: the `services` stage of the built-in `ports-to-vuln` and `full-scan`
pipelines runs `nmap -sV` on the ports found. RustScan itself prints addresses, not
names. In a pipeline that has dnsx or naabu before it an address is scanned once, and
its ports are listed under every name that has it.

### Local tools (`source: local`)

`nmap` is a **local** tool: the framework takes it from `PATH`. On Linux the user
installs it (`apt install nmap`). On macOS, when it is missing and
[Homebrew](https://brew.sh) is there, `cyberfw init` and the launcher run
`brew install nmap`; the directories of Homebrew and MacPorts (`/opt/homebrew/bin`,
`/usr/local/bin`, `/opt/local/bin`) are searched after `PATH`, which lacks them
under cron and in an app started from the Dock. On Windows,
when `PATH` has no nmap, `cyberfw init` and the launcher fetch the portable build
(7.92, the last one nmap.org publishes as a zip) into `tools_bin/nmap/` and check
its SHA-256; no administrator rights are needed. Without Npcap it scans with
ordinary TCP connections, which is enough for `-sV`. An nmap you install yourself
and have on `PATH` always comes first. In `registry.yaml` it is an entry with
`source: local`:

```yaml
nmap:
  source: local
  binary: nmap        # looked up in PATH; an explicit `path: /opt/nmap/bin/nmap` also works
```

This way any tool already installed (`masscan`, your own script) can be added
to the registry without a GitHub release. Apart from nmap on Windows and macOS, `cyberfw init`
skips such tools (the user installs them), and `cyberfw status` shows them as `ready`
if the binary is found in `PATH`, otherwise `not installed`; the source column says
`local` (`nmap.org` for the portable nmap, `Homebrew` with the version for one Homebrew installed). A
pipeline that needs a missing local tool does not start (code 2) until it is
installed or the stage is removed.

## Command mode

The interactive menu is optional.

```bash
# Install every registered tool automatically
cyberfw init

# Install only the chosen tools
cyberfw init subfinder nuclei

# Reinstall even if the right version is already installed
cyberfw init --force

# Do not download portable Chromium for gowitness (downloaded by default)
cyberfw init --no-chromium

# Pin the tools' versions and SHA-256 in tools.lock (init does this by itself)
cyberfw lock

# Move to the latest releases — shows "before → after"
cyberfw lock --upgrade
cyberfw lock --upgrade nuclei

# Check that the environment is ready (alias: cyberfw doctor)
cyberfw status

# Run a single tool
cyberfw run subfinder --target example.com
cyberfw run httpx --list hosts.txt
cyberfw run gitleaks --target ./my-repository

# Show the tool's whole stdout without schema parsing
cyberfw run rustscan --target example.com --no-parse

# Save the result of a single run right away, without asking
cyberfw run subfinder --target example.com --save

# Or the opposite — save nothing for sure
cyberfw run subfinder --target example.com --no-save

# Run a pipeline: Subfinder -> Httpx -> Katana -> Nuclei, with DNS, web archives,
# TLS and leaked keys along the way
cyberfw pipeline recon-to-vuln --target example.com

# Leave out stages it can do without, by tool or stage name
cyberfw pipeline recon-to-vuln --target example.com --skip katana --skip tlsx

# Extra pipeline stages (--ffuf takes the bundled wordlists/common.txt unless
# you pass your own --wordlist). gowitness screenshots are on by default when
# they can run (installed + Chrome present); turn them off with --no-gowitness
cyberfw pipeline recon-to-vuln --target example.com --ffuf
cyberfw pipeline recon-to-vuln --target example.com --no-gowitness   # no screenshots

# Dry run: show the stage graph, tool readiness and options — no scan
cyberfw pipeline recon-to-vuln --plan

# A pipeline from pipelines/<name>.yaml (see "Your own pipelines")
cyberfw pipeline ports-to-vuln --target example.com

# Every tool in one run, ffuf and screenshots included (see "Everything at once")
cyberfw pipeline full-scan --target example.com

# After the scan the pipeline checks TLS certificates, domain mail spoofing
# (SPF/DMARC), the danger of found CVEs and VirusTotal reputation — any of
# these can be turned off (see "Checks after the scan")
cyberfw pipeline recon-to-vuln --target example.com --no-network --no-mail --no-intel --no-vt

# Scan controls: nuclei only for the given severity/tags, a shared rate limit
# and scope excludes (a found host matching the glob is not scanned further)
cyberfw pipeline recon-to-vuln --target example.com \
  --severity critical,high --tags cve --rate-limit 50 --exclude "*.dev.example.com"

# The same severity/tags/rate-limit work for a single run too
cyberfw run nuclei --target https://example.com --severity critical,high --rate-limit 50

# VirusTotal reputation of one target (domain, IP, URL or file hash)
cyberfw vt example.com

# What changed between two saved runs (session ids, their directories
# or paths to report.json); --json for scripts
cyberfw diff pipeline-recon-to-vuln-20261005-140200 pipeline-recon-to-vuln-20261012-140200

# Export a saved run: SARIF (findings — for GitHub code scanning / CI)
# or CSV (all records — for triage in a spreadsheet). stdout by default, -o writes a file
cyberfw export pipeline-recon-to-vuln-20261012-140200 --sarif -o findings.sarif
cyberfw export pipeline-recon-to-vuln-20261012-140200 --csv > records.csv

# Mute a finding so it does not come up in future scans (see "Triage")
cyberfw mute tls-cert-self-signed --target "*.dev.example.com" --reason accepted_risk
cyberfw mutes            # list of muted findings

# Monitoring: exit with code 3 if new findings appeared since the previous run
# (severity threshold — --alert-severity, low by default)
cyberfw pipeline recon-to-vuln --target example.com --alert --alert-severity high

# Put such a scan on the OS schedule: by default prints a ready entry
# (cron on Linux/macOS, schtasks on Windows); --install adds it, --remove removes it
cyberfw schedule recon-to-vuln --target example.com --every daily --at 09:00
cyberfw schedule recon-to-vuln --target example.com --every daily --install
cyberfw schedule recon-to-vuln --target example.com --remove

# Plugins: what is installed, enable, disable (see "Plugins")
cyberfw plugins
cyberfw plugins enable cyberfw-sample
cyberfw plugins disable cyberfw-sample
```

Before starting, `pipeline` checks that the run can produce a result at all:

- the binaries of all stages run (neither `not installed` nor `blocked`);
- whatever a tool cannot work without at all is present — for example headless
  Chrome/Chromium for `gowitness`.

If something is missing, the command names the tool, the stage and the reason
and exits with code 2 without wasting minutes of scanning. To run anyway, use
`--force-start`: the available stages run, the unavailable one is marked
`failed`, and the ones depending on it are `skipped`.

To see the plan in advance without running anything, use
`cyberfw pipeline <name> --plan`: it prints the stage graph (what reads from
what), the state of each stage's tool (`ready`/`blocked`/`not installed`), the
options set on a stage (severity/tags/rate/max) and the verdict "ready to run"
or how many stages will not start. `--plan` also works without `--target`
(there is no scan).

Optional dependencies (`check_deps` in `registry.yaml`, currently `nmap` for
`rustscan`) do not stop the run: a warning with the install command is printed
and scanning goes on — rustscan finds open ports, just without service version
detection.

`cyberfw status` (alias `cyberfw doctor`) is a pre-flight check of the
environment: which tools are installed and ready (`ready`), downloaded but
unreadable, for example blocked by an antivirus (`blocked`), or missing
(`not installed`), their versions; external dependencies (`nmap` for rustscan,
Chrome for gowitness); and the current settings (`parse`, `log_level`, the
wordlist, the GitHub token, directories). It is worth running before `pipeline`
to see what is missing in advance rather than in the middle of a run.

`cyberfw init` unpacks each tool into its own directory `tools_bin/<tool>/`;
the downloaded archive is deleted after unpacking, and on reinstall the tool's
directory is cleared, so nothing of the previous version remains. Binaries and
archives of the old "flat" layout (`tools_bin/<tool>`, `tools_bin/<tool>_*.zip`)
are removed on the next install of the same tool; README/LICENSE files of older
versions, if left at the top level of `tools_bin/`, can be deleted by hand.

### Portable Chromium for gowitness

`gowitness` takes screenshots through headless Chrome/Chromium, which is not
distributed as a standalone portable binary. So if the set includes
`gowitness`, `cyberfw init` also downloads **Chrome for Testing** — Google's
official portable build — into `tools_bin/chromium/` with the same mechanism as
the other tools (the same safe unpacker and retries on broken downloads).
`gowitness` gets its path through `--chrome-path`, so the screenshot stage works
without a browser installed in the system.

- if Chrome/Chromium is already in the system (or the portable one is already
  downloaded), nothing is downloaded again — the table shows a
  `chromium … present` row;
- the downloaded Chromium takes priority over the system one and is shown in
  `cyberfw status` in the external dependencies block;
- to skip the download, `cyberfw init --no-chromium`;
- Chrome for Testing is built for `linux64`, `win32/64`, `mac-x64/arm64`; on a
  platform without a build (for example Linux ARM64) the row is marked
  `skipped`, and a system Chrome is still needed there (`apt install chromium`).

The `--no-parse` flag works for a single run of any tool. It turns off
validation against the Pydantic schema and prints every stdout *and* stderr
line in real time exactly as the tool prints it — including banners,
diagnostics, empty lines and non-JSONL formats. The launcher files
(`cstool.bat` for Windows, `cstool`/`start.sh` for Linux/macOS) pass the
arguments to command mode unchanged.

For `pipeline` the `--no-parse` flag (or `parse: false` / the `p` toggle in the
menu) turns on a "verbose" mode: instead of the live table, the raw
stdout/stderr of each stage is shown — everything the tools do under the hood.
Records are still parsed internally so that one stage's result is passed to the
next (Subfinder → Httpx → Nuclei), so the pipeline keeps working.

### Live view of a run

In the normal mode `pipeline` and `run` show a table updated in place: the
state of each stage (`pending` → `running` → `ok`/`failed`), the number of
records, a progress bar, the stage time (running while the stage works and
freezing at the final value) and the failure reason. Below it are the latest
records as they arrive; the color reflects severity: nuclei severity
(`critical`/`high` — red, `medium` — yellow, `low`/`info` — dimmed) and the HTTP
code class (2xx green, 3xx blue, 4xx yellow, 5xx red).

The table is animated: a running stage has a spinner, a fan-out stage (ffuf,
gowitness) fills its bar by processed targets (`5/12`) with a glint running
along it, a single process has a "scanner" moving along the bar; the records
counter flashes on each new record, and a fresh finding has a fading
`█ ▓ ▒ ░` mark on the left. A finished stage gets a `■` square in the color of
its result and a full bar. The summary panel after the run "counts up" its
numbers.

```text
                   pipeline recon-to-vuln · example.com

 tool         stage         status      records   progress           time
 ──────────────────────────────────────────────────────────────────────────
 subfinder    subdomains    ■ ok              2   ▬▬▬▬▬▬▬▬▬▬         0.9s
 httpx        live_http     ■ ok              1   ▬▬▬▬▬▬▬▬▬▬         0.7s
 nuclei       vulns         ▀ running         1   ──▬▬▬─────         3.1s
 gowitness    screenshots   ▀ running         0   ▬▬▬▬────── 5/12    1.4s

                             Latest findings

 tool        kind   target                   detail
 ─────────────────────────────────────────────────────────────────────────
 subfinder   host   a.example.com            crtsh
 httpx       http   https://a.example.com/   Home
 nuclei      vuln   https://a.example.com/   critical
```

The `note` column appears only when there is something to say about a failure
or a skip.

When the run ends, the last frame stays on screen and a summary is printed
below: the status, the number of records, the duration, records per tool, then
the **Findings** block — findings by severity (`critical 1 · high 1 · …`),
finding counters by category (`hosts · live · ports · services · secrets`) and
**Fix first**: a few of the most important findings (critical→high) with the
target and name — and finally the session id and the paths to the reports. If
the output is redirected to a file or goes to a CI log, the table is printed
once in its final form instead of flickering frames.

### Topology map (the default view)

The line under the title says what is running, how far it is and for how long: targets
for ffuf, nmap and gowitness (`3/12`), the share of its requests for nuclei (`64%`). nuclei
counts more requests than it sends in the end, so it can finish at 70%.

By default `pipeline` shows not a table but a **live topology map**: the seed is
the root, each found host is a branch, with its HTTP live status, open ports
and vulnerabilities below (colored by severity). Findings are attached by
hostname, so a nuclei finding on `https://a.example.com/x` lands under the same
node subfinder found as `a.example.com`. While a stage runs, a spinner turns in
the header, a square per stage glows next to the title (the running one
blinks), and fresh nodes flash and gradually cool down — the map grows before
your eyes.

```text
▀ recon-to-vuln · example.com   ■■■■   3 hosts · 2 live · 2 vulns

example.com
├── ● api.example.com  200  API Gateway
│   ├── ports 443,8080
│   └── ▲ critical  Remote Code Execution
├── ● www.example.com  403  Forbidden
│   └── ▲ medium  Reflected XSS
└── ○ dev.example.com  (bruteforce)
```

The view is chosen with the `view` setting (`topology` by default, or `table`)
and overridden for one run with `--topology` / `--no-topology` (aliases
`--map` / `--no-map`). The map is not available under `--no-parse` (it needs
parsed records) — the run goes in the "verbose" mode.

### A tool that gets stuck

cyberfw watches every process a tool runs as and stops the one that is stuck:

- it hangs: no output and next to no activity (CPU time; reads and writes, except on macOS)
  for `stall_timeout` seconds (300 by default);
- its own progress stops for as long: nuclei and ffuf say how many requests they have
  sent. Crawling at less than 1/200 of its best pace counts as stopped;
- it is busy and has printed nothing for half an hour per target, as in an endless loop
  (15 minutes for nmap, 10 for gowitness, 45 for subfinder).

Only that process is stopped, and what it had found is kept. nmap, ffuf and gowitness run
one process per target, so the other targets go on; when three in a row get stuck, the
tool itself is given up and the scan moves to the next stage. The other tools take all
their targets in one process: it is stopped, and the stages that read it go on with what
it had found. The console and the report say what was stopped and why.

`--stall-timeout <seconds>` of `pipeline` and `run` changes the limit for one run, `0` turns
the watch off.
Keep it above the time the tools themselves wait for an answer (up to 180 seconds, for
gowitness): a tool waiting for a slow source does nothing meanwhile.

### Stopping a scan

Ctrl+C stops the tools and writes the report with everything found by then, without
asking and without the lookups after the scan; the exit code is 130. The report is also
rewritten while the scan goes on, after stages end and every half a minute, so a closed
window or a power cut leaves the last of them in `reports/<session>/`. With `--session` and a
session that was there before, the earlier report stays until the scan ends, and a scan that
is stopped does not replace it. A report of half a scan says
at the top that the scan did not finish and which stages are missing, and later scans are
not compared with it.

### Save or not — the user decides

When a run has finished and the result is on screen, `run` and `pipeline` ask
`Save the <name> report? [y/n]`:

- **yes** — `reports/<session>/` keeps the per-stage JSONL records,
  `report.json` and `report.html` (and gowitness screenshots in
  `screenshots/`); the paths are printed in the summary;
- **no** — the session directory created by this run is deleted entirely,
  nothing is left on disk.

The answer can be given in advance with a flag, then there is no question:
`--save` / `--no-save` for `run`, `--report` / `--no-report` for `pipeline`. If
there is no one to ask (output to a file, CI, `< /dev/null`), the command does
not hang and uses the default: `pipeline` saves, a single `run` does not. An
empty result is not saved and raises no question — there is nothing to save.

A directory that existed before the run (for example, your own `--session` from
last time) is never deleted: when the answer is "no", the command says it left
it as is.

A token for the GitHub API can be given through an environment variable:

```powershell
$env:CYBERFW_GITHUB_TOKEN = "your-token"
cyberfw init
```

```bash
export CYBERFW_GITHUB_TOKEN=your-token
cyberfw init
```

The token is not written to the repository.

Binaries are downloaded from `objects.githubusercontent.com`, and on broken
connections, timeouts or 5xx errors the download is retried automatically
(4 attempts with a growing pause). If the connection to GitHub is slow and
`cyberfw init` still fails with `timed out`, increase the network timeout (the
wait for a connection/response on each operation, 60 s by default) or
set a proxy — `httpx` takes it from the standard environment variables:

```powershell
$env:CYBERFW_REQUEST_TIMEOUT = "180"
$env:HTTPS_PROXY = "http://127.0.0.1:1080"
cyberfw init
```

```bash
export CYBERFW_REQUEST_TIMEOUT=180
export HTTPS_PROXY=http://127.0.0.1:1080
cyberfw init
```

## Results and reports

During a run `pipeline` writes to `reports/<session>/`, since the per-stage
JSONL context is how results pass between the pipeline nodes (the Context
Store) and a guard against data loss on a crash. When the run ends, the
directory either stays (with the reports) or is deleted — see "Save or not":

- the JSON report;
- the HTML report (see below);
- the JSONL context files of the pipeline stages.

`report.html` is a document that opens from the file without internet (the style
sheet and scripts are embedded; only gowitness screenshots from `screenshots/`
next to the report are loaded from outside). It says what was scanned and what
came of it in a few sentences, counts the problems by severity, lists what to fix
first (by CISA KEV, EPSS and Exploit-DB), and goes on in numbered sections. A
section with nothing to say is left out:

- **Changes since the last scan**: what changed since the previous run on the same
  target (see "What changed since the last scan");
- **Findings**: problems from critical to low, one entry per check with every place
  it matched. An entry has the description, impact, how to fix it, CVE, CWE, CVSS,
  references, the values nuclei extracted, and the request and response that
  reproduce it;
- **Keys and passwords**: what trufflehog found in the files the sites serve and gitleaks
  in a repository, with the file, the line and how to revoke the key;
- **Hosts**: a row per host, the riskiest first. An open row has everything the tools
  found out about it: addresses, aliases, the CDN or WAF in front, which sources know
  the name, open ports with services and versions, web pages with their technologies
  and response headers, forms, addresses named in scripts and every page the crawl
  reached, what a browser saw there (cookies, console messages, requests to other
  hosts), the certificate, TLS versions, DNS records, whose network it is in, findings,
  paths found by ffuf, old addresses from web archives that still answer, the other hosts
  it links to, reputation. A name that resolves is in
  the table even when no site answers there; the rest are listed below it;
- **Observations**: what nuclei noted that is not a problem by itself (technologies,
  missing headers, DNS records), with the values and evidence;
- **Certificates and TLS**: every certificate, and the versions and ciphers each server
  accepts;
- **Networks**: the owner of each address, and the ports, software and CVEs Shodan
  lists for it. Shodan guesses CVEs from versions, so they are not findings;
- **Email**: whether mail can be forged as the domain, and the addresses the sites publish;
- **Reputation**, **Screenshots**, **Muted findings**;
- **How the scan ran**: the stages, what each read, its limits, records and errors, the
  tool versions, hosts left out of scope;
- **All records**: every record with every field its tool printed, with a filter and
  sorting. Tables over 500 rows are shown in portions, and a tool has at most 2,000 rows
  here; `report.json` holds the rest.

A response longer than 4,000 characters is cut in HTML, with a note; `report.json`
keeps it whole. The values of cookies set in the browser are left out.

The page follows the system's light or dark theme, and a button switches it;
printing uses the light one and opens every row. Without JavaScript the report is
complete, just without the filter. Everything that came from scanning (page titles,
URLs, responses) is escaped, and the Content-Security-Policy allows only the
report's own scripts to run.

The flags in `registry.yaml` decide how much the tools find out. For example, nmap runs
its default scripts (SSH host keys, anonymous FTP, SMB details) and `vulners`; to send
fewer requests, or nothing to vulners.com, change this:

```yaml
nmap:
  source: local
  binary: nmap
  interactive_input: {-sC: ""}   # the default scripts alone; {} for none
```

Both reports carry a provenance block (`run` in JSON, the "This scan" table and
"How the scan ran" in HTML): the pipeline name, the seed target, the session, the platform
(`windows/amd64`), the start time (UTC) and duration, the tool versions from
the install records `tools_bin/.<tool>.install.json` and the cyberfw version.
Without it a finding cannot be reproduced or tied to a scanner release.

```json
"run": {
  "generated_at": "2026-09-22T09:41:07+00:00",
  "cyberfw_version": "2.0.3",
  "pipeline": "recon-to-vuln",
  "seed": "example.com",
  "session_id": "pipeline-recon-to-vuln-20260922-124055",
  "platform": "windows/amd64",
  "started_at": "2026-09-22T09:40:55+00:00",
  "finished_at": "2026-09-22T09:41:07+00:00",
  "duration_s": 12.3,
  "tool_versions": {"httpx": "1.12.0", "nuclei": "3.6.0", "subfinder": "2.9.0"}
}
```

A single `cyberfw run` writes the same two reports and JSONL records — if you
answer "yes" to the save question (or pass `--save`).

### Checks after the scan

When the stages have run, `pipeline` adds to the result what the tools do not
report themselves. None of the checks contacts the target again; each one
except TLS and surface can be turned off with a flag, and an unavailable source is simply
skipped with a warning — the scan does not fail because of it.

| Check | What it gives | Data source | Turn off |
|---|---|---|---|
| **TLS certificates** | expired (high); expires in ≤ 7 days (medium) or ≤ 30 days (low); untrusted or self-signed; issued for another name; the server negotiates at most TLS 1.1 or older; it still accepts TLS 1.0/1.1 or broken ciphers next to good ones (low, from tlsx) | what httpx already got in the handshake (`-tls-grab`) and tlsx in its stage, no new connections | — |
| **Surface** | hosts under the seed that the scanned ones give away and no stage found: names in certificates, in the Content-Security-Policy, in pages and scripts, in redirects, in DNS records and in web archives. `recon-to-vuln` tries them in its `leads` stage; the ones with no site, and every one in a pipeline without that stage, are recorded as hosts (`tool: surface`) | what the tools already collected, no new connections | — |
| **Networks** | the owner, network, country and reverse DNS name of each public address, and the open ports, software and CVEs Shodan already lists for it. CVEs here are guesses from versions and never become findings | Team Cymru's IP-to-ASN zone over DNS-over-HTTPS and [Shodan InternetDB](https://internetdb.shodan.io/) (free for non-commercial use, no key): they see the addresses, at most 100 per run; private ones are never sent | `--no-network` |
| **Mail spoofing** | a verdict for the seed domain — `protected` / `partial` / `spoofable` — from SPF and DMARC (including `pct`, `sp`, `+all` and DMARC inherited from the parent domain) | DNS-over-HTTPS (Cloudflare, then Google): the resolver sees only the domain name | `--no-mail` |
| **Subdomain takeover** | a subdomain with a "dangling" CNAME to a third-party service (GitHub Pages, Heroku, S3, Azure…) whose resource no longer exists — it can be taken over (high) | DoH for the CNAME + one GET to the service's own edge (github/heroku/…), **not to your origin**, only for hosts whose CNAME matched | `--no-takeover` |
| **CVE danger** | for nuclei findings with a CVE: exploited in real attacks (CISA KEV), probability of an attack within 30 days (EPSS), a public exploit and a Metasploit module (Exploit-DB) → priority `fix now` / `fix soon` | the KEV and Exploit-DB catalogs are downloaded whole once a day into `cache_dir`; only CVE numbers go to EPSS | `--no-intel` |
| **VirusTotal** | reputation of found domains, IPs and URLs | the VirusTotal API with **your** free key: at most `--vt-limit` requests (20 by default), 4 per minute | `--no-vt` |

Findings of these checks look in the reports like nuclei findings
(`template_id`, `matched_at`, an `info` block with `severity`, a description and
a recommendation), only their `tool` is `tlscheck`, `mailcheck` or `takeover`.

About subdomain takeover: the detector fires when the CNAME points to a known
service AND its resource is not claimed — for most services (GitHub Pages,
Heroku, S3, Shopify…) the wildcard domain resolves anyway, so the sign of "no
resource" is the service's own error page (one match on a characteristic
string); for Azure and Elastic Beanstalk the sign is NXDOMAIN of the target.
The fingerprints are chosen to be characteristic, so false positives are rare.
Limitation: only CNAME subdomains of found hosts are checked (not A/NS
delegation), and at most 300 per run.

If nuclei
already reported the same with its `ssl/` templates (an expired or self-signed
certificate, a wrong name), no duplicate is created.

**The VirusTotal key** is taken from `CYBERFW_VT_API_KEY` (in the environment or
in the working directory's `.env`), `VT_API_KEY`, `VTCLI_APIKEY` or `~/.vt.toml`
of the official vt-cli. If there is no key, the first interactive `pipeline`
tells you where to get one (<https://www.virustotal.com/gui/my-apikey>) and
saves the entered key to `.env`. A refusal is remembered too
(`CYBERFW_VT_PROMPTED=1`), so the question is not repeated; `--vt` asks it
again. Nothing is asked in a pipe or in CI.

### What changed since the last scan

One scan is a snapshot; the difference between snapshots is worth more. If
`reports/` already has a run of the same pipeline on the same target,
`pipeline` compares with the most recent one and prints what changed:

```text
Since 2026-10-05 14:02 UTC (pipeline-recon-to-vuln-20261005-170200): 1 new finding · 1 finding gone · 1 now exploited in the wild · 1 new subdomain
  now exploited high  Apache 2.4.49 Path Traversal — https://app.example.com/cgi-bin/ — now in CISA KEV: exploited in real attacks
  new finding medium  Git config exposed — https://dev.example.com/.git/config
  new subdomain  dev.example.com
  gone medium  Reflected XSS — https://app.example.com/search — fixed, or not seen this time
```

It compares new and gone findings, subdomains, web services, ports, ffuf paths
and secrets; a finding that entered CISA KEV since last time; a changed HTTP
code; renewed certificates; the mail verdict; VirusTotal flags. In the reports
this is a section and a sentence at the top in HTML, and the `changes` block in
`report.json`.

Absence counts only where the tool that should have found it ran in **both**
runs: if nuclei failed this time, its findings did not "disappear", and if the
previous run is older than the TLS check, its findings are not "new" — such
results are not compared, and the report says so. A "gone" finding means "not
found this time": usually a fix, but the scanner could also have missed it.

`--baseline <session>` compares with a specific run, `--no-baseline` turns the
comparison off, and `cyberfw diff <old> <new>` compares any two saved runs.

### Export: SARIF and CSV

`cyberfw export <run> --sarif | --csv` converts a saved `report.json` (by
session id, directory or path — like `diff`) into a format for external
systems, without scanning again:

- **`--sarif`** — findings (nuclei, gitleaks, the TLS/mail/takeover checks) in
  SARIF 2.1.0, for GitHub code scanning or a CI gate to pick up
  (severity → `error`/`warning`/`note`);
- **`--csv`** — all records as a flat table (`tool, kind, severity, target,
  detail, muted`) for triage in Excel/Sheets.

By default the document goes to stdout (handy for piping), `-o <file>` writes a
file. Exactly one format is required.

### Monitoring: scheduling and `--alert`

`pipeline --alert` turns "something new appeared" into an **exit code**: the run
goes as usual, is compared with the previous saved run on the same target, and
if new findings with severity at or above the threshold appeared
(`--alert-severity`, `low` by default), an `ALERT: …` line is printed and the
process exits with code **3**. Codes: `0` — clean, `1` — a stage failed (more
important than an alert), `2` — an argument error, `3` — something new. The
first scan of a target does not alert (there is nothing to compare with), and
`--alert` together with `--no-baseline` is an error. Nothing is sent anywhere:
only the code and a log line — a scheduler or a script handles that.

`cyberfw schedule <pipeline> -t <target>` puts such a scan on the **OS's own
scheduler**. By default the command just prints a ready entry for the current
system — a `crontab` line on Linux/macOS or a `schtasks` command on Windows —
and touches nothing; `--install` adds the task, `--remove` removes it (by the
stable name `cyberfw-<pipeline>-<target>`, so a repeated `--install` replaces
it). The entry carries the current workspace (`CYBERFW_ROOT_DIR`) and appends
the output to `logs/schedule.log`.

```bash
cyberfw schedule recon-to-vuln -t example.com --every daily --at 09:00     # print cron/schtasks
cyberfw schedule recon-to-vuln -t example.com --every weekly --install     # install (Mon, 09:00)
cyberfw schedule recon-to-vuln -t example.com --cron "*/30 * * * *"        # custom cron (POSIX only)
cyberfw schedule recon-to-vuln -t example.com --remove                     # remove
```

The frequency is `--every daily|weekly|hourly` and `--at HH:MM` (hourly needs
no time); `--cron "<expression>"` sets cron directly (POSIX only). Scan flags
(`--ffuf`, `--skip`, `--no-mail`, `--alert-severity` and so on) are passed on to the
scheduled `pipeline`. There are no external channels (Telegram, webhook, email)
yet — only the local exit code and the log.

### Scan controls: severity, tags, scope, rate limit

A run can be made more targeted and gentler (everything is off by default —
without flags the behavior is unchanged):

- `--severity critical,high` and `--tags cve,exposure` → nuclei runs only the
  matching templates (`-severity` / `-tags`), faster and quieter;
- `--rate-limit N` → a shared requests/sec limit, mapped to each tool's own
  flag (nuclei/httpx/katana `-rate-limit`, naabu/ffuf `-rate`). dnsx and urlfinder do
  not ask the target, and tlsx has no such flag;
- `--exclude "<glob>"` (repeatable) → a found host whose hostname matches the
  glob (fnmatch, as in triage) is **not** scanned further: the record of the
  finding stays, but later stages do not touch it. A
  `scope: N host(s) excluded` line is printed. An explicitly given seed is
  never excluded.

`--severity/--tags/--rate-limit` exist for both `pipeline` and `run`;
`--exclude` only for `pipeline` (`run` has one explicit target). Any flag
overrides the setting from `config.local.yaml`/`CYBERFW_*` for this run; without
the flag the setting's value is used. In the settings these are `severity`,
`tags`, `rate_limit`, `exclude`.

### Muting findings (triage)

A false positive or a risk the owner has knowingly accepted need not show up as
an alarm in every run — nor count as a "new" finding when compared with last
time. Such findings are muted by rules in `triage.yaml`:

```bash
# Mute a self-signed certificate on dev subdomains as an accepted risk,
# with a date when the mute expires
cyberfw mute tls-cert-self-signed --target "*.dev.example.com" \
  --reason accepted_risk --note "internal dev, self-signed on purpose" --expires 2027-01-01

# A false positive of a specific template everywhere
cyberfw mute CVE-2024-0001 --reason false_positive

cyberfw mutes            # list of rules and whether they are active
cyberfw unmute m1        # remove a rule by id
```

A rule names a template/check (`template`, case-insensitive, `*` — any) and
optionally a target (`--target` — fnmatch on the finding's host and URL), a
reason (`false_positive` / `accepted_risk` / `wont_fix` / `other`), a note and
an expiry date. A muted finding:

- is shown in the report in a section of its own with its reason, not among the
  findings;
- does not get into "What to fix first" or the counts (but stays in the records
  table and on its host: the inventory is complete);
- does not count as "new" when compared with the previous run.

The exception: if a muted vulnerability entered CISA KEV since last time, it is
reported anyway — the noise is muted, not a real escalation. Default mutes by
targets, reasons and dates live in `triage.yaml` in the working directory (the
path is the `triage_file` setting); it is a regular policy file that can be
kept in git or left local. Expired rules do not apply, and the run says so, so
that an overdue "accepted risk" comes up again.

Diagnostic logs are in `logs/`. These directories and the downloaded binaries
are ignored by Git and must not be committed.

### What happens under the hood (`-v` / `--verbose`)

To see exactly what a command does — which release is chosen, what is
downloaded from where, where it is unpacked — add `-v` (or `--verbose`) to
`init`, `run`, `pipeline` or `status`:

```bash
cyberfw init -v
cyberfw init gowitness --verbose   # also shows the Chromium download steps
```

The flag raises the log level to `DEBUG` for this run only (it does not change
the permanent `log_level` setting) and prints an install trace: release
resolution (`release <repo>: resolved <version>`), the download of each asset
(`download <url>`), the file chosen for the platform, the unpack directory and
the path to the found binary; for Chromium, the Chrome for Testing platform,
version and URL. The same can be turned on without the flag with
`CYBERFW_LOG_LEVEL=DEBUG` or `log_level: DEBUG` in `config.local.yaml`. With
`log_to_file: true` these lines are also written to `logs/cyberfw.log`.

## Configuration

Settings have the following priority:

1. `CYBERFW_*` environment variables;
2. the local `config.local.yaml`;
3. default values.

If `config.local.yaml` does not parse as YAML or has a key cyberfw does not know
(for example, the typo `excludes:` instead of `exclude:`), every command reports
it and exits with code 2 instead of running a scan without the intended scope
and limits.

An example `config.local.yaml`:

```yaml
# The maximum number of tool processes running at once — a shared budget for all
# pipeline stages together. A stage starts as soon as the stages it reads are done,
# so independent ones run in parallel, and this limit caps the total number of
# processes, not just the fan-out inside one stage.
concurrency: 4
request_timeout: 60
github_rate_fallback: true

# Seconds without a sign of life after which a tool's process is taken for stuck and
# stopped; the scan goes on with what it found (see "A tool that gets stuck"). 0 = never.
stall_timeout: 300

# Time limit for one tool process (seconds). Even a healthy nuclei/httpx is stopped when
# the limit runs out and the stage is marked failed — the pipeline goes on. With
# fan-out (ffuf, gowitness) the limit applies to each target separately.
# Not set = no limit.
stage_timeout: 1800

# Turn schema parsing off globally — print the tools' raw stdout/stderr as is
# (the same as the --no-parse flag, but the default for all runs).
parse: false

# The live view of a pipeline run: topology (the map, default) or table.
# Overridden for one run with --topology / --no-topology.
view: topology

# Terminal animations: the banner intro, spinners, progress bars, counters.
# false — the same screens without motion. There are no animations in a pipe or CI anyway.
animations: true

# Logging
log_level: INFO       # DEBUG / INFO / WARNING / ERROR
log_to_file: true     # whether to write diagnostics to logs/cyberfw.log

# true: put REDACTED in place of the keys and passwords gitleaks and trufflehog find
redact_secrets: false

# Wordlist for Ffuf. Not set — the bundled wordlists/common.txt is used,
# so --ffuf and `run ffuf` work out of the box; you can set your own here.
wordlist: C:\wordlists\common.txt

# Directory with <name>.yaml pipeline files (pipelines/ in the root by default)
pipelines_dir: pipelines
```

The same keys are available as environment variables: `CYBERFW_PARSE=false`,
`CYBERFW_VIEW=table`, `CYBERFW_ANIMATIONS=false`, `CYBERFW_LOG_LEVEL=DEBUG`,
`CYBERFW_LOG_TO_FILE=false` and so on. Parsing is turned off globally through
`parse` in the settings, or once with the `--no-parse` flag of `cyberfw run`.
The log level and writing logs to a file are controlled by
`log_level`/`log_to_file` (an invalid level is rejected with a clear error).

The local configuration file is ignored by Git.

## Everything at once: `full-scan`

`cyberfw pipeline full-scan --target example.com` runs all fourteen tools, each on what
the others found:

| Stage | Tool | Reads | What for |
|---|---|---|---|
| `subdomains` | subfinder | the target | subdomains from passive sources |
| `archive` | urlfinder | the target | addresses web archives remember, and the names in them |
| `dns` | dnsx | the target, `subdomains`, `archive` | addresses and DNS records of every name |
| `ports` | naabu | the target, `subdomains`, `dns` | the 1,000 most common ports of every name |
| `all_ports` | rustscan | the target, `dns`, `ports` | all 65,535 ports of every address |
| `services` | nmap | `ports`, `all_ports` | services and versions on the open ports |
| `live_http` | httpx | the target, `subdomains`, `dns`, `ports`, `all_ports` | the sites behind the names and ports |
| `crawl` | katana | `live_http` | pages, forms, API addresses |
| `tls` | tlsx | `live_http`, `ports`, `all_ports` | TLS versions and ciphers |
| `leads` | httpx | `live_http`, `dns`, `archive`, `crawl`, `tls` | hosts and old addresses nobody had listed |
| `fuzz` | ffuf | `live_http`, `leads` | hidden paths, by the wordlist |
| `screenshots` | gowitness | `live_http`, `leads` | what each site looks like |
| `vulns` | nuclei | `live_http`, `crawl`, `leads`, `ports`, `all_ports` | vulnerabilities of the sites and of the ports with no site |
| `secrets` | trufflehog | `crawl` | keys in the pages and scripts |
| `leaks` | gitleaks | `crawl` | the same, by its own rules: each knows keys the other does not |

Every tool has to be there. When one is missing, or gowitness has no browser, the run does
not start and names it; `cyberfw init` installs them all. Any stage but those of subfinder,
httpx and nuclei can be left out by hand with `--skip <tool or stage>`; `--no-gowitness`
works too. ffuf takes the bundled `wordlists/common.txt` unless `--wordlist` or the
`wordlist` setting names another list. How far each tool goes is set in `registry.yaml`.

A host that only a certificate, a page or a DNS record names comes up when the ports are
already scanned: `leads` finds its site, and ffuf, gowitness and nuclei look at it, but not
the port scanners and the crawl.

An open port that several names of one address share is given to nmap, and to nuclei when
no site is on it, once; the report shows the service under each of the names. A key both
trufflehog and gitleaks recognise is listed by each.

This is the loudest and longest scan cyberfw has. rustscan needs a minute or two for an
address that drops packets, and the sites are looked for only when it is done: leave it out
with `--skip rustscan` when there are many addresses. In the launcher the pipeline is in
the list (`r`), but it is not the one Enter picks.

## Your own pipelines

Besides the built-in `recon-to-vuln`, any `pipelines/<name>.yaml` file (the
directory is set by the `pipelines_dir` key) is a pipeline that runs by the
file name: `cyberfw pipeline <name> --target ...`; it also appears in the
launcher's selection list (`r`). The repository includes `pipelines/full-scan.yaml`
(see above) and an example, `pipelines/ports-to-vuln.yaml` — an active variant of
recon-to-vuln through naabu:

```yaml
description: Active port scan, HTTP probe of the open ports, then nuclei on the live services
nodes:
  - tool: naabu          # a name from registry.yaml
    stage: ports         # the stage name: reports/<session>/ports.jsonl
  - tool: httpx
    stage: live_http     # by default a node gets the previous stage's records
  - tool: nuclei
    stage: vulns
    input_from: live_http  # or any earlier stage's, by name; a list ([live_http, crawl])
                           # for several, `seed` for the target of the pipeline
                           # (alone or in a list)
    optional: false        # true: left out, with a warning, when the tool is not installed;
                           # skip: only with --skip, a missing tool stops the run
    max_records: 0         # trim the stage output (0 = no limit)
    severity: critical,high # optional: nuclei -severity for this stage
    tags: cve               # optional: nuclei -tags for this stage
    rate_limit: 50          # optional: requests/sec limit of this stage (>=1)
```

A stage's `severity`/`tags`/`rate_limit` options override the shared ones
(`--severity`/`--tags`/`--rate-limit` and the settings) **for that stage**; a
stage without the option takes the shared value — this way one file can hold a
scan "profile" (for example, nuclei only for `critical,high`).

A stage that reads several stages runs on what the ones that finished gave it, and is
skipped only when all of them failed. An `optional` stage can be left out with
`--skip <tool or stage>`; a stage that read nothing else goes with it.

What a tool takes from a stage depends on the tool. nuclei does not get every page of a
crawl: a full scan is some 15,000 requests per address. It gets the sites and up to five
directories of each that run something the front page does not, such as a WordPress under
`/blog/` or an API under `/api/`. From a port scan it also gets the open ports with no
site on them: it has some 400 checks for FTP, databases, mail and the like. tlsx takes
the HTTPS hosts and the open ports, and trufflehog the files katana downloaded.

httpx runs twice in `recon-to-vuln`. The first time it gets the target itself and the
names subfinder found. The second time, in the `leads` stage, it gets what the other
stages led to: hosts of the domain that only a certificate, a script, a DNS record or an
archive names, and old addresses that may still answer — at most 50 per host and 200 in
all, backups and admin pages first. `--exclude` holds for them too.

The engine is already data-driven, so the file is only a description of nodes:
fan-out over targets (ffuf, gowitness), passing the host list through `-l`,
`stage_timeout`, error isolation and reports work the same as for the built-in
pipeline. Errors in the file (a typo in a key, `input_from` pointing to a
missing or later stage, a repeated `stage`, a tool missing from
`registry.yaml`) are caught before the run and end the command with code 2.
The `--ffuf`/`--gowitness`/`--max-httpx` flags belong to `recon-to-vuln`; for
a YAML pipeline they are ignored with a warning, unless the file has the stage
anyway; `--no-gowitness` leaves out a gowitness stage marked `optional`. If the names
match, the built-in pipeline takes priority.

## Tool registry

`registry.yaml` is the declarative source of release metadata:

```yaml
subfinder:
  repo: projectdiscovery/subfinder
  asset_patterns:
    - "subfinder_*_windows_amd64.zip"
  archive: zip
  binary: subfinder
  version: latest            # or a release tag — a constraint for cyberfw lock
```

### Tool process environment

A tool runs not with the whole cyberfw environment but only with what any
program needs: `PATH`, the home and temporary directories, Windows system
directories, proxies (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), certificates
(`SSL_CERT_FILE`, `SSL_CERT_DIR`), the locale and the terminal. cyberfw's
secrets — the GitHub token, the VirusTotal key — and everything else in the
environment (cloud keys and so on) never reach the downloaded binaries. If a
tool needs its own variable, its name is added to the tool's entry:

```yaml
nuclei:
  repo: projectdiscovery/nuclei
  env: [PDCP_API_KEY]        # the ProjectDiscovery Cloud key — for nuclei only
```

### Versions and the lock file (`tools.lock`)

Which version of each tool is installed and what its archive must be is
recorded in `tools.lock` next to `registry.yaml`. For each tool it keeps the
exact release tag and the SHA-256 of the asset on every supported platform
(linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64,
windows/arm64). Where there is no native build, Windows on ARM gets the x64
build and Apple silicon gets x86_64 under Rosetta; Linux ARM does not fall back
to x64. The file is committed, so every machine — for example, Windows and
WSL — installs the same binaries.

- `cyberfw init` installs exactly the locked versions and checks the SHA-256 of
  the downloaded archive against the lock **before** touching the previous
  install: on a mismatch the install fails and the working version stays. If
  there is no lock file, `init` creates it and asks you to commit it.
- A repeated `init` downloads nothing and does not go to the network if the
  locked version is already installed from the locked archive;
  `cyberfw init --force` reinstalls and checks again. Tools installed before
  the lock existed (with no recorded hash) are downloaded and checked once.
- New releases come only explicitly: `cyberfw lock --upgrade` (or
  `cyberfw lock --upgrade nuclei`) shows "before → after" and rewrites the
  lock. If a release with the same tag suddenly serves other files (upstream
  replaced a published asset), the update is rejected and the old entry stays.
- `cyberfw lock` without `--upgrade` changes only what diverged from the
  registry: it adds new tools, re-resolves entries whose `repo`, `version:` or
  `asset_patterns` changed in the registry (and after a cyberfw update that
  changed the asset selection rules), and removes deleted ones. Each entry
  remembers a fingerprint of those rules, so your own registry edit does not
  look like an upstream substitution; on such an entry `init` asks you to run
  `cyberfw lock`.

When the lock is created, the hash comes from the GitHub API `digest` field,
then from the release's `checksums.txt`; if both exist, they must match. If
there is neither (as with RustScan now), the asset is downloaded and hashed
once. Where each hash came from is recorded in the `source` field.

`version:` in the registry is a constraint for `cyberfw lock`: with the pin
`version: v2.6.6` the lock (and `--upgrade`) stays on that tag.

The installer handles real-world release naming variants:

- `amd64`, `x86_64`, `x64` and `aarch64`;
- `os-arch` and `arch-os` order;
- `.zip`, `.tar.gz` and raw binaries;
- the Windows PE signature `MZ`, so as not to run Linux ELF files.

## Plugins

A plugin adds a tool cyberfw does not have: it is a separate Python package
installed next to cyberfw. Its tool works everywhere the built-in ones do:
`cyberfw run`, YAML pipelines, the menu and Tab completion, `cyberfw lock` and
`init`, reports, SARIF, run comparison, `cyberfw mute`, the Python API. A plugin
cannot replace a built-in tool.

The packages in the examples, `cyberfw-sample` and `cyberfw-bar`, are made up:
they are not on PyPI. But the examples work: `tests/unit/test_readme_plugins.py`
installs exactly the packages from this section and runs them.

### Using a plugin

Install the package into the same environment as cyberfw and enable it:

```bash
uv tool install cyberfw --with cyberfw-sample   # or pip install cyberfw-sample next to cyberfw
cyberfw plugins
cyberfw plugins enable cyberfw-sample
cyberfw init sample
cyberfw run sample --target https://example.com
```

`uv tool install` sets the package list anew: when adding a second plugin, pass
`--with` for each.

An installed plugin is disabled, and its package's code is not imported:
`cyberfw plugins` reads only metadata. This is what it shows for the two
packages from the examples:

```text
package         version  kind      tool    state
cyberfw-bar     0.3      code      bar     disabled
cyberfw-sample  1.0      manifest  sample  disabled

bar: enable it with `cyberfw plugins enable cyberfw-bar --allow-code`
sample: env SAMPLE_API_KEY — enable it with `cyberfw plugins enable cyberfw-sample`
```

Below the table there is a line per tool when there is something to say: which
environment variables it will get (`env`) and why it is not in use.
`cyberfw plugins enable` exits with:

- `0` — all the package's tools work, or the package was already enabled;
- `1` — the package is enabled, but some tool does not work, the reason is on
  screen; a fixed version of the package will work without enabling it again;
- `2` — there is no such package, a code package was not given `--allow-code`,
  or `plugins.yaml` cannot be read or written.

`cyberfw plugins disable <package>` disables a package; it can be repeated, and
it also removes the entry of a package that is no longer installed.

The choice is stored in `plugins.yaml` next to `registry.yaml`, and when cyberfw
is installed as a package, in the user data directory (the path is the
`plugins_file` setting). The file can be committed with the workspace, and CI
will enable the same plugins:

```yaml
# managed by `cyberfw plugins enable/disable`
enabled:
- cyberfw-bar
- cyberfw-sample
allow_code:
- cyberfw-bar
```

A package is always enabled as a whole, with all its tools. Each tool is in one
of these states:

| State | Meaning |
|---|---|
| `disabled` | installed but not enabled (the default) |
| `enabled` | enabled and working |
| `code-not-allowed` | enabled, but the package ships code and `--allow-code` was not given: for example, a new version of a manifest package started shipping Python |
| `conflict` | the name is taken: by a built-in tool, by cyberfw's own records (`tlscheck`, `mailcheck`, `takeover`, `virustotal`) or by another enabled package; the package's other tools work |
| `incompatible` | written for a contract version this cyberfw does not load |
| `broken` | an import error, an invalid manifest or a forbidden name; the reason is below the table |
| `missing` | listed in `plugins.yaml`, but no such package is installed |

A broken plugin does not get in the way of the rest: built-in tools and other
plugins keep working, and running its tool fails with the reason and a hint.

`status` and the menu get an `origin` column — where the tool comes from
(`built-in` or `cyberfw-sample 1.0`), and `status` also gets a `plugins` line
with a count of tools by state. The column is there only when at least one
plugin is enabled. In `report.json` the `run` block gets `tool_plugins` — which
package each plugin tool of the run came from. A saved run can be read,
compared and exported even after the plugin is disabled or removed.

In a YAML pipeline a plugin's tool is named like any other:

```yaml
description: Hosts, then both plugins on them
nodes:
  - {tool: subfinder, stage: hosts}
  - {tool: sample, stage: findings, input_from: hosts}
  - {tool: bar, stage: report, input_from: hosts}
```

The binary recipe comes with the plugin, so `registry.yaml` needs no edits.
`cyberfw lock` pins it in `tools.lock` like a built-in one, and disabling the
plugin does not remove the entry: enabling it again will not change the
version. An entry in `registry.yaml` with the tool's name overlays the plugin's
recipe key by key — this way you can pin a version or point to your own binary:

```yaml
sample:
  version: v1.4.2        # or source: local and path: C:\tools\sample.exe
```

### What you trust when you enable a plugin

- **A code plugin** (`kind` — `code`) runs its Python inside the cyberfw
  process, with the same rights: it can reach your files and reports, tokens
  and keys from the environment and `.env`, the network. There is no sandbox,
  so such a package is enabled only explicitly:

  ```bash
  cyberfw plugins enable cyberfw-bar --allow-code
  ```

- **A manifest plugin** (`kind` — `manifest`) is YAML only: it runs no Python of
  its own inside cyberfw. The package's kind is checked by the files it
  installed, not taken from its word: if a new version starts shipping Python,
  the tool moves to `code-not-allowed` and does not load until you allow it.
- **The tool binary** in both cases is someone else's program running with your
  rights; cyberfw does not isolate it. It gets a cleaned environment: only what
  any program needs (`PATH`, the home and temporary directories, proxies,
  certificates, the locale) and the variables from its recipe's `env:`. The
  GitHub token and the VirusTotal key do not reach it unless the recipe asks
  for them itself. For a manifest package `cyberfw plugins` shows `env:` even
  before it is enabled — check whether the plugin asks for someone else's
  secret. A code package's recipe is known only after loading, that is, after
  `--allow-code`.
- **Installing a package** is already trust: pip can run build code, and a
  `.pth` file from a wheel runs at every interpreter start. `enable` does not
  replace checking what you install.

### Writing a manifest plugin

A manifest is enough for most tools: the tool prints JSON Lines and takes a
target and a list of hosts. No Python is needed. The package is a description
and one YAML file per tool, named after the tool:

```text
cyberfw-sample/
  pyproject.toml
  cyberfw_sample/
    sample.yaml
```

```toml
[project]
name = "cyberfw-sample"
version = "1.0"

[project.entry-points."cyberfw.manifests"]
sample = "cyberfw_sample"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["cyberfw_sample"]
```

The entry point name is the tool name: lowercase Latin letters, digits, `-` and
`_`, starting with a letter or a digit. The value is the package holding the
YAML; it must not contain `.py`, `.pyc`, `.pth`, `.so` or `.pyd` files,
otherwise it is a code package.

```yaml
contract: 1
install:                         # the same keys as an entry in registry.yaml
  repo: acme/sample
  asset_patterns: ["sample_*_linux_amd64.zip", "sample_*_darwin_arm64.zip", "sample_*_windows_amd64.zip"]
  env: [SAMPLE_API_KEY]          # which environment variables the tool gets
command: ["-json", "-silent"]
target: ["-u", "{target}"]
list: ["-l", "{input_file}"]
rate: ["-rate-limit", "{rate}"]
target_prompt: "Target URL"
record:
  kind: vuln
  target: matched-at
  finding:
    template_id: template-id
    name: info.name
    severity: info.severity
    description: info.description
```

This manifest reads lines like this one, and each becomes a finding:

```json
{"template-id": "open-admin", "matched-at": "https://example.com/admin", "info": {"name": "Open admin panel", "severity": "high", "description": "The admin panel needs no login."}}
```

| Key | What it sets |
|---|---|
| `contract` | the contract version the manifest is written for |
| `install` | the binary recipe: the same keys as an entry in `registry.yaml` (see "Tool registry"), except `name` |
| `command` | arguments that are always needed, right after the binary |
| `target` | how to pass one target, with `{target}`; required |
| `list` | how to pass the previous stage's hosts, with `{input_file}` (the engine writes the file); required unless `per_target` is set |
| `severity`, `tags`, `rate` | arguments added only when a filter or a limit is set, with `{severity}`, `{tags}`, `{rate}` |
| `per_target` | `true` — one process per host instead of `list` |
| `inputs` | `any` (the default) or `host` — reduce URLs to host names |
| `target_prompt` | what the menu asks |
| `record` | how an output line becomes a record: |
| `record.kind` | `host`, `port`, `http`, `fuzz`, `vuln`, `secret`, `screenshot`, `scan`, `reputation` or your own |
| `record.target` | the record's target: a field path (`matched-at`, `info.name`) or a template (`{host}:{port}`) |
| `record.finding` | for `vuln` only: where to take `template_id`, `matched_at` (the record's target by default), `name`, `severity`, `description`, `remediation` |

The command is built like this: the binary, `command`, the recipe's flags, then
`severity`, `tags` and `rate` if set, then `target` or `list`. Any of these
lists can use `{output_dir}` — the session directory, for a tool that writes
files.

A `vuln` record becomes a finding and gets into the findings section of the
HTML report, SARIF, run comparison and `cyberfw mute`. A record of another kind
is kept in `report.json` and CSV, and its target goes to the next stage. Each
record keeps all the fields of its line; a line that is not a JSON object is
skipped. An error in the manifest moves the tool to `broken`, and the reason
names the key.

Install the package with a regular install (`uv pip install .`), without `-e`:
with an editable install hatchling does not put the YAML file into the
environment, and the tool ends up `broken`.

### Writing a code plugin

Code is needed when a manifest is not enough: the tool prints one document
instead of JSON Lines, the output needs more parsing than picking fields, or
the command depends on the input in some other way. Such a package declares
the tool in another group and points to a `ToolPlugin` object:

```toml
[project]
name = "cyberfw-bar"
version = "0.3"
dependencies = ["cyberfw>=2.0"]

[project.entry-points."cyberfw.tools"]
bar = "cyberfw_bar:PLUGIN"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["cyberfw_bar"]
```

The contents of `cyberfw_bar/__init__.py`:

```python
from __future__ import annotations

import json

from cyberfw.plugin import BaseTool, Finding, ParseError, ToolContext, ToolPlugin, ToolRecord, ToolSpec


class BarTool(BaseTool):
    buffered = True  # bar prints one JSON document, not JSON Lines

    @property
    def input_flag(self) -> str | None:
        return "--list"

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd = [str(self.binary), "--report", "json", *self.rate_args(ctx, "--rate")]
        return [*cmd, ctx.target] if ctx.target else [*cmd, "--list", str(ctx.input_file)]

    def parse_output(self, text: str) -> list[ToolRecord]:
        try:
            return [
                Finding(
                    tool=self.name,
                    line_number=index,
                    raw=json.dumps(issue),
                    target=issue["url"],
                    template_id=issue["check"],
                    matched_at=issue["url"],
                    info={"name": issue["title"], "severity": issue["risk"]},
                )
                for index, issue in enumerate(json.loads(text)["issues"], start=1)
            ]
        except (ValueError, KeyError, TypeError) as exc:
            raise ParseError(f"[bar] unexpected report: {exc}") from exc


PLUGIN = ToolPlugin(
    contract=1,
    adapter=BarTool,
    record=Finding,
    install=ToolSpec(repo="acme/bar", asset_patterns=["bar_*_linux_amd64.zip", "bar_*_windows_amd64.zip"]),
)
```

This code reads a document like this one:

```json
{
  "issues": [
    {"url": "https://example.com/", "check": "weak-tls", "title": "Weak TLS", "risk": "medium"}
  ]
}
```

A tool that prints JSON Lines needs neither `buffered` nor `parse_output`:
describe the record model — a subclass of `ToolRecord` or `Finding` with a
`from_json` method — and set it in `record`.

### The contract and its version

A plugin relies only on `cyberfw.plugin`. Everything else (`cyberfw.tools.*`,
`cyberfw.pipeline.*`, `cyberfw.manager.*` and so on) is internal and can change
in any version. The built-in tools are written against the same contract.

| Name | What it is |
|---|---|
| `CONTRACT` | the contract version this cyberfw is written for (`1`) |
| `SUPPORTED_CONTRACTS` | which contract versions it loads |
| `ToolPlugin` | the tool description: `contract`, `adapter`, `record`, `install` |
| `BaseTool` | the adapter base class, see below |
| `ToolContext` | what a stage runs with: `target`, `inputs`, `input_file`, `extra_input`, `output_dir`, `controls`, `work_dir` (a directory the stages of one run share, removed after it) |
| `ScanControls` | the scan settings in `controls`: `rate_limit`, `severity`, `tags` |
| `ToolRecord` | the record base class |
| `Finding` | a finding shaped like a nuclei finding: reports, SARIF, comparison and triage read it |
| `ToolSpec` | the binary recipe, the same model as an entry in `registry.yaml` |
| `ParseError` | the output could not be parsed |

`BaseTool`:

- only `build_cmd` is required — the stage command from the `ToolContext`; the
  binary is in `self.binary`, the tool name in `name`;
- output: `parse_line` parses a line with the model from `record`, and if
  `buffered` is set, `parse_output` parses the whole output at once. A line on
  which `parse_line` failed is skipped, and one it returns `None` for is left out
  without a warning, while a `parse_output` error fails the stage. `clean_line`
  rewrites a line before it is shown, parsed or kept, and `read_stderr` sees each
  stderr line; what they add to `self.notes` is shown to the user;
- input: `inputs_from` — the targets the tool takes from the records of the stages it
  reads (each record's `target` by default),
  `follow_up` — one more command for the same targets, for what one run cannot give,
  after `follow_up_pause` seconds,
  `input_flag` — the host list flag (without it no file is created),
  `prepare_inputs` — process the targets before they are written to the file,
  `per_target` — one process per target, `max_parallel` — at most this many of them at
  once (0: as many as `concurrency` allows);
- signs of life: `progress` — how far the tool says it is, `(done, total)`, read from a
  stderr line, `quiet_limit` — how many seconds per target it may work without printing
  anything (1800 by default), see "A tool that gets stuck";
- menu and checks: `target_prompt`, `extra_input_prompt`, `validate_target` —
  reject an unsuitable target with a clear message, `missing_requirement` —
  what the tool lacks to work;
- `redact_secrets` — whether to hide secrets the tool prints; cyberfw sets it
  from the `redact_secrets` setting;
- helpers: `rate_args` — the rate limit flag, `static_flags` — the recipe's
  flags, `unique` — remove duplicates.

The contract version is an integer, separate from the cyberfw version. A plugin
states it in `contract` as a number, not through `CONTRACT`: otherwise the check
would always pass. Adding something optional (a new method with a default
behavior, a new context field) does not change the version. Removing,
renaming or changing meaning does, and the previous version stays in
`SUPPORTED_CONTRACTS` for a while. A plugin for a version cyberfw does not load
gets the `incompatible` state with a hint about what to update.

## Python API

Everything the CLI does with runs is available from Python — for your own
scripts and CI. `cyberfw.api` is stable within a major version; `cyberfw.core`
and `cyberfw.cli` are internal. The API prints nothing, asks nothing and does
not call `sys.exit`: the result is returned as data, the progress of a run goes
through an optional observer, and the caller sets up logging.

```python
from cyberfw import api


class Progress(api.RunObserver):
    def on_step(self, event: api.StepEvent) -> None:
        if event.kind == "done":
            print("done:", event.step)


outcome = api.run_pipeline("recon-to-vuln", "example.com", save=False, observer=Progress())
print(outcome.succeeded, len(outcome.result.records))
raise SystemExit(outcome.exit_code(alert_severity="high"))  # 0 / 1 / 3, as in the CLI
```

- `run_pipeline(name, target, ...)` → `RunOutcome`: `result` (stages, records,
  time; `unfinished` for a scan that was stopped), `run`, `session_id`, `session_dir`, `reports`, `changes`, `notes`;
  `succeeded`, `alert_hits(severity)`, `exit_code(alert_severity)`. `save` is
  `True`/`False` or a function asked after the comparison, before the reports
  are written.
- `plan_pipeline(name, target=None, ...)` → `Plan`: the stages, what each reads,
  the tools' state, what blocks the run (`ready`).
- `run_tool(tool, target=..., inputs=..., save=...)` → `RunOutcome`; needs a
  `target` or a list of hosts `inputs` (an empty list — a run with no input).
- `load_run(ref)` → `SavedRun`; `compare_runs(old, new)`, `export_sarif(run)`,
  `export_csv(run)`.
- `list_plugins()` → a list of `PluginInfo`: the same as `cyberfw plugins`
  (`package`, `version`, `kind`, `tool`, `state`, `reason`, `env`). Plugins are
  enabled only with the command or in `plugins.yaml`: running someone else's
  code is the user's decision.
- cyberfw's errors are imported from `cyberfw.api`: `RegistryError` (an unknown
  pipeline or tool), `PreflightError` with `.blocking` (stages cannot start
  without `force_start`), `ToolNotFoundError`, `ReportError`; all of them are
  `CyberfwError`, which the engine itself also uses to report a failure. From
  the standard ones: `ValueError` (no target or a target of the wrong kind, a
  session that is not a plain name, an unknown severity, `rate_limit` below 1),
  `TypeError` (a single string instead of a list in `exclude` or `inputs`),
  `FileNotFoundError` from `load_run`.
- The calls are synchronous and start their own event loop — call them from
  regular code, not from inside a running asyncio loop.

## Development

```bash
uv sync --extra dev
uv run pytest -q                              # the fast suite (no real binaries or network)
uv run pytest --cov=cyberfw --cov-fail-under=80
uv run ruff check .
uv run mypy cyberfw
```

If `uv run pytest` (or `uv run mypy`) suddenly answers `uv trampoline failed
to canonicalize script path`, the environment is stale — this happens after
renaming or copying the project directory. The fix is to recreate it:
`rm -rf .venv && uv sync --all-extras`.

The fast suite does not download tools and uses fake binaries, so it is
deterministic and fits CI. CI (`.github/workflows/ci.yml`) runs it on ubuntu
for Python 3.10–3.14 and also on windows and macos — OS-specific code (finding
Git Bash and PE signatures on Windows, exec bits and signals on POSIX) is
checked on its own platform. The same ruff and mypy can run on commit:
`uvx pre-commit install` (the config is `.pre-commit-config.yaml`).
Dependabot updates `uv.lock` and the action versions weekly.

A separate **opt-in layer** runs the *real* binaries from `tools_bin/` against
`localhost`/`example.com` and catches mismatches between the adapters and the
real CLI flags (exactly the bugs the fake tests miss). It is marked
`integration`, excluded from the regular run and started explicitly:

```bash
uv run pytest -m integration -q
```

Each such test is skipped cleanly if the binary or the network is missing, so
the layer does not "go red" on a machine without the tool or without internet.

## Layout

```text
cyberfw/
  cli/                   Typer CLI: commands by module (tools, scan, reports, triage,
                         schedule, plugins), shared helpers (common), rendering (views),
                         the launcher
  core/                  a run without an interface: registry and lock (workspace), events (events),
                         sessions (sessions), running a pipeline (scan), checks after the scan
                         (steps), finishing and reports (finish), a single run (tool_run),
                         enabling plugins (plugins)
  api.py                 the public Python API (stable within a major version)
  ui.py                  Rich UI, logos and tool guides
  manager/               GitHub API, registry, installing and checking binaries, finding and
                         loading plugins (discovery, plugins)
  pipeline/              executor, context store and pipeline engine
  pipelines/             built-in pipelines and the YAML loader
  plugin.py              the tool adapter contract: the built-in tools are described by it
                         and plugins are written against it (stable within its version)
  tools/                 adapters for fourteen external tools (incl. the local nmap) and the shared
                         adapter for plugin manifests; leads.py works out what a later stage
                         should look at from the records so far
  posture/               checks after the scan: TLS, surface, networks, mail spoofing (SPF/DMARC),
                         subdomain takeover
  threatintel.py         CVE danger: CISA KEV, EPSS, Exploit-DB
  vt.py                  VirusTotal client and key lookup
  triage.py              muting findings (false positive / accepted risk)
  report/                JSON and HTML reports, comparison with the previous run (diff.py)
  resources.py           package data and user directories (workspace / installed)
tests/                   unit and integration tests
registry.yaml            the declarative release registry (in the wheel — cyberfw/data/)
pipelines/               YAML pipelines: full-scan, ports-to-vuln and your own (in the wheel — cyberfw/data/)
cstool.bat               Windows launcher (bootstrap + CLI)
cstool / start.sh        Linux/macOS launcher (bootstrap + CLI)
```

## Security

- archives are checked for Zip Slip/Tar traversal;
- every downloaded archive is checked against the SHA-256 from `tools.lock`
  before installing;
- download URLs are validated;
- binaries are checked for the current OS's format;
- tokens are read from the environment and not stored in Git;
- tool processes get a cleaned environment, without cyberfw's secrets;
- keys found on a site are never tried, and are hidden in everything cyberfw keeps; the
  pages katana downloads go when the run ends;
- plugin code runs only if the package is enabled with `--allow-code` (see
  "What you trust when you enable a plugin");
- the VirusTotal key is stored only in the local `.env` (mode 600) and is sent
  in a request header, not in command arguments or logs; what else is sent
  where after a scan is listed in "Checks after the scan".

## Deployment

How to deploy cyberfw on a free VM (Oracle Cloud ARM, native aarch64) — with
`uv`/`cyberfw init` or Docker (`Dockerfile` in the root) — see
[DEPLOY.md](../DEPLOY.md).

## License

MIT — see [LICENSE](../LICENSE).
