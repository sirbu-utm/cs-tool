# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow
[SemVer](https://semver.org/). Changes collect under "Unreleased"; on release
the section gets a number and a date, and a GitHub release publishes it to PyPI.

## [Unreleased]

## [2.4.0] — 2026-12-27

### Changed
- The keys and passwords gitleaks and trufflehog find are shown and saved as they are; they
  were replaced with `REDACTED`. Mind who gets a report. `--hide-secrets` of `pipeline` and
  `run`, or `redact_secrets: true`, brings that back.
- The closing summary lists the first keys found, with their values and places.

## [2.3.0] — 2026-12-27

### Added
- The report is written while the scan goes on, after stages end and every half a minute. A
  closed window or a power cut leaves what was found by then; it left no report at all. In a
  `--session` that was there before, the earlier report stays until the scan ends.
- Ctrl+C during a pipeline stops the tools and writes the report with what they had found.
  In Python it raises `ScanStopped`, a `KeyboardInterrupt` with the outcome.
- A tool that gets stuck is stopped, with what it had found kept: one that hangs, one whose
  progress stops, one in an endless loop. Of a tool that runs once per target only the
  stuck process goes, and the tool is given up after three in a row. `stall_timeout` in the
  settings and `--stall-timeout` set how long to wait (300 seconds; 0 turns it off).
- The map shows what is running, how far it is and for how long, nuclei by the share of its
  requests: a long scan looked like one that hung.
- For plugins, still contract 1: `progress` and `quiet_limit` of `BaseTool`.

## [2.2.0] — 2026-12-27

### Added
- `full-scan`, a pipeline of all fourteen tools: subdomains, DNS and web archives, the
  common ports with naabu and all 65,535 with rustscan, services, sites, a crawl, TLS,
  hidden paths with ffuf, screenshots, vulnerabilities, and leaked keys with trufflehog and
  gitleaks. It does not start when a tool is missing, so it is never quietly less than full;
  `--skip` leaves a stage out.
- `optional: skip` in a YAML pipeline: a stage that only `--skip` leaves out.
- gitleaks can follow katana in a pipeline: it reads the pages and scripts katana downloaded,
  and a finding names the page's address and the line in it.
- `--no-gowitness` leaves the screenshots out of a YAML pipeline too, and `--ffuf` and
  `--gowitness` no longer warn about one that has the stage anyway.
- `cyberfw schedule --skip <tool or stage>`, passed on to the scan as `pipeline --skip`.

### Changed
- ffuf sends at most 100 requests per second to a site. It had no limit, and a small server
  turned away up to a fifth of the requests, with the paths behind them missing. The console
  and the report now say when requests got no answer. `--rate-limit` still decides.
- In a pipeline rustscan scans an address once and lists its ports under every name dnsx or
  naabu knows for it. RustScan prints addresses alone, so the names were lost.
- A port that several names of one address share goes to nmap, and to nuclei when no site is
  on it, once. The report shows the service under each of the names.
- An `optional` gowitness stage is left out with a warning when there is no browser; it
  stopped the run.

### Fixed
- naabu failed whenever it read another stage or a `--list`: it was given the hosts with
  `-iL`, a flag it does not have.
- nmap lost the services of a port it was sent to when its SYN scan got no answer, as over
  loopback on Windows. It connects to the port now (`-sT`), as `-sV` does anyway.
- A stage after rustscan got the host without its ports: nmap, httpx and nuclei now get each
  open port. tlsx did already.
- httpx no longer lists a site twice, as `https://a` and `https://a:443`, when it reads both
  the names and their open ports.
- An archived address the crawl had seen on port 443 or 80 counted as one to look up again.
- `--plan` cut the stage numbers from 10 up and the tool states in a narrow terminal.

## [2.1.0] — 2026-12-27

### Added
- Five tools, on in `recon-to-vuln` when they are installed (`cyberfw init`):
  - katana crawls the live sites: pages, forms, and the API addresses their scripts name.
    nuclei then also scans the directories that run an application of their own (up to
    five per site);
  - dnsx resolves every name, so the report tells the subdomains that are alive with no
    site from the dead ones, with their mail and name servers, TXT and CAA;
  - urlfinder lists the addresses web archives remember. An archive that does not answer
    is asked again, and named in the report when it never does;
  - tlsx lists the TLS versions and ciphers each server accepts, on any port. TLS 1.0/1.1
    and broken ciphers kept next to good ones are low findings;
  - trufflehog looks for keys and passwords in the files katana downloaded. It never tries
    a key, and cyberfw hides the value.
- Networks: after a scan each public address gets the owner of its network and what
  Shodan's free InternetDB lists for it (ports, software, CVEs). Shown as a hint, never as
  a finding. `--no-network` turns it off.
- The target itself is scanned. subfinder does not list the domain it is given, so
  `recon-to-vuln` never opened it.
- The `leads` stage of `recon-to-vuln`: httpx also tries the hosts of the domain that only
  a certificate, a script, a DNS record or a web archive names, and up to 200 old addresses
  that may still answer. nuclei scans the new hosts.
- `ports-to-vuln` hands nuclei the open ports with no site on them too, for its checks of
  FTP, databases, mail and other services.
- More from every tool: subfinder asks all its sources; naabu tries 1,000 ports instead of
  100; nmap runs its default scripts and lists the CVEs vulners.com knows for a version;
  httpx reads the site's icon, HTTP/2, CPE and WordPress plugins; gitleaks reads the git
  history after the files; katana notes email addresses and links to other hosts.
- The report names the addresses nuclei gave up on because they stopped answering. Their
  checks are incomplete, and it looked like "nothing found".
- The first start of `./cstool` or `cstool.bat` also brings a browser for the screenshots
  when the computer has no Chrome; only `cyberfw init` did.
- `--skip <tool or stage>` leaves out a stage a pipeline can do without, and so does a
  tool that is not installed, with a warning.
- In a YAML pipeline `input_from` takes a list of stages or `seed`, and `optional: true`
  marks a stage the pipeline can do without. `ports-to-vuln` has the crawl, TLS on every
  open port and the search for keys.
- For plugins, still contract 1: `inputs_from`, `follow_up`, `clean_line`, `read_stderr` and
  `notes` of `BaseTool`, `work_dir` of `ToolContext`; `parse_line` may return `None`.
- On Windows nmap installs by itself: with no nmap on `PATH`, `cyberfw init` and the
  launcher fetch the portable 7.92 from nmap.org into `tools_bin/nmap/` and check its
  SHA-256. No administrator rights are needed. On Linux it still comes from the
  package manager.
- On macOS nmap installs by itself too: when it is missing and Homebrew is there,
  `cyberfw init` and the launcher run `brew install nmap`.
- A local tool that Homebrew installed shows `Homebrew` as its source, not `local`, and
  its version, also in reports.
- Surface check: hosts under the seed that the scanned ones give away — names in their
  certificates, the Content-Security-Policy, links in the page, redirects, CNAMEs —
  and that no stage found are added to the result as `host` records (`tool: surface`,
  with `source` and `seen_on`). In `recon-to-vuln` the `leads` stage tries them first. The
  check itself reads what the tools already collected, with no new requests to the target.
- Records keep more of what the tools print: httpx — IP, A/AAAA, CNAME, CDN/WAF,
  redirect location, content type; nuclei — extracted results, matcher name, protocol,
  IP, the curl command; nmap — CPE, extra info, OS type, TLS tunnel, IP; ffuf — the word,
  words/lines, content type; gitleaks — line, author, date, fingerprint.
- `report.html` shows everything the tools found out, not only vulnerabilities: a block
  per host with its addresses, ports, services, pages, response headers, browser visit,
  certificate and paths; what nuclei noted, with the values it read; the request and
  response behind each finding; and every field of every record.
- More of what the tools already know is kept, with no new requests to the target:
  subfinder names every source of a host (`-collect-sources`), httpx prints the response
  headers (`-include-response-header`), nmap keeps script output, the port's state and
  the reverse DNS name, VirusTotal tells which engines flagged a target, its registrar,
  registration date and network.

### Changed
- The wordlist `--ffuf` falls back to has 1,669 paths instead of 263: copies, dumps,
  settings files, admin pages, interfaces and what frameworks leave open. ffuf leaves out
  what a site answers to any address (`-ac`), so one that says "200" to everything no
  longer fills the report.
- A stage starts as soon as the stages it reads are done, instead of waiting for every
  stage that started together with them.
- The tools wait longer for a slow target and try again instead of dropping it: httpx,
  nuclei and ffuf 30 s per request, naabu and RustScan 3 s per port, subfinder 60 s per
  source, gowitness 180 s per page. The limits are in `registry.yaml`
  (`interactive_input`). A scan of targets that do not answer takes longer.
- `report.html` is laid out as a document: a summary in words, numbered sections with a
  table of contents, one entry per check with every place it matched. The tiles, charts,
  pipeline graph and animations are gone.

### Fixed
- gowitness screenshots never got into a report, and the stage ended with 0 records:
  gowitness 3 prints only the URL to stdout. Its result is now read from the file it
  writes, along with the cookies, console messages and requests of the page.
- gowitness lost pages when several were opened at once: headless Chromes that take
  screenshots at the same time hang each other. It now takes them one by one, which is
  about as fast, since nothing hangs.
- nuclei hung before a scan, printing nothing, after an earlier one was stopped while it
  updated its templates: it waited for the lock the stopped one had left. A lock whose
  process is gone is now removed.
- An open port nmap could not name was left out.
- `./cstool` did not start from a clone on macOS and Linux ("start.sh: Permission
  denied"): `start.sh` was not marked executable in git.
- RustScan did not install on macOS (Apple silicon and Intel) or on x64 Linux:
  its release zip for these platforms holds a `tar.gz` with the binary, and
  only the outer layer was unpacked, so `cyberfw init` ended with "not
  installed". Now an archive that is all the release archive holds is unpacked
  too, under the same path and size checks.
- On macOS a tool installed with Homebrew or MacPorts was "not installed" when
  their directory was not in `PATH`, as under cron (`cyberfw schedule`) or in an
  app started from the Dock. Now these directories are searched after `PATH`.
- On Windows an install failed with "Access is denied" when an antivirus or OneDrive
  still held a file just unpacked. It now retries for about six seconds.
- A pipeline that starts with naabu saw nothing behind the ports of an IP target:
  naabu prints `ip` without `host` there, so the next stages got `:443` instead of
  `192.0.2.1:443`, found nothing, and the run still ended as a success.
- nmap reported a closed port as a running service, named from its port table.
- A port naabu printed twice was scanned twice by nmap and counted twice.

## [2.0.3] — 2026-11-19

### Fixed
- `cyberfw schedule` on Windows broke the task if the path to the workspace, to
  `cyberfw` or to the log contained `&` or parentheses (for example
  `C:\R&D\cs-tool`): `cmd /c` cut the command at `&`, the task failed, and the log
  was not written. Now `set` and the paths are quoted by `cmd` rules.
- `cyberfw schedule --at` was not checked on Windows: `--at 25:99` or `--at 9:00`
  went straight into `schtasks /ST`. Now the time is checked the same way as for
  cron, and an invalid value gives code 2.
- In a crontab line a `%` in a path (workspace, log, wordlist) was not escaped,
  and cron turns `%` into a newline and cuts the command. Now it is written as `\%`.

## [2.0.2] — 2026-11-19

### Changed
- A `config.local.yaml` that does not parse as YAML, is not a set of
  `key: value` pairs or contains an unknown key is now an error: the command
  names the file and the key (with a hint if it looks like a typo) and exits
  with code 2. Before, such a file was silently dropped entirely, and the scan
  ran without `exclude` and limits.
- A mute in `triage.yaml` whose `expires` is not a `YYYY-MM-DD` date is a file
  error. Before, such a mute never expired.

### Fixed
- A new subdomain takeover finding did not get into the comparison with the
  previous run, and `--alert` stayed silent about it: the check leaves no
  records when it finds nothing, and the comparison assumed it had not run
  before. Now `report.json` lists in `checks` the checks that ran (without an
  unavailable DNS).
- If the report could not be written, `cyberfw pipeline` exits with code 1, not
  0: a scheduled scan with `--alert` no longer looks like "nothing new".
- A rejected VirusTotal key or an exhausted quota stops the requests at once
  and says why; what was found before stays. Before, each of the 20 requests
  waited 15 seconds and failed silently.
- `cyberfw run gowitness` without `--save` put the screenshots into the current
  directory, and the saved report did not have them. Now they wait in a
  temporary directory and move into the session if the report is saved, and
  are deleted otherwise.
- `cyberfw run <tool> -t X -l hosts.txt` scanned only the list and silently
  skipped `X`. Now both the target and the list are scanned, and the header
  mentions both.
- A YAML pipeline warned "ignoring include_gowitness" though the user had not
  set it: the automatic gowitness choice applies only to the built-in pipeline.
- ffuf got a wordlist with a literal `~` (`~/lists/w.txt`) and did not find the
  file, though the pre-run check passed.

## [2.0.1] — 2026-11-06

### Added
- A "Plugins" section in the guide: how to use a plugin, what you trust doing
  so, how to write a manifest plugin and a code plugin, the contract and its
  version. The tests install the packages from this section and run them, so
  the examples work.

### Fixed
- The hint for a disabled code package now includes `--allow-code` right away:
  without that flag `cyberfw plugins enable` does not enable such a package.
- A scan with output to `NUL` on Windows (`cyberfw pipeline … > NUL`) asked a
  question about saving the report that no one could see: `isatty()` treats
  `NUL` as a terminal. From a terminal this looked like a hang, and without a
  console it ended with `Aborted`, code 1 and a lost report. The same happened
  on any OS with `< /dev/null`. Now no questions are asked on the null device,
  and the default value is used.

## [2.0.0] — 2026-11-02

### Changed
- Run orchestration moved from the CLI into the core, `cyberfw/core/`: preparing
  and running a pipeline, a single `run`, checks after the scan, triage,
  comparison with the previous run and writing reports. The core prints and
  asks nothing and reports progress through events; the CLI draws them with the
  same text as before. This is the basis of the future public Python API.
- `cyberfw/cli.py` (~2850 lines) is split into the `cyberfw/cli/` package: the
  commands are spread over modules (`tools`, `scan`, `reports`, `triage`,
  `schedule`), shared helpers go to `common`, rendering to `views`, the
  interactive menu to `launcher`. The code moved unchanged: commands, flags,
  output, exit codes and the order in `cyberfw --help` are as before;
  `python -m cyberfw.cli` works.
- `cyberfw init` installs tools from `tools.lock`: exactly the locked release,
  and the archive is checked against the locked SHA-256 before touching the
  previous install. New releases no longer arrive by themselves — only through
  `cyberfw lock --upgrade`. Tools installed before the lock file (without a
  recorded hash) are downloaded and checked once.
- The pipeline engine runs independent stages in parallel. A stage's dependency
  is its `input_from` (or, if not set, the previous stage in order); stages with
  no edge between them (for example `nmap` and `httpx` on the same open naabu
  ports, or `nuclei`/`ffuf`/`gowitness` on httpx's live hosts) now run at the
  same time rather than one after another — the run is noticeably faster. The
  `concurrency` setting became a shared process limit **for all stages at once**
  (as its docstring promised), not only within one fan-out. The final result
  (nodes, records, excluded hosts) is still in plan order, so a run is
  reproducible no matter how the stages interleaved.
- The search for a tool's binary starts in its directory `tools_bin/<tool>/` and
  only then walks the whole `tools_bin/`: the inventory in `status` and in the
  menu no longer goes through hundreds of Chromium files for every tool.

### Added
- cyberfw is published on PyPI: `uv tool install cyberfw` or `pip install cyberfw`.
  A GitHub release builds the package and uploads it through trusted publishing,
  without a stored token.
- Tool plugins. A package installed next to cyberfw adds tools through entry
  points: `cyberfw.tools` — a Python adapter following the `cyberfw.plugin`
  contract (version 1), `cyberfw.manifests` — a YAML manifest run by the shared
  adapter, with no plugin code. An installed plugin is disabled until enabled:
  `cyberfw plugins` shows the packages, their tools and state (with a reason if
  a tool does not work), `cyberfw plugins enable <package>` enables, `disable`
  disables; the choice is stored in `plugins.yaml`. A code package is enabled
  only with `--allow-code`: its code runs inside cyberfw with access to
  everything cyberfw can reach. Exit codes: `0` — enabled, `1` — enabled, but a
  tool does not work, `2` — not enabled. Enabled tools work in `run`, pipelines,
  the menu and Tab completion; `status` and the menu show where a tool comes
  from, and `status` shows a `plugins` line with a count by state; `report.json`
  records `tool_plugins` — the package of each plugin tool of the run.
  `cyberfw.api.list_plugins()` returns the same as data.
- The public Python API `cyberfw.api`: `run_pipeline`, `plan_pipeline`,
  `run_tool`, `load_run`, `compare_runs`, `export_sarif`, `export_csv` and their
  result types (`RunOutcome`, `Plan`, `SavedRun`), the `PreflightError` error. It
  prints and asks nothing: the result comes as data, the progress of a run
  through the `RunObserver` observer. The `pipeline`, `run`, `pipeline --plan`,
  `diff` and `export` commands now work through it. It is described in the
  guide, section "Python API".
- `tools.lock` and `cyberfw lock [TOOLS...] [--upgrade]`: every downloaded tool
  is pinned to one release with the asset SHA-256 for linux/amd64, linux/arm64,
  darwin/amd64, darwin/arm64, windows/amd64 and windows/arm64 (without a native
  build — x64 under emulation on Windows on ARM and x86_64 under Rosetta on
  Apple silicon). The hash comes from the GitHub API `digest` or the release's
  `checksums.txt` (if they differ, the lock refuses), and without them from
  downloading the asset. `--upgrade` shows "before → after" and rejects a
  release whose files changed under the same tag. An entry remembers a
  fingerprint of the asset selection rules: editing `asset_patterns` makes it
  stale, and `cyberfw lock` re-resolves it instead of raising a substitution
  alarm. The lock sits next to `registry.yaml` and is committed; the wheel
  carries a copy next to the packaged registry.
- `cyberfw pipeline <name> --plan` — a dry run: it prints the stage graph (what
  reads from what), the state of each stage's tool, the options set on a stage
  (severity/tags/rate/max) and a readiness verdict, then exits without scanning.
  It works without `--target` too.
- A plain `pipeline` run shows more without flags: the final summary has a
  **Findings** block — findings by severity, counters by category
  (hosts/live/ports/services/secrets) and **Fix first** (the most important
  findings with target and name); the header of the live map/table marks the
  worst severity (`N vulns (M crit)`); and gowitness screenshots are now on by
  default when they can run (the tool is installed and Chrome/Chromium is
  found) — otherwise the stage is simply not added and the run does not fail.
  Turn off with `--no-gowitness`; `--gowitness` forces it (as before, with the
  pre-flight).
- Stage options in a YAML pipeline: a node can set `severity`, `tags`,
  `rate_limit` (and `max_records`) right on itself. A stage option overrides the
  shared control (`--severity`/`--tags`/`--rate-limit`/settings) for that stage;
  a stage without the option takes the shared value — so one file can hold a
  scan "profile". They are validated like the other keys (`rate_limit >= 1`,
  extra keys are rejected).
- Export of a saved run: `cyberfw export <run> --sarif | --csv [-o file]` reads
  `report.json` (session id / directory / path) and converts it without scanning
  again. `--sarif` — findings (nuclei, gitleaks, posture TLS/mail/takeover) in
  SARIF 2.1.0 for GitHub code scanning / CI (severity → error/warning/note);
  `--csv` — all records as a table
  (`tool, kind, severity, target, detail, muted`). stdout by default, `-o`
  writes a file; exactly one format is required. New modules `cyberfw/report/sarif.py` and
  `cyberfw/report/csv_report.py`.
- Scan controls (all optional, off by default — without flags the run is
  unchanged): `--severity` / `--tags` → nuclei `-severity`/`-tags`;
  `--rate-limit N` → a requests/sec limit in the tool's own flag (nuclei/httpx
  `-rate-limit`, naabu/ffuf `-rate`); `--exclude "<glob>"` (repeatable for
  `pipeline`) → a found host matching the glob is not scanned further (the
  finding's record stays), `scope: N host(s) excluded` is printed, the seed is
  not touched. `--severity/--tags/--rate-limit` exist for `pipeline` and `run`.
  The equivalent settings: `severity`, `tags`, `rate_limit`, `exclude` (through
  `CYBERFW_*` / `config.local.yaml`); a flag overrides the setting for the run.
- Local tools in the registry: an entry with `source: local` (and an optional
  `path`) describes a tool the framework does not download but takes from
  `PATH` (the user installs it). `init` and auto-install skip them; `status`
  shows `ready`/`not installed` depending on presence in `PATH`, with `local` in
  the source column; a pipeline with a missing local tool does not start.
- `nmap` as a local tool: service and version detection (`nmap -sV`) on open
  ports already found. The adapter buffers the XML (`-oX -`, parsed with
  `defusedxml`); the built-in `ports-to-vuln` got a `services` stage (nmap on
  naabu's ports, next to httpx). New dependency: `defusedxml`.
- Monitoring. `pipeline --alert [--alert-severity critical|high|medium|low]`
  exits with code `3` and prints an `ALERT: …` line when new findings at or
  above the threshold (default `low`) appeared compared with the previous saved
  run on the same target. Codes: `0` clean, `1` a stage failed (more important
  than an alert), `2` an argument error (including `--alert` with
  `--no-baseline`), `3` something new; the first scan does not alert. Nothing is
  sent anywhere — only the exit code and the log.
- `cyberfw schedule <pipeline> -t <target>` puts such a scan on the OS's own
  scheduler: by default it prints an entry for the current system (`crontab` on
  Linux/macOS, `schtasks` on Windows), `--install` adds it, `--remove` removes
  it (by the name `cyberfw-<pipeline>-<target>`). The frequency is `--every
  daily|weekly|hourly` + `--at HH:MM` or `--cron "…"` (POSIX only); scan flags
  are passed on; the entry carries `CYBERFW_ROOT_DIR` and writes to
  `logs/schedule.log`. New module `cyberfw/schedule.py`. The target ends up in a
  command that cron/schtasks runs later, so it is limited to a safe set
  (letters, digits, `. _ - : /`), and all substitutions are escaped
  (`shlex.quote` / `list2cmdline`) — so a target cannot inject a command into
  the scheduler entry.
- The `-v` / `--verbose` flag for `init`, `run`, `pipeline`, `status`: raises the
  log level to `DEBUG` for this run only and prints an install trace — release
  resolution, download URLs and sizes, the asset chosen for the platform, the
  unpack directory and the path to the binary (for Chromium — the CfT platform,
  version and URL). The permanent `log_level` does not change.
- Automatic download of portable Chromium (Chrome for Testing) for gowitness:
  `cyberfw init` downloads the browser into `tools_bin/chromium/` if gowitness
  is in the set and there is no system Chrome. The downloaded Chromium takes
  priority over the system one, shows in `cyberfw status` and is passed to
  gowitness through `--chrome-path`. An existing Chrome (system or portable) is
  not downloaded again (a `present` row); a platform without a CfT build is
  marked `skipped`. Skip with `cyberfw init --no-chromium`.
- A live run table: each stage's state, the records counter, fan-out progress
  over targets, the stage time and the failure reason are updated in place,
  with the latest findings below. The color of records reflects nuclei severity
  and the HTTP code class. At the end, a summary panel (status, records per
  tool, duration, session, report paths).
- `PipelineEngine.set_stage_callback` — stage lifecycle events
  (`start` / `progress` / `done`) for external views.
- One inventory table for the launcher and `status`: a version column, a
  `ready` / `blocked` / `not installed` state and an `N/M ready` summary; `init`
  prints its result as a table.
- `pipeline` pre-flight: unavailable tools (`not installed` / `blocked`) and
  missing hard external dependencies (Chrome for gowitness) are named before
  the start, and the command exits with code 2; `--force-start` runs anyway.
  Optional dependencies (`nmap` for rustscan) are shown as a warning and do not
  block the run. The failed stage and the `skipped` ones depending on it are
  listed in the summary.
- `stage_timeout` (`CYBERFW_STAGE_TIMEOUT` / `config.local.yaml`): a hung tool
  is stopped, the stage is marked `failed`, the pipeline goes on.
- Pipelines from files: any `pipelines/<name>.yaml` runs by name and appears in
  the launcher; an example is `pipelines/ports-to-vuln.yaml`.
- `version:` in `registry.yaml` — a release pin (now a constraint for
  `cyberfw lock`); `init` skips an already installed version (`up to date`),
  `init --force` reinstalls.
- A provenance block in the reports (`run` in JSON, the "Run" table in HTML):
  pipeline, seed, session, platform, time and duration, tool versions.
- `PipelineEngine.run_single` — a public entry point for a single run.
- Adapters carry their own prompts and target check (`target_prompt`,
  `extra_input_prompt`, `validate_target`); `adapter_class(name)`.
- CI runs ubuntu × Python 3.10–3.14 plus windows and macos; an 80 % coverage
  threshold. Dependabot for `uv.lock` and actions, `.pre-commit-config.yaml`
  (ruff + mypy).
- VirusTotal: `cyberfw vt <target>` (domain, IP, URL or hash; `--json` for
  scripts) and enriching `pipeline` with the reputation of found domains, IPs
  and URLs — on by default, with the user's own free key (`--no-vt` turns it
  off, `--vt-limit` caps the number of requests, 4 per minute). The key is
  looked up in `CYBERFW_VT_API_KEY` / `.env` / `VT_API_KEY` / `VTCLI_APIKEY` /
  `~/.vt.toml`; if there is none, an interactive run shows once where to get it
  and saves it to `.env`. The HTML report gets a reputation column for hosts.
- CVE danger rating: nuclei findings with a CVE are checked against CISA KEV
  (exploited in real attacks, used by ransomware), EPSS (probability of an
  attack within 30 days) and Exploit-DB (a public exploit, a Metasploit module)
  and get a `fix now` / `fix soon` priority; in HTML — a "Fix first" panel and an
  "exploited" tile. No keys are needed; KEV and Exploit-DB are cached for a day
  in `cache_dir`. `--no-intel` turns it off.
- TLS certificate check: httpx runs with `-tls-grab`, and from the certificates
  it already got the report shows an inventory (expiry, issuer, protocol
  version) and findings — expired, expiring within 7 / 30 days, untrusted,
  issued for another name, the server only speaks TLS 1.1 or older. What
  nuclei's `ssl/` templates already found is not duplicated.
- Mail spoofing check of the seed domain: SPF, DMARC (`p`, `sp`, `pct`,
  inheritance from the parent domain, `redirect=`) and MX through
  DNS-over-HTTPS, a `protected` / `partial` / `spoofable` verdict and findings
  with recommendations; an "Email" section in HTML. `--no-mail` turns it off.
- Subdomain takeover check: found subdomains are checked for a "dangling" CNAME
  to a third-party service (GitHub Pages, Heroku, S3, Shopify, Azure, Elastic
  Beanstalk and others) whose resource is unclaimed and can be taken over
  (severity high). For services with a wildcard domain the sign is a
  characteristic string on the service's error page (one GET to its edge, not
  to the target's origin), for Azure/EB — NXDOMAIN of the target. Fingerprints
  from can-i-take-over-xyz; CNAME subdomains only, up to 300 per run.
  `--no-takeover` turns it off.
- Finding cards in HTML show the recommendation (`info.remediation`) as a
  "Fix:" line.
- Comparison with the previous scan: `pipeline` finds the most recent run of
  the same pipeline on the same target in `reports/` and shows what changed —
  new and gone findings, subdomains, web services, ports, paths, secrets; a
  finding that has entered CISA KEV since; a changed HTTP code; renewed
  certificates; the mail verdict; VirusTotal flags. A "Changes" section and a
  tile in HTML, a `changes` block in `report.json`, a summary in the console.
  Absence counts only if the right tool ran in both runs.
  `--baseline <session>` / `--no-baseline`; `cyberfw diff <old> <new> [--json]`
  compares any two saved runs.
- Triage: muting findings (a false positive / an accepted risk) with rules in
  `triage.yaml` — `cyberfw mute <template> [--target --reason --note --expires]`,
  `cyberfw unmute <id>`, `cyberfw mutes`. A muted finding is shown in a
  collapsed "muted" block, does not get into "Fix first", the severity ring or
  the findings tile (but stays in the records table and on the host map) and
  does not count as "new" when compared with the previous run; still, a muted
  vulnerability entering CISA KEV is reported. A rule matches by template
  (case-insensitive, `*` — any) and an optional target (fnmatch on host and
  URL); expired rules do not apply and are named in the run. The file path is
  the `triage_file` setting.
- A cheat sheet on `?` in the menu: the `?` key (or the word `help`) shows a
  card with the menu keys, what each setting means and the commands to run from
  a terminal (`cstool status`, `cstool run`, `cstool pipeline recon-to-vuln`,
  `diff`, `vt`, `mute`) — what the menu does not show. The card stays until
  Enter, then the menu is redrawn. The Keys line got a `?  help` hint (on a wide
  enough window).
- Tab in the menu: at the `» Select tool or action` prompt Tab completes a tool
  or action name from the first letters, and on an empty line opens a list of
  all options with their keys and purpose (Tab / Shift+Tab / arrows, Enter).
  Names are accepted on a par with keys (`nuclei` = `6`, `pipeline` = `r`,
  `exit` = `q`). The `» Pipeline` question completes the same way, with each
  pipeline's list of stages next to it — its name no longer has to be typed in
  full. Without a terminal input is as before. New dependency: `prompt_toolkit`.

### Changed
- More animation in the console. Long steps show a live activity line
  (`motion.Activity`): a spinner, a running bar or — where the total is known —
  a filling one with a counter and a glint, a stopwatch and a caption; when the
  step ends the line disappears and the regular result stays. It is there for
  tool downloads, the mail check, subdomain takeover (`N/total` hosts), the CVE
  rating, VirusTotal (`N/total` — at 4 requests a minute that is minutes, not
  silence) and `cyberfw vt`. On return the menu is "typed in" again, as at
  startup; "Goodbye." emerges from noise (`motion.decode`). Everything follows
  the `animations` setting; in a pipe and CI the output does not change.
  `vt.enrich` and `takeover.scan` got an optional `progress` callback.
- The interface opens in a clean window: the launcher installs dependencies and
  downloads tools (a new hidden command, `cyberfw prepare`) in the launch
  window, and then on Windows opens the interactive menu in a new Windows
  Terminal window (120×36, titled "CS-TOOL") — there the interface is drawn in
  truecolor with smooth animations, unlike the old conhost; the installation
  window closes. Inside Windows Terminal already, without it or with
  `CYBERFW_NO_WT=1` — in the current window on a cleared screen; on
  Linux/macOS — in the same terminal on a cleared screen. The screen stays
  clean in the menu: after an action — a pause until Enter, then the menu at
  the top; Ctrl+C in the menu exits with code 0 (not "Aborted!"), so the
  Windows Terminal window closes. Commands with arguments run in the current
  window, as before. Clearing the screen on return to the menu now also wipes
  the scrollback (`CSI 3J`), so no previous frames stay above; on a dumb
  terminal and in a pipe/CI — as before.
- The terminal interface is redrawn in one "instrument panel" style: a double
  frame with the brand gradient, section labels in the frame, a gradient
  table header bar, keycap keys, `■` state indicators with a word. The menu: a
  tools table with a `capability` column, Keys and Settings lines; a tool card
  with state, version and source; `status` — one panel of three sections; the
  live run table — in a frame with stage indicators; the summary panel with
  per-tool bars, an Issues block (the stage and the failure reason) and paths
  that wrap only at separators; the `run` records table with a severity column
  and a count in the frame. For windows shorter than the banner with the menu —
  a compact three-line header, and the intro is no longer skipped silently.
  Questions start with `» `. Dimmed text is now gray `grey58` instead of `dim`,
  which the classic Windows console does not draw (there Rich lowers it to
  `bright_black`).
- Terminal animations. The banner appears with an intro: the logo emerges from
  noise left to right, the gradient line is drawn, the tool squares light up
  one by one, the ready counter counts up. The live run table updates itself:
  a spinner on the running stage, a progress bar with a glint (fan-out) or a
  "scanner" (a single process), a flash of the records counter, a fading
  `█▓▒░` mark on fresh findings. The topology map got a square per stage in the
  header and a "cooling" highlight of new hosts. `init` shows a growing table
  and overall progress, the summary panel counts up its numbers. Turned off by
  the `animations: false` setting (`CYBERFW_ANIMATIONS`, the `a` key in the
  menu); in a pipe, CI and on a dumb terminal only the final frame is printed,
  as before. The glyphs are from code page 437, which Consolas and Lucida
  Console draw; the map's braille spinner is replaced with the half-block
  `▀▐▄▌`.
- The HTML report is redone as an animated dashboard: a header with a radar of
  found hosts, KPI tiles with counters, a severity chart, records per tool, the
  HTTP code distribution, a pipeline graph following `input_from`, a host
  summary, vulnerability and secret cards, a gallery of gowitness screenshots
  and a records table with search, a tool filter and sorting. Dark/light theme
  with a switch, a print version; animations respect `prefers-reduced-motion`,
  and without JavaScript the report is fully visible. The
  Content-Security-Policy allows only the report's own scripts (by hash), so
  scan data cannot run as code.
- Banner: instead of the line "Integrated Cybersecurity Framework · v1.0.0" — a
  gradient line and a status bar with a `▰` per tool (colored by `ready` /
  `blocked` / `not installed`), a ready counter, the platform and the version.
- Saving the result became the user's choice: at the end `run` and `pipeline`
  ask whether to save the report. "No" deletes the session directory created
  by this run (a pre-existing one is not touched). The answer can be given in
  advance: `--save`/`--no-save` and `--report`/`--no-report`; without a TTY
  there is no question and the behavior is as before. A single `run` now also
  writes `report.json` and `report.html`, not only JSONL.
- Each tool is installed into `tools_bin/<tool>/`; the archive is deleted after
  unpacking, the tool's directory is cleared on reinstall, old archives and
  binaries of the flat layout are removed.
- Launcher: tool numbers `1..N` follow the registry, pipeline on `r`, exit
  `0`/`q`.
- The Context Store keeps the stage file open for the duration of the stage
  (flush after each record) instead of open/close on every record.
- On cancellation the child process gets 3 s to exit on SIGTERM, then SIGKILL;
  errors name the signal ("crashed with SIGSEGV") or the NTSTATUS code on
  Windows.
- A known but not installed tool is a `failed` stage, not an abort of the whole
  run without a report.

### Removed
- The `sha256:` and `needs_checksum:` keys in `registry.yaml`: integrity is now
  ensured by `tools.lock`, and every locked asset is checked. The old keys do
  not break loading the registry — they are ignored with a warning.

### Fixed
- Updating a tool deleted the working version before the new one was unpacked:
  a corrupted archive, an archive without an executable, an exceeded unpack
  limit or a network failure left you without the tool and without a record of
  its version. Now the new version is unpacked and checked next to the old one
  and takes its place only as a whole; on any failure — including a failed
  replacement — the previous tool and its record stay, and the record is
  written atomically. An interrupted replacement (Ctrl+C, a crash) also brings
  back the previous version — at once or on the next install — and unfinished
  copies next to it (`.<tool>.staging-*`, `.<tool>.previous-*`) are never taken
  for the installed tool.
- `CYBERFW_ROOT_DIR` and `Settings(root_dir=...)` changed the report and tool
  directories, but `registry.yaml` and `tools.lock` were still taken from the
  current directory — that is, from another workspace. Now the registry of the
  workspace named by the settings is looked up first, and the lock sits next
  to it; a workspace without its own registry uses the one shipped with cyberfw
  (in a clone — from the repository, when installed from a wheel — from the
  package) and the lock next to it.
- Comparison with the previous run chose the baseline by the host name alone:
  for a pipeline starting with nuclei or httpx, a run of
  `https://example.com:8443/admin` was compared with a run of
  `http://example.com:8080/other` — and findings of a service that was not
  checked counted as fixed. Now what the first stage scans matters: for
  subfinder, naabu and rustscan — the host, for nmap — the host and port, for
  the rest — the whole URL (scheme, host, port, path); host case, the default
  port and a trailing `/` make no difference.
- A stage name in a YAML pipeline became part of a path: a stage `../outside`
  wrote its `.input` outside the session directory, and names differing only in
  `/`, a space or `_` wrote to the same file. Now a stage name must be simple —
  without `/`, `\` and `:`, not `.` and not `..`; a pipeline with such a name or
  with two stages whose files would collide is rejected before the run, and a
  stage's files always stay in the session directory.
- `--exclude` did not apply to VirusTotal enrichment: excluded hosts were still
  sent to VirusTotal. Now only hosts in the scan scope go there, as with the
  takeover check; discovery records stay in the report.
- A timeout, a cancellation or a handler error stopped only the process cyberfw
  started, while what it started itself (a wrapper and its scanner, gowitness
  and Chrome, workers) kept running. Now each tool runs in its own process
  group — a separate session on POSIX, a Job Object on Windows — and the whole
  group is stopped: on POSIX first SIGTERM to all, SIGKILL after a pause. What
  a tool left running after its own exit is ended too. Signals that end
  cyberfw (SIGTERM, SIGHUP, SIGQUIT — `kill`, `timeout`, a closed terminal,
  Ctrl+\) first stop its tools, and Ctrl+Z suspends them together with
  cyberfw; a signal set to be ignored (`nohup`) is still ignored.
- On macOS with Python 3.14 before 3.14.10 a suspended tool (Ctrl+Z or someone
  else's SIGSTOP) could freeze cyberfw: asyncio there took the process stop
  for its exit and waited for it to finish, and signals did not reach cyberfw
  (python/cpython#158287). On these versions cyberfw waits for the tool's exit
  itself — through `waitpid()`, which a stop does not affect.
- A stage waited forever if the tool exited but a process it left behind kept
  its output open. Now such a process gets 3 seconds after the tool's exit and
  is ended together with its group.
- A stage reading another stage ran on the original target if that stage found
  nothing or `--exclude` cut off everything it found: after naabu with no ports
  httpx scanned the seed, after an empty httpx — nuclei. Now only the root
  stage gets the original target; a stage with no inputs has nothing to scan —
  its tool does not run, and the stage counts as finished with 0 records.
- An output line the tool's schema does not accept (for example, a port as a
  string instead of a number in naabu) brought down the whole stage together
  with the records already found. Now such a line is dropped and goes into the
  "did not match the expected schema" summary, like non-JSON lines; the stage
  goes on.
- Two runs started in the same second (a script over a list of targets,
  parallel CI jobs) got the same session: the second overwrote the first one's
  report and appended its records to its JSONL. A new session no longer takes
  someone else's folder — on a clash `-2`, `-3`… is appended to its id.
- A broken or missing `registry.yaml` ended `pipeline`, `pipeline --plan` and
  `run` with a Python traceback; now with a registry error message (code 2 for
  `pipeline`, 1 for `run`).
- Warnings of the checks after the scan (mail, threat intel, VirusTotal) lost
  part of the error text in square brackets: Rich took it for markup. Now the
  text is shown as is.
- The same happened with the other CLI messages: engine, registry, tool check,
  install, `cyberfw lock` and report writing errors, the VirusTotal error and
  categories, the reason a `run` failed, and an invalid `--session`,
  `--reason`, `--cron` or tool name in `lock` were printed through Rich markup,
  and `[...]` in them vanished ("the engine [broke]" → "the engine "; `--cron`
  also kept a stray `\`). Raw tool lines under `--no-parse` are now printed
  exactly as the tool printed them: without markup and without replacing `:ok:`
  with an emoji.
- A scheduled scan did not run if `cyberfw` was not in PATH: then
  `cyberfw schedule` writes `python -m cyberfw …` into the task, and the package
  had no `__main__.py`. Now `python -m cyberfw` runs the same CLI — including in
  tasks written earlier.
- RustScan on x86_64 Linux (including WSL) got the aarch64 build: the fallback
  search over the registry patterns looked at the OS but not at the
  architecture, and RustScan names assets "arch-OS" and lists aarch64 first.
  Now patterns for another architecture are not used, and Linux ARM never
  falls back to x64.
- Narrow windows. A tool card narrower than ~60 columns printed the
  description a word or a letter per line, and lines went past the frame:
  panels side by side now stack when less than 24 cells would be shared, and
  each body line is exactly the frame's width. A header narrower than ~78
  columns cut the logo with ellipses and lost the `N/M ready` counter: now
  `UTM` goes first, then the logo, and the status line wraps only between its
  parts. The final summary at 42 columns and narrower lost the per-tool record
  counts: the bar shrinks to the window and is dropped if there is no room for
  it.
- The same summary at 36–40 columns under rich 13.x (`rich>=13.7` is allowed)
  still lost the counters: rich 13 added the table edge padding, which the grid
  does not have, to the names column's `min_width`, and the table came out one
  cell wider than calculated. Names are now aligned without `min_width`, and
  the layout is the same in rich 13 and 15.
- CJK, emoji and combining diacritics in a frame's label, caption or footer
  (`cyberfw pipeline recon-to-vuln -t 例え.jp`) shifted or cut the `╗`/`╝`
  corner: text in a frame is laid out by screen cells.
- Labels, captions and footers overwrote the `╤`/`╧` joints of neighbouring
  panels. A label blocked by a joint moves past it, and a caption or footer
  that would cover a joint is not drawn.
- The `» ` lead-in of questions had no color: `Prompt` and `Confirm` asked
  through Rich's global console, which lacks the app theme.
- The final frame of the live table in a short terminal cut the latest
  findings (at a height of 12 lines 3 of 8 remained), and with `--no-report`
  they are not printed anywhere else. The finished frame is now printed in
  full.
- The labels of a failed run in 16 colors were black on dark red (a contrast of
  about 2:1 in the classic Windows console): the gradient now starts with
  bright red.
- Dimmed text (`bright_black`) vanished in Solarized Dark, where color 8 equals
  the background. Now it is gray `grey58` (246 in 256 colors); in the classic
  Windows console Rich lowers it to `bright_black` by itself.
- In non-interactive output (a pipe, CI) the line after the live run table
  stuck to its last line.
- gowitness v3 records lost the screenshot name and the HTTP code: v3 writes
  `file_name` and `response_code`, while the schema expected `filename` and
  `status_code`. Now both variants are read.
- A stage failed with `Separator is not found, and chunk exceed the limit` if
  the tool printed one stdout line longer than 64 KiB (the default asyncio
  reader limit) — for example a large `nuclei -jsonl` finding. The limit is
  raised to 8 MiB, and a line above it is now dropped with a warning without
  killing the stage.
- Windows: script tools with a shebang did not start if bash was found as
  `Git\bin\bash.exe` (that is how PowerShell and the GitHub runner see it) —
  the path was converted by the WSL scheme `/mnt/c/...`, and Git Bash answered
  `No such file or directory` (exit 127). Now `cygpath` is also looked up in
  the neighbouring `usr\bin`, and without it the scheme depends on which bash
  was found: `/mnt/c/...` only for the WSL shim, `/c/...` for MSYS/Git.
- naabu got the whole URL (`-host https://999.md`) and failed with
  `no valid ipv4 or ipv6 targets were found`; now both the seed and the
  previous stage's targets are reduced to a host name — the shared
  `cyberfw/tools/targets.hostname_of`, which rustscan uses too.
- A stage whose source failed no longer substitutes the seed for that source's
  results (httpx scanned the seed itself and reported success).
- `Settings.max_archive_size` did not reach the installer (the private
  `CYBERFW_MAX_ARCHIVE` was read instead).
- `UnicodeEncodeError` when redirecting output on Windows
  (`status > out.txt`, `init | tee`): non-UTF-8 stdout/stderr are reconfigured
  to UTF-8.
- Three Windows-oriented tests failed on the Linux CI runner.
- `append_raw` in the Context Store did not close the file.

### Security
- Tools no longer get the whole cyberfw environment. A tool process sees only
  what any program needs (`PATH`, the home and temporary directories, Windows
  system directories, proxies, certificates, the locale) and the variables
  listed in its `registry.yaml` entry under the new `env:` key. The GitHub
  token, the VirusTotal key and other secrets from the environment no longer
  reach the downloaded binaries. If a tool needs its own variable (for example,
  `PDCP_API_KEY` for nuclei), add it to `env:`.
- Secrets found by gitleaks are redacted by default: gitleaks runs with
  `--redact`, and the adapter also replaces the value with `REDACTED` while
  parsing, so a live key ends up neither in the session JSONL nor in
  `report.json`/`report.html`. For raw values, use
  `cyberfw run gitleaks --show-secrets` or the `redact_secrets: false` setting
  (`CYBERFW_REDACT_SECRETS=false`).

## [1.0.0] — 2026-09-21

The first version: a cross-platform CLI for installing prebuilt tools from
GitHub Releases and orchestrating them (subfinder, naabu, httpx, nuclei, ffuf,
rustscan, gitleaks, gowitness), the `recon-to-vuln` pipeline, an interactive
launcher, JSON/HTML reports, a checksum-verified uv bootstrap.
