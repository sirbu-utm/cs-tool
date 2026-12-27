# CS-TOOL

[![PyPI](https://img.shields.io/pypi/v/cyberfw)](https://pypi.org/project/cyberfw/)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fsirbu-utm%2Fcs-tool%2Fmain%2Fpyproject.toml&label=python)](https://github.com/sirbu-utm/cs-tool/blob/main/pyproject.toml)
[![CI](https://github.com/sirbu-utm/cs-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/sirbu-utm/cs-tool/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/sirbu-utm/cs-tool)](https://github.com/sirbu-utm/cs-tool/blob/main/LICENSE)

A cross-platform CLI that installs, runs and chains security testing tools through one interface.

- Fourteen tools out of the box: subfinder, dnsx, httpx, katana, nuclei, naabu, rustscan, nmap, tlsx, urlfinder, ffuf, gowitness, gitleaks, trufflehog; more come as plugins
- Release binaries for Windows, Linux and macOS on x64 and ARM64, pinned and checked against SHA-256 in `tools.lock`
- Pipelines (built-in or YAML) with concurrent stages and a dry run; `full-scan` runs all fourteen tools at once
- Checks after each scan: TLS certificates, network owners and Shodan InternetDB, SPF/DMARC, CVE severity, VirusTotal reputation
- Reports in JSON and HTML, diffs between runs, SARIF and CSV export, muting findings
- Scheduled monitoring with cron or schtasks and alert exit codes
- An interactive terminal UI and a Python API

> Scan only systems you own or have explicit permission to test.

## Quick start

From a clone, the launcher installs uv and the dependencies, downloads the tools and opens the menu:

```sh
./cstool          # Linux / macOS
.\cstool.bat      # Windows
```

Or install the package from PyPI:

```sh
uv tool install cyberfw
cyberfw init      # download the tools
cyberfw status
```

## Usage

```sh
cyberfw run subfinder --target example.com
cyberfw pipeline recon-to-vuln --target example.com
cyberfw pipeline recon-to-vuln --plan                      # dry run, no scanning
cyberfw pipeline full-scan --target example.com            # every tool, all ports
cyberfw pipeline recon-to-vuln --target example.com --skip katana
cyberfw pipeline recon-to-vuln --target example.com --severity critical,high --rate-limit 50
cyberfw diff <old-run> <new-run>
cyberfw export <run> --sarif -o findings.sarif
cyberfw schedule recon-to-vuln --target example.com --every daily --install
cyberfw plugins
```

```python
from cyberfw import api

outcome = api.run_pipeline("recon-to-vuln", "example.com", save=False)
print(outcome.succeeded, len(outcome.result.records))
```

## Development

```sh
uv sync --extra dev
uv run pytest -q
uv run ruff check .
uv run mypy cyberfw
```

## Docs

- [Full guide](https://github.com/sirbu-utm/cs-tool/blob/main/docs/guide.md): the menu, every command, configuration, pipelines, plugins, the Python API
- [Deploy](https://github.com/sirbu-utm/cs-tool/blob/main/DEPLOY.md) on a free cloud VM or with Docker
- [Changelog](https://github.com/sirbu-utm/cs-tool/blob/main/CHANGELOG.md)

## License

[MIT](https://github.com/sirbu-utm/cs-tool/blob/main/LICENSE)
