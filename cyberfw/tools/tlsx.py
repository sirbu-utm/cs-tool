"""tlsx adapter — which TLS versions and ciphers a server accepts (ProjectDiscovery).

It takes ``host:port`` of any service: of httpx's live hosts the ones that answer over
HTTPS, of a port scan every open port. Nothing is printed for a port without TLS.

``-scan-mode ctls`` tries TLS 1.0 to 1.3 with Go's own client. The default mode goes on
to ask openssl about each suite, one process at a time: over a minute per host.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from cyberfw.pipeline.schemas import HttpxResult, TlsxResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord


class TlsxTool(BaseTool):
    target_prompt = "Target host[:port] or URL"

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        targets: list[str] = []
        for record in records:
            ports = str(getattr(record, "ports_list", "") or "")
            if ports:  # RustScan prints a host with all its ports
                targets += [f"{record.target}:{port.strip()}" for port in ports.split(",") if port.strip()]
            elif not (isinstance(record, HttpxResult) and record.target.startswith("http://")):
                targets.append(record.target)
        return targets

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [_address(target) for target in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [
            str(self.binary), "-silent", "-json", "-disable-update-check", "-scan-mode", "ctls",
            "-version-enum", "-cipher-enum", *self.static_flags(),
        ]
        if ctx.target:
            cmd += ["-host", _address(ctx.target)]
        elif ctx.input_file:
            cmd += ["-list", str(ctx.input_file)]
        return cmd


def _address(target: str) -> str:
    """``https://a.example.com/x`` -> ``a.example.com:443``; ``host:port`` as it is."""
    if "://" not in target:
        return target
    try:
        parts = urlsplit(target)
        host, port = parts.hostname or "", parts.port
    except ValueError:  # e.g. an invalid port: let the tool say so
        return target
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{port or (80 if parts.scheme == 'http' else 443)}"


PLUGIN = ToolPlugin(contract=1, adapter=TlsxTool, record=TlsxResult)
