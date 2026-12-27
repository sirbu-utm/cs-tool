"""Httpx adapter — HTTP probing, tech detection, WAF identification (ProjectDiscovery).

When it reads the stages that looked at the live sites — the ``leads`` stage of
recon-to-vuln — httpx is given not their targets again but what they led to (:mod:`cyberfw.tools.leads`): hosts of
the domain that nobody had listed, and old addresses that may still answer.
"""

from __future__ import annotations

import json
from pathlib import Path

from cyberfw.pipeline.schemas import HttpxResult, KatanaResult, TlsxResult, UrlfinderResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord, ToolSpec
from cyberfw.tools.leads import named_hosts, old_addresses


class HttpxTool(BaseTool):
    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        #: The old addresses among its targets.
        self._old: set[str] = set()

    @property
    def input_flag(self) -> str | None:
        return "-l"

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        looked = any(isinstance(record, (HttpxResult, KatanaResult, TlsxResult)) for record in records)
        remembered = any(isinstance(record, UrlfinderResult) for record in records)
        if not looked and not (remembered and len({record.tool for record in records}) > 1):
            return super().inputs_from(records, seed)  # the first look at them
        old = old_addresses(records)
        self._old = set(old)
        return [*(host.name for host in named_hosts(records, seed or "")), *old]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        # httpx's JSONL flag is -json/-j, NOT -jsonl (that errors out).
        # -tls-grab adds each HTTPS host's certificate (expiry, issuer, SANs,
        # expired/self-signed/mismatched) to the same probe — no second
        # connection — which cyberfw.posture.tls turns into certificate health.
        # -extract-fqdn lists the hostnames the page and its CSP mention, from
        # the same response too (see cyberfw.posture.surface), -cpe and -wordpress
        # what it says of the product and its plugins, and -include-response-header
        # prints its headers. -favicon and -http2 cost a request each.
        cmd: list[str] = [
            str(self.binary), "-silent", "-json", "-tls-grab", "-extract-fqdn",
            "-include-response-header", "-favicon", "-http2", "-cpe", "-wordpress", *self.static_flags(),
        ]
        cmd += self.rate_args(ctx)  # httpx: -rate-limit
        if ctx.target:
            cmd += ["-u", ctx.target]
        elif ctx.input_file:
            cmd += ["-l", str(ctx.input_file)]
        return cmd

    def parse_line(self, line: str, lineno: int) -> ToolRecord | None:
        record = super().parse_line(line, lineno)
        if self._old and isinstance(record, HttpxResult):
            record.archived = json.loads(line).get("input") in self._old
        return record


PLUGIN = ToolPlugin(contract=1, adapter=HttpxTool, record=HttpxResult)
