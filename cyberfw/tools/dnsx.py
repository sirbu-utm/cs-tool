"""dnsx adapter — the DNS records of every name (ProjectDiscovery).

A name that resolves is alive even when no site answers there; dnsx prints nothing for
one that does not. It asks public resolvers, not the target, so ``--rate-limit`` does
not apply to it.
"""

from __future__ import annotations

from cyberfw.pipeline.schemas import DnsxResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord
from cyberfw.tools.targets import hostname_of


class DnsxTool(BaseTool):
    target_prompt = "Host name"

    @property
    def input_flag(self) -> str | None:
        return "-l"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(host) for host in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [
            str(self.binary), "-silent", "-json", "-disable-update-check", "-omit-raw",
            "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-caa", *self.static_flags(),
        ]
        if ctx.target:
            cmd += ["-l", hostname_of(ctx.target)]
        elif ctx.input_file:
            cmd += ["-l", str(ctx.input_file)]
        return cmd

    def parse_line(self, line: str, lineno: int) -> ToolRecord | None:
        """A record for each name that has one: now and then dnsx prints an empty answer."""
        record = super().parse_line(line, lineno)
        answers = ("a", "aaaa", "cname", "mx", "ns", "txt", "caa")
        return record if any(getattr(record, name, None) for name in answers) else None


PLUGIN = ToolPlugin(contract=1, adapter=DnsxTool, record=DnsxResult)
