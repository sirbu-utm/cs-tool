"""RustScan adapter for fast open-port discovery.

This adapter intentionally reports RustScan's port results only. Nmap service and
version detection is not launched by this stage; callers that need it should run
Nmap as a separate, explicitly configured stage.

RustScan prints addresses, never the names it was given, and a site is found by its name.
In a pipeline the names are known from dnsx and naabu, so each address is scanned once and
its ports are recorded for every name it has.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from cyberfw.exceptions import ToolNotFoundError
from cyberfw.pipeline.schemas import DnsxResult, NaabuResult, RustscanResult
from cyberfw.plugin import BaseTool, ParseError, ToolContext, ToolPlugin, ToolRecord, ToolSpec
from cyberfw.tools.targets import hostname_of


class RustscanTool(BaseTool):
    # Real ``--greppable`` output is one summary line per scanned host, e.g.
    # ``127.0.0.1 -> [22,80,443]`` — not the "Open host:port" format RustScan's
    # own non-greppable/human banner uses.
    _GREPPABLE_LINE = re.compile(r"^(?P<host>\S+)\s*->\s*\[(?P<ports>[\d,\s]+)\]\s*$")

    # Consumes every host in one pass, so no fan-out.
    per_target = False
    # A line can be several records, one for each name of the address.
    buffered = True

    target_prompt = "Target host, IP or URL"

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        #: The names each address is scanned for.
        self._names: dict[str, list[str]] = {}

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        """The address of each name, once however many names have it; the name itself when no
        stage resolved it. A name that has no address at all is left out."""
        addresses: dict[str, str] = {}
        for record in records:
            if isinstance(record, DnsxResult) and record.a:
                addresses.setdefault(hostname_of(record.target), record.a[0])
        for record in records:  # the one of several that naabu looked at
            if isinstance(record, NaabuResult) and record.ip and ":" not in record.ip:
                addresses[hostname_of(record.target)] = record.ip
        self._names = {}
        for record in records:
            if isinstance(record, DnsxResult) and not (record.a or record.aaaa):
                continue
            name = hostname_of(record.target)
            names = self._names.setdefault(addresses.get(name, name), [])
            if name not in names:
                names.append(name)
        return list(self._names)

    @property
    def input_flag(self) -> str | None:
        # ``--addresses`` takes either a comma list or a newline-delimited file.
        # Prefer the file for multi-host input: comma-joining thousands of
        # subfinder hosts into one argument overflows Windows' command line.
        return "--addresses"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(host) for host in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        if ctx.input_file is not None:
            addresses = str(ctx.input_file)
        else:
            hosts = ctx.inputs if ctx.inputs else ([ctx.target] if ctx.target else [])
            if not hosts:
                raise ToolNotFoundError("RustScan needs at least one target (host or IP).")
            addresses = ",".join(hostname_of(host) for host in hosts)
        return [
            str(self.binary),
            "--addresses",
            addresses,
            "--greppable",
            *self.static_flags(),
        ]

    def parse_line(self, line: str, lineno: int) -> RustscanResult:
        """Parse RustScan's greppable ``host -> [port,port,...]`` summary line."""
        match = self._GREPPABLE_LINE.match(line.strip())
        if match is None:
            raise ParseError(f"[rustscan:{lineno}] invalid greppable output")
        host = match.group("host")
        ports = match.group("ports").replace(" ", "")
        return RustscanResult(
            tool=self.name,
            line_number=lineno,
            raw=line,
            host=host,
            ip=host if _is_address(host) else "",
            ports_list=ports,
            port_state="open",
            target=host,
            kind="scan",
        )

    def parse_output(self, text: str) -> list[ToolRecord]:
        """A record for each name of each address RustScan printed."""
        records: list[ToolRecord] = []
        unread = 0
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                found = self.parse_line(line, lineno)
            except ParseError:
                unread += 1
                continue
            names = self._names.get(found.host) or [found.host]
            records += [found.model_copy(update={"host": name, "target": name}) for name in names]
        if unread:
            self.notes.append(f"{unread} line(s) of its output were not understood and left out")
        return records


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


PLUGIN = ToolPlugin(contract=1, adapter=RustscanTool, record=RustscanResult)
