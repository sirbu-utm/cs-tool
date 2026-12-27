"""nmap adapter — service and version detection on already-discovered ports.

Meant to follow a port scanner (naabu / rustscan): it consumes the ``host:port``
targets the port stage passes downstream and runs ``nmap -sV`` against exactly
those ports, so the pipeline learns *what* is listening, not just that a port is
open. nmap is a ``source: local`` tool: the one on PATH (apt/brew/winget) is used,
and when there is none cyberfw fetches a portable build on Windows and asks Homebrew
for it on macOS.

nmap has no JSONL mode, so the adapter is ``buffered``: it asks nmap for XML on
stdout (``-oX -``) and parses the whole document once in :meth:`parse_output`.
"""

from __future__ import annotations

from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from cyberfw.pipeline.schemas import NmapResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord
from cyberfw.tools.leads import open_ports
from cyberfw.tools.targets import hostname_of


class NmapTool(BaseTool):
    # One invocation per discovered host:port (via the engine's fan-out), each
    # producing one small XML document parsed at once.
    per_target = True
    buffered = True
    quiet_limit = 900.0  # one port

    target_prompt = "Target host[:port], IP or URL"

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        """Each open port once: a process of its own takes half a minute or so, and names
        that share an address share its services."""
        return open_ports(records)

    @staticmethod
    def _split(target: str) -> tuple[str, str | None]:
        """``example.com:22`` -> ``("example.com", "22")``; a bare host/URL -> ``(host, None)``.

        Only a trailing ``:<digits>`` on an otherwise scheme-less target is read
        as the port; a URL keeps its own port via :func:`hostname_of`.
        """
        if "://" not in target and target.count(":") == 1:
            host, _, port = target.partition(":")
            if port.isdigit():
                return hostname_of(host), port
        parsed = hostname_of(target)
        # hostname_of drops a URL's port; recover it so -sV targets that port.
        if "://" in target:
            tail = target.split("://", 1)[1]
            hostport = tail.split("/", 1)[0]
            if hostport.count(":") == 1 and hostport.rsplit(":", 1)[1].isdigit():
                return parsed, hostport.rsplit(":", 1)[1]
        return parsed, None

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        target = ctx.target or ""
        host, port = self._split(target)
        cmd = [str(self.binary), "-sV", "-Pn"]
        if port is not None:
            # The port is known to be open and -sV connects to it anyway. A SYN scan, which
            # nmap prefers when it may, sees no answer over loopback and some VPNs on
            # Windows, and the service would be missing without a word.
            cmd += ["-sT", "-p", port]
        cmd += [host, "-oX", "-", *self.static_flags()]
        return cmd

    def parse_output(self, text: str) -> list[ToolRecord]:
        """Parse an nmap ``-oX`` document into one record per open port."""
        text = text.strip()
        if not text:
            return []
        try:
            # defusedxml: nmap's service/version fields echo target-controlled
            # banners, so block XXE / entity-expansion while allowing the DOCTYPE.
            root = fromstring(text)
        except (ParseError, DefusedXmlException):
            return []
        records: list[ToolRecord] = []
        index = 0
        for host_el in root.findall("host"):
            host = self._host_name(host_el)
            address_el = host_el.find("address")
            address = address_el.get("addr", "") if address_el is not None else ""
            ptr_el = host_el.find("./hostnames/hostname[@type='PTR']")
            for port_el in host_el.findall("./ports/port"):
                service_el = port_el.find("service")
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                # nmap names a closed port's service too, from its table of port numbers.
                if (state and not state.startswith("open")) or (service_el is None and not state):
                    continue
                named = dict(service_el.attrib) if service_el is not None else {}
                portid = port_el.get("portid", "")
                service = named.get("name", "")
                product = named.get("product", "")
                version = named.get("version", "")
                extrainfo = named.get("extrainfo", "")
                detail = " ".join(
                    part for part in (service, product, version, f"({extrainfo})" if extrainfo else "") if part
                )
                index += 1
                records.append(
                    NmapResult(
                        tool=self.name,
                        line_number=index,
                        host=host,
                        port=int(portid) if portid.isdigit() else 0,
                        service=service,
                        product=product,
                        version=version,
                        protocol=port_el.get("protocol", "tcp"),
                        ip=address,
                        extrainfo=extrainfo,
                        ostype=named.get("ostype", ""),
                        devicetype=named.get("devicetype", ""),
                        tunnel=named.get("tunnel", ""),
                        cpe=[cpe.text for cpe in port_el.findall("./service/cpe") if cpe.text],
                        state=state,
                        reason=state_el.get("reason", "") if state_el is not None else "",
                        ptr=ptr_el.get("name", "") if ptr_el is not None else "",
                        scripts={
                            script.get("id", ""): script.get("output", "").strip()
                            for script in port_el.findall("script")
                            if script.get("output", "").strip()
                        },
                        fingerprint=named.get("servicefp", ""),
                        service_detail=detail,
                        target=f"{host}:{portid}",
                        kind="service",
                    )
                )
        return records

    @staticmethod
    def _host_name(host_el: Element) -> str:
        """The scanned host: its hostname when nmap reports one, else its address."""
        hostname = host_el.find("./hostnames/hostname")
        if hostname is not None and hostname.get("name"):
            return hostname.get("name", "")
        address = host_el.find("address")
        return address.get("addr", "") if address is not None else ""


PLUGIN = ToolPlugin(contract=1, adapter=NmapTool, record=NmapResult)
