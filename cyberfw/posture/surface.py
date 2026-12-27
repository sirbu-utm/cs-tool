"""Hosts a scan ran into without looking for them.

subfinder asks passive sources for subdomains. The hosts it finds then name more of
them on their own: a certificate lists every name it covers, a Content-Security-Policy
the hosts the site talks to, a page links to its API, a redirect or a CNAME points at a
sibling, a script calls another host, a web archive remembers one. The tools already
collected all of that; this module reads it and keeps the names that belong to the seed
and that no stage found.

No connection is made here. In a pipeline with a ``leads`` stage httpx is given these
names to try; the ones still unknown after the scan are recorded as hosts, for the
report and the comparison with an earlier run. Names outside the seed's domain are
left out — they are someone else's.
"""

from __future__ import annotations

from collections.abc import Iterable

from cyberfw.pipeline.schemas import SurfaceHost, ToolRecord
from cyberfw.tools.leads import named_hosts

__all__ = ["TOOL", "hosts"]

#: ``tool`` of the hosts this check adds.
TOOL = "surface"


def hosts(records: Iterable[ToolRecord], seed: str) -> list[SurfaceHost]:
    """A record for each of the seed's hosts that the records name and no tool looked at."""
    return [
        SurfaceHost(tool=TOOL, kind="host", target=host.name, host=host.name, source=", ".join(host.sources), seen_on=host.seen_on)
        for host in named_hosts(records, seed)
    ]
