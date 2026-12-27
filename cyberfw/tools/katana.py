"""Katana adapter — crawling a site for its pages, forms and API addresses (ProjectDiscovery).

katana follows links and reads scripts for addresses, on the hosts it is given and no
others (``-field-scope fqdn``). It fills in no form. How far it goes is in
``registry.yaml``: depth, pages per site, minutes and requests per second.

In a pipeline it also saves every response into the run's work directory, where
trufflehog looks for keys in them; the directory goes when the run ends.
"""

from __future__ import annotations

from pathlib import Path

from cyberfw.pipeline.schemas import KatanaResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord, ToolSpec
from cyberfw.tools.targets import hostname_of

#: ``logo@2x.png`` reads like an email address.
_NOT_MAIL = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".css", ".js")


class KatanaTool(BaseTool):
    target_prompt = "Site to crawl (URL)"

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [_url(site) for site in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        # -known-files reads robots.txt and sitemap.xml, -js-crawl the scripts, and
        # -path-climb the directories above each page; the bodies stay out of the JSON
        # (-omit-raw, -omit-body). By default katana drops a page that looks like an
        # earlier one: every address of an API that answers "unauthorized" but the first,
        # and all of a site served under a second name (-disable-unique-filter).
        # -display-out-scope prints links to other hosts, which are not followed.
        cmd: list[str] = [
            str(self.binary), "-silent", "-jsonl", "-disable-update-check", "-omit-raw", "-omit-body",
            "-field-scope", "fqdn", "-js-crawl", "-known-files", "all", "-form-extraction", "-tech-detect",
            "-path-climb", "-disable-unique-filter", "-display-out-scope",
            *self.static_flags(),
            *self.rate_args(ctx),  # after the registry's own: the last one counts
        ]
        if ctx.work_dir is not None:
            cmd += ["-store-response", "-store-response-dir", str(ctx.work_dir / "pages")]
        if ctx.target:
            cmd += ["-u", _url(ctx.target)]
        elif ctx.input_file:
            cmd += ["-list", str(ctx.input_file)]
        return cmd

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        #: What a site has mentioned already: menus repeat it on every page.
        self._mentioned: set[tuple[str, str]] = set()

    def parse_line(self, line: str, lineno: int) -> ToolRecord | None:
        """A record for each address that answered — katana prints the others too — and for
        each other host and email address a site mentions, the first time it does."""
        record = super().parse_line(line, lineno)
        if not isinstance(record, KatanaResult) or record.kind == "page":
            return record if getattr(record, "status_code", 0) else None
        site = hostname_of(record.target)
        said = record.emails if record.kind == "contact" else [hostname_of(record.url)]
        new = [item for item in said if (site, item) not in self._mentioned and item != site]
        self._mentioned.update((site, item) for item in new)
        if record.kind == "contact":
            record.emails = [email for email in new if not email.lower().endswith(_NOT_MAIL)]
            return record if record.emails else None
        return record if new else None


def _url(site: str) -> str:
    return site if site.startswith(("http://", "https://")) else f"https://{site}"


PLUGIN = ToolPlugin(contract=1, adapter=KatanaTool, record=KatanaResult)
