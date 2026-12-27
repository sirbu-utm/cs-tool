"""Security-posture checks cyberfw works out itself, beyond what the tools report.

* :mod:`cyberfw.posture.tls` — certificate health from httpx's ``-tls-grab`` data;
* :mod:`cyberfw.posture.mail` — whether mail can be forged as the seed domain;
* :mod:`cyberfw.posture.takeover` — subdomains pointing at an unclaimed third-party service;
* :mod:`cyberfw.posture.surface` — hosts that certificates, pages and redirects give away;
* :mod:`cyberfw.posture.network` — whose network each address is in, and what Shodan knows about it.

The first three emit :class:`~cyberfw.pipeline.schemas.PostureFinding` records shaped like
nuclei findings, so the report and ``report.json`` readers need nothing new.
"""
