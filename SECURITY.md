# Security Policy

edops is a privileged tool. It interfaces with the Elastic Endpoint Security
control plane, can isolate hosts, terminate processes, execute commands on
endpoints, and exfiltrate files. Vulnerabilities in this CLI or its dependencies
have a meaningful blast radius for any team operating it.

## Reporting a vulnerability

**Please do not report security issues via public GitHub issues.**

Use [GitHub's private vulnerability reporting](https://github.com/renini/edops/security/advisories/new)
to submit a report. This routes the disclosure to the maintainers privately.

When reporting, please include:

- A description of the issue and its impact
- Steps to reproduce, or a proof-of-concept
- The edops version affected (`pip show edops`)
- The Elastic Stack version against which you reproduced it, if applicable

You should expect:

- An acknowledgement within 7 days
- A status update within 30 days
- Coordinated disclosure once a fix is available — you will be credited in the
  release notes unless you ask otherwise

## Supported versions

Only the latest released minor version receives security fixes. Older releases
are not patched.

## Scope

In scope:

- Code execution, credential exfiltration, or privilege escalation triggered by
  edops itself
- TLS handling and credential storage bugs in edops
- Injection or escape-sequence handling bugs in session replay / export
- Supply-chain integrity of edops releases on PyPI

Out of scope:

- Vulnerabilities in Elastic Stack itself — report those to
  [Elastic Security](https://www.elastic.co/community/security)
- Misconfiguration of the Kibana role assigned to an API key
- Issues that require an attacker already in possession of valid Kibana
  credentials with response-action privileges
