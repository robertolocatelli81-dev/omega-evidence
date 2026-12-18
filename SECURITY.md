# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** via GitHub's
"Report a vulnerability" (Security tab → Advisories) on this repository.
If that is unavailable, open an issue *asking for a private contact channel*
without disclosing details.

- You will receive an acknowledgement as soon as reasonably possible
  (best effort — this is an independently maintained open-source project,
  not a staffed security team; no SLA is promised).
- Coordinated disclosure is preferred: please allow a reasonable window
  for a fix before publishing details.
- Verified fixes are released with a changelog entry crediting the
  reporter (unless anonymity is requested).

## Supported versions

Only the **latest tagged release** receives security fixes.

## Supply-chain transparency (CRA-aligned practice)

Each release ships a **CycloneDX SBOM** and a hash-chained **CRA-style evidence
pack** as release assets. Honest scope: this project is non-commercial open
source (outside the EU Cyber Resilience Act's obligations for commercial
products); the artifacts demonstrate the evidence practice the tools themselves
implement — they are not a legal conformity claim.

## Downstream commercial use

If you integrate this software into a commercial product placed on the EU market,
CRA obligations for that product are **yours** as its manufacturer; nothing here
transfers or discharges them.

## The owner name in older source archives

The source archives (`.tar.gz`) of some releases were built on the author's machine and record the name of the
local account as the owner of every file in their tar headers (`uname` and `gname`). They hold no key, token or
password; of the machine they record that name, the numeric ids 1000 and the times of the files. The files inside
are those of the tag plus the metadata the build adds. They stay as they were published:
replacing them would change hashes that users may have pinned, and PyPI does not allow a published file to be
replaced. Counted on 18 December 2026 by reading the tar headers of every `.tar.gz` attached to a GitHub release
and of every sdist on PyPI:

- GitHub releases: 0.5.0, 0.6.0, 0.7.0, 0.8.0, 0.8.1, 0.8.2, 0.8.3, 0.9.0, 0.9.1, 0.10.0, 0.11.0, 0.11.1, 0.11.2, 0.11.3, 0.11.4, 0.12.0, 0.13.0, 0.14.0, 0.15.0.
- PyPI: 0.11.4, 0.12.0, 0.13.0, 0.14.0, 0.15.0.

Wheels are zip files and carry no owner name. The source archives of 0.14.1, 0.14.2 and 0.16.0 have empty owner
names. 0.15.0 was built without the step that empties them; from 0.16.0 the author's release script empties them
for every source archive it builds and stops when a file still carries the account name.
