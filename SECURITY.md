# Security policy

## Reporting a vulnerability

Please do not report security problems in public issues. Use GitHub's
[private vulnerability reporting](../../security/advisories/new) ("Report a
vulnerability" on the Security tab), or mail
[consultancy@xyphen-it.nl](mailto:consultancy@xyphen-it.nl) with "xradius security" in
the subject.

Include the affected version, a description, and steps or packets to reproduce. We
aim to acknowledge a report within three working days and to agree a disclosure date
with you once a fix is ready.

## Supported versions

Security fixes go into the latest release only.

## Scope

In scope: the xradiusd binary, the crates in this repository and the bundled Lua
presets. Out of scope: weaknesses of RADIUS itself (MD5-based authenticators, PAP over
untrusted networks); run RADIUS over a trusted network or RadSec, and require
Message-Authenticator.
