"""Short notes about banners and ports that deserve a closer look.

These are hints, not verdicts. A banner only says what a service claims
to be, and a distribution may have patched it without changing the
version number.
"""

import re

# (pattern to find in the banner, note to show)
BANNER_RULES = [
    (
        re.compile(r"vsFTPd 2\.3\.4"),
        "vsFTPd 2.3.4 had a backdoor in a build that circulated briefly "
        "in 2011 (CVE-2011-2523). The banner can't tell if yours is the "
        "bad build, so check it.",
    ),
    (
        re.compile(r"OpenSSH_4\."),
        "OpenSSH 4.x dates from 2005-2008 and has been unsupported for "
        "many years. Update it.",
    ),
    (
        re.compile(r"Apache/2\.2\."),
        "Apache 2.2 reached end of life in 2017 and gets no security fixes.",
    ),
    (
        re.compile(r"^\w+@[\w.-]+:\S*[#$]\s*$"),
        "This looks like a shell prompt. A service that hands a shell to "
        "anyone who connects is almost always a backdoor.",
    ),
]

# notes based only on the port number
PORT_RULES = {
    23: "Telnet sends everything, passwords included, without encryption. "
        "SSH is the usual replacement.",
    512: "Port 512 is normally rexec, an old remote tool with no encryption.",
    513: "Port 513 is normally rlogin, an old remote login that trusts the "
         "network. Misconfigured, it can allow logins without a password.",
    514: "Port 514 is normally rsh, an old remote shell that trusts the "
         "network. Misconfigured, it can allow logins without a password.",
}


def find_hints(port, banner):
    """Return a list of short notes for one open port."""
    hints = []
    if port in PORT_RULES:
        hints.append(PORT_RULES[port])
    for pattern, note in BANNER_RULES:
        if pattern.search(banner):
            hints.append(note)
    return hints
