"""Web checks: HTTPS redirect, certificate and TLS version."""

import argparse
import http.client
import re
import socket
import ssl
import time
from collections import namedtuple
from urllib.parse import urljoin, urlsplit

from . import __version__
from .style import paint

Finding = namedtuple("Finding", "status name detail")

MAX_REDIRECTS = 5


def plural(count, word):
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def clean_target(text):
    """Reduce something like 'https://Example.com/page' to 'example.com'."""
    text = text.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".").lower()
    if not text:
        raise ValueError("no site name given")
    if ":" in text:
        raise ValueError("give just the site name, like example.com")
    return text


def check_redirect(host, port=80, timeout=5.0):
    """Does plain http:// lead visitors to https://?"""
    name = "HTTPS redirect"
    current_host, current_port, path = host, port, "/"
    redirects = 0

    while True:
        try:
            conn = http.client.HTTPConnection(
                current_host, current_port, timeout=timeout
            )
            try:
                conn.request("HEAD", path)
                response = conn.getresponse()
                status = response.status
                location = response.getheader("Location")
            finally:
                conn.close()
        except http.client.HTTPException:
            return Finding("warn", name,
                           f"port {current_port} sent an answer that could not be read")
        except OSError as err:
            reason = err.strerror or str(err)
            if redirects == 0:
                return Finding(
                    "info", name,
                    f"nothing answers on port {port} ({reason}). That is fine "
                    "if the site is HTTPS only, but anyone typing http:// "
                    "will get an error")
            return Finding("warn", name,
                           f"could not follow the redirect to "
                           f"http://{current_host}:{current_port}{path} ({reason})")

        if not 300 <= status < 400:
            detail = (f"http://{host}/ answers with {status} instead of "
                      "redirecting, so the page can be read over plain HTTP")
            return Finding("fail" if status < 400 else "warn", name, detail)

        if not location:
            return Finding("warn", name,
                           f"port {current_port} sent a {status} redirect "
                           "with no destination")

        base = f"http://{current_host}:{current_port}{path}"
        target = urljoin(base, location)
        parts = urlsplit(target)
        redirects += 1

        if parts.scheme == "https":
            detail = f"http://{host}/ redirects to {target}"
            if redirects > 1:
                detail += f" ({redirects} redirects)"
            return Finding("ok", name, detail)

        if parts.scheme != "http" or not parts.hostname:
            return Finding("warn", name, f"redirects to {target}")
        if redirects >= MAX_REDIRECTS:
            return Finding("warn", name,
                           f"more than {MAX_REDIRECTS} redirects and still no HTTPS")

        current_host = parts.hostname
        current_port = parts.port or 80
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def certificate_finding(cert, now=None):
    """Describe a certificate (as returned by getpeercert) and its expiry."""
    now = time.time() if now is None else now
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days = int((expires - now) // 86400)
    date = time.strftime("%Y-%m-%d", time.gmtime(expires))

    issuer = dict(item[0] for item in cert.get("issuer", ()))
    who = (issuer.get("organizationName") or issuer.get("commonName")
           or "an unknown issuer")

    if days < 0:
        return Finding("fail", "Certificate",
                       f"expired {plural(-days, 'day')} ago ({date}), issued by {who}")
    detail = f"expires in {plural(days, 'day')} ({date}), issued by {who}"
    if days < 7:
        return Finding("fail", "Certificate", detail + ". Renew it now")
    if days < 21:
        return Finding("warn", "Certificate", detail + ". Renew it soon")
    return Finding("ok", "Certificate", detail)


def tls_finding(version):
    if version in ("TLSv1.3", "TLSv1.2"):
        return Finding("ok", "TLS version", f"{version} negotiated")
    return Finding("warn", "TLS version",
                   f"{version or 'unknown version'} negotiated, which is outdated")


def check_certificate(host, port=443, timeout=5.0, cafile=None):
    """Connect over TLS and return findings for the certificate and version."""
    context = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as err:
        reason = getattr(err, "verify_message", None) or str(err)
        return [Finding("fail", "Certificate", f"rejected: {reason}")]
    except ssl.SSLError as err:
        return [Finding("fail", "TLS handshake", f"failed: {err.reason or err}")]
    except OSError as err:
        return [Finding("fail", "HTTPS",
                        f"could not connect to port {port}: {err.strerror or err}")]
    return [certificate_finding(cert), tls_finding(version)]


USER_AGENT = (f"portwren/{__version__} "
              "(+https://github.com/umarkazisayyed/portwren)")

# a Strict-Transport-Security max-age under this many seconds counts as short
SHORT_HSTS = 15552000  # 180 days


def fetch_headers(host, port=443, timeout=5.0, cafile=None):
    """Load https://host/ and return its response headers (lower-case names).

    Follows redirects that stay on HTTPS, so a bare domain that bounces to
    www is checked on the page visitors really land on.
    """
    context = ssl.create_default_context(cafile=cafile)
    current_host, current_port, path = host, port, "/"

    for _ in range(MAX_REDIRECTS + 1):
        conn = http.client.HTTPSConnection(
            current_host, current_port, timeout=timeout, context=context
        )
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT})
            response = conn.getresponse()
            status = response.status
            headers = {k.lower(): v for k, v in response.getheaders()}
        finally:
            conn.close()

        location = headers.get("location")
        if 300 <= status < 400 and location:
            target = urljoin(f"https://{current_host}:{current_port}{path}",
                             location)
            parts = urlsplit(target)
            if parts.scheme == "https" and parts.hostname:
                current_host = parts.hostname
                current_port = parts.port or 443
                path = (parts.path or "/") + (
                    f"?{parts.query}" if parts.query else "")
                continue
        break

    port_part = "" if current_port == 443 else f":{current_port}"
    return headers, f"https://{current_host}{port_part}{path}"


def header_findings(headers):
    """Judge the security-related headers in a dict of lower-case names."""
    findings = []

    hsts = headers.get("strict-transport-security")
    if not hsts:
        findings.append(Finding(
            "warn", "HSTS",
            "missing. It tells browsers to always use HTTPS for this site"))
    else:
        match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        if not match:
            findings.append(Finding("warn", "HSTS",
                                    "present but has no max-age"))
        else:
            seconds = int(match.group(1))
            days = seconds // 86400
            if seconds < SHORT_HSTS:
                findings.append(Finding(
                    "warn", "HSTS",
                    f"max-age is only {plural(days, 'day')}. "
                    "180 days or more is the usual advice"))
            else:
                findings.append(Finding("ok", "HSTS",
                                        f"max-age {plural(days, 'day')}"))

    csp = headers.get("content-security-policy")
    if csp:
        findings.append(Finding("ok", "CSP", "Content-Security-Policy is set"))
    else:
        findings.append(Finding(
            "warn", "CSP",
            "missing. It limits where scripts and other content may load from"))

    frame_options = headers.get("x-frame-options")
    if csp and "frame-ancestors" in csp.lower():
        findings.append(Finding("ok", "Clickjacking",
                                "CSP frame-ancestors is set"))
    elif frame_options:
        findings.append(Finding("ok", "Clickjacking",
                                f"X-Frame-Options: {frame_options}"))
    else:
        findings.append(Finding(
            "warn", "Clickjacking",
            "no X-Frame-Options or frame-ancestors. Other sites could embed "
            "this one in a frame and trick visitors into clicking"))

    if headers.get("x-content-type-options", "").strip().lower() == "nosniff":
        findings.append(Finding("ok", "Content sniffing", "nosniff is set"))
    else:
        findings.append(Finding(
            "warn", "Content sniffing",
            "X-Content-Type-Options: nosniff is missing. It stops browsers "
            "guessing a file's type"))

    if headers.get("referrer-policy"):
        findings.append(Finding("ok", "Referrer policy",
                                headers["referrer-policy"]))
    else:
        findings.append(Finding(
            "info", "Referrer policy",
            "not set, so browsers use their own default"))

    leaks = []
    for key, label in (("server", "Server"), ("x-powered-by", "X-Powered-By")):
        value = headers.get(key, "")
        if re.search(r"\d+\.\d+", value):
            leaks.append(f"{label}: {value}")
    if leaks:
        findings.append(Finding(
            "warn", "Server info",
            "reveals version numbers (" + "; ".join(leaks) + "). Attackers "
            "use these to look up known bugs"))
    else:
        findings.append(Finding(
            "ok", "Server info",
            "no version numbers in the Server or X-Powered-By headers"))

    return findings


def check_headers(host, port=443, timeout=5.0, cafile=None):
    """Fetch the page over HTTPS and check its headers."""
    try:
        headers, url = fetch_headers(host, port, timeout, cafile)
    except (OSError, http.client.HTTPException) as err:
        reason = getattr(err, "strerror", None) or str(err)
        return [Finding("info", "Security headers",
                        f"skipped, could not load the page ({reason})")]
    findings = header_findings(headers)
    findings.insert(0, Finding("info", "Page checked", url))
    return findings


LABELS = {"ok": ("OK", "green"), "warn": ("WARN", "yellow"),
          "fail": ("FAIL", "red"), "info": ("INFO", "dim")}


def web_main(argv):
    parser = argparse.ArgumentParser(
        prog="portwren web",
        description="Check a website's HTTPS redirect, certificate and "
                    "TLS version.",
    )
    parser.add_argument("site", help="site name, like example.com")
    parser.add_argument(
        "--timeout", type=float, default=5.0,
        help="seconds to wait for each connection (default: 5.0)",
    )
    args = parser.parse_args(argv)

    try:
        host = clean_target(args.site)
    except ValueError as err:
        parser.error(str(err))
    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        parser.error(f"could not resolve {host!r}")

    print(paint(f"portwren {__version__}", "bold") + f" web checks for {host}\n")

    findings = [check_redirect(host, 80, args.timeout)]
    cert_findings = check_certificate(host, 443, args.timeout)
    findings += cert_findings
    if any(f.status == "fail" for f in cert_findings):
        findings.append(Finding("info", "Security headers",
                                "skipped because HTTPS is not working"))
    else:
        findings += check_headers(host, 443, args.timeout)

    for status, name, detail in findings:
        label, colour = LABELS[status]
        print(f"{paint(f'{label:<5}', colour)} {name:<17} {detail}")

    counts = {key: 0 for key in LABELS}
    for finding in findings:
        counts[finding.status] += 1
    print(paint(
        f"\n{plural(len(findings), 'check')}: {counts['ok']} ok, "
        f"{plural(counts['warn'], 'warning')}, "
        f"{plural(counts['fail'], 'problem')}",
        "dim",
    ))
    return 1 if counts["warn"] or counts["fail"] else 0
