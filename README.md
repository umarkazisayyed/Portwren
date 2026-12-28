# portwren

A small TCP and UDP port scanner I wrote in Python. It checks which ports are open on a machine, reads the banner each service sends back, and points out the ones worth a second look. It uses only the standard library, so there is nothing to install. A separate `web` command checks a site's HTTPS setup.

It started life as PortHawk, a 13-port script I wrote for a penetration testing module. I gave it a thread per port, then rewrote the whole thing around asyncio and changed the name, because a few other projects already use PortHawk. The old version is still in the git history.

Nmap and RustScan are faster and do far more than this. I wrote portwren to understand how a scanner works, and I kept the code short enough to read in one sitting. Two parts of it are things I wanted and didn't find in the small scanners: an `--explain` mode and a `diff` command.

Only scan machines you own or have permission to test.

## Install

You need Python 3.9 or newer. I've only run it on 3.14, so tell me if it breaks on an older version.

```
git clone https://github.com/umarkazisayyed/portwren.git
cd portwren
python3 -m portwren --help
```

## Usage

```
python3 -m portwren 192.168.56.101
python3 -m portwren 192.168.1.10 -p 22,80,443
python3 -m portwren 10.0.0.5 -p 1-10000 -o monday.json
python3 -m portwren 10.0.0.5 -p all --timeout 0.5
```

Without `-p` it scans ports 1 to 1024. Ports can be a list, a range or both (`22,80,8000-8100`), and `all` means 1 to 65535. `--timeout` is how many seconds to wait on each port, `--concurrency` is how many ports are checked at once (500 by default), and `--no-banners` skips the banner step.

## Example

A scan of Metasploitable 2, a deliberately vulnerable VM I run in VirtualBox for practice:

```
$ python3 -m portwren 192.168.56.101 -p 1-1024
portwren 0.1.0 scanning 192.168.56.101 (192.168.56.101)

PORT       STATE   BANNER
21/tcp     open    220 (vsFTPd 2.3.4)
22/tcp     open    SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1
23/tcp     open
25/tcp     open    220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
53/tcp     open
80/tcp     open    HTTP/1.1 200 OK | Server: Apache/2.2.8 (Ubuntu) DAV/2
111/tcp    open
139/tcp    open
445/tcp    open
512/tcp    open    Where are you?
513/tcp    open
514/tcp    open    getnameinfo: Temporary failure in name resolution

Worth a look
! 21/tcp  vsFTPd 2.3.4 had a backdoor in a build that circulated briefly in 2011 (CVE-2011-2523). The banner can't tell if yours is the bad build, so check it.
! 22/tcp  OpenSSH 4.x dates from 2005-2008 and has been unsupported for many years. Update it.
! 23/tcp  Telnet sends everything, passwords included, without encryption. SSH is the usual replacement.
! 80/tcp  Apache 2.2 reached end of life in 2017 and gets no security fixes.
! 512/tcp  Port 512 is normally rexec, an old remote tool with no encryption.
! 513/tcp  Port 513 is normally rlogin, an old remote login that trusts the network. Misconfigured, it can allow logins without a password.
! 514/tcp  Port 514 is normally rsh, an old remote shell that trusts the network. Misconfigured, it can allow logins without a password.

1024 ports in 3.01s: 12 open, 0 closed, 1012 filtered
```

On this VM the closed ports never answer, so portwren reports them as filtered. Nmap does the same: it also shows port 9999 as filtered. Silent ports each wait out the timeout, which is where most of the scan time goes.

The note under the table is a hint, not a finding. A banner only says what a service claims to be.

## UDP scanning

```
python3 -m portwren 192.168.1.10 --udp
python3 -m portwren 192.168.1.10 --udp-only -p 53,123,161
```

`--udp` scans UDP ports as well as TCP, and `--udp-only` skips TCP. Without `-p`, UDP checks a short list of common ports (DNS, DHCP, TFTP, NTP, SNMP and a few more) instead of 1 to 1024, because UDP scans are slow.

UDP has no handshake, so a scan has three outcomes. A reply means the port is open. An ICMP "port unreachable" message means it is closed. Silence is reported as `open|filtered`, because the port could be open or a firewall could be dropping the packets. Many Linux hosts also limit how fast they send those "closed" messages, so some closed ports end up as `open|filtered` too.

DNS (53) and NTP (123) get a real query, since they ignore anything else. Every other port gets a single zero byte, so plenty of open UDP services will still show as `open|filtered`.

## Explain mode

```
python3 -m portwren localhost -p 22,80,9999 --explain
```

`--explain` checks up to 20 ports one at a time and says what is happening at each step: the connection attempt, what came back, and why that makes the port open, closed or filtered. A normal scan only prints the result, and the difference between closed and filtered is easy to lose. This mode shows how each one came about.

This is my own machine, with a fake FTP server on port 2121 that only sends the vsFTPd 2.3.4 banner and Python's built-in web server on port 8000. I've left out port 8000 to keep it short.

```
$ python3 -m portwren localhost -p 2121,8000,9999 --explain
portwren 0.1.0 explaining localhost (127.0.0.1)

Port 2121
  Asking your operating system to open a TCP connection to 127.0.0.1:2121.
  Behind the scenes it sends a SYN packet, which means 'can we talk?'
  Reply after 0.3 ms: SYN-ACK, and your system answered with ACK.
  That exchange is the TCP three-way handshake. It only completes when something is listening, so the port is open.
  Many services (FTP, SSH, SMTP) greet you first, so portwren listens for up to 1 s.
  Banner: 220 (vsFTPd 2.3.4)
  Closed the connection.
  Result: open
  ! vsFTPd 2.3.4 had a backdoor in a build that circulated briefly in 2011 (CVE-2011-2523). The banner can't tell if yours is the bad build, so check it.

Port 9999
  Asking your operating system to open a TCP connection to 127.0.0.1:9999.
  Behind the scenes it sends a SYN packet, which means 'can we talk?'
  Reply after 0.1 ms: the target answered with a reset (RST).
  A reset means the machine is up, but nothing is listening on this port.
  Result: closed
```

## Comparing two scans

Save a scan with `-o`, scan again later, then compare:

```
python3 -m portwren 10.0.0.5 -o monday.json
python3 -m portwren 10.0.0.5 -o friday.json
python3 -m portwren diff monday.json friday.json
```

It lists the ports that opened, closed, or changed banner, for example after a service was upgraded. If both scans used `--udp`, it compares the UDP ports as well. In this run I stopped the web server between two scans:

```
- 8000/tcp  closed  (was: HTTP/1.0 200 OK | Server: SimpleHTTP/0.6 Python/3.14.7)

0 opened, 1 closed, 0 changed
```

The exit code is 1 when something changed and 0 when nothing did, so a script can act on it. If the two scans covered different port ranges, it warns you, since "closed" might only mean "not scanned".

## Checking a website

```
python3 -m portwren web yourdomain.com
```

The port scan shows what a server has open. `web` looks at the site itself, with a handful of checks:

- whether `http://` redirects to `https://`
- when the TLS certificate expires, who issued it, and whether it is valid for the site name
- which TLS version the connection used
- whether the main security headers are set (HSTS, Content-Security-Policy, X-Frame-Options, `nosniff` and Referrer-Policy)
- whether the `Server` or `X-Powered-By` header gives away a version number

Each line is marked OK, WARN, FAIL or INFO. The exit code is 1 if anything is a warning or a problem, so a script can act on it. A real run looks like this:

```
$ python3 -m portwren web sehatrade.com
portwren 0.3.0 web checks for sehatrade.com

OK    HTTPS redirect    http://sehatrade.com/ redirects to https://sehatrade.com/
OK    Certificate       expires in 52 days (2027-02-19), issued by Let's Encrypt
OK    TLS version       TLSv1.3 negotiated
INFO  Page checked      https://sehatrade.com/
OK    HSTS              max-age 365 days
OK    CSP               Content-Security-Policy is set
OK    Clickjacking      X-Frame-Options: DENY
OK    Content sniffing  nosniff is set
OK    Referrer policy   strict-origin-when-cross-origin
OK    Server info       no version numbers in the Server or X-Powered-By headers

10 checks: 9 ok, 0 warnings, 0 problems
```

A missing header is a warning, not proof of a hole. A Content-Security-Policy in particular is hard to write, and plenty of big sites don't have one. The checks only report the TLS version this one connection used. They don't test whether the server would also accept older versions.

## Notes on risky services

After the table, portwren prints a short note for ports and banners it recognises: Telnet, the old r-services on ports 512 to 514, vsFTPd 2.3.4, OpenSSH 4.x and Apache 2.2. The list is small and lives in `portwren/risks.py`. Adding a rule takes one entry, so it makes a good first contribution.

## What it doesn't do

- TCP probes are full connect scans. There is no half-open (SYN) scanning, so every probe completes a connection and will show up in the target's logs.
- UDP is best effort. Only DNS and NTP get a real query, so other open UDP services often show as `open|filtered`.
- `--explain` only covers TCP.
- The web checks look at configuration only. They don't test a site's pages, logins or plugins.
- IPv4 only, one target at a time.
- Banners come from services that speak first and from plain HTTP. Encrypted ports such as 443 show no banner.
- JSON reports keep the open ports only.
- No OS detection, and no version fingerprinting beyond what the banner says.

## Tests

```
python3 -m unittest -v
```

The scanner tests start a small server on a random local port and scan it, so they don't need a network and never touch another machine.

## Licence

MIT. See `LICENSE`.
