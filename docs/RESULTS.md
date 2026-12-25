# Test results

Every number here was measured on 24 December 2026 with Lanlord 1.0.0 and the
scripts in [`test/lab`](../test/lab). Raw output is in [`docs/data`](data).

## The lab

Thirteen devices on an isolated Docker network, scanned from a fourteenth
container. Ten run real software, including nginx, OpenSSH, vsftpd, Redis,
PostgreSQL, MariaDB, MongoDB, Memcached, Mosquitto and Docker Registry. The other
three are awkward on purpose: one refuses every connection, one drops all IP
traffic, and one misbehaves on seven ports.

The right answers are written down in `lab.py` and then confirmed against each
container's own list of listening sockets, so no scanner marks its own work. That
check caught a mistake in the lab itself: Mosquitto opens a second port that was
not on the list.

Nmap was given the same ports and `-T4`, with name lookups off. It ran as root
inside the container; Lanlord uses no such privileges anywhere.

## Accuracy

| | Lanlord, 5 runs | Nmap |
|---|---|---|
| Devices found | 13 of 13, every run | 13 of 13 |
| Devices listed that were not there | 0, except 1 in the first run † | 0 |
| Open ports found | 20 of 21, every run | 20 of 21 |
| Ports wrongly called open | 0 | 0 |
| Real services recognized from their reply | 15 of 16 reachable | 15 of 16 reachable |
| Time, ports only | not separate | 4 s |
| Time, with service detection | 13 to 15 s | 42 s * |

Both missed port 9883, because it is not among the 99 ports Lanlord checks by
default. The device that drops all IP traffic was found from its reply to an
address lookup (ARP).

\* Leaves out three misbehaving ports on which Nmap's detection did not finish;
see below. An earlier run took 87 s.

† A test device had been removed seconds before that run. Linux trusts its last
contact with a device for up to 45 seconds, so it was still listed. The other four
runs did not list it.

The sixteenth service sends hostile text instead of a normal FTP greeting, so both
tools fall back to the port number, and Lanlord marks it as a guess. Before
Lanlord learned to ask Redis, PostgreSQL, MongoDB, Memcached and MQTT directly, it
recognized 9 of the 16.

### Where Nmap is better

- **Speed.** Finding open ports takes it a third of the time or less, and the gap
  grows with the network.
- **Depth.** It recognizes thousands of services and often gives a version where
  Lanlord does not, for example for Redis and MongoDB. Lanlord knows the common
  ones.
- **Reach.** UDP, IPv6, operating system detection and scripts are all missing
  from Lanlord.

Lanlord is not a replacement. It adds what Nmap leaves to you: memory, a list of
changes, plain-English fixes and a view that is easy to read.

## Speed

A /24 network (254 addresses) with a growing number of live devices, 99 ports
each. One run per cell. The extra devices refuse every connection, which is the
fastest case; firewalled devices take longer.

| Live devices | Lanlord, default (500/s) | Lanlord, `--rate 2000` | Nmap, ports only |
|---|---|---|---|
| 15 | 12.9 s | 16.0 s | 4.0 s |
| 50 | 17.5 s | 13.2 s | 3.7 s |
| 100 | 25.7 s | 11.0 s | 3.7 s |
| 200 | 42.8 s | 16.0 s | 3.8 s |

The default is slow on purpose, to be gentle on home routers. On small networks
most of the time goes on waiting for empty addresses, so a higher rate does not
help. Times vary by a few seconds between runs, and one early run took 29 s for
a reason that was not found.

## Noticing changes

One change was made at a time, followed by a scan. The test passes only if Lanlord
reports that change and nothing else.

| Action | Reported correctly |
|---|---|
| First scan, which sets the baseline | yes, no changes |
| Nothing changed, five scans | yes, no false alarms |
| A new device joins | yes |
| A port opens | yes |
| A port closes | yes |
| A device leaves (scanned 50 s later) | yes |
| It returns at a different address | yes, as the same device |
| It changes address between two scans | yes, as the same device |

That is 12 of 12 scans. Scanned within seconds of leaving, a device can still be
listed, and its departure is then reported by a later scan. This happened in an
earlier run of this test, which is why the script now waits.

## A device that fights back

Each port was scanned on its own with a 25 second limit.

| What the port does | Lanlord | Nmap `-sV` |
|---|---|---|
| Sends one byte at a time, forever | 2.0 s, 10 MB | stopped at 25 s, 94 MB |
| Sends data as fast as it can, forever | 0.1 s | stopped at 25 s, **828 MB** |
| Accepts, then says nothing | 4.0 s, 11 MB | stopped at 25 s, 41 MB |
| Accepts, then hangs up | under 0.1 s | 0.3 s, 42 MB |
| Sends terminal escape codes and HTML | 0.1 s, removed | 0.3 s, 90 MB |
| Runs SSH on the web port | recognized as SSH | recognized as SSH |
| Sends a malformed web page | 0.1 s, recognized as HTTP | 6.4 s, 104 MB |

This is not a like-for-like contest. Nmap tries far more ways to recognize a
service, which is why it is better at it, and it has a `--host-timeout` option.
The point is that Lanlord puts a limit on every read, so one bad device cannot
stall or exhaust it.

## A real home network

The author's own network, scanned with permission. Only totals are published.

| | |
|---|---|
| Devices found | 16 at first, then 19 in each of six later scans |
| Time | 10 to 13 s per scan in those six |
| Open ports, compared with Nmap | 24 found by both, 2 by Lanlord only, 0 by Nmap only |
| Changes reported across those six scans | 0 |
| Grade | the same in all six |

The two extra ports were on a phone, where Nmap reached the 45 second limit it was
given. Between 24 and 28 open ports were seen per scan, because phones fall asleep
and stop answering. Three to four devices per scan answered no connection at all.
No device was added or removed on purpose here, so this shows only that a quiet
network stays quiet.

## Bugs that testing found

Unit tests passed before every one of these. Each now has its own test.

1. **Departed devices were still listed.** The operating system's neighbor table
   remembers devices for minutes. Lanlord now checks when each was last heard from
   and asks again if in doubt.
2. **The first fix then lost a live device.** While Lanlord waited for one device,
   another's confirmation ran out, and only the last reading counted. Now one
   confirmation during a scan is enough.
3. **A blocked scan was graded A.** macOS silently refused every connection until
   it was given permission. The result looked like a perfect network. Lanlord now
   recognizes this and refuses to grade it.
4. **A sleeping phone "closed" its ports.** The first fix covered phones that slept
   through a whole scan, but some doze off halfway. Now a port counts as closed only
   if the device refuses the connection. No answer means unknown, and unknown ports
   are compared with what they last showed.
5. **A device that changed address was listed twice**, because its old address
   lingered in the neighbor table.
6. **A malformed web reply hid a web server.** One control character in a header
   made the whole reply unreadable, so a confirmed service was called a guess.

Numbers 3 and 4 only appeared on a real network. The pattern in most of them is
the same: the absence of an answer was treated as an answer.

## Code checks

| Check | Result |
|---|---|
| Unit tests with the race detector | pass on macOS; CI also runs Linux |
| Statement coverage | 79% to 97%, depending on the package |
| Fuzzing, 15 to 20 s each, of the reply parser, the name parser and the terminal sanitizer | no failures |
| `staticcheck` and `go vet` | nothing reported |
| `govulncheck` | no known vulnerabilities |
| Dashboard requests with a foreign host, foreign origin, no origin, wrong type, path traversal or 200 KB body | all refused |

The speed, hostile-device and home network tests ran before Lanlord learned to ask
devices for their names, which happens alongside the port scan. The first two also
ran just before the fix for sleeping devices (number 4), which does not affect how connections are made. The comparison with Nmap
on the home network also ran before it.

## Repeat it

```sh
test/lab/lab.py up         # needs Docker, Go and Python 3
test/lab/lab.py accuracy && test/lab/summary.py
test/lab/lab.py speed
test/lab/lab.py changes
test/lab/lab.py down
```
