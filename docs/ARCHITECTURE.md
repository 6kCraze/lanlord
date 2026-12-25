# Architecture

Lanlord is one Go binary with no runtime dependencies. The terminal commands and
the dashboard use the same packages.

```mermaid
flowchart LR
    cli[cli<br/>commands, terminal output] --> scanner
    cli --> store
    cli --> checks
    server[server<br/>API, live events, dashboard] --> scanner
    server --> store
    server --> checks
    server --> report
    cli --> server
    cli --> report
    store --> diff
    scanner[scanner<br/>discovery, ports, identification]
    store[(store<br/>SQLite)]
    diff[diff<br/>what changed]
    checks[checks<br/>rules, policy, grade]
    report[report<br/>HTML, JSON, CSV]
    demo[demo<br/>fictional network] -.replaces.-> scanner
```

Every package shares the types in `internal/model`, which imports nothing else
from the project.

## One scan, step by step

1. **Validate.** The target must be a private IPv4 network of at most 1,024
   addresses. Public ranges need `--allow-public`, which exists only on the
   command line.
2. **Discover.** Try a TCP connection to six common ports on every address. An
   accepted connection proves a device is there, and so does a *refused* one,
   because only a running system sends a refusal. No administrator rights are
   needed, unlike raw ARP or SYN scans.
3. **Find silent devices.** Those attempts made the operating system look up
   each address on the local network. Lanlord reads that neighbor (ARP) table to
   find devices that ignored every connection, such as sleeping phones.
4. **Confirm.** The table also remembers devices that have left. Entries that
   were not heard from recently are contacted again and dropped if they stay
   silent.
5. **Check ports.** About 100 ports per device, through one rate limiter and a
   fixed pool of workers.
6. **Identify.** Read the greeting, or send one harmless request. If nothing
   confirms the service, its name is marked as a guess.
7. **Name.** While ports are being checked, ask devices for their names over
   multicast DNS (Bonjour). An answer only counts for the address it came from, so
   a device can name only itself.
8. **Save and compare.** One SQLite transaction stores the scan, compares it with
   the previous scan of the same network, and updates the devices.
9. **Grade.** Rules turn services into findings, the policy is applied, and the
   rest is scored.

## Decisions worth knowing

| Decision | Why |
|---|---|
| Ordinary TCP connections, not raw packets | Works without `sudo`. A network-facing tool that runs as administrator is a bigger risk than a slower one. |
| Devices are identified by MAC address | IP addresses change. When the MAC cannot be read, the IP is used until it can. |
| Port changes are reported only for ports checked in both scans | Otherwise changing `--ports` would look like dozens of ports opening. |
| Guesses are labelled and score one level lower | A port number is weak evidence. |
| A failed or blocked scan is an error, never an empty result | "Nothing found" and "could not look" must not look the same. |
| The grade is calculated, not stored | Old scans are judged by today's rules, so they can be compared. |
| Pure Go SQLite driver | No C compiler, and simple cross-compilation. |
| Hand-written dashboard, no framework | About 1,800 lines, no build step, no third-party JavaScript to trust. |

## Grading

```text
points per finding   critical 40, high 20, medium 7, low 2, info 0
cost of one rule     the sum of its findings, at most 2 x its worst finding
score                100 minus the cost of all rules, never below 0
limits               at most 69 with a critical finding, 79 with a high one
letter               A 90+, B 80+, C 70+, D 60+, otherwise F
```

The cap stops ten printers from failing a network. The limits stop one serious
problem from hiding behind an otherwise tidy one. The weights are a judgement,
not a standard such as CVSS.
