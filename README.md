# Lanlord

**Know who lives on your network.** Lanlord finds the devices on a home or small
office network, remembers them, tells you what changed, and explains what to fix
first. It is one program with a terminal interface and a local dashboard, and
nothing it finds leaves your computer.

![A live scan of the demo network](docs/images/live-scan.gif)

## Results

| | |
|---|---|
| **Accuracy** | Found all 13 lab devices and 20 of 21 open ports, with no false ports, in each of 5 runs. Nmap, given the same ports, found the same ones. |
| **Change detection** | 12 of 12 test scans reported exactly the right changes |
| **Real network** | 6 scans of a 19-device home network: no false alarms |
| **Hostile device** | A port that floods the scanner took 0.1 s. Nmap's service detection was stopped at 25 s, using 828 MB |
| **Speed** | 13 s for a small network, services included. Nmap finds the same ports in 4 s |

Measured in an isolated lab of real services with a known right answer. Methods,
raw data and the places where Nmap does better are in
[docs/RESULTS.md](docs/RESULTS.md).

## Try it

You need [Go](https://go.dev/dl/) 1.27 or newer.

```sh
git clone https://github.com/6kCraze/lanlord.git
cd lanlord
go build -o lanlord ./cmd/lanlord
./lanlord demo          # dashboard with a fictional network; scans nothing
```

Then, on a network you own or have permission to test:

```sh
./lanlord scan          # one scan, results in the terminal
./lanlord serve         # the dashboard, at http://127.0.0.1:7777
./lanlord watch --notify   # keep scanning; alert on new devices and risky ports
```

> **macOS:** allow your terminal app under System Settings > Privacy & Security >
> Local Network. Until you do, macOS blocks the scan, and Lanlord says so.

## What it does

- **Finds devices without administrator rights**, including phones that ignore
  every connection.
- **Learns their names** over Bonjour and DNS, and their makers from the hardware
  address. You can rename any device and mark the ones you trust.
- **Remembers them.** New, returning and missing devices, opened and closed
  ports, changed software and changed addresses go on a timeline.
- **Grades the network from A to F** using 20 rules. Each finding shows its
  evidence, why it matters and how to fix it, with CIS Controls and MITRE ATT&CK
  references where they apply.
- **Separates facts from guesses.** A service recognized only by its port number
  is labelled unconfirmed and costs fewer points.
- **Lets you accept a risk, with a reason.** A [policy file](examples/policy.json)
  can accept a finding or change its severity, and exceptions can expire.
- **Exports** HTML and JSON reports, and CSV for spreadsheets.

| | |
|---|---|
| ![Overview](docs/images/overview.png) | ![Device page](docs/images/device.png) |
| ![Findings](docs/images/findings.png) | ![Timeline](docs/images/timeline.png) |

All screenshots show the built-in demo network. Its devices do not exist.

## Security

A tool that maps a network's weak points has to protect that map, and it reads
text sent by devices nobody has vetted. The [threat model](docs/THREAT_MODEL.md)
lists each threat, the defence, and how it is checked. In short: the dashboard
listens on this computer only and refuses requests from other websites, device
text is never treated as code, and only private networks are scanned by default.

Lanlord never sends a password or an exploit. An open port is reported as
exposure, not as proof of a vulnerability.

## Limits

- TCP over IPv4 only. Services that use UDP, such as most of DNS and SNMP, are
  not checked.
- About 100 common ports are checked by default. Use `--ports` for others.
- A silent device that left moments ago can still be listed: for up to about a
  minute on Linux and two on macOS. The next scan corrects it.
- Not every device announces a name, and phones hide their maker. The built-in
  list of makers is short; if Nmap is installed, Lanlord also reads its full list.
- Phones that change their private address look like a new device.
- Two networks that use the same address range share one history. Use `--db` to
  keep them apart.
- A port that a firewall starts to hide is not reported as closed, because no
  answer could also mean a sleeping device.
- Tested on macOS and Linux, in a lab and on one home network. Not tested on
  Windows.
- For a full security audit, use Nmap or a vulnerability scanner.

## How it works

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) follows one scan from start to
finish and explains the main decisions. [docs/RESULTS.md](docs/RESULTS.md) also
covers the bugs that testing found.

```sh
go test -race ./...            # unit tests
test/lab/lab.py up             # the lab; needs Docker and Python 3
test/lab/lab.py accuracy       # then: speed, changes, down
```

## Credits

The idea came from [Moises-ITS/Network-Scanner](https://github.com/Moises-ITS/Network-Scanner),
a Flask front end for Nmap. Lanlord was written from scratch and shares no code
with it.

Built with heavy use of Claude Code, an AI coding assistant, which wrote most of
the code, tests and documentation under my direction.

[MIT license](LICENSE)
