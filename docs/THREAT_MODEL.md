# Threat model

Lanlord collects a map of a network's weak points and reads data sent by devices
nobody has vetted. Both make it worth attacking.

## What needs protecting

- The inventory: which devices exist, and what is exposed on them
- The computer running Lanlord
- The devices being scanned, some of which are fragile
- The truth of the results: a false "all clear" is worse than no result

## Who might attack

| Attacker | Can |
|---|---|
| A hostile device on the network | Choose its own hostname, banners, web pages and certificate, and misbehave on any port |
| A website open in the user's browser | Send requests to `127.0.0.1` |
| Another user on the same computer | Read badly protected files and connect to local ports |

Someone who already controls the user's own account is out of scope.

## Threats and defences

| Threat | Defence | Checked by |
|---|---|---|
| A website reads the inventory through DNS rebinding | Requests whose `Host` is not a loopback name are refused | Unit test, `curl` |
| A website starts scans or edits devices (CSRF) | Writes need proof of same origin and a JSON content type | Unit test, `curl` |
| Script injection through a hostname or banner | Text is only ever inserted as text; strict Content Security Policy; Trusted Types makes the browser refuse `innerHTML` | Unit test, lab device |
| Terminal escape codes in a banner | Control characters are removed when read, and again when printed | Fuzz test, lab device |
| Spreadsheet formulas in a hostname | CSV cells that start like a formula are turned into text | Unit test |
| Command injection through a notification | Text is passed as an argument, never placed in a script | Code review |
| A device claims another device's name | Bonjour answers count only for the address they came from; names are labels, never proof of identity | Unit test |
| A device floods or stalls the scanner | Fixed limits on time and bytes per connection | Lab device |
| Other computers open the dashboard | It listens on loopback only, and the address cannot be changed | Unit test |
| Another local user reads the database | New folders are `0700`; the database and reports are `0600` | Unit test |
| Lanlord is used to scan strangers | Private ranges only by default, at most 1,024 addresses; the dashboard can never scan public ranges | Unit test |
| Scanning harms a device | Rate limit; no logins, no exploits; printer ports are never sent data | Unit test |
| A blocked scan looks clean | If every known device is unreachable, the scan fails with an explanation | Unit test, found on a real network |
| A vulnerable dependency | `govulncheck` on every push | CI |

## Accepted risks

- **No login on the dashboard.** Any program or user on this computer can open it
  while it runs. On a shared computer, use the terminal commands instead.
- **Devices can lie.** A banner is a claim. Lanlord reports what it saw and does
  not promise that it is true.
- **The database is not encrypted.** It relies on file permissions and on disk
  encryption such as FileVault.
- **Hostname lookups go to the configured DNS server**, which can see that the
  addresses were looked up.
