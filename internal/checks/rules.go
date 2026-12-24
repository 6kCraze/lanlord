package checks

import (
	"slices"
	"strings"

	"github.com/6kCraze/lanlord/internal/model"
)

// Rule describes one check. Severity is the level for a confirmed match in
// the ordinary case; see Evaluate for when a finding differs from it.
type Rule struct {
	ID         string            `json:"id"`
	Title      string            `json:"title"`
	Severity   model.Severity    `json:"severity"`
	Why        string            `json:"why"`
	Fix        string            `json:"fix"`
	References []model.Reference `json:"references"`

	// match returns the services on a host that the rule is about.
	match func(model.Host, []observed) []observed
	// severity optionally replaces Severity depending on what matched.
	severity func(model.Host, []observed) model.Severity
	// evidence optionally replaces the per-service evidence. It is for rules
	// about the host as a whole, which do not depend on what a service is.
	evidence func([]observed) string
}

// manyPorts is a judgment call: ordinary home devices expose a handful of
// ports, and even a busy NAS usually stays in single figures.
const manyPorts = 10

const (
	cisURL    = "https://www.cisecurity.org/controls/v8"
	attackURL = "https://attack.mitre.org/techniques/"
)

func cis(id, title string) model.Reference {
	return model.Reference{Framework: "CIS Controls v8", ID: id, Title: title, URL: cisURL}
}

func attack(id, title string) model.Reference {
	path := strings.ReplaceAll(id, ".", "/")
	return model.Reference{Framework: "MITRE ATT&CK", ID: id, Title: title, URL: attackURL + path + "/"}
}

// Titles below were checked against the official sites on 2026-12-24.
var (
	cisEncrypt    = cis("3.10", "Encrypt Sensitive Data in Transit")
	cisManage     = cis("4.6", "Securely Manage Enterprise Assets and Software")
	cisDisable    = cis("4.8", "Uninstall or Disable Unnecessary Services on Enterprise Assets and Software")
	cisSecureMgmt = cis("12.6", "Use of Secure Network Management and Communication Protocols")

	attRemote    = attack("T1021", "Remote Services")
	attRDP       = attack("T1021.001", "Remote Services: Remote Desktop Protocol")
	attSMB       = attack("T1021.002", "Remote Services: SMB/Windows Admin Shares")
	attSSH       = attack("T1021.004", "Remote Services: SSH")
	attVNC       = attack("T1021.005", "Remote Services: VNC")
	attSniff     = attack("T1040", "Network Sniffing")
	attDiscovery = attack("T1046", "Network Service Discovery")
	attAITM      = attack("T1557", "Adversary-in-the-Middle")
	attDatabase  = attack("T1213.006", "Data from Information Repositories: Databases")
	attContainer = attack("T1610", "Deploy Container")
)

func ofKind(k kind) func(model.Host, []observed) []observed {
	return where(func(o observed) bool { return o.kind == k })
}

func unencrypted(k kind) func(model.Host, []observed) []observed {
	return where(func(o observed) bool { return o.kind == k && !o.encrypted() })
}

func where(keep func(observed) bool) func(model.Host, []observed) []observed {
	return func(_ model.Host, all []observed) []observed {
		var out []observed
		for _, o := range all {
			if keep(o) {
				out = append(out, o)
			}
		}
		return out
	}
}

func sshVersion(o observed, prefix string) bool {
	return o.kind == kindSSH && strings.HasPrefix(strings.TrimSpace(o.Banner), prefix)
}

var rules = []Rule{
	{
		ID: "LL-001", Title: "Telnet remote login is reachable", Severity: model.High,
		Why:        "Telnet sends everything, including any password typed into it, without encryption. Anyone able to watch the traffic can read it.",
		Fix:        "Turn off Telnet in the device settings and use SSH instead. If the device offers only Telnet, block port 23 to it or replace it.",
		References: []model.Reference{cisManage, cisSecureMgmt, attSniff},
		match:      unencrypted(kindTelnet),
	},
	{
		ID: "LL-002", Title: "FTP file transfer is reachable", Severity: model.Medium,
		Why:        "Plain FTP sends logins and files without encryption. Some servers can upgrade to TLS after connecting, which this scan does not test.",
		Fix:        "Switch to SFTP, or require TLS in the FTP server settings. Turn FTP off if nobody uses it.",
		References: []model.Reference{cisEncrypt, cisDisable, attSniff},
		match:      unencrypted(kindFTP),
	},
	{
		ID: "LL-003", Title: "Windows file sharing (SMB) is reachable", Severity: model.Low,
		Why:        "File sharing is often intentional at home, but any device on the network can try to connect, and intruders commonly use SMB to move between computers.",
		Fix:        "Turn file sharing off where it is not needed. Where it is, require a password on every share, disable SMB version 1 and keep the system updated.",
		References: []model.Reference{cisDisable, attSMB},
		match:      ofKind(kindSMB),
	},
	{
		ID: "LL-004", Title: "Remote Desktop (RDP) is reachable", Severity: model.Medium,
		Why:        "Remote Desktop gives full control of a computer to anyone who can sign in, so every device on the network can attempt a login.",
		Fix:        "Turn Remote Desktop off if unused. Otherwise require Network Level Authentication, use a strong password, limit which addresses may connect, and never forward the port on the router.",
		References: []model.Reference{cisDisable, attRDP},
		match:      ofKind(kindRDP),
	},
	{
		ID: "LL-005", Title: "VNC screen sharing is reachable", Severity: model.Medium,
		Why:        "VNC lets a remote person see and control the screen. Many VNC servers rely on one short password and do not encrypt the session.",
		Fix:        "Turn VNC off if unused. Otherwise set a strong password and reach it only through an SSH tunnel or VPN.",
		References: []model.Reference{cisDisable, attVNC},
		match:      ofKind(kindVNC),
	},
	databaseRule("LL-006", "MySQL or MariaDB", kindMySQL, model.Medium,
		"A database normally needs to be reached only by the application that uses it. Leaving it open to the network allows password guessing from any device.",
		"Set bind-address to 127.0.0.1 in the server configuration, or allow only the application's address through the firewall."),
	databaseRule("LL-007", "PostgreSQL", kindPostgres, model.Medium,
		"A database normally needs to be reached only by the application that uses it. Leaving it open to the network allows password guessing from any device.",
		"Set listen_addresses to 'localhost' in postgresql.conf, and restrict pg_hba.conf to the addresses that need access."),
	databaseRule("LL-008", "MongoDB", kindMongo, model.High,
		"MongoDB does not require a login until access control is switched on. This scan did not test whether a login is required here, so it needs checking.",
		"Set net.bindIp to 127.0.0.1, or limit access with a firewall, and set security.authorization to enabled."),
	databaseRule("LL-009", "Redis", kindRedis, model.High,
		"Redis is designed for trusted networks and has no password until one is configured. This scan did not test whether a password is required here, so it needs checking.",
		"Bind Redis to 127.0.0.1, keep protected-mode on, and set up a password or ACL users."),
	databaseRule("LL-010", "Elasticsearch", kindElasticsearch, model.High,
		"Older Elasticsearch releases shipped with login disabled by default. This scan did not test whether a login is required here, so it needs checking.",
		"Set network.host to a loopback address, or limit access with a firewall, and make sure xpack.security.enabled is true."),
	{
		ID: "LL-011", Title: "Docker control API is reachable without TLS", Severity: model.Critical,
		Why:        "The plain Docker API has no login of its own. Whoever can use it can start containers, which usually amounts to full control of the machine.",
		Fix:        "Remove the tcp:// address from the Docker daemon's hosts setting and use the local socket, or connect over SSH. If remote access is essential, require TLS client certificates.",
		References: []model.Reference{cisManage, cisDisable, attContainer},
		match:      unencrypted(kindDocker),
	},
	{
		ID: "LL-012", Title: "Router web page is served without encryption", Severity: model.Medium,
		Why:        "If this page is used to sign in to the router, the password crosses the network unencrypted. The scan did not check whether the page redirects to HTTPS.",
		Fix:        "Enable HTTPS-only management in the router settings, use a unique administrator password and turn off management from the internet.",
		References: []model.Reference{cisManage, cisSecureMgmt, attSniff, attAITM},
		match: func(h model.Host, all []observed) []observed {
			if !h.Gateway {
				return nil
			}
			return unencrypted(kindWeb)(h, all)
		},
	},
	{
		ID: "LL-013", Title: "SSH is running on a non-standard port", Severity: model.Info,
		Why:        "This is often deliberate and is not a weakness. It is listed because an SSH server nobody remembers setting up deserves a look.",
		Fix:        "Confirm you set this up. If so, prefer key-based login and disable password login; if not, find out which program opened it.",
		References: []model.Reference{attSSH},
		match:      where(func(o observed) bool { return o.kind == kindSSH && o.Port != 22 }),
	},
	{
		ID: "LL-014", Title: "SSH server offers the obsolete protocol 1", Severity: model.High,
		Why:        "SSH protocol 1 has known design weaknesses and was replaced by protocol 2. A server announcing it is usually very old or misconfigured.",
		Fix:        "Allow only protocol 2 in the SSH server settings, or update the device. Replace it if the maker no longer provides updates.",
		References: []model.Reference{cisManage, cisSecureMgmt},
		match:      where(func(o observed) bool { return sshVersion(o, "SSH-1.") }),
		severity: func(_ model.Host, matched []observed) model.Severity {
			// "1.99" means protocol 2 is available with fallback to 1.
			for _, o := range matched {
				if !sshVersion(o, "SSH-1.99") {
					return model.High
				}
			}
			return model.Medium
		},
	},
	{
		ID: "LL-015", Title: "UPnP service is reachable", Severity: model.Low,
		Why:        "UPnP lets devices configure each other without a login. On a router it may let any program on the network open ports to the internet.",
		Fix:        "Turn UPnP off in the device or router settings unless something such as a game console needs it, then review the router's port forwarding list.",
		References: []model.Reference{cisDisable},
		match:      ofKind(kindUPnP),
		severity: func(h model.Host, _ []observed) model.Severity {
			if h.Gateway {
				return model.Medium
			}
			return model.Low
		},
	},
	{
		ID: "LL-016", Title: "MQTT smart-home messaging is not encrypted", Severity: model.Medium,
		Why:        "MQTT carries smart-home readings and commands. Without TLS, other devices able to watch the traffic can read them along with any login.",
		Fix:        "Enable TLS on the broker (normally port 8883), require a username and password, and close port 1883.",
		References: []model.Reference{cisEncrypt, attSniff},
		match:      unencrypted(kindMQTT),
	},
	{
		ID: "LL-017", Title: "Printer service is reachable", Severity: model.Low,
		Why:        "Printers are meant to be reachable, but they are rarely updated, and an open print port usually accepts jobs from any device on the network.",
		Fix:        "Install firmware updates, set an administrator password, and turn off printing protocols you do not use.",
		References: []model.Reference{cisDisable},
		match:      ofKind(kindPrinter),
	},
	{
		ID: "LL-018", Title: "Open port with an unidentified service", Severity: model.Info,
		Why:        "Lanlord could not tell what is listening. That is common for proprietary devices, but you should know what each open port is for.",
		Fix:        "Check the device's manual or settings for this port. On a computer, list listening programs with lsof or netstat, and close what you do not need.",
		References: []model.Reference{cisDisable},
		match:      ofKind(kindUnidentified),
	},
	{
		ID: "LL-019", Title: "Device has unusually many open ports", Severity: model.Low,
		Why:        "Each listening service is one more thing to update and secure. A high count can be normal for a server but is unusual for most home devices.",
		Fix:        "Go through the listed ports and turn off services you do not use.",
		References: []model.Reference{cisDisable, attDiscovery},
		match: func(_ model.Host, all []observed) []observed {
			if len(all) < manyPorts {
				return nil
			}
			return all
		},
		evidence: portCountEvidence,
	},
	{
		ID: "LL-020", Title: "Legacy remote shell service is reachable", Severity: model.High,
		Why:        "The rlogin, rsh and rexec services date from before encrypted remote access. They send data unencrypted, and some setups trust a computer by its address alone.",
		Fix:        "Disable the rlogin, rsh and rexec services and use SSH instead.",
		References: []model.Reference{cisManage, cisDisable, attRemote},
		match:      unencrypted(kindRServices),
	},
}

func databaseRule(id, name string, k kind, sev model.Severity, why, fix string) Rule {
	return Rule{
		ID: id, Title: name + " database is reachable", Severity: sev, Why: why, Fix: fix,
		References: []model.Reference{cisDisable, attDatabase},
		match:      ofKind(k),
	}
}

// Rules returns the metadata of every rule in ID order. The result is a copy.
func Rules() []Rule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].References = slices.Clone(out[i].References)
	}
	return out
}
