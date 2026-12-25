// Package model holds the data types shared by every Lanlord package.
// It has no dependencies on the rest of the program.
package model

import (
	"context"
	"slices"
	"time"
)

// Port states. Only open ports are recorded in a Host.
const StateOpen = "open"

// Service is one open port on a host and what appears to be listening there.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp"
	State    string `json:"state"`
	Name     string `json:"name"`              // "ssh", "http", ... or "unknown"
	Guessed  bool   `json:"guessed"`           // Name came from the port number, not from a probe
	Product  string `json:"product,omitempty"` // "OpenSSH"
	Version  string `json:"version,omitempty"` // "9.6"
	Banner   string `json:"banner,omitempty"`  // sanitized, printable, max 256 bytes
	TLS      bool   `json:"tls"`
}

// Host is one device as seen by a single scan.
type Host struct {
	IP        string  `json:"ip"`
	MAC       string  `json:"mac,omitempty"` // lower case, colon separated, zero padded
	RandomMAC bool    `json:"random_mac"`    // locally administered address
	Vendor    string  `json:"vendor,omitempty"`
	Hostname  string  `json:"hostname,omitempty"`
	Gateway   bool    `json:"gateway"`
	LatencyMS float64 `json:"latency_ms"`
	// Silent means no TCP attempt got any answer, not even a refusal: the
	// device is asleep or firewalled, so its ports are unknown, not closed.
	Silent bool `json:"silent"`
	// Unanswered lists the ports that neither opened nor refused, for the same
	// reason. Phones doze off in the middle of a scan. Empty when Silent.
	Unanswered []int     `json:"unanswered,omitempty"`
	Services   []Service `json:"services"` // sorted by port, never nil
}

// Unknown reports whether the scan failed to learn the state of a port it tried.
func (h Host) Unknown(port int) bool { return h.Silent || slices.Contains(h.Unanswered, port) }

// DeviceID identifies a device across scans: "mac:<mac>" when the MAC is
// known, otherwise "ip:<ip>".
func (h Host) DeviceID() string {
	if h.MAC != "" {
		return "mac:" + h.MAC
	}
	return "ip:" + h.IP
}

// Scan is the complete result of one run.
type Scan struct {
	ID         string    `json:"id"`
	Target     string    `json:"target"` // CIDR or single IP
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Ports      []int     `json:"ports"` // ports probed; needed to diff fairly
	Hosts      []Host    `json:"hosts"` // sorted by numeric IP, never nil
}

// Device is the long-lived record of a host across scans.
type Device struct {
	ID        string    `json:"id"`
	Label     string    `json:"label,omitempty"` // name chosen by the user
	Trusted   bool      `json:"trusted"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Online    bool      `json:"online"` // present in the latest scan of its target
	Host      Host      `json:"host"`   // most recent observation
}

type ChangeKind string

const (
	DeviceJoined   ChangeKind = "device_joined" // never seen before
	DeviceReturned ChangeKind = "device_returned"
	DeviceLeft     ChangeKind = "device_left"
	PortOpened     ChangeKind = "port_opened"
	PortClosed     ChangeKind = "port_closed"
	ServiceChanged ChangeKind = "service_changed"
	IPChanged      ChangeKind = "ip_changed"
)

// Change is one difference between two consecutive scans of a target.
type Change struct {
	ID       int64      `json:"id"`
	ScanID   string     `json:"scan_id"`
	At       time.Time  `json:"at"`
	Kind     ChangeKind `json:"kind"`
	DeviceID string     `json:"device_id"`
	IP       string     `json:"ip"`
	Port     int        `json:"port,omitempty"`
	Before   string     `json:"before,omitempty"`
	After    string     `json:"after,omitempty"`
	Summary  string     `json:"summary"` // plain English sentence
}

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Reference points at an external framework entry.
type Reference struct {
	Framework string `json:"framework"` // "CIS Controls v8" or "MITRE ATT&CK"
	ID        string `json:"id"`
	Title     string `json:"title"`
	URL       string `json:"url"`
}

// Finding is one security observation about one host.
type Finding struct {
	RuleID     string      `json:"rule_id"` // "LL-001"
	Title      string      `json:"title"`
	Severity   Severity    `json:"severity"`
	DeviceID   string      `json:"device_id"`
	IP         string      `json:"ip"`
	Port       int         `json:"port,omitempty"`
	Evidence   string      `json:"evidence"`
	Why        string      `json:"why"`
	Fix        string      `json:"fix"`
	References []Reference `json:"references"`     // never nil
	Note       string      `json:"note,omitempty"` // set when the user's policy changed this finding
}

// Grade summarizes the findings of a scan.
type Grade struct {
	Letter   string           `json:"letter"` // A, B, C, D, F; "-" when no hosts
	Score    int              `json:"score"`  // 0 to 100
	Reasons  []string         `json:"reasons"`
	Counts   map[Severity]int `json:"counts"`
	Findings []Finding        `json:"findings"` // most severe first, never nil
	Accepted []Finding        `json:"accepted"` // accepted by the policy, not scored, never nil
}

type EventType string

const (
	EventStarted   EventType = "scan_started"
	EventHostFound EventType = "host_found" // Host has no services yet
	EventHostDone  EventType = "host_done"  // Host is complete
	EventProgress  EventType = "progress"
	EventFinished  EventType = "scan_finished"
	EventFailed    EventType = "scan_failed"
)

// Event reports live scan progress.
type Event struct {
	Type   EventType `json:"type"`
	ScanID string    `json:"scan_id"`
	At     time.Time `json:"at"`
	Phase  string    `json:"phase,omitempty"` // "discovery" or "services"
	Done   int       `json:"done"`
	Total  int       `json:"total"`
	Host   *Host     `json:"host,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// ScanOptions configures a scan. Zero values mean defaults.
type ScanOptions struct {
	Target      string        `json:"target"`
	Ports       []int         `json:"ports,omitempty"`
	Concurrency int           `json:"concurrency,omitempty"`
	RatePerSec  int           `json:"rate_per_sec,omitempty"`
	Timeout     time.Duration `json:"-"`
	AllowPublic bool          `json:"-"` // CLI only; never settable over HTTP
}

// Scanner is implemented by the real scanner and the demo scanner. emit may
// be nil. Calls to emit are serialized. On cancellation it returns ctx.Err()
// and no scan, so a partial result is never mistaken for a full one.
type Scanner interface {
	Scan(ctx context.Context, opts ScanOptions, emit func(Event)) (*Scan, error)
}
