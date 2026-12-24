// Package checks turns a scan into findings and a letter grade. It sees only
// what the scan recorded and never touches the network, so the same scan
// always produces the same result.
package checks

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/6kCraze/lanlord/internal/model"
)

// severities is ordered from least to most severe.
var severities = []model.Severity{model.Info, model.Low, model.Medium, model.High, model.Critical}

// weight is the number of points one finding of each severity costs.
var weight = map[model.Severity]int{
	model.Info: 0, model.Low: 2, model.Medium: 7, model.High: 20, model.Critical: 40,
}

const (
	// ruleCap limits one rule to this many times its heaviest finding.
	ruleCap = 2
	// The highest scores that still earn a D and a C.
	criticalCeiling = 69
	highCeiling     = 79
	// maxRuleReasons keeps the explanation short enough to read.
	maxRuleReasons = 5
)

// Evaluate applies every rule to every host and grades the result.
//
// Each rule yields at most one finding per host, listing all matching ports.
// A match resting only on a port number is reported one severity level lower
// than a match on the detected service, because it is weaker evidence.
//
// Scoring:
//
//	points(finding) = critical 40, high 20, medium 7, low 2, info 0
//	penalty(rule)   = min(sum of its points, 2 x its heaviest finding)
//	score           = max(0, 100 - sum of all rule penalties)
//	score           = min(score, 69) if there is any critical finding
//	score           = min(score, 79) if there is any high finding
//	letter          = A 90+, B 80+, C 70+, D 60+, otherwise F
//
// The ceilings act on the score, so the letter and the number always agree.
// A scan without hosts gets "-" and a score of 0: nothing was measured.
func Evaluate(scan *model.Scan) model.Grade { return EvaluateWith(scan, nil) }

// EvaluateWith is Evaluate with the user's policy applied before scoring. A nil
// policy changes nothing.
func EvaluateWith(scan *model.Scan, policy *Policy) model.Grade {
	grade := model.Grade{
		Letter:   "-",
		Reasons:  []string{},
		Counts:   make(map[model.Severity]int, len(severities)),
		Findings: []model.Finding{},
		Accepted: []model.Finding{},
	}
	for _, s := range severities {
		grade.Counts[s] = 0
	}
	if scan == nil || len(scan.Hosts) == 0 {
		grade.Reasons = append(grade.Reasons, "No devices were found, so there is nothing to grade.")
		return grade
	}

	for _, host := range scan.Hosts {
		grade.Findings = append(grade.Findings, evaluateHost(host)...)
	}
	var notes []string
	grade.Findings, grade.Accepted, notes = policy.apply(grade.Findings, scan.FinishedAt)
	slices.SortStableFunc(grade.Findings, compareFindings)
	slices.SortStableFunc(grade.Accepted, compareFindings)
	for _, f := range grade.Findings {
		grade.Counts[f.Severity]++
	}
	grade.Score, grade.Reasons = score(grade.Findings, grade.Counts)
	if n := len(grade.Accepted); n > 0 {
		grade.Reasons = append(grade.Reasons, fmt.Sprintf("%s accepted by your policy and not scored.", count(n, "finding")))
	}
	grade.Reasons = append(grade.Reasons, notes...)
	grade.Letter = letter(grade.Score)
	return grade
}

func evaluateHost(host model.Host) []model.Finding {
	var services []observed
	for _, s := range host.Services {
		if s.State == model.StateOpen || s.State == "" {
			services = append(services, classify(s))
		}
	}
	// Sorting here keeps evidence stable even if a caller did not sort.
	slices.SortStableFunc(services, func(a, b observed) int { return cmp.Compare(a.Port, b.Port) })

	var findings []model.Finding
	for _, r := range rules {
		matched := r.match(host, services)
		if len(matched) == 0 {
			continue
		}
		f := model.Finding{
			RuleID: r.ID, Title: r.Title, Severity: r.Severity,
			DeviceID: host.DeviceID(), IP: host.IP, Port: matched[0].Port,
			Why: r.Why, Fix: r.Fix, References: slices.Clone(r.References),
		}
		if r.severity != nil {
			f.Severity = r.severity(host, matched)
		}
		if r.evidence != nil {
			f.Port = 0 // the finding is about the host, not one port
			f.Evidence = r.evidence(matched)
		} else {
			f.Evidence = serviceEvidence(matched)
			if portOnly(matched) {
				f.Title += " (unconfirmed, based on port number)"
				f.Severity = oneLower(f.Severity)
			}
		}
		findings = append(findings, f)
	}
	return findings
}

// portOnly reports whether a claim about what the services are rests entirely
// on port numbers. Unidentified services make no such claim.
func portOnly(matched []observed) bool {
	return !slices.ContainsFunc(matched, func(o observed) bool {
		return o.confirmed || o.kind == kindUnidentified
	})
}

func oneLower(s model.Severity) model.Severity {
	return severities[max(0, slices.Index(severities, s)-1)]
}

func serviceEvidence(matched []observed) string {
	parts := make([]string, len(matched))
	for i, o := range matched {
		var b strings.Builder
		fmt.Fprintf(&b, "TCP port %d is open", o.Port)
		switch {
		case o.confirmed:
			fmt.Fprintf(&b, " and was identified as %s", printable(o.Name))
		case o.kind == kindUnidentified:
			b.WriteString(" and the service could not be identified")
		default:
			assumed := string(o.kind)
			if o.Guessed {
				assumed = printable(o.Name)
			}
			fmt.Fprintf(&b, "; %s is assumed from the port number", assumed)
		}
		if o.Banner != "" {
			// Quoting also escapes control and text-direction characters.
			fmt.Fprintf(&b, ", with the response %s", strconv.Quote(o.Banner))
		} else if o.Product != "" {
			fmt.Fprintf(&b, ", reporting itself as %s", strconv.Quote(strings.TrimSpace(o.Product+" "+o.Version)))
		}
		b.WriteByte('.')
		parts[i] = b.String()
	}
	return strings.Join(parts, " ")
}

func portCountEvidence(all []observed) string {
	ports := make([]string, len(all))
	for i, o := range all {
		ports[i] = strconv.Itoa(o.Port)
	}
	return fmt.Sprintf("%d open TCP ports were found: %s.", len(all), strings.Join(ports, ", "))
}

// printable drops characters that could disturb a terminal or reorder text.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if strconv.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

func compareFindings(a, b model.Finding) int {
	return cmp.Or(
		cmp.Compare(slices.Index(severities, b.Severity), slices.Index(severities, a.Severity)),
		cmp.Compare(a.RuleID, b.RuleID),
		compareIP(a.IP, b.IP),
		cmp.Compare(a.Port, b.Port),
		cmp.Compare(a.DeviceID, b.DeviceID),
	)
}

func compareIP(a, b string) int {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return cmp.Compare(a, b)
	}
	return x.Compare(y)
}

// rulePenalty is what one rule took off the score.
type rulePenalty struct {
	id, title string
	devices   int
	points    int
	capped    bool
}

func penalties(findings []model.Finding) []rulePenalty {
	var out []rulePenalty
	for _, r := range rules {
		p := rulePenalty{id: r.ID, title: r.Title}
		heaviest := 0
		for _, f := range findings {
			if f.RuleID == r.ID {
				p.devices++
				p.points += weight[f.Severity]
				heaviest = max(heaviest, weight[f.Severity])
			}
		}
		if limit := ruleCap * heaviest; p.points > limit {
			p.points, p.capped = limit, true
		}
		if p.points > 0 {
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b rulePenalty) int { return cmp.Compare(b.points, a.points) })
	return out
}

func score(findings []model.Finding, counts map[model.Severity]int) (int, []string) {
	reasons := []string{}
	total := 100
	deducted := penalties(findings)
	for i, p := range deducted {
		total -= p.points
		if i >= maxRuleReasons {
			continue
		}
		limit := ""
		if p.capped {
			limit = ", the most this rule can cost"
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s, minus %d points%s (%s).",
			p.title, count(p.devices, "device"), p.points, limit, p.id))
	}
	if extra := len(deducted) - maxRuleReasons; extra > 0 {
		points := 0
		for _, p := range deducted[maxRuleReasons:] {
			points += p.points
		}
		reasons = append(reasons, fmt.Sprintf("%s took off another %d points.", count(extra, "other rule"), points))
	}
	total = max(0, total)

	switch {
	case counts[model.Critical] > 0:
		total = min(total, criticalCeiling)
		reasons = append(reasons, "A critical finding limits the grade to D or lower.")
	case counts[model.High] > 0:
		total = min(total, highCeiling)
		reasons = append(reasons, "A high severity finding limits the grade to C or lower.")
	}
	if len(deducted) == 0 {
		reasons = append(reasons, "Nothing on the scanned ports cost any points.")
	}
	return total, reasons
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func letter(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	}
	return "F"
}
