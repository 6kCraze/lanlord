package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// Policy records decisions about findings, so that a risk somebody has looked
// at and accepted stops hiding the ones nobody has.
type Policy struct {
	Exceptions []Exception `json:"exceptions"`
}

// Exception accepts one rule's findings or changes their severity. A reason is
// mandatory: an exception nobody can explain later is just a blind spot.
type Exception struct {
	Rule     string         `json:"rule"`
	Device   string         `json:"device,omitempty"` // device ID or IP; empty means every device
	Accept   bool           `json:"accept,omitempty"`
	Severity model.Severity `json:"severity,omitempty"`
	Reason   string         `json:"reason"`
	Expires  string         `json:"expires,omitempty"` // last valid day, YYYY-MM-DD
}

const (
	maxPolicySize = 1 << 20
	maxReason     = 300
)

// ParsePolicy reads and validates a policy. It is strict, because a typo that
// was silently ignored would leave a false sense of what is being checked.
func ParsePolicy(r io.Reader) (*Policy, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPolicySize+1))
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if len(data) > maxPolicySize {
		return nil, errors.New("policy is larger than 1 MB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy is not valid: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("policy has text after the closing brace")
	}
	for i := range p.Exceptions {
		if err := p.Exceptions[i].validate(); err != nil {
			return nil, fmt.Errorf("policy exception %d: %w", i+1, err)
		}
	}
	return &p, nil
}

func (e *Exception) validate() error {
	e.Reason, e.Device = strings.TrimSpace(e.Reason), strings.ToLower(strings.TrimSpace(e.Device))
	switch {
	case !slices.ContainsFunc(rules, func(r Rule) bool { return r.ID == e.Rule }):
		return fmt.Errorf("unknown rule %q (run \"lanlord rules\" for the list)", e.Rule)
	case e.Reason == "":
		return errors.New("a reason is required")
	case len(e.Reason) > maxReason:
		return fmt.Errorf("the reason is longer than %d characters", maxReason)
	case e.Accept == (e.Severity != ""):
		return errors.New("set either \"accept\": true or a \"severity\"")
	case e.Severity != "" && !slices.Contains(severities, e.Severity):
		return fmt.Errorf("unknown severity %q", e.Severity)
	}
	if e.Expires != "" {
		if _, err := time.Parse(time.DateOnly, e.Expires); err != nil {
			return fmt.Errorf("expires must look like 2027-01-31, not %q", e.Expires)
		}
	}
	return nil
}

func (e Exception) covers(f model.Finding) bool {
	return e.Rule == f.RuleID && (e.Device == "" || e.Device == f.DeviceID || e.Device == f.IP)
}

// expired compares with the scan's date, not today's, so grading an old scan
// again gives the same answer.
func (e Exception) expired(at time.Time) bool {
	return e.Expires != "" && at.Format(time.DateOnly) > e.Expires
}

// apply returns the findings that still count, those accepted, and a sentence
// for every expired exception that would have mattered. The first matching
// exception wins, so specific ones belong before general ones.
func (p *Policy) apply(findings []model.Finding, at time.Time) (active, accepted []model.Finding, notes []string) {
	active, accepted = []model.Finding{}, []model.Finding{}
	if p == nil {
		return findings, accepted, nil
	}
	expired := make([]bool, len(p.Exceptions))
	for _, f := range findings {
		matched := slices.IndexFunc(p.Exceptions, func(e Exception) bool { return e.covers(f) && !e.expired(at) })
		if matched < 0 {
			for i, e := range p.Exceptions {
				expired[i] = expired[i] || e.covers(f)
			}
			active = append(active, f)
			continue
		}
		e := p.Exceptions[matched]
		if e.Accept {
			f.Note = "Accepted: " + e.Reason
			accepted = append(accepted, f)
			continue
		}
		if e.Severity != f.Severity {
			f.Note = fmt.Sprintf("Severity changed from %s to %s: %s", f.Severity, e.Severity, e.Reason)
			f.Severity = e.Severity
		}
		active = append(active, f)
	}
	for i, e := range p.Exceptions {
		if expired[i] {
			notes = append(notes, fmt.Sprintf("The exception for %s expired on %s, so its findings count again.", e.Rule, e.Expires))
		}
	}
	return active, accepted, notes
}
