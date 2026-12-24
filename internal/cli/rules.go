package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/6kCraze/lanlord/internal/checks"
	"github.com/6kCraze/lanlord/internal/model"
)

const policyFile = "policy.json"

// rules lists what Lanlord checks, so the IDs in a policy can be looked up.
func (a *app) rules(_ context.Context, args []string) error {
	if _, err := a.parse(a.flags("rules"), args, 0); err != nil {
		return err
	}
	s := newScreen(a.stdout, a.noColor)
	t := table{head: []string{"RULE", "SEVERITY", "CHECKS FOR"}}
	for _, r := range checks.Rules() {
		t.add(cell{r.ID, accent}, cell{string(r.Severity), s.severity(r.Severity)}, cell{r.Title, ""})
	}
	_, err := io.WriteString(a.stdout, heading(s, "Rules", "accept or re-rate them in "+policyFile)+t.print(s))
	return err
}

// loadPolicy returns the grading function for a policy file. With no path it
// uses policy.json in the data folder, if there is one. A broken policy is an
// error: carrying on without it would quietly change every grade.
func loadPolicy(path string) (func(*model.Scan) model.Grade, error) {
	optional := path == ""
	if optional {
		db, err := databasePath("")
		if err != nil {
			return checks.Evaluate, nil
		}
		path = filepath.Join(filepath.Dir(db), policyFile)
	}
	f, err := os.Open(path)
	if optional && errors.Is(err, fs.ErrNotExist) {
		return checks.Evaluate, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open policy: %w", err)
	}
	defer f.Close()
	policy, err := checks.ParsePolicy(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return func(scan *model.Scan) model.Grade { return checks.EvaluateWith(scan, policy) }, nil
}
