package store

import (
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// Found on a real network: a phone fell asleep between scans, and its ports
// were reported as closed, then as opened again.
func TestSleepingDevice(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sync := model.Service{Port: 62078, Protocol: "tcp", State: model.StateOpen, Name: "iphone-sync"}
	telnet := model.Service{Port: 23, Protocol: "tcp", State: model.StateOpen, Name: "telnet"}
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	steps := []struct {
		id       string
		silent   bool
		unknown  []int
		services []model.Service
		want     []model.ChangeKind
	}{
		{"awake", false, nil, []model.Service{sync}, nil},
		{"asleep", true, nil, nil, nil},
		{"still asleep", true, nil, nil, nil},
		{"awake again", false, nil, []model.Service{sync}, nil},
		{"asleep once more", true, nil, nil, nil},
		{"awake for a moment", false, []int{62078}, nil, nil},
		{"wakes with a new port", false, nil, []model.Service{telnet, sync}, []model.ChangeKind{model.PortOpened}},
		{"really closes one", false, nil, []model.Service{telnet}, []model.ChangeKind{model.PortClosed}},
	}
	for i, step := range steps {
		start := at.Add(time.Duration(i) * time.Hour)
		scan := &model.Scan{ID: step.id, Target: "192.168.1.0/24", StartedAt: start, FinishedAt: start.Add(time.Minute), Ports: []int{23, 62078},
			Hosts: []model.Host{{IP: "192.168.1.9", MAC: "da:a1:19:00:00:02", Silent: step.silent, Unanswered: step.unknown, Services: step.services}}}
		changes, err := st.SaveScan(t.Context(), scan)
		if err != nil {
			t.Fatal(err)
		}
		if len(changes) != len(step.want) || len(changes) > 0 && changes[0].Kind != step.want[0] {
			t.Errorf("%s: got %+v, want %v", step.id, changes, step.want)
		}
	}
}
