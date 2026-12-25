package store

import (
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// One device can hold two addresses, so two hosts may share a device ID.
func TestTwoAddressesOneDevice(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const mac = "b8:27:eb:00:00:09"
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for i, id := range []string{"a", "b", "c"} {
		scan := &model.Scan{ID: id, Target: "192.168.1.0/24", StartedAt: at.Add(time.Duration(i) * time.Hour), FinishedAt: at.Add(time.Duration(i)*time.Hour + time.Minute),
			Ports: []int{22}, Hosts: []model.Host{
				{IP: "192.168.1.10", MAC: mac, Services: []model.Service{}}, {IP: "192.168.1.11", MAC: mac, Services: []model.Service{}},
			}}
		changes, err := st.SaveScan(t.Context(), scan)
		if err != nil || len(changes) != 0 {
			t.Fatalf("scan %s: %v, %+v", id, err, changes)
		}
	}
	devices, err := st.ListDevices(t.Context())
	if err != nil || len(devices) != 1 {
		t.Errorf("%d devices, %v; want one", len(devices), err)
	}
}
