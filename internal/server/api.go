package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/report"
	"github.com/6kCraze/lanlord/internal/scanner"
	"github.com/6kCraze/lanlord/internal/store"
)

const (
	maxBody         = 4 << 10
	scanListLimit   = 50
	overviewChanges = 12
	timelineChanges = 500
)

type statusResponse struct {
	Version       string `json:"version"`
	Demo          bool   `json:"demo"`
	DefaultTarget string `json:"default_target"`
	Scanning      bool   `json:"scanning"`
	ScanID        string `json:"scan_id"`
}

type overviewResponse struct {
	Scan    *model.Scan    `json:"scan"`
	Grade   model.Grade    `json:"grade"`
	Devices []model.Device `json:"devices"`
	Changes []model.Change `json:"changes"`
}

type scanResponse struct {
	Scan  *model.Scan `json:"scan"`
	Grade model.Grade `json:"grade"`
}

type deviceResponse struct {
	Device   *model.Device   `json:"device"`
	Findings []model.Finding `json:"findings"`
	Changes  []model.Change  `json:"changes"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	scanning, id := s.runner.status()
	writeJSON(w, http.StatusOK, statusResponse{
		Version: s.cfg.Version, Demo: s.cfg.Demo, DefaultTarget: s.cfg.DefaultTarget,
		Scanning: scanning, ScanID: id,
	})
}

// latestScan returns nil, without an error, when nothing was scanned yet.
func (s *Server) latestScan(r *http.Request) (*model.Scan, error) {
	scan, err := s.store.LatestScan(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return scan, err
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	scan, err := s.latestScan(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	devices, err := s.store.ListDevices(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	changes, err := s.store.ListChanges(r.Context(), overviewChanges)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	scan = withIdentities(scan, devices)
	writeJSON(w, http.StatusOK, overviewResponse{
		Scan: scan, Grade: s.gradeOf(scan), Devices: orEmpty(devices), Changes: orEmpty(changes),
	})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.store.ListScans(r.Context(), scanListLimit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list := make([]scanResponse, len(scans))
	for i := range scans {
		list[i] = scanResponse{Scan: &scans[i], Grade: s.gradeOf(&scans[i])}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": list})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	scan, err := s.store.GetScan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, scanResponse{Scan: scan, Grade: s.gradeOf(scan)})
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	// Only "target" is accepted. Unknown fields are an error, so sending
	// allow_public is refused loudly instead of being quietly ignored.
	var body struct {
		Target string `json:"target"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		target = s.cfg.DefaultTarget
	}
	// Checked here as well as in the scanner, so the private-networks-only
	// rule for HTTP does not depend on which Scanner is plugged in.
	if _, err := scanner.ValidateTarget(target, false); err != nil {
		writeError(w, http.StatusBadRequest, cleanText(err.Error(), maxText))
		return
	}

	job, err := s.runner.start(target)
	switch {
	case errors.Is(err, errBusy):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	select {
	case <-job.ready:
	case <-r.Context().Done():
		return // the browser left; the scan carries on
	}
	if job.err != nil {
		writeError(w, http.StatusBadRequest, cleanText(job.err.Error(), maxText))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": job.id})
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	id, running := s.runner.cancel()
	if !running {
		writeError(w, http.StatusNotFound, "no scan is running")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": id})
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	s.writeDevice(w, r, r.PathValue("id"))
}

func (s *Server) writeDevice(w http.ResponseWriter, r *http.Request, id string) {
	device, err := s.store.GetDevice(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	latest, err := s.latestScan(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	changes, err := s.store.ListChanges(r.Context(), timelineChanges)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	latest = withIdentities(latest, []model.Device{*device})
	// A device missing from the latest scan (offline, or on another network)
	// is judged by its own last observation.
	inLatest := latest != nil && slices.ContainsFunc(latest.Hosts, func(h model.Host) bool {
		return h.DeviceID() == id
	})
	if !inLatest {
		latest = &model.Scan{Target: device.Host.IP, Hosts: []model.Host{device.Host}}
	}
	findings := []model.Finding{}
	for _, f := range s.gradeOf(latest).Findings {
		if f.DeviceID == id {
			findings = append(findings, f)
		}
	}
	mine := []model.Change{}
	for _, c := range changes {
		if c.DeviceID == id {
			mine = append(mine, c)
		}
	}
	writeJSON(w, http.StatusOK, deviceResponse{Device: device, Findings: findings, Changes: mine})
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	// Pointers tell "not sent" from "set to empty", so the trust switch cannot
	// wipe a name, and the reverse.
	var body struct {
		Label   *string `json:"label"`
		Trusted *bool   `json:"trusted"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if err := s.updateDevice(r, id, body.Label, body.Trusted); err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeDevice(w, r, id)
}

func (s *Server) updateDevice(r *http.Request, id string, label *string, trusted *bool) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	device, err := s.store.GetDevice(r.Context(), id)
	if err != nil {
		return err
	}
	if label != nil {
		device.Label = cleanText(*label, maxLabel)
	}
	if trusted != nil {
		device.Trusted = *trusted
	}
	return s.store.UpdateDevice(r.Context(), id, device.Label, device.Trusted)
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	changes, err := s.store.ListChanges(r.Context(), timelineChanges)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": orEmpty(changes)})
}

func (s *Server) handleReportJSON(w http.ResponseWriter, r *http.Request) {
	s.writeReport(w, r, "report.json", "application/json; charset=utf-8", report.JSON)
}

func (s *Server) handleReportHTML(w http.ResponseWriter, r *http.Request) {
	s.writeReport(w, r, "report.html", "text/html; charset=utf-8", report.HTML)
}

func (s *Server) handleDevicesCSV(w http.ResponseWriter, r *http.Request) {
	s.writeReport(w, r, "devices.csv", "text/csv; charset=utf-8", report.DevicesCSV)
}

func (s *Server) handleFindingsCSV(w http.ResponseWriter, r *http.Request) {
	s.writeReport(w, r, "findings.csv", "text/csv; charset=utf-8", report.FindingsCSV)
}

func (s *Server) writeReport(w http.ResponseWriter, r *http.Request, name, contentType string,
	render func(io.Writer, report.Data) error) {
	data, err := s.reportData(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Rendered to memory first, so a failure is a clean 500 and not half a file.
	var buf bytes.Buffer
	if err := render(&buf, data); err != nil {
		s.fail(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", reportCSP)
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="lanlord-%s-%s"`,
		data.Scan.StartedAt.Format("2006-01-02-150405"), name))
	if _, err := w.Write(buf.Bytes()); err != nil {
		slog.Debug("send report", "err", err)
	}
}

func (s *Server) reportData(r *http.Request) (report.Data, error) {
	scan, err := s.store.GetScan(r.Context(), r.PathValue("id"))
	if err != nil {
		return report.Data{}, err
	}
	all, err := s.store.ListDevices(r.Context())
	if err != nil {
		return report.Data{}, err
	}
	changes, err := s.store.ListChanges(r.Context(), timelineChanges)
	if err != nil {
		return report.Data{}, err
	}
	scan = withIdentities(scan, all)
	data := report.Data{
		Scan: scan, Grade: s.gradeOf(scan), GeneratedAt: time.Now(),
		Devices: []model.Device{}, Changes: []model.Change{},
	}
	for _, d := range all {
		if belongsTo(d, scan) {
			data.Devices = append(data.Devices, d)
		}
	}
	for _, c := range changes {
		if c.ScanID == scan.ID {
			data.Changes = append(data.Changes, c)
		}
	}
	return data, nil
}

// belongsTo decides which devices a report on one scan mentions: those it saw,
// and those of the same network it missed, which the report lists as absent.
// The store holds every network ever scanned, so the rest are left out.
func belongsTo(d model.Device, scan *model.Scan) bool {
	unidentified := false
	for _, h := range scan.Hosts {
		if h.DeviceID() == d.ID {
			return true
		}
		if h.MAC == "" && h.IP == d.Host.IP {
			unidentified = true
		}
	}
	if unidentified {
		return false // it may be this very device, so do not call it absent
	}
	network, err := scanner.ValidateTarget(scan.Target, true)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(d.Host.IP)
	return err == nil && network.Contains(ip) && !d.FirstSeen.After(scan.FinishedAt)
}

// withIdentities fills in MAC addresses the scanner failed to learn but the
// store could work out. Otherwise findings would name the device "ip:X" while
// its record is "mac:Y". Equal timestamps prove the record was updated by this
// very scan, so a later owner of the same address is never mixed up with it.
func withIdentities(scan *model.Scan, devices []model.Device) *model.Scan {
	if scan == nil {
		return nil
	}
	out := *scan
	out.Hosts = slices.Clone(scan.Hosts)
	for i := range out.Hosts {
		h := &out.Hosts[i]
		if h.MAC != "" {
			continue
		}
		for _, d := range devices {
			if d.Host.MAC != "" && d.Host.IP == h.IP && d.LastSeen.Equal(scan.FinishedAt) {
				h.MAC, h.RandomMAC = d.Host.MAC, d.Host.RandomMAC
				if h.Vendor == "" {
					h.Vendor = d.Host.Vendor
				}
			}
		}
	}
	return &out
}

func (s *Server) gradeOf(scan *model.Scan) model.Grade {
	if scan == nil {
		scan = &model.Scan{}
	}
	return s.cfg.Evaluate(scan)
}

// orEmpty makes an empty list encode as [] instead of null.
func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// readJSON decodes a small, strict body and answers the request itself if it
// cannot.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		// Reading on also proves the whole body is within the limit.
		if _, extra := dec.Token(); extra == io.EOF {
			return true
		} else if extra != nil {
			err = extra
		} else {
			err = errors.New("unexpected data after the JSON object")
		}
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body is too large")
		return false
	}
	writeError(w, http.StatusBadRequest, "invalid request body: "+cleanText(err.Error(), maxText))
	return false
}

// fail maps a store error to a response. Details go to the log only, since
// they can contain file paths.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Context().Err() != nil {
		return // the client left; there is nobody to tell
	}
	slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error; see the server log")
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("write response", "err", err)
	}
}
