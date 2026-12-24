package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const saveTimeout = 30 * time.Second

var (
	errBusy         = errors.New("a scan is already running")
	errShuttingDown = errors.New("the server is shutting down")
)

// scanJob is one run. id and err are written before ready is closed and only
// read after it, so they need no lock.
type scanJob struct {
	cancel context.CancelFunc
	ready  chan struct{} // closed when the scan has an ID or failed to start
	id     string
	err    error
}

// knownID returns the scan ID, or "" before the scan has announced itself.
func (j *scanJob) knownID() string {
	select {
	case <-j.ready:
		return j.id
	default:
		return ""
	}
}

// runner allows one scan at a time. Scans use the runner's context, not the
// request's, so closing the browser tab does not stop one.
type runner struct {
	ctx     context.Context
	stop    context.CancelFunc
	scanner model.Scanner
	store   dataStore
	hub     *hub
	wg      sync.WaitGroup

	mu      sync.Mutex
	current *scanJob
	closed  bool
}

func newRunner(sc model.Scanner, st dataStore, h *hub) *runner {
	ctx, stop := context.WithCancel(context.Background())
	return &runner{ctx: ctx, stop: stop, scanner: sc, store: st, hub: h}
}

func (r *runner) start(target string) (*scanJob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errShuttingDown
	}
	if r.current != nil {
		return nil, errBusy
	}
	ctx, cancel := context.WithCancel(r.ctx)
	job := &scanJob{cancel: cancel, ready: make(chan struct{})}
	r.current = job
	r.wg.Go(func() {
		defer cancel()
		r.run(ctx, job, target)
	})
	return job, nil
}

func (r *runner) run(ctx context.Context, job *scanJob, target string) {
	begin := func(id string) {
		if job.id == "" && id != "" {
			job.id = id
			close(job.ready)
		}
	}
	emit := func(ev model.Event) {
		// The scanner says "finished" before the result is saved. Passing that
		// on would make browsers refetch data that is not there yet, so finish
		// always sends the last event. A failure event also must not count as
		// the scan having begun, or a rejected target would be answered with 202.
		if ev.Type == model.EventFinished || ev.Type == model.EventFailed {
			return
		}
		if ev.Host != nil {
			host := cleanHost(*ev.Host)
			ev.Host = &host
		}
		r.hub.publish(ev)
		begin(ev.ScanID)
	}

	scan, err := r.scanner.Scan(ctx, model.ScanOptions{Target: target}, emit)
	if err == nil && scan == nil {
		err = errors.New("the scanner returned no result")
	}
	if err == nil {
		begin(scan.ID)
		// A finished scan is worth keeping even if shutdown starts right now.
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
		_, err = r.store.SaveScan(saveCtx, cleanScan(scan))
		cancel()
		if err != nil {
			slog.Error("save scan", "scan", job.id, "err", err)
			err = errors.New("the scan finished but could not be saved")
		}
	}
	r.finish(job, scan, err)
}

// finish frees the slot and announces the result under one lock. Otherwise a
// new scan could start in between and its first event overtake this last one.
func (r *runner) finish(job *scanJob, scan *model.Scan, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current = nil

	if job.id == "" {
		// Nobody has heard of this scan; the POST request reports the error.
		job.err = err
		close(job.ready)
		return
	}
	ev := model.Event{Type: model.EventFinished, ScanID: job.id, At: time.Now()}
	switch {
	case errors.Is(err, context.Canceled):
		ev.Type, ev.Error = model.EventFailed, "scan cancelled"
	case err != nil:
		ev.Type, ev.Error = model.EventFailed, cleanText(err.Error(), maxText)
	default:
		ev.Done, ev.Total = len(scan.Hosts), len(scan.Hosts)
	}
	r.hub.publish(ev)
}

// status returns whether a scan is running and its ID, which is empty for the
// moment between accepting a scan and its first event.
func (r *runner) status() (bool, string) {
	r.mu.Lock()
	job := r.current
	r.mu.Unlock()
	if job == nil {
		return false, ""
	}
	return true, job.knownID()
}

// cancel stops the running scan, if any, and returns its ID.
func (r *runner) cancel() (id string, running bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return "", false
	}
	r.current.cancel()
	return r.current.knownID(), true
}

// shutdown cancels the running scan and waits until any save has completed,
// so the caller can close the database safely.
func (r *runner) shutdown() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.stop()
	r.wg.Wait()
}
