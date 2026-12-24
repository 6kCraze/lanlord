package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	clientBuffer    = 256
	maxClients      = 32
	heartbeatPeriod = 15 * time.Second
	sseWriteTimeout = 10 * time.Second
)

var errHubFull = errors.New("too many live connections")

// hub fans scan events out to browsers. It also remembers the running scan's
// events, so a page opened halfway through can draw what was already found.
type hub struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
	closed  bool

	// Snapshot of the running scan. Only the newest message per host is kept,
	// which bounds the size by the network size, not the number of events.
	started  []byte
	progress []byte
	hosts    map[string][]byte
	order    []string // host keys in discovery order
}

func newHub() *hub {
	return &hub{clients: map[chan []byte]struct{}{}, hosts: map[string][]byte{}}
}

// publish never blocks. A client whose buffer is full is disconnected rather
// than skipped: the browser reconnects and gets a fresh snapshot, whereas a
// silently dropped event would leave its map wrong.
func (h *hub) publish(ev model.Event) {
	msg, err := json.Marshal(ev)
	if err != nil {
		slog.Error("encode event", "err", err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.remember(ev, msg)
	for c := range h.clients {
		select {
		case c <- msg:
		default:
			h.drop(c)
		}
	}
}

func (h *hub) remember(ev model.Event, msg []byte) {
	switch ev.Type {
	case model.EventStarted:
		h.reset()
		h.started = msg
	case model.EventProgress:
		h.progress = msg
	case model.EventHostFound, model.EventHostDone:
		if ev.Host == nil {
			return
		}
		key := ev.Host.IP
		if _, seen := h.hosts[key]; !seen {
			h.order = append(h.order, key)
		}
		h.hosts[key] = msg
	case model.EventFinished, model.EventFailed:
		h.reset()
	}
}

func (h *hub) reset() {
	h.started, h.progress, h.order = nil, nil, nil
	clear(h.hosts)
}

// drop removes a client. Callers hold h.mu; only drop closes the channel, and
// only while the client is still registered, so it is closed exactly once.
func (h *hub) drop(c chan []byte) {
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c)
	}
}

// subscribe registers a client and returns the snapshot under one lock, so no
// event can fall between the two or be delivered twice.
func (h *hub) subscribe() (chan []byte, [][]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, nil, errShuttingDown
	}
	if len(h.clients) >= maxClients {
		return nil, nil, errHubFull
	}
	c := make(chan []byte, clientBuffer)
	h.clients[c] = struct{}{}

	var snapshot [][]byte
	if h.started != nil {
		snapshot = append(snapshot, h.started)
	}
	for _, key := range h.order {
		snapshot = append(snapshot, h.hosts[key])
	}
	if h.progress != nil {
		snapshot = append(snapshot, h.progress)
	}
	return c, snapshot, nil
}

func (h *hub) unsubscribe(c chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop(c)
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for c := range h.clients {
		h.drop(c)
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	client, snapshot, err := s.hub.subscribe()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer s.hub.unsubscribe(client)

	rc := http.NewResponseController(w)
	// The server-wide timeouts would cut the stream. The read deadline matters
	// too: when it passes, net/http cancels the request context.
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
	send := func(prefix string, msg []byte) bool {
		// A deadline per write, so a stalled browser cannot pin this goroutine.
		if err := rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := w.Write([]byte(prefix + string(msg) + "\n\n")); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if !send("retry: 2000", nil) {
		return
	}
	for _, msg := range snapshot {
		if !send("data: ", msg) {
			return
		}
	}

	heartbeat := time.NewTicker(s.heartbeat)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-client:
			if !ok || !send("data: ", msg) {
				return
			}
		case <-heartbeat.C:
			// Without this, a vanished client is only noticed at the next scan.
			if !send(": heartbeat", nil) {
				return
			}
		}
	}
}
