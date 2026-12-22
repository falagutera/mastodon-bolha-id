package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The probes, and the numbers: /metrics is never on the app's own port, and what its listener
// shows has routes and check names, never a path.
func TestProbesAndMetrics(t *testing.T) {
	s := unitServer(t)
	var down atomic.Bool
	ping := func(context.Context) error {
		if down.Load() {
			return errors.New("connection refused")
		}
		return nil
	}
	s.probes.Check("database", ping)
	m := s.newMetrics()
	h := m.HTTP(s.routes())
	want := func(path string, code int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != code {
			t.Errorf("%s: %d, want %d", path, rec.Code, code)
		}
		if strings.Contains(rec.Body.String(), "refused") {
			t.Errorf("%s says why it is not ready", path)
		}
	}
	want("/livez", 200)
	want("/readyz", 200)
	want("/healthz", 200)
	want("/metrics", 404)
	want("/no-such-page/xyz", 404)
	down.Store(true)
	time.Sleep(1100 * time.Millisecond) // /readyz repeats an answer for a second
	want("/readyz", 503)
	want("/livez", 200) // a restart would not bring the database back
	want("/healthz", 503)
	show := func() string {
		var b bytes.Buffer
		if err := m.Write(t.Context(), &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	m.Health(health(map[string]func(context.Context) error{"database": ping}))
	got := show()
	for _, w := range []string{
		`app_info{app="id"`,
		`http_requests_total{method="GET",route="/readyz",code="503"} 1`,
		`app_health_status{check="database"} 2`,
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in:\n%s", w, got)
		}
	}
	if strings.Contains(got, "no-such-page") || strings.Contains(got, "refused") {
		t.Error("a path or an error's text reached the metrics")
	}
}
