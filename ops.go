package main

import (
	"context"
	"log"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
)

// newMetrics is what the ID_METRICS_LISTEN listener shows: the requests by route, never by path.
func (s *server) newMetrics() *metrics.Registry {
	return metrics.New("id", version)
}

// health says whether what the app depends on answers, for /metrics.
func health(deps map[string]func(context.Context) error) func(context.Context) api.Health {
	return func(ctx context.Context) api.Health {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		h := api.Health{App: "id", Version: version, Checks: map[string]api.Check{}}
		for name, ping := range deps {
			h.Checks[name] = api.Check{Status: api.StatusOK, At: api.Time(time.Now())}
			if err := ping(ctx); err != nil {
				log.Printf("health: %s: %v", name, err)
				h.Checks[name] = api.Check{Status: api.StatusDown}
			}
		}
		return h
	}
}
