package api

import (
	"errors"
	"net/http"

	"github.com/wh3r3ar3you/uptimeforge/internal/failover"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
)

// listFailover is the spare IPs page: the panel's nodes with their pools.
func (s *Server) listFailover(w http.ResponseWriter, r *http.Request) {
	v, err := s.app.Failover(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putFailover(w http.ResponseWriter, r *http.Request) {
	var set failover.Settings
	if err := decode(r, &set); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.app.SetFailoverSettings(r.Context(), set); err != nil {
		s.fail(w, err)
		return
	}
	s.listFailover(w, r)
}

// runFailover measures a node's addresses now.
func (s *Server) runFailover(w http.ResponseWriter, r *http.Request) {
	if err := s.app.RunFailover(r.Context(), r.PathValue("node")); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"started": true})
}

// switchFailover moves the hosts from one address to another by hand.
func (s *Server) switchFailover(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	hosts, err := s.app.SwitchFailover(r.Context(), r.PathValue("node"), body.From, body.To)
	if err != nil && len(hosts) == 0 {
		if pe := (*remnawave.APIError)(nil); errors.As(err, &pe) {
			writeError(w, http.StatusBadGateway, err) // the admin needs the panel's own words
			return
		}
		s.fail(w, err)
		return
	}
	out := map[string]any{"hosts": hosts}
	if err != nil { // some moved, some did not
		out["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}
