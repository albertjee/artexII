package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const streamAudience = "artex-stream"

type streamTicketClaims struct {
	jwt.RegisteredClaims
	Path          string `json:"path"`
	BasicRevision string `json:"basic_revision"`
	SessionUntil  int64  `json:"session_until"`
}

func isAdminStream(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	id, ok := strings.CutPrefix(r.URL.Path, "/api/side-questions/")
	id, end := strings.CutSuffix(id, "/events")
	return ok && end && id != "" && !strings.Contains(id, "/")
}

func adminStreamTarget(u *url.URL) string {
	query := u.Query()
	query.Del("stream_ticket")
	return u.EscapedPath() + "?" + query.Encode()
}

func (s *Server) issueStreamTicket(w http.ResponseWriter, r *http.Request) {
	var body struct{ Path string }
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid stream request")
		return
	}
	u, err := url.ParseRequestURI(body.Path)
	admin, valid := parseAdminToken(extractToken(r), s.jwtKey)
	if err != nil || u.IsAbs() || u.Host != "" || !isAdminStream(&http.Request{Method: http.MethodGet, URL: u}) || !valid {
		writeErr(w, http.StatusBadRequest, "invalid stream request")
		return
	}
	claims := streamTicketClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Audience: jwt.ClaimStrings{streamAudience}, Subject: "ARTEX", ID: admin.ID,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(45 * time.Second)),
		},
		Path: adminStreamTarget(u), SessionUntil: admin.ExpiresAt.Unix(),
		BasicRevision: s.basicAuth.snapshot().Revision,
	}
	ticket, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.jwtKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create stream ticket")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]string{"ticket": ticket})
}

func (s *Server) parseStreamTicket(r *http.Request) (*jwt.RegisteredClaims, bool) {
	raw := r.URL.Query().Get("stream_ticket")
	if raw == "" || !isAdminStream(r) {
		return nil, false
	}
	claims := &streamTicketClaims{}
	tok, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
		return s.jwtKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(),
		jwt.WithAudience(streamAudience), jwt.WithSubject("ARTEX"))
	if err != nil || !tok.Valid || claims.Path != adminStreamTarget(r.URL) ||
		claims.BasicRevision != s.basicAuth.snapshot().Revision || time.Now().Unix() >= claims.SessionUntil {
		return nil, false
	}
	until := time.Unix(claims.SessionUntil, 0)
	if lease := time.Now().Add(5 * time.Minute); lease.Before(until) {
		until = lease
	}
	claims.ExpiresAt = jwt.NewNumericDate(until)
	return &claims.RegisteredClaims, true
}

func (s *Server) watchStreamSession(ctx context.Context, cancel context.CancelFunc, version string, until time.Time) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	timeout := time.NewTimer(time.Until(until))
	defer timeout.Stop()
	basic := s.basicAuth.snapshot().Revision
	for {
		select {
		case <-ctx.Done():
			return
		case <-timeout.C:
			cancel()
			return
		case <-tick.C:
			checkCtx, stop := context.WithTimeout(ctx, 3*time.Second)
			current, err := s.m.pg.AdminSessionVersion(checkCtx)
			stop()
			if err != nil || current != version || s.basicAuth.snapshot().Revision != basic {
				cancel()
				return
			}
		}
	}
}
