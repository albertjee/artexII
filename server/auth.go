package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Login rate-limit window and cap per client bucket (IPv4 /32 or IPv6 /64).
	loginFailWindow = 5 * time.Minute
	loginFailLimit  = 20

	// The lower bound matches the frontend validation on the setup page: validating only
	// in the frontend is no validation at all, since hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: beyond 72 bytes GenerateFromPassword
	// returns ErrPasswordTooLong, and rejecting early beats handing the user an opaque
	// "password hashing failed".
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// loginRateLimiter throttles failed login attempts per IPv4 /32 or IPv6 /64
// prefix so brute-force attempts across a single IPv6 /64 allocation share one
// bucket. Successful login resets the caller's bucket.
type loginRateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func (l *loginRateLimiter) bucketKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (l *loginRateLimiter) allowed(remoteAddr string, now time.Time) bool {
	if l == nil {
		return true
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		return true
	}
	cutoff := now.Add(-loginFailWindow)
	entries := l.buckets[key]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.buckets, key)
		return true
	}
	l.buckets[key] = kept
	return len(kept) < loginFailLimit
}

func (l *loginRateLimiter) recordFailure(remoteAddr string, now time.Time) {
	if l == nil {
		return
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string][]time.Time{}
	}
	cutoff := now.Add(-loginFailWindow)
	if len(l.buckets) > 4096 {
		for k, v := range l.buckets {
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(l.buckets, k)
			}
		}
	}
	l.buckets[key] = append(l.buckets[key], now)
}

func (l *loginRateLimiter) reset(remoteAddr string) {
	if l == nil {
		return
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never treat "could not read" as "not set": authInit once let
// requests through on a database error for exactly that reason, allowing an
// unauthenticated request to overwrite the existing admin password.
const errDataSourceUnavailable = "data source temporarily unavailable, please try again later"

// validatePassword returns an empty string on success, otherwise a reason that can be
// shown to the user as-is.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (moved out of the browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

const adminCookie = "artex_token"

func signJWT(key []byte, sessionVersion ...string) (string, error) {
	claims := jwt.RegisteredClaims{
		Subject: "ARTEX", ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}
	if len(sessionVersion) != 0 {
		claims.ID = sessionVersion[0]
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func parseAdminToken(tokenStr string, key []byte) (*jwt.RegisteredClaims, bool) {
	claims := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	valid := err == nil && token.Valid && claims.Subject == "ARTEX" && len(claims.Audience) == 0
	return claims, valid
}

func verifyJWT(tokenStr string, key []byte) bool {
	_, valid := parseAdminToken(tokenStr, key)
	return valid
}

func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(adminCookie); err == nil {
		return c.Value
	}
	return ""
}

func adminCookieResponse(w http.ResponseWriter, r *http.Request, token string) {
	maxAge := int(jwtTTL.Seconds())
	if token == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: adminCookie, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
	w.Header().Set("Cache-Control", "no-store")
}

func sameOriginMutation(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	site := r.Header.Get("Sec-Fetch-Site")
	// The browser supplies this signal before a same-origin reverse proxy rewrites Host.
	if site == "same-origin" {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return site != "cross-site" && site != "same-site"
	}
	u, err := url.Parse(origin)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CORS controls reads. Check browser origins separately for cookie-authenticated writes.
		if !sameOriginMutation(r) {
			writeErr(w, http.StatusForbidden, "cross-origin requests cannot change application state")
			return
		}
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" || p == "/api/basic-auth/check" {
			h.ServeHTTP(w, r)
			return
		}
		claims, valid := parseAdminToken(extractToken(r), s.jwtKey)
		if !valid && isAdminStream(r) {
			claims, valid = s.parseStreamTicket(r)
		}
		if !valid {
			writeProductError(w, 401, "unauthorized", "unauthorized", nil)
			return
		}
		if s.m == nil || s.m.pg == nil {
			writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
			return
		}
		version, err := s.m.pg.AdminSessionVersion(r.Context())
		if err != nil {
			writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
			return
		}
		if claims.ID != version {
			writeProductError(w, 401, "token_expired", "token is invalid or expired", nil)
			return
		}
		if isAdminStream(r) {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			// Revalidate live streams after web rotation or a reset by a separate process.
			go s.watchStreamSession(ctx, cancel, claims.ID, claims.ExpiresAt.Time)
			r = r.WithContext(ctx)
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	adminCookieResponse(w, r, "")
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must return 503, not initialized:false: on initialized:false the
// frontend sends the user to /setup to set a password (login/page.tsx), so wrapping a
// database fault as a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, version, err := pg.AdminCredentials(r.Context())
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	claims, valid := parseAdminToken(extractToken(r), s.jwtKey)
	authenticated := hash != "" && valid && claims.ID == version
	if !authenticated {
		adminCookieResponse(w, r, "")
	} else if cookie, err := r.Cookie(adminCookie); err == nil && cookie.Value == extractToken(r) {
		adminCookieResponse(w, r, cookie.Value)
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != "", "authenticated": authenticated})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, version, err := pg.AdminCredentials(r.Context())
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if existing != "" {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeProductError(w, 400, "password_required", "password must not be empty", nil)
		return
	}
	// Optional first-run setup token guard (ARTEX_SETUP_TOKEN): when configured,
	// claiming a fresh instance requires a constant-time match via setup_token
	// or X-Setup-Token header.
	if s.setupToken != "" {
		supplied := strings.TrimSpace(req.SetupToken)
		if supplied == "" {
			supplied = strings.TrimSpace(r.Header.Get("X-Setup-Token"))
		}
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(s.setupToken)) != 1 {
			writeProductError(w, 403, "setup_token_invalid", "valid setup token is required to initialize this instance", nil)
			return
		}
	}
	if msg := validatePassword(req.Password); msg != "" {
		code, params := passwordValidationCode(req.Password)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	// Use INSERT ... ON CONFLICT DO NOTHING rather than an upsert: the GetSetting above
	// is only the fail-fast path, and the real "settable only once" guarantee rests on
	// the primary-key constraint. bcrypt takes tens of milliseconds, during which another
	// request may well set the password first, and the read check itself can be defeated
	// by a fault.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeProductError(w, 500, "save_failed", "save failed: "+err.Error(), nil)
		return
	}
	if !inserted {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	tok, err := signJWT(s.jwtKey, version)
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	adminCookieResponse(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, valid := parseAdminToken(extractToken(r), s.jwtKey)
	if !valid {
		writeProductError(w, 401, "unauthorized", "unauthorized", nil)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	if req.NewPassword == "" {
		writeProductError(w, 400, "new_password_required", "new password must not be empty", nil)
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		code, params := passwordValidationCode(req.NewPassword)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, version, err := pg.AdminCredentials(r.Context())
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if claims.ID != version {
		writeProductError(w, 401, "token_expired", "token is invalid or expired", nil)
		return
	}
	if hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeProductError(w, 401, "current_password_incorrect", "current password is incorrect", nil)
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	version, err = pg.RotateAdminPassword(r.Context(), hash, string(newHash))
	if errors.Is(err, sql.ErrNoRows) {
		writeProductError(w, 409, "current_password_incorrect", "password changed; sign in again", nil)
		return
	}
	if err != nil {
		writeProductError(w, 500, "save_failed", "save failed", nil)
		return
	}
	tok, err := signJWT(s.jwtKey, version)
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	adminCookieResponse(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	now := time.Now()
	if !s.loginLimiter.allowed(r.RemoteAddr, now) {
		writeProductError(w, 429, "too_many_requests", "too many failed login attempts; try again later", nil)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	// Counted before the slow hash check, so that parallel guesses cannot all pass
	// the limit together; a correct password clears the count.
	s.loginLimiter.recordFailure(r.RemoteAddr, now)
	if req.Username != "ARTEX" {
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	hash, version, err := pg.AdminCredentials(r.Context())
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	s.loginLimiter.reset(r.RemoteAddr)
	tok, err := signJWT(s.jwtKey, version)
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	adminCookieResponse(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

func passwordValidationCode(password string) (string, map[string]any) {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return "password_too_short", map[string]any{"min": minPasswordRunes}
	}
	return "password_too_long", map[string]any{"max": maxPasswordBytes}
}
