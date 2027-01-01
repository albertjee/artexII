package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
)

// PoCBundleExchange is one bound HTTP exchange carried inside a Proof-Carrying
// PoC bundle, together with its SHA-256 digest and synthesized curl command.
type PoCBundleExchange struct {
	TrafficID   string `json:"traffic_id"`
	Role        string `json:"role,omitempty"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	SHA256      string `json:"sha256"`
	CurlCommand string `json:"curl_command,omitempty"`
	// proof is the readable text the finding is judged on; empty means the
	// request and response above.
	proof string
	// requestOmitted is set when the request holds a note instead of its body.
	requestOmitted bool
}

// MarshalJSON preserves the bytes covered by SHA256. When request_encoding or
// response_encoding is "base64", decode the corresponding message before
// checking its bytes. The ZIP's .http files retain the original representation.
func (ex PoCBundleExchange) MarshalJSON() ([]byte, error) {
	type exchange PoCBundleExchange
	out := struct {
		exchange
		RequestEncoding  string `json:"request_encoding,omitempty"`
		ResponseEncoding string `json:"response_encoding,omitempty"`
	}{exchange: exchange(ex)}
	if !utf8.ValidString(out.Request) {
		out.Request = base64.StdEncoding.EncodeToString([]byte(out.Request))
		out.RequestEncoding = "base64"
	}
	if !utf8.ValidString(out.Response) {
		out.Response = base64.StdEncoding.EncodeToString([]byte(out.Response))
		out.ResponseEncoding = "base64"
	}
	return json.Marshal(out)
}

// PoCBundle is a self-contained, integrity-hashed proof package for one finding.
type PoCBundle struct {
	SchemaVersion      string              `json:"schema_version"`
	GeneratedAt        string              `json:"generated_at"`
	Redacted           bool                `json:"redacted"`
	FindingID          int64               `json:"finding_id"`
	Name               string              `json:"name"`
	VulnClass          string              `json:"vulnclass"`
	Severity           string              `json:"severity"`
	Status             string              `json:"status"`
	CWEID              string              `json:"cwe_id,omitempty"`
	CVSSVector         string              `json:"cvss_vector,omitempty"`
	CVSSScore          *float64            `json:"cvss_score,omitempty"`
	CVSSRating         string              `json:"cvss_rating,omitempty"`
	VerificationStatus string              `json:"verification_status"`
	VerificationNote   string              `json:"verification_note"`
	Summary            string              `json:"summary"`
	Evidence           string              `json:"evidence"`
	Remark             string              `json:"remark,omitempty"`
	Exchanges          []PoCBundleExchange `json:"exchanges"`
	ManifestSHA256     string              `json:"manifest_sha256"`
}

var evidenceQuoteRe = regexp.MustCompile("`([^`\n]{8,240})`|\"([^\"\n]{8,240})\"")

// EvaluateFindingVerification deterministically classifies a finding's proof
// strength from its evidence text and bound HTTP traffic bodies:
//   - "verified": at least one bound exchange exists AND every extracted
//     quoted evidence snippet (>=8 runes, up to 5 checked) or at least one
//     substantive evidence snippet appears verbatim in a bound exchange.
//   - "partial": bound HTTP exchanges exist, but no verbatim evidence quote
//     matched inside them.
//   - "unverified": no HTTP exchanges are bound to this finding.
func EvaluateFindingVerification(evidence string, boundBodies []string) (status string, note string) {
	if len(boundBodies) == 0 {
		return "unverified", "no bound HTTP traffic exchanges attached"
	}
	corpus := strings.Join(boundBodies, "\n\n")
	quotes := extractEvidenceQuotes(evidence)
	if len(quotes) > 0 {
		matched := 0
		for _, q := range quotes {
			if strings.Contains(corpus, q) {
				matched++
			}
		}
		if matched == len(quotes) {
			return "verified", fmt.Sprintf("all %d quoted evidence snippet(s) verified verbatim in %d bound HTTP exchange(s)", matched, len(boundBodies))
		}
		if matched > 0 {
			return "partial", fmt.Sprintf("%d of %d quoted evidence snippet(s) matched bound HTTP traffic", matched, len(quotes))
		}
		return "partial", "bound HTTP traffic exists, but quoted evidence snippets were not found verbatim"
	}
	// Fallback when evidence uses unquoted lines: look for a distinctive line
	// (>=12 runes) appearing verbatim in bound request/response text.
	for _, line := range strings.Split(evidence, "\n") {
		trimmed := strings.TrimSpace(line)
		if utf8.RuneCountInString(trimmed) < 12 {
			continue
		}
		if strings.Contains(corpus, trimmed) {
			return "verified", fmt.Sprintf("evidence line verified verbatim in %d bound HTTP exchange(s)", len(boundBodies))
		}
	}
	return "partial", fmt.Sprintf("%d bound HTTP exchange(s) attached; no verbatim quote matched", len(boundBodies))
}

func extractEvidenceQuotes(evidence string) []string {
	matches := evidenceQuoteRe.FindAllStringSubmatch(evidence, 8)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		q := strings.TrimSpace(m[1])
		if q == "" {
			q = strings.TrimSpace(m[2])
		}
		if utf8.RuneCountInString(q) < 8 || seen[q] {
			continue
		}
		seen[q] = true
		out = append(out, q)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// buildCurlFromRawHTTP synthesizes a safe single-quoted curl command from a
// recorded raw HTTP request text and target URL.
func buildCurlFromRawHTTP(method, rawURL, rawReq string) string {
	if strings.TrimSpace(rawURL) == "" {
		return ""
	}
	if method == "" {
		method = http.MethodGet
	}
	var b strings.Builder
	b.WriteString("curl -sk -X ")
	b.WriteString(shellSingleQuote(method))
	head, body, _ := strings.Cut(strings.ReplaceAll(rawReq, "\r\n", "\n"), "\n\n")
	for i, line := range strings.Split(head, "\n") {
		if i == 0 {
			continue // request line
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch strings.ToLower(key) {
		case "", "host", "content-length", "connection", "proxy-connection", "proxy-authorization", "accept-encoding":
			continue
		}
		b.WriteString(" -H ")
		b.WriteString(shellSingleQuote(key + ": " + val))
	}
	if strings.TrimSpace(body) != "" && len(body) <= 8192 {
		b.WriteString(" --data-raw ")
		b.WriteString(shellSingleQuote(body))
	}
	b.WriteString(" ")
	b.WriteString(shellSingleQuote(rawURL))
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// buildPoCBundle removes credentials with red, or keeps the originals when red is
// nil. The proof is judged on the original text; the hashes and curl commands
// describe what the bundle holds.
func buildPoCBundle(f *db.DBFinding, exchanges []PoCBundleExchange, red *exportRedactor) (PoCBundle, error) {
	bodies := make([]string, 0, len(exchanges))
	for _, ex := range exchanges {
		if ex.proof == "" {
			ex.proof = ex.Request + "\n\n" + ex.Response
		}
		bodies = append(bodies, ex.proof)
	}
	vStatus, vNote := EvaluateFindingVerification(f.Evidence, bodies)
	if red != nil {
		var err error
		if f, exchanges, err = red.pocBundle(f, exchanges); err != nil {
			return PoCBundle{}, err
		}
	}
	for i := range exchanges {
		sum := sha256.Sum256([]byte(exchanges[i].Request + "\n\n" + exchanges[i].Response))
		exchanges[i].SHA256 = hex.EncodeToString(sum[:])
		request := exchanges[i].Request
		if exchanges[i].requestOmitted {
			request, _ = splitHTTPMessage(request)
		}
		exchanges[i].CurlCommand = buildCurlFromRawHTTP(exchanges[i].Method, exchanges[i].URL, request)
	}
	bundle := PoCBundle{
		SchemaVersion:      "artex-poc-bundle-v1",
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		Redacted:           red != nil,
		FindingID:          f.ID,
		Name:               f.Name,
		VulnClass:          f.VulnClass,
		Severity:           f.Severity,
		Status:             f.Status,
		CWEID:              f.CWEID,
		CVSSVector:         f.CVSSVector,
		CVSSScore:          f.CVSSScore,
		VerificationStatus: vStatus,
		VerificationNote:   vNote,
		Summary:            f.Summary,
		Evidence:           f.Evidence,
		Remark:             f.Remark,
		Exchanges:          exchanges,
	}
	if f.CVSSScore != nil {
		bundle.CVSSRating = cvss.RatingForScore(*f.CVSSScore)
	}
	// Deterministic integrity digest over core finding + exchange hashes.
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s\n", bundle.FindingID, bundle.VulnClass, bundle.Severity, bundle.CWEID, bundle.CVSSVector, bundle.VerificationStatus)
	for _, ex := range bundle.Exchanges {
		fmt.Fprintf(h, "%s:%s\n", ex.TrafficID, ex.SHA256)
	}
	bundle.ManifestSHA256 = hex.EncodeToString(h.Sum(nil))
	return bundle, nil
}

// headEnd is the blank line between an HTTP message's head and its body.
var headEnd = regexp.MustCompile(`\r?\n\r?\n`)

func splitHTTPMessage(message string) (head, body string) {
	if at := headEnd.FindStringIndex(message); at != nil {
		return message[:at[0]], message[at[1]:]
	}
	return message, ""
}

// pocBundle returns redacted copies of a finding and its exchanges. Everything is
// scanned first, so that a value found in one place is removed from all of them.
func (r *exportRedactor) pocBundle(f *db.DBFinding, exchanges []PoCBundleExchange) (*db.DBFinding, []PoCBundleExchange, error) {
	if err := r.scanFindings([]*db.DBFinding{f}); err != nil {
		return nil, nil, err
	}
	message := func(raw string) (head, body, omitted string) {
		head, body = splitHTTPMessage(raw)
		data, omitted := redactableBody([]byte(body), contentEncoding(head))
		return head, string(data), omitted
	}
	for _, ex := range exchanges {
		r.scan(ex.URL)
		for _, raw := range []string{ex.Request, ex.Response} {
			head, body, _ := message(raw)
			r.scan(head)
			r.jsonBody(body)
			r.formBody(body)
			r.scan(body)
		}
	}
	out := slices.Clone(exchanges)
	for i := range out {
		if err := r.ctx.Err(); err != nil {
			return nil, nil, err
		}
		out[i].URL, out[i].Method, out[i].TrafficID = r.text(out[i].URL), r.text(out[i].Method), r.text(out[i].TrafficID)
		for _, side := range []*string{&out[i].Request, &out[i].Response} {
			head, body, omitted := message(*side)
			if omitted != "" {
				out[i].requestOmitted = out[i].requestOmitted || side == &out[i].Request
				body = string(omittedBody(omitted))
			} else {
				body = r.body(body)
			}
			// The captured length and encoding no longer describe the body.
			*side = strings.TrimRight(withoutBodyHeaders(r.text(head)), "\r\n") + "\n\n" + body
		}
	}
	return r.findings([]*db.DBFinding{f})[0], out, nil
}

// savedExchanges builds the exchanges of a finding from its saved evidence. The
// traffic log is not used: its entries can be deleted or cut short. With raw, the
// bodies keep the captured bytes; otherwise they are decoded. A body that cannot
// be included is replaced by the reason.
func (s *Server) savedExchanges(ctx context.Context, bindings []db.FindingTrafficBinding, raw bool) ([]PoCBundleExchange, error) {
	store, total := s.evidenceStore(), 0
	side := func(snapshot db.TrafficEvidenceSnapshot, name string) (message, proof string, left bool) {
		head, length := snapshot.ReqHead, snapshot.ReqLen
		if name == "response" {
			head, length = snapshot.RespHead, snapshot.RespLen
		}
		head = strings.TrimRight(head, "\r\n") + "\n\n"
		if length == 0 {
			return head, head, false
		}
		var stored, text []byte
		omitted := harLimitReached
		// Opening a body reads all of it, so stop before that.
		if total < maxHARRedactedBytes {
			if stored, omitted = readStoredBody(store, snapshot, name); omitted == "" {
				text, omitted = redactableBody(stored, contentEncoding(head))
			}
			if total += max(len(stored), len(text)); total > maxHARRedactedBytes {
				text, omitted = nil, harLimitReached
			}
		}
		proof = head + string(text)
		switch {
		case raw && omitted != harLimitReached && len(stored) > 0 && len(stored) <= maxRedactBodyBytes:
			return head + string(stored), proof, false
		case omitted != "":
			return head + "[body omitted from export: " + omitted + "]", proof, true
		}
		return proof, proof, false
	}
	out := make([]PoCBundleExchange, 0, len(bindings))
	for _, b := range bindings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ex := PoCBundleExchange{
			TrafficID: b.Snapshot.SourceTrafficID,
			Role:      b.Role,
			Method:    b.Snapshot.Method,
			URL:       b.Snapshot.URL,
			Status:    b.Snapshot.Status,
		}
		var reqProof, respProof string
		ex.Request, reqProof, ex.requestOmitted = side(b.Snapshot, "request")
		ex.Response, respProof, _ = side(b.Snapshot, "response")
		ex.proof = reqProof + "\n\n" + respProof
		out = append(out, ex)
	}
	return out, nil
}

// findingVerification judges a finding on its saved evidence. The result is not
// stored, so it always fits the current evidence.
func (s *Server) findingVerification(ctx context.Context, f *db.DBFinding) (string, error) {
	ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if err != nil {
		return "", err
	}
	exchanges, err := s.savedExchanges(ctx, ft.Bindings, false)
	if err != nil {
		return "", err
	}
	bodies := make([]string, 0, len(exchanges))
	for _, ex := range exchanges {
		bodies = append(bodies, ex.proof)
	}
	status, _ := EvaluateFindingVerification(f.Evidence, bodies)
	return status, nil
}

// GET /api/exploration/findings/{id}/poc-bundle — exports a proof-carrying PoC
// bundle as JSON (default) or a ZIP archive (?format=zip) containing
// bundle.json, exchanges/*.http, reproduce.sh, and MANIFEST.sha256. Credentials
// are removed unless ?redact=false.
func (s *Server) findingPoCBundle(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}

	ft, err := pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	wantRaw := r.URL.Query().Get("redact") == "false"
	exchanges, err := s.savedExchanges(r.Context(), ft.Bindings, wantRaw)
	if err != nil {
		evidenceError(w, err)
		return
	}

	var red *exportRedactor
	kind := "raw"
	if !wantRaw {
		red, kind = newExportRedactor(r.Context(), s.evidenceStore()), "redacted"
		// Secrets are also looked for in the bodies that are left out.
		withEvidence := *f
		withEvidence.TrafficBindings = ft.Bindings
		f = &withEvidence
	}
	bundle, err := buildPoCBundle(f, exchanges, red)
	if err != nil {
		evidenceError(w, err)
		return
	}

	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "zip") {
		data, err := renderPoCBundleZIP(bundle)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		setFileDisposition(w, "attachment", fmt.Sprintf("finding-%d-poc-bundle-%s.zip", id, kind))
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	writeJSON(w, 200, bundle)
}

// unsafeIDText is what a traffic ID must not bring into a file name or a shell
// comment. An imported archive chooses its own IDs.
var unsafeIDText = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func renderPoCBundleZIP(bundle PoCBundle) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	manifest := map[string]string{}
	addFile := func(name string, content []byte) error {
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := fw.Write(content); err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		manifest[name] = hex.EncodeToString(sum[:])
		return nil
	}

	bundleJSON, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := addFile("bundle.json", bundleJSON); err != nil {
		return nil, err
	}

	var script strings.Builder
	script.WriteString("#!/bin/sh\n# Auto-generated reproduction script for FailSafe ARTEX finding #" + fmt.Sprint(bundle.FindingID) + "\nset -eu\n\n")
	if bundle.Redacted {
		script.WriteString("# Credentials were replaced with [REDACTED]. Put your own in before running this.\n\n")
	}
	for i, ex := range bundle.Exchanges {
		id := unsafeIDText.ReplaceAllString(ex.TrafficID, "_")
		httpBlob := fmt.Sprintf("=== REQUEST (%s %s) ===\n%s\n\n=== RESPONSE (HTTP %d) ===\n%s\n",
			ex.Method, ex.URL, ex.Request, ex.Status, ex.Response)
		if err := addFile(fmt.Sprintf("exchanges/%02d-%s.http", i+1, id), []byte(httpBlob)); err != nil {
			return nil, err
		}
		if ex.requestOmitted {
			script.WriteString("# The request body was left out of this bundle. Add it before running step " + fmt.Sprint(i+1) + ".\n")
		}
		if ex.CurlCommand != "" {
			script.WriteString(fmt.Sprintf("# Step %d (%s)\n%s\n\n", i+1, id, ex.CurlCommand))
		}
	}
	if err := addFile("reproduce.sh", []byte(script.String())); err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(manifest))
	for k := range manifest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var mText strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&mText, "%s  %s\n", manifest[k], k)
	}
	fw, err := zw.Create("MANIFEST.sha256")
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write([]byte(mText.String())); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
