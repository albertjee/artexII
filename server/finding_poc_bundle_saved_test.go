package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const savedProof = "balance_for_user_42 was returned to another user"

// savedProofFinding binds one exchange whose response holds savedProof, and then
// removes the live capture, as clearing the traffic log does.
func savedProofFinding(t *testing.T, respHead string, body []byte) (s *Server, id int64, get func(path string) string) {
	t.Helper()
	s, f, request := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "gone", body)
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchange_bodies SET resp_head=? WHERE id='gone'`, respHead); err != nil {
		t.Fatal(err)
	}
	if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "gone", Role: "proof"}}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM exchange_bodies`, `DELETE FROM exchanges`} {
		if _, err := s.m.traffic.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// The marker shows whether a read writes to the finding.
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence=$2, verification_status='untouched' WHERE id=$1`, f.FindingID, "Returned \""+savedProof+"\""); err != nil {
		t.Fatal(err)
	}
	return s, f.FindingID, func(path string) string {
		t.Helper()
		w := request("GET", fmt.Sprintf("/api/exploration/findings/%d%s", f.FindingID, path), "")
		if w.Code != 200 {
			t.Fatalf("GET %s = %d: %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
}

func decodeBundle(t *testing.T, raw string) PoCBundle {
	t.Helper()
	var b PoCBundle
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Exchanges) != 1 {
		t.Fatalf("%d exchanges", len(b.Exchanges))
	}
	return b
}

func TestPoCBundleUsesTheSavedEvidence(t *testing.T) {
	s, id, get := savedProofFinding(t, "HTTP/1.1 200 OK", []byte(savedProof))
	for _, query := range []string{"", "?redact=false"} {
		b := decodeBundle(t, get("/poc-bundle"+query))
		if !strings.Contains(b.Exchanges[0].Response, savedProof) {
			t.Errorf("%q: the saved body is missing: %q", query, b.Exchanges[0].Response)
		}
		if b.VerificationStatus != "verified" {
			t.Errorf("%q: status = %q (%s)", query, b.VerificationStatus, b.VerificationNote)
		}
	}
	var stored string
	if err := s.m.pg.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "untouched" {
		t.Errorf("a download changed the finding to %q", stored)
	}
}

func TestFindingPageJudgesTheSavedEvidence(t *testing.T) {
	s, id, get := savedProofFinding(t, "HTTP/1.1 200 OK", []byte(savedProof))
	status := func() string {
		var d FindingDTO
		if err := json.Unmarshal([]byte(get("")), &d); err != nil {
			t.Fatal(err)
		}
		return d.VerificationStatus
	}
	if got := status(); got != "verified" {
		t.Errorf("status = %q", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence='Returned "something nobody captured"' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != "partial" {
		t.Errorf("status after the evidence changed = %q", got)
	}
}

func TestPoCBundleReadsACompressedBody(t *testing.T) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte(savedProof))
	_ = zw.Close()
	_, _, get := savedProofFinding(t, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n", packed.Bytes())
	for _, query := range []string{"", "?redact=false"} {
		if b := decodeBundle(t, get("/poc-bundle"+query)); b.VerificationStatus != "verified" {
			t.Errorf("%q: status = %q (%s)", query, b.VerificationStatus, b.VerificationNote)
		}
	}
	if b := decodeBundle(t, get("/poc-bundle")); !strings.Contains(b.Exchanges[0].Response, savedProof) {
		t.Errorf("response = %q", b.Exchanges[0].Response)
	}
}

func TestRawPoCBundlePreservesBinaryExchange(t *testing.T) {
	request := "POST / HTTP/1.1\n\n\x89PNG\x00"
	response := "HTTP/1.1 200 OK\n\n\xff\x00"
	bundle, err := buildPoCBundle(&db.DBFinding{ID: 1}, []PoCBundleExchange{{
		TrafficID: "binary", Method: "POST", URL: "http://example.test/",
		Request: request, Response: response,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	files := bundleFiles(t, bundle)
	var exported struct {
		Exchanges []struct {
			PoCBundleExchange
			RequestEncoding  string `json:"request_encoding"`
			ResponseEncoding string `json:"response_encoding"`
		} `json:"exchanges"`
	}
	if err := json.Unmarshal([]byte(files["bundle.json"]), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Exchanges) != 1 {
		t.Fatalf("got %d exchanges, want 1", len(exported.Exchanges))
	}
	ex := exported.Exchanges[0]
	decode := func(value, encoding, want string) []byte {
		t.Helper()
		data, err := base64.StdEncoding.DecodeString(value)
		if err != nil || encoding != "base64" || string(data) != want {
			t.Fatalf("message did not round-trip through JSON with encoding %q: %v", encoding, err)
		}
		return data
	}
	req := decode(ex.Request, ex.RequestEncoding, request)
	resp := decode(ex.Response, ex.ResponseEncoding, response)
	digest := sha256.Sum256([]byte(string(req) + "\n\n" + string(resp)))
	if got := fmt.Sprintf("%x", digest); got != ex.SHA256 {
		t.Error("decoded exchange does not match the exported SHA-256")
	}
	if raw := files["exchanges/01-binary.http"]; !strings.Contains(raw, request) || !strings.Contains(raw, response) {
		t.Error("the ZIP's HTTP entry did not retain the captured bytes")
	}
}

func TestPoCBundleSaysWhenSavedEvidenceIsDamaged(t *testing.T) {
	s, _, get := savedProofFinding(t, "HTTP/1.1 200 OK", []byte(savedProof))
	err := filepath.WalkDir(s.evidenceStore().Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return os.WriteFile(path, []byte("damaged"), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"", "?redact=false"} {
		b := decodeBundle(t, get("/poc-bundle"+query))
		if !strings.Contains(b.Exchanges[0].Response, "could not be read") || b.VerificationStatus == "verified" {
			t.Errorf("%q: status %q, response %q", query, b.VerificationStatus, b.Exchanges[0].Response)
		}
	}
}

func TestPoCBundleSaysWhenABodyIsTooLarge(t *testing.T) {
	body := savedProof + strings.Repeat("x", maxRedactBodyBytes)
	_, _, get := savedProofFinding(t, "HTTP/1.1 200 OK", []byte(body))
	for _, query := range []string{"", "?redact=false"} {
		b := decodeBundle(t, get("/poc-bundle"+query))
		if !strings.Contains(b.Exchanges[0].Response, "larger than") || b.VerificationStatus != "verified" {
			t.Errorf("%q: status %q, response %.200q", query, b.VerificationStatus, b.Exchanges[0].Response)
		}
	}
}

// Opening a finding reads its evidence, so reading has to stop at the limit.
func TestSavedEvidenceIsNotReadPastTheLimit(t *testing.T) {
	previous := maxHARRedactedBytes
	t.Cleanup(func() { maxHARRedactedBytes = previous })
	s, f, _ := trafficEvidenceServer(t)
	first := "first body over the limit"
	seedServerEvidenceFlow(t, s, "first", []byte(first))
	seedServerEvidenceFlow(t, s, "second", []byte("second body"))
	list, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "first"}, {TrafficID: "second"}})
	if err != nil {
		t.Fatal(err)
	}
	damaged := 0
	err = filepath.WalkDir(s.evidenceStore().Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "second body" {
			return err
		}
		damaged++
		return os.WriteFile(path, []byte("damaged"), 0o600)
	})
	if err != nil || damaged != 1 {
		t.Fatalf("damaged %d files: %v", damaged, err)
	}
	second := func(limit int) string {
		maxHARRedactedBytes = limit
		out, err := s.savedExchanges(t.Context(), list.Bindings, false)
		if err != nil {
			t.Fatal(err)
		}
		return out[1].Response
	}
	if got := second(previous); !strings.Contains(got, unreadableBody) {
		t.Errorf("below the limit: %q", got)
	}
	// Reading the damaged body logs a line.
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, limit := range []int{10, len(first)} {
		logged.Reset()
		if got := second(limit); !strings.Contains(got, harLimitReached) || strings.Contains(logged.String(), "left out") {
			t.Errorf("limit %d: the next body was still read: %q, log %q", limit, got, logged.String())
		}
	}
}

func TestReproduceScriptDoesNotSendAnOmissionNote(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "upload", []byte("ok"))
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchange_bodies SET req_body=? WHERE id='upload'`, []byte("\x89PNG\x00binary")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET req_len=11 WHERE id='upload'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "upload"}}); err != nil {
		t.Fatal(err)
	}
	w := request("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle", f.FindingID), "")
	b := decodeBundle(t, w.Body.String())
	if !strings.Contains(b.Exchanges[0].Request, "binary content") || strings.Contains(b.Exchanges[0].CurlCommand, "omitted") {
		t.Errorf("request %q, curl %q", b.Exchanges[0].Request, b.Exchanges[0].CurlCommand)
	}
	// The redactor can leave a body out as well.
	direct, err := buildPoCBundle(&db.DBFinding{ID: 1}, []PoCBundleExchange{{
		TrafficID: "ex", Method: "POST", URL: "http://a.test/", Request: "POST / HTTP/1.1\n\n\x89PNG\x00",
	}}, newExportRedactor(t.Context(), nil))
	if err != nil {
		t.Fatal(err)
	}
	script := bundleFiles(t, direct)["reproduce.sh"]
	if strings.Contains(script, "--data-raw") || !strings.Contains(script, "# The request body was left out") {
		t.Errorf("script:\n%s", script)
	}
}
