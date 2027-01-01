package server

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func harStore(t *testing.T) *Server {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return &Server{m: &Manager{traffic: tr}}
}

func importHAR(t *testing.T, s *Server, har []byte, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.importTrafficHAR(w, httptest.NewRequest(http.MethodPost, "/api/traffic/import/har", bytes.NewReader(har)))
	var got traffic.HARImportResult
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Imported != want || got.Failed != 0 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
}

// exportedHAR returns the document and everything it says, with the base64
// bodies decoded.
func exportedHAR(t *testing.T, s *Server, query string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.exportTrafficHAR(w, httptest.NewRequest(http.MethodGet, "/api/traffic/export/har"+query, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	var doc struct {
		Log struct {
			Entries []struct {
				Response struct {
					Content struct{ Text, Encoding string }
				}
			}
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	all := w.Body.String()
	for _, e := range doc.Log.Entries {
		if c := e.Response.Content; c.Encoding == "base64" {
			raw, err := base64.StdEncoding.DecodeString(c.Text)
			if err != nil {
				t.Fatal(err)
			}
			if decoded, err := decodeBody(raw, "gzip"); err == nil {
				raw = decoded
			}
			all += string(raw)
		}
	}
	return w, all
}

func TestTrafficHARExportRedactsByDefault(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write([]byte(`{"access_token":"harGzipTok1","echo":"harBearer2x","note":"KEEP-GZIP"}`))
	_ = zw.Close()
	entry := func(at, method, target string, headers []map[string]string, body string, respHeaders []map[string]string, content map[string]any) map[string]any {
		request := map[string]any{"method": method, "url": target, "httpVersion": "HTTP/1.1", "headers": headers}
		if body != "" {
			request["postData"] = map[string]any{"mimeType": "application/x-www-form-urlencoded", "text": body}
		}
		return map[string]any{"startedDateTime": at, "request": request,
			"response": map[string]any{"status": 200, "headers": respHeaders, "content": content}}
	}
	header := func(name, value string) map[string]string { return map[string]string{"name": name, "value": value} }
	har, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": []any{
		entry("2026-12-09T10:00:00Z", "POST", "https://api.example.test/login?token=harQuery3x&page=KEEP",
			[]map[string]string{header("Authorization", "Bearer harBearer2x"), header("Cookie", "sid=harCookie4x"), header("Content-Type", "application/x-www-form-urlencoded")},
			"user=KEEP&password=harForm5xx",
			[]map[string]string{header("Set-Cookie", "sid=harSetCookie6; Path=/"), header("Location", "/next?code=KEEP&access_token=harLocation7")},
			map[string]any{"mimeType": "text/html", "text": "<input name=\"csrf\" value=\"harCsrf8xx\">KEEP"}),
		entry("2026-12-09T10:00:01Z", "GET", "https://api.example.test/zipped", nil, "",
			[]map[string]string{header("Content-Type", "application/json"), header("Content-Encoding", "gzip")},
			map[string]any{"mimeType": "application/json", "encoding": "base64", "text": base64.StdEncoding.EncodeToString(zipped.Bytes())}),
		entry("2026-12-09T10:00:02Z", "GET", "https://api.example.test/bin", nil, "",
			[]map[string]string{header("Content-Type", "application/octet-stream")},
			map[string]any{"mimeType": "application/octet-stream", "encoding": "base64", "text": base64.StdEncoding.EncodeToString([]byte("\x00\x01harBinary9x"))}),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	s := harStore(t)
	importHAR(t, s, har, 3)
	secrets := []string{"harGzipTok1", "harBearer2x", "harQuery3x", "harCookie4x", "harForm5xx", "harSetCookie6", "harLocation7", "harCsrf8xx", "harBinary9x"}

	for _, query := range []string{"", "?redact=true", "?redact=0"} {
		w, got := exportedHAR(t, s, query)
		for _, secret := range secrets {
			if strings.Contains(got, secret) || strings.Contains(got, url.QueryEscape(secret)) {
				t.Errorf("%q kept %s", query, secret)
			}
		}
		for _, keep := range []string{"KEEP-GZIP", "page=KEEP", "user=KEEP", "/next?code=KEEP", `"name": "page"`, "[body omitted from redacted export: binary content]"} {
			if !strings.Contains(got, keep) {
				t.Errorf("%q lost %s: %s", query, keep, got)
			}
		}
		if name := w.Header().Get("Content-Disposition"); !strings.Contains(name, "-redacted.har") {
			t.Errorf("filename: %s", name)
		}
		importHAR(t, harStore(t), w.Body.Bytes(), 3)
	}

	w, got := exportedHAR(t, s, "?redact=false")
	for _, secret := range secrets {
		if !strings.Contains(got, secret) {
			t.Errorf("raw export lost %s", secret)
		}
	}
	if name := w.Header().Get("Content-Disposition"); !strings.Contains(name, "-raw.har") {
		t.Errorf("filename: %s", name)
	}
	importHAR(t, harStore(t), w.Body.Bytes(), 3)
}

// Nothing is decoded or searched once the limit is reached, so a later body that
// would still fit is left out as well.
func TestTrafficHARExportStopsReadingBodiesAtTheLimit(t *testing.T) {
	limit := maxHARRedactedBytes
	maxHARRedactedBytes = 1000
	t.Cleanup(func() { maxHARRedactedBytes = limit })

	var exchanges []*traffic.HARExchange
	for _, text := range []string{strings.Repeat("a ", 300), strings.Repeat("b ", 300), "lateBody"} {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		_, _ = zw.Write([]byte(text))
		_ = zw.Close()
		exchanges = append(exchanges, &traffic.HARExchange{ReqHead: "GET / HTTP/1.1\n",
			RespHead: "HTTP 200\nContent-Encoding: gzip\n", RespBody: zipped.Bytes()})
	}
	if err := newExportRedactor(t.Context(), nil).harExchanges(exchanges); err != nil {
		t.Fatal(err)
	}
	if got := string(exchanges[0].RespBody); !strings.HasPrefix(got, "a a ") {
		t.Errorf("first body: %q", got)
	}
	for _, e := range exchanges[1:] {
		if got := string(e.RespBody); got != "[body omitted from redacted export: export size limit reached]" {
			t.Errorf("body past the limit: %.80q", got)
		}
	}
}

func TestTaskReportRedactsByDefault(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(*finding.TaskID)
	task := s.m.ResolveTask(id)
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{"name": "KEEP-NAME", "severity": "high",
		"summary":  "login accepted password=reportPw1x KEEP-SUMMARY",
		"evidence": map[string]any{"poc": "curl -H 'Cookie: sid=reportCookie2' http://h/ && mysql -u root -preportDb3x"},
	}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	secrets := []string{"reportPw1x", "reportCookie2", "reportDb3x"}
	for _, query := range []string{"", "&redact=0"} {
		w := req("GET", "/api/report?task="+id+query, "")
		got := w.Body.String()
		if w.Code != 200 || !strings.Contains(got, "KEEP-NAME") || !strings.Contains(got, "KEEP-SUMMARY") {
			t.Fatal(w.Code, got)
		}
		for _, secret := range secrets {
			if strings.Contains(got, secret) {
				t.Errorf("%q kept %s", query, secret)
			}
		}
	}
	got := req("GET", "/api/report?task="+id+"&redact=false", "").Body.String()
	for _, secret := range secrets {
		if !strings.Contains(got, secret) {
			t.Errorf("raw report lost %s: %s", secret, got)
		}
	}
}

func TestEvidenceBodyDownloadRedactsByDefault(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	binary := []byte("\x00\x01evidenceBin4x")
	// The response repeats the request's token with nothing around it.
	seedWireFlow(t, s, wireFlow{id: "text", url: "http://evidence.local/", reqHead: "POST / HTTP/1.1\nAuthorization: Bearer evidenceTok1x\n",
		req: []byte("user=KEEP&password=evidencePw2x"), respHead: "HTTP 200\n", resp: []byte("KEEP echo evidenceTok1x evidencePw2x")})
	seedWireFlow(t, s, wireFlow{id: "binary", url: "http://evidence.local/", reqHead: "POST / HTTP/1.1\n", req: []byte{},
		respHead: "HTTP 200\n", resp: binary})
	list, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "text"}, {TrafficID: "binary"}})
	if err != nil {
		t.Fatal(err)
	}
	body := func(binding int64, query string) *httptest.ResponseRecorder {
		return req("GET", fmt.Sprintf("/api/exploration/findings/%d/traffic/%d/body?%s", f.FindingID, binding, query), "")
	}
	text, bin := list.Bindings[0].ID, list.Bindings[1].ID

	for side, keep := range map[string]string{"request": "user=KEEP", "response": "KEEP echo"} {
		w := body(text, "download=1&side="+side)
		got := w.Body.String()
		if w.Code != 200 || !strings.Contains(got, keep) || strings.Contains(got, "evidenceTok1x") || strings.Contains(got, "evidencePw2x") {
			t.Errorf("%s: %d %q", side, w.Code, got)
		}
		if name := w.Header().Get("Content-Disposition"); !strings.Contains(name, "-redacted.txt") {
			t.Errorf("filename: %s", name)
		}
	}
	w := body(text, "download=1&side=response&redact=false")
	if w.Code != 200 || w.Body.String() != "KEEP echo evidenceTok1x evidencePw2x" || !strings.Contains(w.Header().Get("Content-Disposition"), ".bin") {
		t.Error("raw download changed", w.Code, w.Body)
	}
	if w = body(bin, "download=1&side=response"); w.Code != 422 || !strings.Contains(w.Body.String(), "redact=false") {
		t.Error("binary body", w.Code, w.Body)
	}
	if w = body(bin, "download=1&side=response&redact=false"); !bytes.Equal(w.Body.Bytes(), binary) {
		t.Error("raw binary changed")
	}
	if redacted, raw := body(text, "download=1&side=nope"), body(text, "download=1&side=nope&redact=false"); redacted.Code < 400 || redacted.Code != raw.Code {
		t.Error("bad side", redacted.Code, raw.Code)
	}
	// The preview on screen is not a download.
	if w = body(text, "side=response"); !strings.Contains(w.Body.String(), "evidenceTok1x") {
		t.Error("preview changed", w.Body)
	}
}

// Headers that describe the captured bytes must not stay on a body that changed.
func TestRedactedHARDropsHeadersOfReplacedBodies(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write([]byte(`{"note":"KEEP"}`))
	_ = zw.Close()
	const respHead = "HTTP 200\nContent-Type: application/json\ncontent-encoding: gzip\nContent-Length: 39\nX-Keep: 1\n"
	changed := &traffic.HARExchange{
		ReqHead: "POST / HTTP/1.1\nContent-Length: 23\nX-Keep: 1\n", ReqBody: []byte("password=harLongSecret9x"),
		RespHead: respHead, RespBody: zipped.Bytes(),
	}
	omitted := &traffic.HARExchange{RespHead: respHead, RespBody: []byte("\x00\x01binary")}
	same := &traffic.HARExchange{
		ReqHead: "POST / HTTP/1.1\nContent-Length: 4\n", ReqBody: []byte("KEEP"),
		RespHead: respHead, // a HEAD response has no body
	}
	if err := newExportRedactor(t.Context(), nil).harExchanges([]*traffic.HARExchange{changed, omitted, same}); err != nil {
		t.Fatal(err)
	}
	if string(changed.RespBody) != `{"note":"KEEP"}` {
		t.Fatalf("response body: %s", changed.RespBody)
	}
	for _, head := range []string{changed.ReqHead, changed.RespHead, omitted.RespHead} {
		lower := strings.ToLower(head)
		if strings.Contains(lower, "content-length") || strings.Contains(lower, "content-encoding") || !strings.Contains(head, "X-Keep: 1") {
			t.Errorf("replaced body: %q", head)
		}
	}
	if !strings.Contains(same.ReqHead, "Content-Length: 4") || same.RespHead != respHead {
		t.Errorf("unchanged body: %q %q", same.ReqHead, same.RespHead)
	}
}
