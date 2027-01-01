package server

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Synthetic secrets, one per location. None of them is a real credential.
const (
	synCookie      = "ckSecret+one/abc="
	synSetCookie   = "setCk%2Fsecret9"
	synBearer      = "opaqueTok.abc123XYZ"
	synBasicPass   = "pr0xy/Pass+9!"
	synAPIKey      = "xapi-Key 9/+&q"
	synQueryKey    = "q/ry+K&y \"7<z"
	synFormPass    = "f0rm p@ss/+&\"<w"
	synShortPass   = "Zq4!"
	synJSONPass    = "js\"on\\Pw/<1>&"
	synNested      = "nestedSecret42"
	synMultipart   = "mpSecret-123"
	synXML         = "xmlSecret55"
	synPasted      = "pastedTok3nValue"
	synRemark      = "remarkPw998"
	synAWSKey      = "AKIAABCDEFGHIJKLMNOP"
	synUserinfo    = "urlUserPw77"
	synBinary      = "binarySecret123"
	synOversize    = "bigSecret999x"
	synSessionResp = "respHdrToken8842"
	synRawForm     = "Adm#in;12\"3<x"
)

var synBasic = base64.StdEncoding.EncodeToString([]byte("alice:" + synBasicPass))

func secretVariants(v string) []string {
	js, _ := json.Marshal(v)
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	noHTML := strings.TrimSpace(plain.String())
	return []string{v, url.QueryEscape(v), url.PathEscape(v), html.EscapeString(v), string(js[1 : len(js)-1]), noHTML[1 : len(noHTML)-1]}
}

type wireFlow struct {
	id, url, reqHead, respHead string
	req, resp                  []byte
}

func seedWireFlow(t *testing.T, s *Server, f wireFlow) {
	t.Helper()
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'evidence.local','POST','/',?,200,'text/plain',?,?,'')`, f.id, f.url, len(f.req), len(f.resp)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`, f.id, f.reqHead, f.respHead, f.req, f.resp); err != nil {
		t.Fatal(err)
	}
}

func zipEntries(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name] = data
	}
	return out
}

// Forms that must each be caught with no other occurrence of the secret.
var secretProbes = []struct{ name, in, secret, keep string }{
	{"custom auth header", "X-Custom-Auth: probeCustomAuth26\nKEEP", "probeCustomAuth26", "KEEP"},
	{"curl -b", `curl -b "laravel_session=probeCurlB11" http://KEEP/`, "probeCurlB11", "http://KEEP/"},
	{"curl --cookie", `curl --cookie 'connect.sid=probeCookieOpt12' http://KEEP/`, "probeCookieOpt12", "http://KEEP/"},
	{"mid-sentence authorization", "KEEP we sent Authorization: ApiKey probeApiKeyScheme13 to it", "probeApiKeyScheme13", "to it"},
	{"mid-sentence authentication", "KEEP we sent Authentication: Token probeAuthnToken14 to it", "probeAuthnToken14", "to it"},
	{"markdown table", "| Field | Value |\n|---|---|\n| Password | probeTable15 |\nKEEP", "probeTable15", "KEEP"},
	{"markdown column", "| User | Password |\n|:--|--:|\n| KEEP | probeColumn25 |", "probeColumn25", "KEEP"},
	{"bold cookie", "**Cookie**: laravel_session=probeBoldCookie16\nKEEP", "probeBoldCookie16", "KEEP"},
	{"name value password", `KEEP {"name":"password","value":"probeNameValue17"}`, "probeNameValue17", "KEEP"},
	{"name value header", `KEEP [{"name":"X-Api-Key","value":"probeHeaderPair18"}]`, "probeHeaderPair18", "X-Api-Key"},
	{"value before name", `KEEP {"value": "probeReversed26", "name": "password"}`, "probeReversed26", "KEEP"},
	{"config add key", `<add key="ApiKey" value="probeAddKey19"/>KEEP`, "probeAddKey19", `key="ApiKey"`},
	{"connect.sid member", `KEEP {"connect.sid":"probeConnectSid20"}`, "probeConnectSid20", "KEEP"},
	{"encoded json", "data=%7B%22password%22%3A%22probeEncJSON21%22%7D&x=KEEP", "probeEncJSON21", "x=KEEP"},
	{"encoded query", "redirect=%2Fa%3Faccess_token%3DprobeEncQuery22&x=KEEP", "probeEncQuery22", "x=KEEP"},
	{"twice encoded", "next=%252Fa%253Ftoken%253DprobeTwice23&x=KEEP", "probeTwice23", "x=KEEP"},
	{"lowercase api key", "KEEP we sent Authorization: ApiKey probelowercasekey to it", "probelowercasekey", "to it"},
	{"entry element", `<entry key="password">probeEntry27</entry>KEEP`, "probeEntry27", `key="password"`},
	{"mid-sentence cookie", "KEEP the server got Cookie: laravel_session=probeMidCookie24; theme=1", "probeMidCookie24", "KEEP"},
}

func TestExportRedactorProbes(t *testing.T) {
	for _, p := range secretProbes {
		r := newExportRedactor(t.Context(), nil)
		r.scan(p.in)
		if got := r.note(p.in); strings.Contains(got, p.secret) || !strings.Contains(got, p.keep) {
			t.Errorf("%s: got %q", p.name, got)
		}
	}
}

func TestExportRedactorMarksOnce(t *testing.T) {
	for _, in := range []string{"Authorization: ApiKey markedonce99", "Authorization: Bearer marked.once99"} {
		got := newExportRedactor(t.Context(), nil).text(in)
		if strings.Count(got, "[REDACTED]") != 1 || strings.Contains(got, "[REDACTED]]") {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

// Each case needs the secret to be removed from a second place too.
func TestExportRedactorInlineAuth(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("carol:plainPw4477"))
	for name, c := range map[string]struct{ in, secret, keep string }{
		"query token":        {"GET /cb?authorization=queryTok5566&page=2 KEEP\nquoted queryTok5566", "queryTok5566", "&page=2"},
		"decoded basic":      {"we sent Authorization: Basic " + basic + " to it\nKEEP password plainPw4477", "plainPw4477", "to it"},
		"short after scheme": {"KEEP we sent Authentication: Token ab12 to it", "ab12", "to it"},
		"lower after scheme": {"KEEP we sent Authorization: Bearer lowercaseword to it", "lowercaseword", "to it"},
	} {
		r := newExportRedactor(t.Context(), nil)
		r.scan(c.in)
		if got := r.note(c.in); strings.Contains(got, c.secret) || !strings.Contains(got, c.keep) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// Table rows that describe a weakness are not credentials.
func TestExportRedactorKeepsTableProse(t *testing.T) {
	for _, in := range []string{
		"| Password reset | /api/v1/reset |",
		"| Weak password policy | CVE-2024-12345 |",
		"| Missing CSRF token | High |",
		"| Token endpoint | https://auth.example.test/issue |",
		"| Password policy | minLength | enforced |",
	} {
		r := newExportRedactor(t.Context(), nil)
		r.scan(in)
		if got := r.note(in); got != in {
			t.Errorf("got %q, want %q", got, in)
		}
	}
}

// A crafted line must not make redaction take quadratic time.
// growth returns the fastest of three runs on 64 KiB and on 256 KiB of unit.
func growth(unit string, run func(string)) (small, large time.Duration) {
	fastest := func(size int) time.Duration {
		// "x " keeps the line from being read as one header.
		in := "x " + strings.Repeat(unit, size/len(unit))
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			run(in)
			best = min(best, time.Since(start))
		}
		return best
	}
	return fastest(64 << 10), fastest(256 << 10)
}

// Four times the input takes about 4 times as long when linear and 16 times when
// quadratic. Comparing the two keeps a busy machine from failing the test.
func TestExportRedactorIsLinear(t *testing.T) {
	for _, unit := range []string{`\r\ncookie:\r\n`, `\ncookie:`, `"cookie:`, "token=[REDACTED", "| password ", `-b "a=`,
		`{"name":"password",`, "%3D%22", "mysql ", "--password ", "hydra -p ", "name: pwd\nvalue:", "Authorization: ", "<add key=", "token:;", "authorization:[REDACTED", "authorization=x12345678&",
		"nxc -p ", "nxc -p a ", "certipy -password ", "hydra ssh -p 22 a@", "value: a\n# \n", "value: a\nname: pwd\n", "name: pwd\n#\n", "{name: pwd, value: ", "Set-Cookie: a="} {
		small, large := growth(unit, func(in string) { newExportRedactor(t.Context(), nil).text(in) })
		if large > 9*small {
			t.Errorf("%q: 64 KiB took %s, 256 KiB took %s", unit, small, large)
		}
	}
}

func TestRedactedExportStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := newExportRedactor(ctx, nil).scanFindings([]*db.DBFinding{{Name: "x"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// One lost or damaged body must not stop the rest of a redacted export.
func TestRedactedExportOmitsUnreadableBody(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	seedWireFlow(t, s, wireFlow{id: "damaged", url: "http://evidence.local/", reqHead: "POST / HTTP/1.1\n", req: []byte("request KEEP body"),
		respHead: "HTTP 200\n", resp: []byte("response body")})
	list, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "damaged", Role: "proof", Note: "KEEP-NOTE"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := list.Bindings[0].Snapshot
	blob := func(hash string) string { return filepath.Join(s.m.dir, "evidence", "blobs", hash[:2], hash+".bin") }
	if err := os.Remove(blob(snap.ReqHash)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob(snap.RespHash), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=", f.FindingID)
	for _, format := range []string{"md-single", "json", "csv", "md-zip"} {
		w := req("GET", base+format, "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body)
		}
		if format != "md-zip" {
			for _, note := range []string{"request body could not be read", "response body could not be read"} {
				if !strings.Contains(w.Body.String(), note) {
					t.Errorf("%s does not say %q", format, note)
				}
			}
		}
		if format == "md-zip" {
			entries := zipEntries(t, w.Body.Bytes())
			prefix := fmt.Sprintf("evidence/%d/%d/", f.FindingID, list.Bindings[0].ID)
			for _, name := range []string{"request.http", "response.http"} {
				if !bytes.Contains(entries[prefix+name], []byte("body omitted")) {
					t.Errorf("%s: %q", name, entries[prefix+name])
				}
			}
			if !bytes.Contains(entries[prefix+"manifest.json"], []byte("omitted_bodies\":{\"request\":")) {
				t.Errorf("manifest: %s", entries[prefix+"manifest.json"])
			}
		}
	}
	if w := req("GET", base+"md-zip&redact=false", ""); w.Code < 400 {
		t.Fatal("raw export of damaged evidence must still fail", w.Code)
	}
}

func TestExportRedactorText(t *testing.T) {
	for name, c := range map[string]struct{ in, secret, keep string }{
		"raw curl data":     {"curl -d 'password=Admin#123;x' http://KEEP/", "#123;x", "http://KEEP/"},
		"cut off json":      {`KEEP {"access_token":"truncatedTok123`, "truncatedTok123", "KEEP"},
		"cut off field":     {"KEEP token='truncatedTok456", "truncatedTok456", "KEEP"},
		"bold label":        {"- **Password**: boldPass123\nKEEP", "boldPass123", "KEEP"},
		"code label":        {"`password`: `codePass123` KEEP", "codePass123", "KEEP"},
		"spaced assignment": {"password = spacedPass1\nKEEP", "spacedPass1", "KEEP"},
		"mid-line label":    {"logged in with password: midPass123 KEEP", "midPass123", "KEEP"},
		"spoken api key":    {"the API key: spokenKey123 KEEP", "spokenKey123", "KEEP"},
		"php array":         {"['password' => 'phpPass123'] KEEP", "phpPass123", "KEEP"},
		"cdata":             {"<password><![CDATA[cdataPass1]]></password>KEEP", "cdataPass1", "KEEP"},
		"scheme in json":    {`{"Authorization":"Bearer jsonTok"} later jsonTok KEEP`, "jsonTok", "KEEP"},
		"passcode":          {"passcode=code778899&KEEP=1", "code778899", "KEEP=1"},
		"user_pass":         {"user_pass=wpPass123&KEEP=1", "wpPass123", "KEEP=1"},
		"session header":    {"X-Session: sessHdr123\nKEEP", "sessHdr123", "KEEP"},
		"auth header":       {"X-Auth: authHdr1234\nKEEP", "authHdr1234", "KEEP"},
		"subscription key":  {"Ocp-Apim-Subscription-Key: apimKey12345\nKEEP", "apimKey12345", "KEEP"},
		"escaped json":      {`{"body":"{\\\"password\\\":\\\"deepSecret1\\\"}"}`, "deepSecret1", "body"},
		"quoted yaml":       {"password: \"yaml pass 77\" # KEEP", "yaml pass 77", "# KEEP"},
		"curl user":         {"curl -u admin:curlPass123 http://KEEP/", "curlPass123", "KEEP"},
		"curl header":       {`curl -H "Cookie: a=cookieInCurl1" http://KEEP/`, "cookieInCurl1", "http://KEEP/"},
		"html input":        {`<input type="hidden" name="csrf_token" value="csrfValue99"><p>KEEP</p>`, "csrfValue99", "<p>KEEP</p>"},
		"key field":         {"GET /maps?key=mapsKey1234&q=KEEP", "mapsKey1234", "q=KEEP"},
		"private key":       {"KEEP\n-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretbody\n-----END RSA PRIVATE KEY-----\n", "MIIEsecretbody", "KEEP"},
		"short password":    {"user=KEEP&password=ab1", "ab1", "user=KEEP"},
		"set-cookie attr":   {"Set-Cookie: id=setValue123; Domain=KEEP.local", "setValue123", "Domain=KEEP.local"},
	} {
		got := newExportRedactor(t.Context(), nil).text(c.in)
		if strings.Contains(got, c.secret) || !strings.Contains(got, c.keep) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// Ordinary content is not mistaken for a secret or a screenshot.
	r := newExportRedactor(t.Context(), nil)
	in := `{"key":"status","status":"ok"} <img src=x onerror=alert(1)> Basic authentication, token: validation of validation`
	got := r.note(in)
	// The word after a mid-line label goes, but is not then removed everywhere.
	if want := strings.Replace(in, "token: validation", "token: [REDACTED]", 1); got != want {
		t.Errorf("over-redacted: %q", got)
	}
}

func TestExportBodyDecoding(t *testing.T) {
	plain := []byte("password=decodedSecret1")
	var br, zs, zl, raw bytes.Buffer
	write := func(w io.WriteCloser, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(plain); err == nil {
			err = w.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	write(brotli.NewWriter(&br), nil)
	zw, err := zstd.NewWriter(&zs)
	write(zw, err)
	write(zlib.NewWriter(&zl), nil)
	fw, err := flate.NewWriter(&raw, flate.DefaultCompression)
	write(fw, err)
	for name, c := range map[string]struct {
		encoding string
		data     []byte
	}{"br": {"br", br.Bytes()}, "zstd": {"zstd", zs.Bytes()}, "zlib deflate": {"deflate", zl.Bytes()}, "raw deflate": {"deflate", raw.Bytes()}} {
		if got, err := decodeBody(c.data, c.encoding); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if _, err := decodeBody(plain, "compress"); err == nil {
		t.Error("an unsupported encoding must not decode")
	}
}

func TestRedactedFindingExportRemovesPlantedSecrets(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	jsonBody, _ := json.Marshal(map[string]any{"password": synJSONPass, "credentials": map[string]any{"nested": synNested}, "marker": "KEEP-GZIP-MARKER"})
	_, _ = zw.Write(jsonBody)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"user": {"KEEP-REQ-MARKER"}, "password": {synFormPass}, "pwd": {synShortPass}}.Encode()
	flows := []wireFlow{
		{
			id:  "login",
			url: "http://bob:" + synUserinfo + "@evidence.local/login?api_key=" + url.QueryEscape(synQueryKey) + "&page=2",
			reqHead: "POST /login?api_key=" + url.QueryEscape(synQueryKey) + "&page=2 HTTP/1.1\n" +
				"Cookie: theme=dark; session=" + synCookie + "\n" +
				"Authorization: Bearer " + synBearer + "\n" +
				"Proxy-Authorization: Basic " + synBasic + "\n" +
				"X-Api-Key: " + synAPIKey + "\n" +
				"Content-Type: application/x-www-form-urlencoded\n",
			req:      []byte(form),
			respHead: "HTTP 200\nContent-Encoding: gzip\nSet-Cookie: sid=" + synSetCookie + "; Path=/; HttpOnly\nX-Auth-Token: " + synSessionResp + "\n",
			resp:     zipped.Bytes(),
		},
		{
			id:       "upload",
			url:      "http://evidence.local/upload",
			reqHead:  "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=BB\n",
			req:      []byte("--BB\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + synMultipart + "\r\n--BB--\r\n"),
			respHead: "HTTP 200\nContent-Type: text/xml\n",
			resp:     []byte("<r><note>KEEP-XML-MARKER</note><password>" + synXML + "</password></r>"),
		},
		{
			id:       "binary",
			url:      "http://evidence.local/blob",
			reqHead:  "POST /blob HTTP/1.1\n",
			req:      append([]byte("password="+synOversize+"&pad="), bytes.Repeat([]byte("a"), 5<<20)...),
			respHead: "HTTP 200\n",
			resp:     []byte("\x00\x01 token=" + synBinary + " \xff"),
		},
	}
	// Sent as typed, without percent-encoding.
	flows = append(flows, wireFlow{
		id:       "rawform",
		url:      "http://evidence.local/raw",
		reqHead:  "POST /raw HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n",
		req:      []byte("password=" + synRawForm + "&user=KEEP-RAW-MARKER"),
		respHead: "HTTP 200\n",
		resp:     []byte("ok"),
	})
	// The same kinds of forms, as captured traffic.
	flows = append(flows, wireFlow{
		id:       "pairs",
		url:      "http://evidence.local/pairs",
		reqHead:  "POST /pairs HTTP/1.1\nContent-Type: application/json\n",
		req:      []byte(`{"headers":[{"name":"X-Api-Key","value":"probeBodyPair31"}],"state":"%7B%22password%22%3A%22probeBodyEnc32%22%7D"}`),
		respHead: "HTTP 302\nLocation: /cb?redirect=%2Fa%3Faccess_token%3DprobeLocation34\n",
		resp:     []byte(`<configuration><add key="ApiKey" value="probeBodyXML33"/></configuration>`),
	})
	var refs []db.TrafficRef
	for _, flow := range flows {
		seedWireFlow(t, s, flow)
		refs = append(refs, db.TrafficRef{TrafficID: flow.id, Role: "proof", Note: "KEEP-NOTE replay with cookie " + synCookie})
	}
	bound, err := s.evidenceStore().Bind(t.Context(), f.FindingID, refs)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	shot := filepath.Join(s.m.dir, "tasks", fmt.Sprint(*finding.TaskID), "findings", "screenshots", "shot.png")
	if err := os.MkdirAll(filepath.Dir(shot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shot, []byte("png showing "+synCookie), 0o600); err != nil {
		t.Fatal(err)
	}
	// The second finding quotes, in its title, a secret only the first one's traffic holds.
	other, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: *finding.TaskID, ExplorationID: s.m.ResolveTask(fmt.Sprint(*finding.TaskID)).ExpID, Summary: "other", Severity: "low", Name: "placeholder"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var probeReport strings.Builder
	for _, p := range secretProbes {
		probeReport.WriteString(p.in + "\n\n")
	}
	update := func(id int64, name, summary, evidence, remark, report string) {
		t.Helper()
		if _, err := s.m.pg.Exec(`UPDATE findings SET name=$2,summary=$3,evidence=$4,remark=$5,report=$6 WHERE id=$1`, id, name, summary, evidence, remark, report); err != nil {
			t.Fatal(err)
		}
	}
	update(f.FindingID, "KEEP-TITLE",
		"KEEP-SUMMARY the key "+synQueryKey+" and "+synBinary+" were accepted",
		"curl -H 'Authorization: Token "+synPasted+"' http://evidence.local/\nleaked "+synAWSKey,
		"password: "+synRemark,
		"KEEP-REPORT session "+synCookie+" basic "+synBasicPass+" raw "+synRawForm+"\n\n![shot]("+shot+")\n![step\none]("+shot+")\n\n"+probeReport.String())
	update(other.FindingID, "Replay of "+synBearer, "see title", "", "", "")

	secrets := []string{synCookie, synSetCookie, synBearer, synBasic, synBasicPass, synAPIKey, synQueryKey, synFormPass, synShortPass,
		synJSONPass, synNested, synMultipart, synXML, synPasted, synRemark, synAWSKey, synUserinfo, synBinary, synOversize, synSessionResp, synRawForm}
	for _, p := range secretProbes {
		secrets = append(secrets, p.secret)
	}
	secrets = append(secrets, "probeBodyPair31", "probeBodyEnc32", "probeBodyXML33", "probeLocation34")
	assertClean := func(where, text string) {
		t.Helper()
		for _, secret := range secrets {
			for _, v := range secretVariants(secret) {
				if strings.Contains(text, v) {
					i := strings.Index(text, v)
					t.Errorf("%s contains %q: ...%q...", where, v, text[max(0, i-60):min(len(text), i+len(v)+20)])
					break
				}
			}
		}
	}
	base := fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d,%d&format=", f.FindingID, other.FindingID)

	for _, mode := range []string{"", "&mode=consolidated", "&redact=yes"} {
		w := req("GET", base+"md-zip"+mode, "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		if disp := w.Header().Get("Content-Disposition"); !strings.Contains(disp, "-redacted.zip") {
			t.Fatalf("download is not labelled redacted: %s", disp)
		}
		var all strings.Builder
		for name, data := range zipEntries(t, w.Body.Bytes()) {
			assertClean("entry name", name)
			assertClean(name, string(data))
			if strings.HasSuffix(name, ".bin") || strings.HasPrefix(name, "screenshots/") {
				t.Errorf("redacted export carries %s", name)
			}
			all.Write(data)
		}
		for _, marker := range []string{"KEEP-TITLE", "KEEP-SUMMARY", "KEEP-REPORT", "KEEP-NOTE", "KEEP-REQ-MARKER", "KEEP-GZIP-MARKER", "KEEP-XML-MARKER", "KEEP-RAW-MARKER",
			"theme=", "page=2", "HttpOnly", "Bearer [REDACTED]", "screenshot omitted", "body omitted", "original evidence"} {
			if !strings.Contains(all.String(), marker) {
				t.Errorf("redacted export%s lost %q", mode, marker)
			}
		}
	}
	for _, format := range []string{"md-single", "csv", "json"} {
		w := req("GET", base+format, "")
		if w.Code != 200 {
			t.Fatal(format, w.Code, w.Body)
		}
		assertClean(format, w.Body.String())
		assertClean(format+" filename", w.Header().Get("Content-Disposition"))
		if !strings.Contains(w.Body.String(), "KEEP-SUMMARY") {
			t.Errorf("%s lost the summary", format)
		}
	}

	// The PoC bundle follows the same rules.
	bundleURL := fmt.Sprintf("/api/exploration/findings/%d/poc-bundle", f.FindingID)
	for _, query := range []string{"", "?redact=0", "?format=zip"} {
		w := req("GET", bundleURL+query, "")
		if w.Code != 200 {
			t.Fatal(query, w.Code, w.Body)
		}
		if query != "?format=zip" {
			assertClean("PoC bundle"+query, w.Body.String())
			if !strings.Contains(w.Body.String(), "KEEP-SUMMARY") || !strings.Contains(w.Body.String(), "KEEP-GZIP-MARKER") {
				t.Errorf("PoC bundle%s lost ordinary text", query)
			}
			continue
		}
		if disp := w.Header().Get("Content-Disposition"); !strings.Contains(disp, "-redacted.zip") {
			t.Errorf("PoC bundle is not labelled redacted: %s", disp)
		}
		for name, data := range zipEntries(t, w.Body.Bytes()) {
			assertClean("PoC bundle "+name, string(data))
		}
	}
	if w := req("GET", bundleURL+"?redact=false", ""); w.Code != 200 || !strings.Contains(w.Body.String(), synCookie) {
		t.Error("the raw PoC bundle is not available on request")
	}

	// Raw stays available as an explicit choice, byte for byte.
	w := req("GET", base+"md-zip&redact=false", "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "-raw.zip") {
		t.Fatal(w.Code, w.Header())
	}
	raw := zipEntries(t, w.Body.Bytes())
	prefix := fmt.Sprintf("evidence/%d/%d/", f.FindingID, bound.Bindings[0].ID)
	if string(raw[prefix+"request.bin"]) != form || !bytes.Equal(raw[prefix+"response.bin"], zipped.Bytes()) {
		t.Error("raw export changed the captured bodies")
	}
	if !bytes.Contains(raw[prefix+"request.http"], []byte(synCookie)) {
		t.Error("raw export redacted the request head")
	}

	// Stored evidence is untouched and still matches its hashes.
	after, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range after.Bindings {
		if db.TrafficSnapshotID(b.Snapshot) != b.Snapshot.ID {
			t.Errorf("snapshot %d no longer matches its ID", b.ID)
		}
		for _, side := range []string{"request", "response"} {
			body, _, err := s.evidenceStore().OpenBody(b.Snapshot, side)
			if err != nil {
				t.Fatal(err)
			}
			body.Close()
		}
	}
	if stored, _ := s.m.pg.GetFinding(f.FindingID); !strings.Contains(stored.Report, synCookie) {
		t.Error("export modified the stored report")
	}
}
