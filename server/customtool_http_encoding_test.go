package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type seenRequest struct {
	path, query, body, header string
}

// sendHTTPTool runs an http tool against a local server and returns what arrived.
func sendHTTPTool(t *testing.T, spec httpExec, params map[string]any) (*seenRequest, string) {
	t.Helper()
	var seen *seenRequest
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = &seenRequest{r.URL.EscapedPath(), r.URL.RawQuery, string(b), r.Header.Get("X-Test")}
	}))
	defer srv.Close()
	if params == nil {
		params = map[string]any{}
	}
	// {srv} is the whole address and {hostport} the authority of the test server.
	params["srv"], params["hostport"] = srv.URL, strings.TrimPrefix(srv.URL, "http://")
	raw, _ := json.Marshal(spec)
	res, err := (&Server{}).runHTTPTool(context.Background(), raw, params, nil)
	if err != nil {
		t.Fatal(err)
	}
	return seen, res.Flatten()
}

func TestRunHTTPToolEncodesValuesByPosition(t *testing.T) {
	for _, tc := range []struct {
		name, url   string
		params      map[string]any
		path, query string
	}{
		{"query", "{srv}/s?q={q}&n=1", map[string]any{"q": "a&admin=1#x y+z"}, "/s", "q=a%26admin%3D1%23x%20y%2Bz&n=1"},
		{"path", "{srv}/u/{p}/end", map[string]any{"p": "a?x=1&y#z w"}, "/u/a%3Fx%3D1%26y%23z%20w/end", ""},
		{"path keeps slashes", "{srv}/{p}", map[string]any{"p": "api/v1"}, "/api/v1", ""},
		{"base then path", "{srv}{p}", map[string]any{"p": "/a/b?x=1"}, "/a/b%3Fx%3D1", ""},
		{"host then path", "http://{hostport}{p}?k={p}", map[string]any{"p": "/a b"}, "/a%20b", "k=%2Fa%20b"},
		{"whole url", "{u}", nil, "/w", "a=1&b=2"},
		{"scheme", "{s}://{hostport}/ok", map[string]any{"s": "http"}, "/ok", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := httpExec{URL: tc.url}
			params := tc.params
			if tc.url == "{u}" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, r.URL.EscapedPath()+" "+r.URL.RawQuery)
				}))
				defer srv.Close()
				_, out := sendHTTPTool(t, spec, map[string]any{"u": srv.URL + "/w?a=1&b=2"})
				if want := tc.path + " " + tc.query; !strings.Contains(out, want) && !strings.Contains(out, strings.ReplaceAll(want, "&", `\u0026`)) {
					t.Fatalf("got %s, want %q", out, want)
				}
				return
			}
			seen, out := sendHTTPTool(t, spec, params)
			if seen == nil || seen.path != tc.path || seen.query != tc.query {
				t.Fatalf("got %+v (%s), want path %q query %q", seen, out, tc.path, tc.query)
			}
		})
	}
}

func TestRunHTTPToolKeepsValuesInsideTheBody(t *testing.T) {
	const evil = `x","admin":true,"y":"`
	for _, tc := range []struct {
		name, contentType, body string
		params                  map[string]any
		want                    string
	}{
		{"json string", "application/json", `{"name":"{v}"}`, map[string]any{"v": evil}, `{"name":"x\",\"admin\":true,\"y\":\""}`},
		{"json sniffed", "", `{"name":"{v}<>&"}`, map[string]any{"v": "a\\\nb"}, `{"name":"a\\\nb<>&"}`},
		{"json number", "", `{"n":{v}}`, map[string]any{"v": 7}, `{"n":7}`},
		{"json object", "", `{"o":{v}}`, map[string]any{"v": map[string]any{"a": 1}}, `{"o":{"a":1}}`},
		{"json bare text", "", `{"n":{v}}`, map[string]any{"v": `1,"admin":true`}, `{"n":"1,\"admin\":true"}`},
		{"form by type", "application/x-www-form-urlencoded", "a={v}&b=2", map[string]any{"v": "1&admin=1 2"}, "a=1%26admin%3D1+2&b=2"},
		{"form sniffed", "", "a={v}", map[string]any{"v": "1&admin=1"}, "a=1%26admin%3D1"},
		{"whole body", "application/json", "{v}", map[string]any{"v": `{"a":"b"}`}, `{"a":"b"}`},
		{"plain text", "text/plain", "hello {v}", map[string]any{"v": evil}, "hello " + evil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := httpExec{Method: "POST", URL: "{srv}/b", Body: tc.body}
			if tc.contentType != "" {
				spec.Headers = map[string]string{"Content-Type": tc.contentType}
			}
			seen, out := sendHTTPTool(t, spec, tc.params)
			if seen == nil || seen.body != tc.want {
				t.Fatalf("got %+v (%s), want body %q", seen, out, tc.want)
			}
		})
	}
}

func TestRunHTTPToolRefusesValuesThatCannotBeEncoded(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec httpExec
		v    string
	}{
		{"header CR", httpExec{URL: "{srv}/", Headers: map[string]string{"X-Test": "a {v}"}}, "s3cret\rX-Evil: 1"},
		{"header LF", httpExec{URL: "{srv}/", Headers: map[string]string{"X-Test": "{v}"}}, "s3cret\nX-Evil: 1"},
		{"host with query", httpExec{URL: "http://{v}/api"}, "s3cret.test/x?a=1#"},
		{"port with userinfo", httpExec{URL: "http://s3cret.test:{v}/"}, "1@evil.test"},
		{"base with query", httpExec{URL: "{v}/api?x=1"}, "http://s3cret.test/?a="},
		{"scheme", httpExec{URL: "{v}://{hostport}/"}, "http://s3cret.test/"},
		{"dangling escape", httpExec{URL: "{srv}/", Body: `{"a":"\{v}"}`}, `s3cret"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, out := sendHTTPTool(t, tc.spec, map[string]any{"v": tc.v})
			if seen != nil || !strings.Contains(out, `parameter "v"`) || strings.Contains(out, "s3cret") {
				t.Fatalf("request %+v, output %s", seen, out)
			}
		})
	}
}
