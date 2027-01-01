package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/toolguard"
)

func TestRunHTTPToolKeepsValuesInsideNestedBodies(t *testing.T) {
	const evil = `x","admin":true,"y":"`
	for _, tc := range []struct {
		name, contentType, body, v, want string
	}{
		{"json in a json string", "application/json", `{"data":"{\"name\":\"{v}\"}"}`, evil,
			`{"data":"{\"name\":\"x\\\",\\\"admin\\\":true,\\\"y\\\":\\\"\"}"}`},
		{"bare value in a json string", "", `{"data":"{\"n\":{v}}"}`, `1,"admin":true`,
			`{"data":"{\"n\":\"1,\\\"admin\\\":true\"}"}`},
		{"brackets in plain text", "application/json", `{"msg":"[INFO] {v}"}`, "disk full", `{"msg":"[INFO] disk full"}`},
		{"braces in plain text", "application/json", `{"msg":"{{v}}"}`, "bob", `{"msg":"{bob}"}`},
		{"json in a form field", "application/x-www-form-urlencoded", `p={"name":"{v}"}&n=1`, `a","b":"`,
			`p={"name":"a%5C%22%2C%5C%22b%5C%22%3A%5C%22"}&n=1`},
		{"form with a space", "", "a={v}&b=hello world", "1&admin=1", "a=1%26admin%3D1&b=hello world"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := httpExec{Method: "POST", URL: "{srv}/b", Body: tc.body}
			if tc.contentType != "" {
				spec.Headers = map[string]string{"Content-Type": tc.contentType}
			}
			seen, out := sendHTTPTool(t, spec, map[string]any{"v": tc.v})
			if seen == nil || seen.body != tc.want {
				t.Fatalf("got %+v (%s), want body %q", seen, out, tc.want)
			}
		})
	}
}

func TestRunHTTPToolKeepsTheWrittenHost(t *testing.T) {
	// Render only: nothing is sent.
	for _, tc := range []struct{ url, v string }{
		{"https://api.example.invalid{v}", ".evil.invalid"},
		{"https://api.example.invalid{v}/x", "-evil.invalid"},
		{"https://api.example.invalid:8443{v}", "1"},
		{"https://example.{v}", "evil.invalid"},
		{"https://{x}.example.invalid{v}", ".evil.invalid"},
	} {
		got, err := toolguard.RenderHTTP(toolguard.HTTPRequest{URL: tc.url}, map[string]any{"v": tc.v, "x": "a"})
		if err == nil || !strings.Contains(err.Error(), `parameter "v"`) {
			t.Errorf("%s with %q: %q, %v", tc.url, tc.v, got.URL, err)
		}
	}
	for _, tc := range []struct{ url, v, path string }{
		{"http://{hostport}{v}", "/a", "/a"},
		{"http://127.0.0.1:{port}/p", "", "/p"},
		{"http://127.0.0.{v}:{port}/p", "1", "/p"},
		{"http://{v}:{port}/p", "127.0.0.1", "/p"},
	} {
		srv := httptest.NewServer(http.NotFoundHandler())
		port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
		srv.Close()
		got, err := toolguard.RenderHTTP(toolguard.HTTPRequest{URL: tc.url},
			map[string]any{"v": tc.v, "port": port, "hostport": "127.0.0.1:" + port})
		if err != nil || !strings.HasSuffix(got.URL, port+tc.path) {
			t.Errorf("%s with %q: %q, %v", tc.url, tc.v, got.URL, err)
		}
	}
	for url, v := range map[string]string{
		"https://api.example.invalid{v}": ":8080", "https://api-{v}.example.invalid/": "eu",
		"https://example.{v}/": "com",
	} {
		if _, err := toolguard.RenderHTTP(toolguard.HTTPRequest{URL: url}, map[string]any{"v": v}); err != nil {
			t.Errorf("%s with %q: %v", url, v, err)
		}
	}
}
