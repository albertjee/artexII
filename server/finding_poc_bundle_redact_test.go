package server

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func bundleWithSecrets() (*db.DBFinding, []PoCBundleExchange) {
	return &db.DBFinding{
			ID: 7, Name: "Token leak", VulnClass: "exposure", Severity: "high", Status: "confirmed",
			Summary:  "Replayed Authorization: Bearer plantedBearer123456",
			Evidence: "Returned \"balance_for_user_42\" with Cookie: session=plantedCookie987654",
			Remark:   "password=plantedPassword55",
		}, []PoCBundleExchange{{
			TrafficID: "ex-1", Method: "POST", Status: 200,
			URL: "https://app.example.test/api?api_key=plantedApiKey112233",
			Request: "POST /api?api_key=plantedApiKey112233 HTTP/1.1\nHost: app.example.test\nAuthorization: Bearer plantedBearer123456\n" +
				"Cookie: session=plantedCookie987654\nContent-Type: application/json\n\n{\"password\":\"plantedPassword55\"}",
			Response: "HTTP/1.1 200 OK\nSet-Cookie: session=plantedCookie987654; HttpOnly\n\nbalance_for_user_42",
		}, {
			TrafficID: "ex-2", Method: "GET", URL: "https://app.example.test/logo", Status: 200,
			Request:  "GET /logo HTTP/1.1\nHost: app.example.test\n\n",
			Response: "HTTP/1.1 200 OK\nContent-Type: image/png\n\n\x89PNG\x00plantedBinary",
		}}
}

func bundleFiles(t *testing.T, bundle PoCBundle) map[string]string {
	t.Helper()
	data, err := renderPoCBundleZIP(bundle)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(content)
	}
	return files
}

func TestPoCBundleIsRedacted(t *testing.T) {
	f, exchanges := bundleWithSecrets()
	bundle, err := buildPoCBundle(f, exchanges, newExportRedactor(t.Context(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.Redacted {
		t.Error("the bundle does not say that it is redacted")
	}
	// Judged on the original text, before anything was replaced.
	if bundle.VerificationStatus != "verified" {
		t.Errorf("verification = %q (%s)", bundle.VerificationStatus, bundle.VerificationNote)
	}
	files := bundleFiles(t, bundle)
	for name, content := range files {
		if strings.Contains(content, "planted") {
			t.Errorf("%s still holds a secret:\n%s", name, content)
		}
	}
	if !strings.Contains(files["reproduce.sh"], "[REDACTED]") || !strings.Contains(files["exchanges/01-ex-1.http"], "balance_for_user_42") {
		t.Errorf("redaction removed too much or is not visible: %q", files)
	}
	if f.Summary == bundle.Summary || !strings.Contains(f.Summary, "planted") {
		t.Error("the stored finding must not be changed")
	}
}

func TestPoCBundleRawKeepsTheOriginals(t *testing.T) {
	f, exchanges := bundleWithSecrets()
	bundle, err := buildPoCBundle(f, exchanges, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Redacted || !strings.Contains(bundleFiles(t, bundle)["reproduce.sh"], "plantedBearer123456") {
		t.Error("the raw bundle was changed")
	}
}
