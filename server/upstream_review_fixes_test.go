package server

import (
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// heldBody reports the first read and then waits.
type heldBody struct {
	io.Reader
	once    sync.Once
	reading *sync.WaitGroup
	release chan struct{}
}

func (b *heldBody) Read(p []byte) (int, error) {
	b.once.Do(func() { b.reading.Done(); <-b.release })
	return b.Reader.Read(p)
}

func TestLoginLimitHoldsForRequestsSentTogether(t *testing.T) {
	s := &Server{m: &Manager{pg: interceptGateDB(t)}}
	const sent = 2 * loginFailLimit
	var reading, done sync.WaitGroup
	release := make(chan struct{})
	codes := make(chan int, sent)
	reading.Add(sent)
	for range sent {
		done.Go(func() {
			r := httptest.NewRequest("POST", "/api/auth/login", &heldBody{Reader: strings.NewReader(`{"username":"x","password":"y"}`), reading: &reading, release: release})
			w := httptest.NewRecorder()
			s.authLogin(w, r)
			codes <- w.Code
		})
	}
	reading.Wait()
	close(release)
	done.Wait()
	close(codes)
	count := map[int]int{}
	for code := range codes {
		count[code]++
	}
	if count[401] != loginFailLimit || count[429] != sent-loginFailLimit {
		t.Errorf("answers = %v", count)
	}
}

func TestPoCBundleTreatsTrafficIDsAsData(t *testing.T) {
	f := &db.DBFinding{ID: 1}
	files := bundleFiles(t, func() PoCBundle {
		b, err := buildPoCBundle(f, []PoCBundleExchange{{TrafficID: "x\necho INJECTED\r#/../../evil", Method: "GET", URL: "https://t.example/", Request: "GET / HTTP/1.1\n\n"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}())
	for _, line := range strings.FieldsFunc(files["reproduce.sh"], func(r rune) bool { return r == '\n' || r == '\r' }) {
		if strings.HasPrefix(line, "echo") {
			t.Errorf("a traffic ID became a command: %q", line)
		}
	}
	for name := range files {
		if strings.Contains(name, "..") || strings.Count(name, "/") > 1 {
			t.Errorf("a traffic ID chose the path %q", name)
		}
	}
}

func TestPoCBundleJudgesTheProofAgain(t *testing.T) {
	b, err := buildPoCBundle(&db.DBFinding{ID: 1, Evidence: "edited later", VerificationStatus: "verified"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.VerificationStatus == "verified" {
		t.Errorf("still verified without any traffic: %s", b.VerificationNote)
	}
}

func TestUploadNameThatCannotExistEnds(t *testing.T) {
	done := make(chan string, 1)
	dir := t.TempDir()
	go func() { done <- uniqueUploadPath(dir, "a?b.txt") }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the name search never ends")
	}
}
