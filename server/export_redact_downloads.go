package server

// Redaction of the single downloads: the traffic HAR and one evidence body.

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// maxHARRedactedBytes bounds the decoded bodies one HAR export searches. It is a
// variable for the test.
var maxHARRedactedBytes = traffic.MaxHARExportBodyBytes

const harLimitReached = "export size limit reached"

func omittedBody(reason string) []byte {
	return []byte("[body omitted from redacted export: " + reason + "]")
}

// harExchanges removes credentials from the exchanges of a HAR export. All are
// scanned first, so that a value found in one is also removed from the others.
func (r *exportRedactor) harExchanges(exchanges []*traffic.HARExchange) error {
	type body struct {
		data    []byte
		omitted string
	}
	var bodies [][2]body
	total := 0
	for _, e := range exchanges {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		r.scan(e.Meta.URL)
		var both [2]body
		for i, side := range []struct {
			head string
			raw  []byte
		}{{e.ReqHead, e.ReqBody}, {e.RespHead, e.RespBody}} {
			r.scan(side.head)
			// Past the limit a body is neither decoded nor searched.
			if total > maxHARRedactedBytes && len(side.raw) > 0 {
				both[i].omitted = harLimitReached
				continue
			}
			data, omitted := redactableBody(side.raw, contentEncoding(side.head))
			text := string(data)
			r.jsonBody(text)
			r.formBody(text)
			r.scan(text)
			// Decoding can grow the bodies far past what was read.
			total += len(data)
			if omitted == "" && total > maxHARRedactedBytes {
				omitted = harLimitReached
			}
			if omitted == "" {
				both[i].data = data
			}
			both[i].omitted = omitted
		}
		bodies = append(bodies, both)
	}
	for n, e := range exchanges {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		// A marker is not valid userinfo, and the URL has to stay importable.
		e.Meta.URL = strings.Replace(r.text(e.Meta.URL), "://"+redactedMark+"@", "://", 1)
		e.Meta.ContentType = r.text(e.Meta.ContentType)
		e.ReqHead, e.RespHead = r.text(e.ReqHead), r.text(e.RespHead)
		reqRaw, respRaw := e.ReqBody, e.RespBody
		if b := bodies[n][0]; b.omitted != "" {
			e.ReqBody = omittedBody(b.omitted)
		} else {
			e.ReqBody = []byte(r.body(string(b.data)))
		}
		if b := bodies[n][1]; b.omitted != "" {
			e.RespBody, e.Meta.ContentType = omittedBody(b.omitted), "text/plain"
		} else {
			e.RespBody = []byte(r.body(string(b.data)))
		}
		if !bytes.Equal(reqRaw, e.ReqBody) {
			e.ReqHead = withoutBodyHeaders(e.ReqHead)
		}
		if !bytes.Equal(respRaw, e.RespBody) {
			e.RespHead = withoutBodyHeaders(e.RespHead)
		}
	}
	return nil
}

// withoutBodyHeaders drops the headers that describe the captured bytes, for a
// body that was decoded or changed.
func withoutBodyHeaders(head string) string {
	lines := strings.SplitAfter(head, "\n")
	kept := lines[:0]
	for _, line := range lines {
		name, _, _ := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !strings.EqualFold(name, "Content-Encoding") && !strings.EqualFold(name, "Content-Length") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "")
}

// downloadRedactedBody writes one evidence body with its credentials removed. A
// body that cannot be redacted is refused: the file would hold nothing of it.
func (s *Server) downloadRedactedBody(w http.ResponseWriter, r *http.Request, b db.FindingTrafficBinding, side string) {
	red := newExportRedactor(r.Context(), s.evidenceStore())
	// The heads and the other body can name a secret that this one repeats.
	if err := red.scanFindings([]*db.DBFinding{{TrafficBindings: []db.FindingTrafficBinding{b}}}); err != nil {
		evidenceError(w, err)
		return
	}
	data, omitted := readRedactableBody(red.store, b.Snapshot, side)
	if omitted != "" {
		writeErr(w, http.StatusUnprocessableEntity, "this body cannot be redacted ("+omitted+"); include secrets (redact=false) to download the original")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"evidence-%d-%s-redacted.txt\"", b.ID, side))
	_, _ = w.Write([]byte(red.body(string(data))))
}
