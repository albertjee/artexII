package oast

import (
	"testing"
	"time"
)

func TestDNSListenerClosesRightAfterStart(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		var lastErr error
		opened := 0
		for range 40 {
			// The system picks a free UDP port; the same TCP port may be taken.
			l, err := startDNSListener(&OAST{}, "127.0.0.1:0")
			if err != nil {
				lastErr = err
				continue
			}
			opened++
			_ = l.Close()
		}
		if opened > 0 {
			lastErr = nil
		}
		done <- lastErr
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Close hangs")
	}
}
