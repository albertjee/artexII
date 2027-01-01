package oast

import (
	"testing"
	"time"
)

func TestDNSListenerClosesRightAfterStart(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		for range 40 {
			l, err := startDNSListener(&OAST{}, "127.0.0.1:0")
			if err != nil {
				done <- err
				return
			}
			_ = l.Close()
		}
		done <- nil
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
