package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/usensoz/veyrnet/internal/wireguard"
)

type recordingBackend struct {
	events chan string
	fail   bool
}

func (b *recordingBackend) Apply(ctx context.Context, c wireguard.Settings) error {
	b.events <- "apply"
	if b.fail {
		return errors.New("synthetic configuration failure")
	}
	return nil
}
func (b *recordingBackend) Down(ctx context.Context) error { b.events <- "down"; return nil }
func (b *recordingBackend) Stats(context.Context) (map[string]wireguard.Stats, error) {
	return nil, nil
}
func (b *recordingBackend) Check(context.Context) map[string]string { return nil }
func TestIndependentOfflineExpiryAndFailedReconciliation(t *testing.T) {
	for _, failure := range []bool{false, true} {
		in, commands := io.Pipe()
		replies, out := io.Pipe()
		b := &recordingBackend{events: make(chan string, 10), fail: failure}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		done := make(chan error, 1)
		go func() { done <- ServeWorker(ctx, b, in, out); out.Close() }()
		next := func(want string) {
			t.Helper()
			select {
			case got := <-b.events:
				if got != want {
					t.Fatalf("expected %s, got %s", want, got)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for " + want)
			}
		}
		next("down")
		if e := json.NewEncoder(commands).Encode(command{Action: "apply", Remaining: 200 * time.Millisecond}); e != nil {
			t.Fatal(e)
		}
		var a answer
		if e := json.NewDecoder(replies).Decode(&a); e != nil || (a.Error != "") != failure {
			t.Fatal(a, e)
		}
		next("apply")
		next("down")
		commands.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		replies.Close()
		cancel()
	}
}
