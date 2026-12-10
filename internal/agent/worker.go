package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/wireguard"
)

type command struct {
	Action    string
	Config    wireguard.Settings
	Remaining time.Duration
}
type answer struct {
	Error  string
	Stats  map[string]wireguard.Stats
	Checks map[string]string
}
type Worker struct {
	stdin io.WriteCloser
	enc   *json.Encoder
	dec   *json.Decoder
	done  chan struct{}
	err   error
}

func StartWorker(dir, owner string) (*Worker, error) {
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	child := exec.Command(exe, "tunnel-worker", dir, owner)
	child.Stderr = os.Stderr
	in, e := child.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := child.StdoutPipe()
	if e != nil {
		in.Close()
		return nil, e
	}
	if e = child.Start(); e != nil {
		in.Close()
		out.Close()
		return nil, e
	}
	w := &Worker{stdin: in, enc: json.NewEncoder(in), dec: json.NewDecoder(out), done: make(chan struct{})}
	go func() {
		w.err = child.Wait()
		close(w.done)
	}()
	return w, nil
}
func (w *Worker) Close() error {
	w.stdin.Close()
	<-w.done
	return w.err
}

func (w *Worker) Done() <-chan struct{} { return w.done }
func (w *Worker) call(c command) (answer, error) {
	var a answer
	if e := w.enc.Encode(c); e != nil {
		return a, errors.New("WireGuard worker is unavailable")
	}
	if e := w.dec.Decode(&a); e != nil {
		return a, errors.New("WireGuard worker stopped responding")
	}
	if a.Error != "" {
		return a, errors.New(a.Error)
	}
	return a, nil
}
func (w *Worker) Apply(c wireguard.Settings, until time.Time) error {
	_, e := w.call(command{Action: "apply", Config: c, Remaining: time.Until(until)})
	return e
}
func (w *Worker) Down() error { _, e := w.call(command{Action: "down"}); return e }
func (w *Worker) Stats() (map[string]wireguard.Stats, error) {
	a, e := w.call(command{Action: "stats"})
	return a.Stats, e
}
func (w *Worker) Check() map[string]string {
	a, e := w.call(command{Action: "check"})
	if e != nil {
		return map[string]string{"worker": e.Error()}
	}
	return a.Checks
}
func ServeWorker(ctx context.Context, b wireguard.Backend, in io.Reader, out io.Writer) error {
	input := make(chan command)
	terminated := make(chan struct{})
	defer close(terminated)
	go func() {
		defer close(input)
		d := json.NewDecoder(in)
		for {
			var c command
			if d.Decode(&c) != nil {
				return
			}
			select {
			case input <- c:
			case <-terminated:
				return
			}
		}
	}()
	encode := json.NewEncoder(out)
	var deadline time.Time
	down := func() error {
		op, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		e := b.Down(op)
		if e == nil {
			deadline = time.Time{}
		} else {
			deadline = time.Now().Add(time.Second)
			slog.Error("tunnel cleanup failed", "reason", e.Error())
		}
		return e
	}
	if e := down(); e != nil {
		return e
	}
	defer func() {
		for i := 0; i < 3; i++ {
			if down() == nil {
				return
			}
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			_ = down()
		}
		var expires <-chan time.Time
		if !deadline.IsZero() {
			timer.Reset(time.Until(deadline))
			expires = timer.C
		}
		select {
		case <-ctx.Done():
			return nil
		case <-expires:
			continue
		case c, ok := <-input:
			timer.Stop()
			if !ok {
				return nil
			}
			var a answer
			var e error
			switch c.Action {
			case "apply":
				if c.Remaining <= 0 || c.Remaining > api.MaxLease*time.Second {
					e = errors.New("invalid WireGuard authorization deadline")
					break
				}
				deadline = time.Now().Add(c.Remaining)
				budget := min(c.Remaining, 4*time.Second)
				op, cancel := context.WithTimeout(ctx, budget)
				e = b.Apply(op, c.Config)
				cancel()
				if e != nil {
					e = errors.Join(e, down())
				}
			case "down":
				e = down()
			case "stats":
				op, cancel := checkContext(ctx, deadline)
				a.Stats, e = b.Stats(op)
				cancel()
			case "check":
				op, cancel := checkContext(ctx, deadline)
				a.Checks = b.Check(op)
				cancel()
			default:
				e = api.ErrInput
			}
			if e != nil {
				a.Error = e.Error()
			}
			if e = encode.Encode(a); e != nil {
				return e
			}
		}
	}
}

func checkContext(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	timeout := time.Second
	if !deadline.IsZero() {
		timeout = min(timeout, time.Until(deadline))
	}
	return context.WithTimeout(ctx, timeout)
}
