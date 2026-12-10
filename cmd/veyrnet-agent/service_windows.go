package main

import (
	"context"
	"log"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

const serviceName = "VeyrNetAgent"

type handler struct {
	ctx context.Context
	run func(context.Context, func()) error
}

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	active := svc.Status{State: svc.StartPending, WaitHint: 15000, CheckPoint: 1}
	status <- active
	done := make(chan error, 1)
	ready := make(chan struct{})
	var initialized <-chan struct{} = ready
	go func() { done <- h.run(ctx, func() { close(ready) }) }()
	progress := time.NewTicker(3 * time.Second)
	defer progress.Stop()
	for {
		select {
		case <-initialized:
			initialized = nil
			if active.State == svc.StartPending {
				active = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				status <- active
			}
		case <-progress.C:
			if active.State == svc.StartPending || active.State == svc.StopPending {
				active.CheckPoint++
				status <- active
			}
		case e := <-done:
			if e != nil {
				if ev, err := eventlog.Open(serviceName); err == nil {
					_ = ev.Error(1, e.Error())
					ev.Close()
				}
				log.Print(e)
				return true, 1
			}
			return false, 0
		case r, ok := <-req:
			if !ok {
				cancel()
				req = nil
				continue
			}
			switch r.Cmd {
			case svc.Interrogate:
				status <- active
			case svc.Stop, svc.Shutdown:
				active = svc.Status{State: svc.StopPending, WaitHint: 15000, CheckPoint: 1}
				status <- active
				cancel()
			}
		}
	}
}
func service(ctx context.Context, run func(context.Context, func()) error) error {
	is, e := svc.IsWindowsService()
	if e != nil {
		return e
	}
	if is {
		return svc.Run(serviceName, handler{ctx: ctx, run: run})
	}
	return run(ctx, func() {})
}
