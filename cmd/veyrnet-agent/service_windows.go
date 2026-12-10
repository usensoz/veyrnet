package main

import (
	"context"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"log"
)

const serviceName = "VeyrNetAgent"

type handler struct {
	ctx context.Context
	run func(context.Context) error
}

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	status <- svc.Status{State: svc.StartPending}
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	active := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- active
	for {
		select {
		case e := <-done:
			if e != nil {
				if ev, err := eventlog.Open(serviceName); err == nil {
					_ = ev.Error(1, e.Error())
					ev.Close()
				}
				log.Print(e)
				return false, 1
			}
			return false, 0
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				status <- active
			case svc.Stop, svc.Shutdown:
				active = svc.Status{State: svc.StopPending, WaitHint: 15000}
				status <- active
				cancel()
			}
		}
	}
}
func service(ctx context.Context, run func(context.Context) error) error {
	is, e := svc.IsWindowsService()
	if e != nil {
		return e
	}
	if is {
		return svc.Run(serviceName, handler{ctx: ctx, run: run})
	}
	return run(ctx)
}
