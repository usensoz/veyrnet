package main

import "context"

func service(ctx context.Context, run func(context.Context, func()) error) error {
	return run(ctx, func() {})
}
