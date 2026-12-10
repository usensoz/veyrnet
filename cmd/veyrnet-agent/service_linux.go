package main

import "context"

func service(ctx context.Context, run func(context.Context) error) error { return run(ctx) }
