package relay

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/pion/stun/v4"
)

// ServeSTUN implements Binding discovery for one UDP endpoint.
func ServeSTUN(ctx context.Context, listen string) error {
	conn, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	return serveSTUN(ctx, conn)
}

func serveSTUN(ctx context.Context, conn net.PacketConn) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var buffer [513]byte
	window := time.Now()
	var replies int
	for {
		n, source, err := conn.ReadFrom(buffer[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
				return nil
			}
			return err
		}
		if now := time.Now(); now.Sub(window) >= time.Second {
			window, replies = now, 0
		}
		if n > 512 || replies >= 200 || !stun.IsMessage(buffer[:n]) {
			continue
		}
		var request stun.Message
		if stun.Decode(buffer[:n], &request) != nil || request.Type != stun.BindingRequest || int(request.Length)+20 != n {
			continue
		}
		addr := source.(*net.UDPAddr)
		response, err := stun.Build(&request, stun.BindingSuccess, &stun.XORMappedAddress{IP: addr.IP, Port: addr.Port})
		if err != nil || len(response.Raw) > n+24 {
			continue
		}
		replies++
		_, _ = conn.WriteTo(response.Raw, source)
	}
}
