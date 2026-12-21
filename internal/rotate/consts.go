package rotate

import "time"

const (
	maxAttempts      = 3
	firstFlightBytes = 8 << 10

	// DefaultFirstByteTimeout bounds upstream first-byte wait before repin.
	DefaultFirstByteTimeout = 5 * time.Second
	// DefaultRepinInterval is the minimum spacing between repin attempts.
	DefaultRepinInterval = 10 * time.Second
	cursorMapLimit       = 4096

	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
	idleTimeout      = 2 * time.Minute

	// DefaultClientIdle releases a per-ip client after this idle time
	// (design §4.5).
	DefaultClientIdle = 30 * time.Minute

	maxConns = 1024
	// InternalHTTPPort is the local HTTP/CONNECT front for rotation.
	InternalHTTPPort = 10812
	// InternalUDPPort is the local SOCKS5/UDP ASSOCIATE front.
	InternalUDPPort     = 10813
	rotationRetryAfter  = "1"
	proxyReadBufferSize = 16 << 10
)

const maxDatagram = 8192
