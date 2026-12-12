// Package quic implements the client-facing CONNECT-UDP listener (RFC 9298)
// and the internal SOCKS5 UDP relay seam for the rotation proxy (design
// §15.8).
//
// The listener accepts exactly one extended-CONNECT protocol, connect-udp, at
// the fixed URI template /udp/{target_host}/{target_port}/. Every accepted
// request acquires exactly one rotation slot through the FlowStarter seam,
// opens one SOCKS5 UDP association to the loopback in-rot-udp inbound as that
// slot's rot-<i> identity, and relays datagrams for the flow's lifetime.
// HTTP Datagrams (RFC 9297) are the primary media; the Capsule Protocol
// DATAGRAM capsule is the fallback for clients that do not negotiate
// datagrams. Ordinary HTTP requests, WebTransport and connect-ip are rejected
// and never acquire a slot, and no Alt-Svc header is ever emitted.
package quic
