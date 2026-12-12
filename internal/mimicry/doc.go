// Package mimicry implements the opt-in, capture-first ClientHello replay and
// HTTP/2 shaping used by the rotation proxy's TLS interception path (§15.5,
// §15.4.1). The session's own ClientHello is the only identity source: there
// is no default browser profile, no User-Agent driven selection and no silent
// fallback to Go's crypto/tls.
//
// The package has two build modes. Without build tags it links uTLS and
// performs capture/replay; with `-tags nomimicry` only the stub in
// replay_stub.go is compiled and every shim method reports ErrUnsupported.
// The plain (non-MITM) rotate path never calls into this package's uTLS code,
// and `go list -deps -tags nomimicry ./internal/rotate` proves uTLS is absent
// from the resulting dependency graph.
package mimicry
