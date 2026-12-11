//go:build nomimicry

// Package capability is the build-capability leaf: config consults it to
// reject an enabled [rotate.mimicry] block in a build without the wrapper
// (D20) without importing uTLS. It has no imports.
package capability

// Supported reports whether this build contains the mimicry wrapper.
const Supported = false
