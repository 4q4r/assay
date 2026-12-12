# ClientHello fixtures

These are **synthetic** ClientHello records generated locally by the
`TestGenerateFixtures` helper in `replay_test.go` from uTLS v1.8.2 presets. No
browser was captured, no third-party traffic is reproduced, and no personal
data is present.

- `chrome-ech.bin`, `firefox-ech.bin` — the preset hello as-is. Both carry an
  ECH extension, so capture classifies them `ech` and keeps them opaque.
- `chrome-replay.bin`, `firefox-replay.bin` — the same preset hellos with the
  ECH extension removed, so capture classifies them `replayable`.
- `safari.bin`, `edge.bin` — the Safari and Edge presets as-is; both are
  replayable and carry no ECH.

Each file is one TLS handshake record: a 5-byte record header followed by the
complete ClientHello handshake message. The `SNI` is `localhost`.

Regenerate (only when the presets or fixtures intentionally change):

```sh
MIMICRY_WRITE_FIXTURES=1 go test ./internal/mimicry -run TestGenerateFixtures -count=1
```

Provenance: the bytes are produced by `github.com/refraction-networking/utls`
v1.8.2, BSD-3-Clause. Fixtures are generated output, not copied source, and
carry no browser fingerprint database content beyond the library's own
public presets. The tests that consume them run entirely on loopback.
