# go-smtp v0.24.0

This directory contains the library sources, module files and MIT license
from [emersion/go-smtp v0.24.0](https://github.com/emersion/go-smtp/tree/v0.24.0).
The upstream module checksum is
`h1:g6AfoF140mvW0vLNPD/LuCBLEAdlxOjIXqbIkJIS6Wk=`.
Only `conn.go` and `server.go` differ from the upstream library.

* Verify the declared chunk length before signaling a clean end of input.
  An incomplete BDAT LAST must never cause a successful delivery.
* Keep a session and result channel per transfer. Interrupt the pipe and
  join its reader before resetting state, upgrading TLS or leaving the
  connection loop. A previous transfer must never answer for a later one.

The root module applies this replacement only to v0.24.0. Include this
directory when preparing dependencies. Before upgrading or removing the
replacement, verify both behaviors with the SMTP session and database
tests, including reset and connection reuse under the race detector.
