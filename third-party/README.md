# Changed copies of other projects

They remain under their own licenses.

## `dtls` 0.17.4

From [webrtc-rs](https://github.com/webrtc-rs/webrtc), MIT or Apache-2.0. The
documentation was left out, and one thing was changed in
`src/flight/flight4.rs`: the ServerHello has no "supported groups" extension.
RFC 8422 only allows it in the ClientHello, and strict clients, such as RouteDNS
since version 1.1.12, refuse the connection because of it.

Remove this copy and the `[patch.crates-io]` section of `Cargo.toml` when a
released version does the same. `tests/interop.py` shows whether that works.
