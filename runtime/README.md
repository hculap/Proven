# Native HTTP runtime

Link `//runtime:runtime` in the generated application and run
`//runtime:runtime_test` for the runtime tests. The only explicit dependency
is `@rattle//library/std`. The application supplies the ordered route table,
typed validators, dispatch, handler proofs and response projection. A
request owns its decoded data. The runtime has no access to process state.

## Integration example

This fragment shows the boundary in a generated Rust-dialect Rattle shell.
The names in `generated` stand for application-specific code. Its route
table and direct calls must come from the same protected declaration.
The checked typed dispatcher receives no socket. It proposes a successor
only on a successful transition.

```rust
use runtime::{http, router};
use std::io;

#[unconfined]
fn main() -> io::Result<()> {
    let listener = http::listen()?;
    let routes = generated::routes();
    let mut state = generated::initial();
    loop {
        let (mut client, _) = listener.accept()?;
        let Some(frame) = http::receive(&mut client) else {
            continue;
        };
        let response = match router::select(&frame, &routes) {
            Err(reply) => reply,
            Ok(index) => {
                let template = routes[index].1;
                match router::inputs(&frame, template, generated::FLAT) {
                    Err(reply) => reply,
                    Ok(input) => {
                        let (reply, proposal) =
                            generated::dispatch(index, &frame, &input, &state);
                        if let Some(after) = proposal {
                            state = after;
                        }
                        reply
                    }
                }
            }
        };
        http::send(&mut client, &frame, &response, false);
    }
}
```

Keep the assignment in the outer loop. A failed send leaves the result
committed. Neither a read nor an error may supply a successor. Only pass
the declared state view to each handler. Technical replies can use
`runtime::core::ok(include_str!("openapi.json").to_string())` with the
generated document beside the including file.

## Wire interface

All return values are owned unless their signatures show a borrow.

| Symbol | Signature and behavior |
| --- | --- |
| `http::listen` | `() -> io::Result<TcpListener>` binds IPv4 localhost only. A single decimal port or `--port N` overrides 8080. Port 0 asks Linux to choose. The program writes the actual `127.0.0.1:PORT` followed by LF to stdout and flushes once. |
| `http::receive` | `(&mut TcpStream) -> Option<core::Frame>` returns `None` for interruptions such as premature EOF, expired time or I/O failure. Drop the stream and continue. A framed rejection travels as `Some` for `select` and HEAD handling. |
| `core::Frame` | `method: String` and `segments: Vec<String>` expose the raw method and case-sensitive path components of a valid frame. The root has zero components. Empty components are retained elsewhere. The query stays separate. |
| `router::select` | `(&Frame, &[(&str, &str)]) -> Result<usize, Response>` returns the zero-based index of the selected (method, template) pair. It handles framing errors, missing paths, and method mismatches with Allow. Reject overlapping declarations at generation time. |
| `router::inputs` | `(&Frame, &str, bool) -> Result<router::Inputs, Response>` takes the selected template and a flat-profile flag. It checks POST media, parses the document, then extracts path and query fields. Keep the selected index on all these failures. |
| `router::Inputs` | `path`, `query` and `body` each have type `json::Value`. GET has an absent body. A POST carries a complete JSON document. An empty object represents an object with no fields. |
| `core::ok` | `(String) -> Response` takes already serialized JSON. |
| `core::error` | `(u16, &str) -> Response` takes the declared status and error code. `core::invalid()` returns the shared invalid-input response. `Response` exposes `status: u16` and `body: String`. |
| `http::send` | `(&mut TcpStream, &Frame, &Response, bool) -> ()` writes at most one response, suppressing the body and Content-Length for HEAD. Production passes `false`. |

The framing limits and separate 5 s receive and send phases come from
[PRD §05.2](../Proven-PRD.md#052-http-profile-and-demonstrator-state).
Each call to read or write uses the remaining monotonic budget. The buffer
holds at most 8192 header bytes and 1024 body bytes. The decoder parses
only the first frame. It never sizes a buffer from the declared length.

In the checked pressure fixture only, pass `true` on a committed POST. The
send path requests a small Linux send queue and pads the JSON response
with legal trailing spaces to at least 1 MiB. Only an observed send
deadline emits the counts specified by the
[wire diagnostic contract](../tests/wire/README.md#diagnostic-contracts).
For separate call tracing, emit the caller's actual request-local counts
before `send` shuts down the write side. Include the incomplete-input path.

## Values and serialization

`json::parse(&[u8], bool) -> Result<Value, Response>` is the body parser.
Use `true` for flat ASCII objects of integer fields with unescaped keys.
Nonconforming tokens and duplicate names give 400. A valid large integer
remains a complete token even after it exceeds a machine width. Wrong
membership and invalid numeric candidates yield 422 in the generated code.

Use `false` for [general-v1](../tests/general/README.md#expected-behavior).
Invalid JSON or UTF-8 gives 400. Explicit null, duplicate decoded names,
unpaired surrogate escapes, fractions and exponents give 422 on otherwise
well-formed documents. The parser accepts up to 256 decoded UTF-8 bytes
per string value or enum label, 64 elements per list and 8 nested containers
including the root. A decoded object name must match a declared identifier
exactly. Its encoded bytes count toward the 1,024-byte request body limit.
The parser continues syntax checking an over-limit document with an explicit
stack. Generated validators enforce every narrower declared limit.

| Operation | Return |
| --- | --- |
| `Value::is_absent(&self)` | `bool` for no message body |
| `Value::closed(&self, names: &[&str])` | `bool` for an object with no unknown keys. Check required fields separately. |
| `Value::field<'a>(&'a self, name: &str)` | `Option<&'a Value>` for an exact, case-sensitive decoded key |
| `Value::items<'a>(&'a self)` | `Option<&'a [Value]>` in original list order |
| `schema::field_u32(&Value, &str)` | `None` if missing, `Some(None)` if invalid or overflowing and `Some(Some(n))` for the exact u32 before application range checks |
| `schema::as_u32`, `as_u64`, `as_i32`, `as_i64`, `as_bool`, `as_string` | `(&Value) -> Option<T>` for the corresponding primitive, including an owned `String` |
| `json::quote(&str)` | `String` including both quotes. Use this for keys, strings and enum spellings. Serialize typed integers and booleans without quotes and omit absent optional fields. |

URI fields remain undecoded. Use a single nonempty segment per capture.
Query fields use `name=value` separated by `&`. An empty query has no
fields. A repeated name or percent encoding gives 422. Decimal URI
numbers reject leading plus and redundant zeros. A minus sign is legal
only for signed integers. Primitive parsing accepts signed zero. The
general-v1 dispatcher uses `canonical_i32` and `canonical_i64` to reject
the spelling `-0` with 422, including nested array items. Integer conversion uses
the pinned standard library's checked decimal parser. A JSON string
never converts to an integer, and a boolean never converts to a number.

## Verification boundary

`frame_extent` has a total contract for the two independent limits and
their exact sum. The I/O boundary is explicitly unconfined. The other
wire functions use Rattle's Rust dialect with runtime bounds checks.
Their functional behavior, byte decoding, operation selection, formatting
and timing require tests on the checked executable. The typed application
proofs begin at the modeled candidate boundary. Neither the local tests
nor an incremental theorem trial supply a full-program verdict.
