# sven-json

JSON (RFC 8259) parser and writer in Sven. No recursion, no `extern`, no `diverges`.

The repository is `sven-json`; the package and namespace are `sven_json`.

Tested on Sven 0.1.4.

```toml
[dependencies]
sven_json = "https://github.com/sven-language/sven-json/tree/v0.1.0"
```

```cpp
import sven_json;

sven_json::Document doc = sven_json::Document::create(64);   // max number of values
if (sven_json::parse(input, doc) is sven_json::Status::Ok) {
    i64 port = doc.find(input, 0, "port");
    i64 value = 0;
    if (port >= 0 && doc.get_i64(input, port, value)) {
        println(value);
    }
}
sven_json::destroy(doc);
```

`input` is `const u8[]` (a string literal or a slice of bytes). See `example/`.

## API

| Item | Purpose |
|---|---|
| `parse(text, doc)` | `Ok`, `Syntax` or `Full`; validates UTF-8 |
| `Document::create(n)`, `destroy(doc)` | at most 100000 values |
| `doc.kinds/parents/starts/ends[i]` | tree in document order, root is 0 |
| `doc.find(text, object, key)` | first member with this key, or -1 |
| `doc.next_child(parent, after)` | iterate children; start with `after = parent` |
| `doc.get_bool`, `doc.get_i64` | typed access |
| `decode_string(raw, out)` | unescape into `std::string::String` |
| `write_string`, `write_int`, `serialize` | compact JSON output |

## What is proven

For every function: no out-of-bounds access, overflow, use after free or leak; loops terminate.

Contracts additionally state:

- `skip_space` skips only whitespace; `scan_string` ends at a quote and contains no control bytes.
- In a `Document`, `parents[i] < i` and every span lies inside the source.
- `next_child` returns the next direct child and skips none.
- A `find` hit is a member of that object and its key bytes equal `key`.
- `write_string` output is quoted and has no raw control bytes.

## Limits

Keys are compared with the escaped source (`"\u0061"` does not match `a`). `find` and `next_child`
are linear. `String` holds at most 1000000 bytes. A UTF-8 BOM is rejected. `serialize` must get the
same text that was parsed; its contract checks only the length.

## Check

```sh
sven verify
(cd example && sven run)
(cd tests && sven build) && python3 tests/fuzz.py 1
```
