---
id: memory
name: Memory safety
order: 12
hue: "#ff6bd0"
summary: Native code (bounds, lifetimes, integers, unsafe blocks)
kinds: [source]
langs: [c, cpp, objc, rust, zig, go, csharp, swift, nim]
strong: '\b(?:malloc|calloc|realloc|free|memcpy|memmove|strcpy|strncpy|strcat|sprintf|snprintf|alloca|new\s+\w+\[|delete(?:\[\])?|reinterpret_cast|unsafe|transmute|from_raw_parts|get_unchecked|unsafe\.Pointer|stackalloc|UnsafeMutablePointer|@ptrCast)\b'
weak: '\b(?:sizeof|size_t|uint\d+_t|char\s*\*|void\s*\*|len|length|offset|index|buf\w*|ptr|recv|read|parse\w*)\b'
paths: '(?i)(parse|decode|codec|proto|packet|buffer|alloc|ffi|native|driver|kernel|format|image|audio|compress)'
need: strong
---
## Mission
Find input that makes native code read or write memory it does not own.

## Procedure
1. Start at the bytes that come from outside: files, packets, arguments, environment, data from another process or a managed caller. Mark each length, count, offset and index read from them.
2. For every allocation and copy, write the size as a formula. Can the multiplication or addition wrap? Is a signed value compared, then converted to unsigned? Is the terminator counted?
3. For every index and pointer step, find the check. Is it before the use, on the same variable, against the real buffer, and does it reject negative values?
4. Lifetimes: who frees it, on which paths, and who still holds a pointer (error paths, callbacks, `realloc`, iterators, moved objects, references into a growing vector)?
5. Error paths: partly initialised structs, cleanup that frees twice, return values of `malloc`, `read` and `snprintf` used unchecked (`snprintf` returns the length it wanted).
6. Threads: reference counts, flags and lists changed without a lock.
7. In safe languages, check each `unsafe` block against its stated conditions and against every safe function that can reach it.

## Patterns
### c
- `strncpy` leaves no terminator, `strlen` on data without one, `sizeof(ptr)` instead of the buffer, `memcpy(dst, src, len)` with `len` from the packet, `malloc(n * size)` wrapping, `printf(user)`, `scanf("%s")`, `alloca` or variable arrays with outside sizes, off by one in `<=` loops.
- C++: iterator use after `push_back` or `erase`, `string_view` or `span` that outlives its string, `c_str()` of a temporary, missing virtual destructor, lambda capturing a local by reference, `std::move` then use.
### rust
- `from_raw_parts` with an unchecked length, `transmute` between unlike layouts, `get_unchecked`, `set_len` before writing, `unsafe impl Send/Sync` on types with raw pointers, FFI that trusts a length, unwinding across FFI.
### go
- `unsafe.Pointer` and `uintptr` arithmetic, cgo buffers freed while Go still uses them, slices that share a backing array after `append`.
### csharp
- `unsafe` pointers and `stackalloc` sized from input, P/Invoke with wrong buffer sizes.
### swift
- `UnsafeMutablePointer` past its allocation, `withUnsafeBytes` pointers that escape the closure.
### zig
- `@ptrCast`, `@intCast` on outside values in `ReleaseFast`, slices to freed allocations.

## Not findings
- An unsafe function used with sizes that are provably constant and correct.
- Overflow that needs a value the format or an earlier check rules out. Name that check.
- Leaks in programs that exit straight away.

## Proof
The input bytes or values, the computed size or index, the size of the buffer, and the exact read or write out of bounds.

## Severity
- Write out of bounds from network data: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8); `AC:H` when control is limited
- Opening a crafted file: `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` (7.8)
- Read out of bounds: `C:H/I:N/A:L`. Crash only: `A:H` (7.5)

## CWE
write out of bounds 787, read out of bounds 125, buffer copy 120, use after free 416, double free 415, integer overflow 190, sign error 195, format string 134, null 476, uninitialised 457, race 362
