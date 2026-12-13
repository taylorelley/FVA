//! Safe implementation of module `tokenizer`: the part you (or an agent)
//! write and the provers check. `fva shim` generated these stubs once and
//! never overwrites this file. `unsafe` is forbidden here (see
//! `#[forbid(unsafe_code)]` on `mod safe` in lib.rs).
//!
//! Hand-written port of `src/tokenizer.c`: a token is a run of
//! `[A-Za-z0-9_]` or a single other non-space byte; whitespace (as C's
//! `isspace` in the "C" locale) separates tokens.

use crate::Errno;

/// The Rust value behind `struct tok` (boxed by the shim).
pub struct Tok {
    text: Vec<u8>,
    pos: usize,
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// C's `isspace` in the "C" locale: space, \t, \n, \v, \f, \r.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The token at or after `pos`: (start, length); length 0 at the end.
fn next_span(s: &[u8], mut pos: usize) -> (usize, usize) {
    while pos < s.len() && is_space(s[pos]) {
        pos += 1;
    }
    if pos == s.len() {
        return (pos, 0);
    }
    if !is_word(s[pos]) {
        return (pos, 1);
    }
    let n = s[pos..].iter().take_while(|&&c| is_word(c)).count();
    (pos, n)
}

/// `tok_t *tok_new(const char *text);`
pub fn tok_new(text: &[u8]) -> Result<Tok, Errno> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(text.len())
        .map_err(|_| Errno::NoMem)?;
    copy.extend_from_slice(text);
    Ok(Tok { text: copy, pos: 0 })
}

/// `int tok_next(tok_t *t, char *buf, size_t cap, size_t *out_len);`
pub fn tok_next(t: &mut Tok, buf: &mut [core::mem::MaybeUninit<u8>]) -> Result<usize, Errno> {
    let (start, n) = next_span(&t.text, t.pos);
    if n == 0 {
        t.pos = start;
        return Err(Errno::NoData);
    }
    if n > buf.len() {
        return Err(Errno::Range);
    }
    // The C buffer may be uninitialised: write each byte, never read it.
    for (dst, src) in buf[..n].iter_mut().zip(&t.text[start..start + n]) {
        dst.write(*src);
    }
    t.pos = start + n;
    Ok(n)
}

/// `int tok_count(const char *text, size_t *out);`
pub fn tok_count(text: &[u8]) -> Result<usize, Errno> {
    let mut pos = 0;
    let mut count = 0;
    loop {
        let (start, n) = next_span(text, pos);
        if n == 0 {
            return Ok(count);
        }
        count += 1;
        pos = start + n;
    }
}
