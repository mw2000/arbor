//! Low-`s` handling shared by the ECDSA curves.
//!
//! `(r, s)` and `(r, n - s)` both verify, so the signer rule accepts only `s`
//! in `[1, floor(n / 2)]`, giving each signed entry one encoding. Signatures
//! are `r || s`, big-endian; big-endian byte arrays of equal length compare
//! like the integers they encode.

/// True when `s` is in `[1, half]`.
pub(crate) fn s_is_low(signature: &[u8; 64], half: &[u8; 32]) -> bool {
    let s = &signature[32..];
    let zero = s.iter().all(|byte| *byte == 0);
    !zero && s <= &half[..]
}

/// The low-`s` form of a valid signature.
pub(crate) fn normalize_s(signature: &[u8; 64], order: &[u8; 32], half: &[u8; 32]) -> [u8; 64] {
    if s_is_low(signature, half) {
        *signature
    } else {
        negate_s(signature, order)
    }
}

/// `n - s` for an `s` in `[1, n)`.
pub(crate) fn negate_s(signature: &[u8; 64], order: &[u8; 32]) -> [u8; 64] {
    let mut out = *signature;
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let difference = i16::from(order[index]) - i16::from(signature[32 + index]) - borrow;
        borrow = i16::from(difference < 0);
        out[32 + index] = (difference + (borrow << 8)) as u8;
    }
    assert_eq!(borrow, 0, "s must be below n");
    out
}
