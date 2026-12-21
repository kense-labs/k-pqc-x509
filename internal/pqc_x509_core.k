namespace pqc_x509_core;

import std;

let PK_LEN_LUT: i64[8] = [0, 1312, 1952, 2592, 800, 1184, 1568, 0];

struct Tlv {
    ok:       bool = false,
    tag:      u8   = 0,
    val_off:  i64  = 0,
    val_len:  i64  = 0,
    next_off: i64  = 0,
}

// Strict ASN.1 DER definite length TLV parser (0 kept BCE, rejects indefinite and non-minimal lengths)
inline fn parse_tlv(buf: const u8[:], off: i64) -> Tlv {
    let p1 = off + 1;
    if off < 0 || off >= buf.len || p1 < 0 || p1 >= buf.len {
        return Tlv { ok: false, .. };
    }
    let tag = buf[off];
    let l0 = buf[p1] as i64;
    if l0 < 128 {
        let end = off + 2 + l0;
        if end > buf.len { return Tlv { ok: false, .. }; }
        return Tlv { ok: true, tag: tag, val_off: off + 2, val_len: l0, next_off: end };
    }
    let nbytes = l0 & 127;
    if nbytes == 0 || nbytes > 2 || off + 2 + nbytes > buf.len {
        return Tlv { ok: false, .. };
    }
    var vlen: i64 = 0;
    for i in 0..nbytes {
        let idx = off + 2 + i;
        if idx < 0 || idx >= buf.len { return Tlv { ok: false, .. }; }
        vlen = (vlen << 8) | (buf[idx] as i64);
    }
    // Enforce minimal DER length encoding
    if vlen < 128 || (nbytes == 2 && vlen < 256) {
        return Tlv { ok: false, .. };
    }
    let voff = off + 2 + nbytes;
    let end = voff + vlen;
    if end > buf.len { return Tlv { ok: false, .. }; }
    return Tlv { ok: true, tag: tag, val_off: voff, val_len: vlen, next_off: end };
}

// Match NIST CSOR 2.16.840.1.101.3.4.* prefix: 60 86 48 01 65 03 04 (7 bytes) + 2 suffix bytes (0 BCE)
// Returns alg_code: 1..3 = ML-DSA-44/65/87, 4..6 = ML-KEM-512/768/1024, 0 = unknown
inline fn identify_nist_pqc_oid(buf: const u8[:], off: i64, len: i64) -> i64 {
    let o0 = off; let o1 = off + 1; let o2 = off + 2; let o3 = off + 3;
    let o4 = off + 4; let o5 = off + 5; let o6 = off + 6; let o7 = off + 7; let o8 = off + 8;
    if len != 9 || o0 < 0 || o0 >= buf.len || o1 < 0 || o1 >= buf.len || o2 < 0 || o2 >= buf.len || o3 < 0 || o3 >= buf.len || o4 < 0 || o4 >= buf.len || o5 < 0 || o5 >= buf.len || o6 < 0 || o6 >= buf.len || o7 < 0 || o7 >= buf.len || o8 < 0 || o8 >= buf.len { return 0; }
    let w: u64 = ((buf[o0] as u64) << 48) | ((buf[o1] as u64) << 40) | ((buf[o2] as u64) << 32)
        | ((buf[o3] as u64) << 24) | ((buf[o4] as u64) << 16) | ((buf[o5] as u64) << 8) | (buf[o6] as u64);
    if w != 0x0060864801650304 { return 0; }
    let branch = buf[o7];
    let leaf = buf[o8];
    if branch == 0x03 && leaf >= 0x11 && leaf <= 0x13 {
        return (leaf as i64) - 0x10;
    }
    if branch == 0x04 && leaf >= 0x01 && leaf <= 0x03 {
        return (leaf as i64) + 3;
    }
    return 0;
}

inline fn expected_pk_bytes(alg_code: i64) -> i64 {
    return PK_LEN_LUT[alg_code & 7];
}
