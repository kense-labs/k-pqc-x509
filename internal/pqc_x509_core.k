namespace pqc_x509_core;

import std;

struct Tlv {
    ok:       bool = false,
    tag:      u8   = 0,
    val_off:  i64  = 0,
    val_len:  i64  = 0,
    next_off: i64  = 0,
}

// Strict ASN.1 DER definite length TLV parser (rejects indefinite and non-minimal lengths)
fn parse_tlv(buf: const u8[:], off: i64) -> Tlv {
    if off < 0 || off + 2 > buf.len {
        return Tlv { ok: false, .. };
    }
    let tag = buf[off];
    let l0 = buf[off + 1] as i64;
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
        vlen = (vlen << 8) | (buf[off + 2 + i]);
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

// Match NIST CSOR 2.16.840.1.101.3.4.* prefix: 60 86 48 01 65 03 04 (7 bytes) + 2 suffix bytes
// Returns alg_code: 1..3 = ML-DSA-44/65/87, 4..6 = ML-KEM-512/768/1024, 0 = unknown
fn identify_nist_pqc_oid(buf: const u8[:], off: i64, len: i64) -> i64 {
    if len != 9 { return 0; }
    let pfx: u8[7] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
    for i in 0..7 {
        if buf[off + i] != pfx[i] { return 0; }
    }
    let branch = buf[off + 7];
    let leaf = buf[off + 8];
    if branch == 0x03 {
        if leaf == 0x11 { return 1; } // ML-DSA-44 (2.16.840.1.101.3.4.3.17)
        if leaf == 0x12 { return 2; } // ML-DSA-65 (2.16.840.1.101.3.4.3.18)
        if leaf == 0x13 { return 3; } // ML-DSA-87 (2.16.840.1.101.3.4.3.19)
    }
    if branch == 0x04 {
        if leaf == 0x01 { return 4; } // ML-KEM-512 (2.16.840.1.101.3.4.4.1)
        if leaf == 0x02 { return 5; } // ML-KEM-768 (2.16.840.1.101.3.4.4.2)
        if leaf == 0x03 { return 6; } // ML-KEM-1024 (2.16.840.1.101.3.4.4.3)
    }
    return 0;
}

fn expected_pk_bytes(alg_code: i64) -> i64 {
    var n: i64 = 0;
    if alg_code == 1 { n = 1312; }
    else if alg_code == 2 { n = 1952; }
    else if alg_code == 3 { n = 2592; }
    else if alg_code == 4 { n = 800; }
    else if alg_code == 5 { n = 1184; }
    else if alg_code == 6 { n = 1568; }
    return n;
}
