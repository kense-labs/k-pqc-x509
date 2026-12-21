namespace pqc_x509;

import std;
import .internal.pqc_x509_core;

struct SpkiParseResult {
    ok:              bool = false,
    rc:              i64  = 0,
    alg_code:        i64  = 0,
    is_kem:          bool = false,
    expected_pk_len: i64  = 0,
    key_bytes_len:   i64  = 0,
}

fn x509_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "invalid outer SPKI DER SEQUENCE or trailing bytes"; }
    if rc == 2 { return "invalid AlgorithmIdentifier SEQUENCE or OID TLV"; }
    if rc == 3 { return "unrecognized non-NIST-PQC OID"; }
    if rc == 4 { return "invalid subjectPublicKey BIT STRING (missing 0x00 unused-bits prefix)"; }
    return "unknown x509 pqc error";
}

// Build a canonical DER SPKI: SEQUENCE { SEQUENCE { OID(9B) }, BIT STRING (0x00 || key_sample) }
inline fn build_spki_der(branch: u8, leaf: u8, key_sample_len: i64) -> u8[>..] {
    var out: u8[>..] = [];
    // Inner AlgId = 30 0B 06 09 60 86 48 01 65 03 04 <branch> <leaf> (13 bytes)
    // BitString = 03 <key_sample_len+1> 00 <key bytes> (3 + key_sample_len bytes)
    let total_inner = 16 + key_sample_len;
    out.push(0x30);
    out.push(total_inner as! u8);
    // AlgorithmIdentifier SEQUENCE
    out.push(0x30); out.push(0x0B);
    out.push(0x06); out.push(0x09);
    out.push(0x60); out.push(0x86); out.push(0x48); out.push(0x01); out.push(0x65); out.push(0x03); out.push(0x04);
    out.push(branch); out.push(leaf);
    // BIT STRING
    out.push(0x03);
    out.push((key_sample_len + 1) as! u8);
    out.push(0x00);
    for i in 0..key_sample_len {
        out.push(((i * 13 + 7) & 0xFF) as! u8);
    }
    return out;
}

// Parse DER SubjectPublicKeyInfo for NIST ML-DSA / ML-KEM composite certificates
inline fn parse_composite(der: const u8[:]) -> SpkiParseResult {
    let outer = pqc_x509_core::parse_tlv(der, 0);
    if !outer.ok || outer.tag != 0x30 {
        return SpkiParseResult { ok: false, rc: 1, .. };
    }
    let outer_end = outer.next_off;
    if outer_end != der.len {
        return SpkiParseResult { ok: false, rc: 1, .. };
    }
    let alg_seq = pqc_x509_core::parse_tlv(der, outer.val_off);
    if !alg_seq.ok || alg_seq.tag != 0x30 {
        return SpkiParseResult { ok: false, rc: 2, .. };
    }
    let oid_tlv = pqc_x509_core::parse_tlv(der, alg_seq.val_off);
    if !oid_tlv.ok || oid_tlv.tag != 0x06 || oid_tlv.next_off != alg_seq.next_off {
        return SpkiParseResult { ok: false, rc: 2, .. };
    }
    let alg = pqc_x509_core::identify_nist_pqc_oid(der, oid_tlv.val_off, oid_tlv.val_len);
    if alg == 0 {
        return SpkiParseResult { ok: false, rc: 3, .. };
    }
    let bs = pqc_x509_core::parse_tlv(der, alg_seq.next_off);
    if !bs.ok || bs.tag != 0x03 || bs.val_len < 2 || bs.val_off < 0 || bs.val_off >= der.len || der[bs.val_off] != 0x00 || bs.next_off != outer_end {
        return SpkiParseResult { ok: false, rc: 4, alg_code: alg, .. };
    }
    return SpkiParseResult {
        ok:              true,
        rc:              0,
        alg_code:        alg,
        is_kem:          alg >= 4,
        expected_pk_len: pqc_x509_core::expected_pk_bytes(alg),
        key_bytes_len:   bs.val_len - 1,
    };
}
