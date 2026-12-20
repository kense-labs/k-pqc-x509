import std;
import pqc_x509 from "..";

fn main() {
    // 01. Valid NIST ML-DSA-65 (2.16.840.1.101.3.4.3.18) and ML-KEM-768 (2.16.840.1.101.3.4.4.2) SPKI
    let dsa65 = pqc_x509::build_spki_der(0x03, 0x12, 8);
    let r1 = pqc_x509::parse_composite(dsa65[..]);
    assert(r1.ok && r1.rc == 0 && r1.alg_code == 2 && !r1.is_kem && r1.expected_pk_len == 1952 && r1.key_bytes_len == 8);

    let kem768 = pqc_x509::build_spki_der(0x04, 0x02, 12);
    let r2 = pqc_x509::parse_composite(kem768[..]);
    assert(r2.ok && r2.alg_code == 5 && r2.is_kem && r2.expected_pk_len == 1184 && r2.key_bytes_len == 12);

    // 02. Trailing bytes rejected; unknown OID rejected; malformed BIT STRING rejected
    var trailing = dsa65;
    trailing.push(0x00);
    let rt = pqc_x509::parse_composite(trailing[..]);
    assert(!rt.ok && rt.rc == 1);
    assert(pqc_x509::x509_diagnostic(rt.rc) == "invalid outer SPKI DER SEQUENCE or trailing bytes");

    let unk = pqc_x509::build_spki_der(0x03, 0x99, 8);
    let ru = pqc_x509::parse_composite(unk[..]);
    assert(!ru.ok && ru.rc == 3);

    // 03. Non-zero BIT STRING unused-bits byte rejected
    var bad_bs = pqc_x509::build_spki_der(0x03, 0x11, 8);
    bad_bs[17] = 0x03;
    let rbs = pqc_x509::parse_composite(bad_bs[..]);
    assert(!rbs.ok && rbs.rc == 4);

    // 04. Long-form DER length SPKI (ML-KEM-1024, 130-byte key) & malformed DER/TLV rejection
    var long_der: u8[>..] = [];
    long_der.push(0x30); long_der.push(0x81); long_der.push(0x93);
    long_der.push(0x30); long_der.push(0x0B);
    long_der.push(0x06); long_der.push(0x09);
    long_der.push(0x60); long_der.push(0x86); long_der.push(0x48); long_der.push(0x01); long_der.push(0x65); long_der.push(0x03); long_der.push(0x04);
    long_der.push(0x04); long_der.push(0x03);
    long_der.push(0x03); long_der.push(0x81); long_der.push(0x83); long_der.push(0x00);
    for i in 0..130 { long_der.push((i & 0xFF) as! u8); }
    let r_long = pqc_x509::parse_composite(long_der[..]);
    assert(r_long.ok && r_long.alg_code == 6 && r_long.is_kem && r_long.expected_pk_len == 1568 && r_long.key_bytes_len == 130);

    let d_short: u8[1] = [0x30];
    assert(pqc_x509::parse_composite(d_short[..]).rc == 1);
    let d_indef: u8[3] = [0x30, 0x80, 0x00];
    assert(pqc_x509::parse_composite(d_indef[..]).rc == 1);
    let d_nonmin: u8[8] = [0x30, 0x81, 0x05, 0, 0, 0, 0, 0];
    assert(pqc_x509::parse_composite(d_nonmin[..]).rc == 1);
    let d_truncl: u8[4] = [0x30, 0x81, 0x80, 0x00];
    assert(pqc_x509::parse_composite(d_truncl[..]).rc == 1);
    let d_badalg: u8[4] = [0x30, 0x02, 0x04, 0x00];
    assert(pqc_x509::parse_composite(d_badalg[..]).rc == 2);
    let d_badoid: u8[6] = [0x30, 0x04, 0x30, 0x02, 0x04, 0x00];
    assert(pqc_x509::parse_composite(d_badoid[..]).rc == 2);
    assert(pqc_x509::x509_diagnostic(2) == "invalid AlgorithmIdentifier SEQUENCE or OID TLV");
    assert(pqc_x509::x509_diagnostic(3) == "unrecognized non-NIST-PQC OID");
    assert(pqc_x509::x509_diagnostic(4) == "invalid subjectPublicKey BIT STRING (missing 0x00 unused-bits prefix)");
    assert(pqc_x509::x509_diagnostic(99) == "unknown x509 pqc error");
    print("E2E OK");
}
