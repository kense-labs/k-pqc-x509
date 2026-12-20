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
    print("E2E OK");
}
