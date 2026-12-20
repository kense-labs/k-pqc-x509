import std;
import pqc_x509 from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    let branches: u8[7] = [0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x09];
    let leaves:   u8[7] = [0x11, 0x12, 0x13, 0x01, 0x02, 0x03, 0x99];
    var idx: i64 = 0;
    for oi in 0..7 {
        let valid_oid = oi < 6;
        for mut_mode in 0..4 {
            var der = pqc_x509::build_spki_der(branches[oi], leaves[oi], 8);
            if mut_mode == 1 {
                // Corrupt outer SEQUENCE tag
                der[0] = 0x31;
            } else if mut_mode == 2 {
                // Append trailing garbage byte
                der.push(0xAA);
            } else if mut_mode == 3 {
                // Corrupt BIT STRING unused-bits byte
                der[17] = 0x01;
            }
            let res = pqc_x509::parse_composite(der[..]);
            let exp = valid_oid && mut_mode == 0;
            let post = if exp {
                res.rc == 0 && res.alg_code == oi + 1 && res.expected_pk_len > 0 && res.key_bytes_len == 8
            } else if mut_mode == 1 || mut_mode == 2 {
                res.rc == 1
            } else if !valid_oid {
                res.rc == 3
            } else {
                res.rc == 4
            };
            law(idx, exp, res.ok, post);
            idx += 1;
        }
    }
}
