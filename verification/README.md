# 有限域契约验证

- 实现提交 `0d876212662cca33d8af6c275aca6d9e85b0b5f1`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为后量子复合 X.509 证书 SPKI 解析器：严格 ASN.1 DER TLV 最小长度编码校验、NIST 2.16.840.1.101.3.4.* ML-DSA/ML-KEM OID 识别与公钥长度匹配。
- [独立判据及枚举](model.k) 生成 28 个观察值，期望为真的有 6 个，为假的有 22 个。
- 输入边界为算法 OID (ML-DSA-44/65/87, ML-KEM-512/768/1024, 未知OID) x DER 完整性 (0=合法/1=非最小长度/2=尾随垃圾/3=BitString错) 共 28 组状态。
- 契约文件 SHA-256 为 `c06315d71f7557aea67b48d6ff076eb9c4a4dfecfe71e4a83fa969fbd4855c7d`。

## 结果

```text
states: 55 generated, 28 distinct, 0 left on queue, depth 2
actions (times enabled): Done=27 Evaluate=27
VERDICT: PASS
states: 57 generated, 29 distinct, 0 left on queue, depth 2
actions (times enabled): Done=28 Evaluate=28
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if outer_end != der.len {` 改为 `    if outer_end > der.len {` 后，第 2 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
