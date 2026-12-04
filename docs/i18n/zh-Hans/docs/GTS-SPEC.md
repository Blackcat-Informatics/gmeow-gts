<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->
<!-- i18n-source: docs/GTS-SPEC.md -->
<!-- i18n-locale: zh-Hans -->
<!-- i18n-status: draft -->

# GTS v2 规范

GTS 将 RDF 数据集及其二进制附件保存在一个可追加写入的文件中。项目已发布 2.0 版规范，供实现者使用和评审。规范正文为英文。

注册表版本 `2` 是有意采用的前瞻性套件。其 X-Wing 套件精确固定到预标准修订版
`draft-connolly-cfrg-xwing-kem-11`；这一选择不表示外部标准化流程已经完成。P2 规定了最终 X-Wing 规范发布时的比较规则，
并保持现有文件的确切含义不变。

第 2 版的普通签名同时使用 ML-DSA-65 和 Ed25519。P11 还允许对文件前缀的原始字节进行认证。
每次续期时，验证方都要使用新的吊销信息检查上一环节的签名者和时间戳机构。验证通过后，才可更新独立保存的检查点。

P7 的读取容量记录有十一个字段，分别记录规范标记和密码运算的可用额度。额度为零时仍可执行零开销操作。
若操作所需的额度超过剩余额度，读取会在执行操作前停止。P11 单独规定认证和存档续期的资源上限。

[完整规范](../../../GTS-SPEC.md) · [符合性测试集](../../../../vectors/v2/README.md)

## 规范性文档

- [P1 — 模型与线格式](../../../v2/P1.md)
- [P2 — 注册表](../../../v2/P2.md)
- [P3 — RDF 内容](../../../v2/P3.md)
- [P4 — 二进制对象](../../../v2/P4.md)
- [P5 — 持久性](../../../v2/P5.md)
- [P6 — 签名](../../../v2/P6.md)
- [P7 — 读取与符合性](../../../v2/P7.md)
- [P8 — 密封](../../../v2/P8.md)
- [P9 — 转换](../../../v2/P9.md)
- [P10 — 可查询快照](../../../v2/P10.md)。查询规划估算和逐步收紧的计数界限均针对所选快照中的图。
- [P11 — 精确字节认证与存档证据续期](../../../v2/P11.md)
- [L1 — 空白节点的规范标记](../../../v2/L1.md)

配置文件 · [dist](../../../v2/PF-dist.md) · [evidence](../../../v2/PF-evidence.md) · [stream](../../../v2/PF-stream.md) · [bundle](../../../v2/PF-bundle.md) · [files](../../../v2/PF-files.md) · [container](../../../v2/PF-container.md)
