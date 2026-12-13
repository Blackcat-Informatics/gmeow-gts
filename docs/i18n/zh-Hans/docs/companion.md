<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->
<!-- i18n-source: docs/companion/README.md -->
<!-- i18n-locale: zh-Hans -->
<!-- i18n-status: draft -->

# GTS v2 采用指南

本指南是[规范](GTS-SPEC.md)的参考资料。格式以二十份英文规范性文档为准。
请使用同一提交中的规范与测试集。注册表第 3 版仍在评审中。
[英文指南目录](../../../companion/README.md)列出了全部示例与参考资料。

## 15 分钟读懂第一个文件

1. 用十六进制查看器打开[这个 125 字节的文件](../../../../vectors/v2/P7/read__minimal.bin)。
   头部占 11 字节，随后的提交帧以 `8b 02 0e` 开头。从零开始计数，偏移量 17 处的
   `00` 表示提交帧之前没有普通帧。计算范围根时，头部仍贡献一个叶节点。
2. 比较[第二个文件](../../../../vectors/v2/P1/frame-commit-minimal.bin)。
   同一位置的 `03` 声称之前有三个普通帧，实际却一个也没有。两个文件长度相同，只有第一个提交有效。
3. 查看[馆藏目录示例](../../../../vectors/v2/P7/canonical__construction.json)。
   文件包含三条 RDF 语句和一个三字节的附件。导入时应保留资源与附件之间的绑定。只导出四元组会丢失该绑定。
4. 检查[签名示例](../../../../vectors/v2/P7/read__authenticity__index-excluded.json)。
   签名覆盖五个帧。还需要单独验证索引，并通过独立的发布记录判断收到的版本是否为当前版本。

## 按任务选择资料

- [图解](../../../companion/atlas.md)与[术语表](../../../companion/concepts.md)解释各种标识符的适用范围。
- [实现手册](../../../GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md)与[符合性指南](../../../GTS-CONFORMANCE.md)介绍如何比较两个读取器。
- [快照查询](../../../companion/snapshots.md)区分存在性证据与完整性证据。
- [冷链示例](../../../companion/state.md)演示如何将加密记录从 44 分钟原地更新为 46 分钟。
  上限为 45 分钟时，先前通过验证的记录不能证明当前货物合格。
- [安全指南](../../../GTS-SECURITY-POLICY.md)与[恢复操作](../../../companion/operations.md)说明如何处理结果不确定的事务。
