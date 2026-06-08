# ReverseOps Agent 开发前查漏补缺审计报告

> 日期：2026-06-06  
> 审计对象：PRD、架构设计、可行性验证报告  
> 审计方式：主 PM 复核 + 独立安全审查子 Agent 复核  
> 结论：原 v0.1 文档“方向可行”，但安全门禁不足；已补充安全策略文档 v0.2，现可支持进入“受控 MVP 实现计划”阶段。

## 1. 审计结论

### 1.1 原始 v0.1 文档结论

原始设计具备以下优点：

- MVP 聚焦 APK + PE 静态分析，范围合理；
- 默认不执行样本、不联网运行样本；
- 有 workspace、raw/parsed/report 分层思路；
- 有 finding evidence 引用意识；
- 技术栈选择可行，Python + Typer + pefile/lief + apktool/jadx 路径清晰。

但原始文档不足以直接开发，因为它缺少可测试、可执行的安全策略。

### 1.2 开发前阻塞项

独立审查指出以下阻塞项：

| 编号 | 问题 | 原风险 | 修订状态 |
|---|---|---|---|
| G-001 | Safety Policy 过于原则化 | 开发阶段范围漂移 | 已补充 Policy Matrix |
| G-002 | Tool Runner 安全约束不足 | 命令注入、路径逃逸 | 已补充 argv-only、allowlist、path 规范 |
| G-003 | 沙箱仅为可选 | 畸形样本攻击外部工具 | 已补充 Sandbox Baseline |
| G-004 | 授权与滥用防控不足 | 未来 Web/API 风险 | 已补充 Authorized Use 章节 |
| G-005 | 敏感数据治理不足 | 报告泄漏 token/key | 已补充脱敏规范 |
| G-006 | 审计日志不完整 | 难以追踪工具/策略决策 | 已补充 Audit Event Schema |
| G-007 | Frida/动态能力范围漂移 | 被误解为攻击辅助 | 已明确 MVP 禁止，未来 RFC |
| G-008 | 缺少安全测试计划 | 安全要求不可验证 | 已补充 Security Test Plan |

## 2. 已补充文档

新增文档：

- `/root/reverse-agent-design/docs/2026-06-06-reverseops-agent-security-policy.md`

该文档新增了：

1. 安全目标；
2. Policy Matrix；
3. Tool Runner 安全规范；
4. Sandbox Baseline；
5. Sensitive Data Handling；
6. Audit Event Schema；
7. Authorized Use & Abuse Prevention；
8. Security Test Plan；
9. Dynamic Analysis / Frida Future RFC Gate；
10. 开发门禁结论。

## 3. 更新后的 MVP 范围

### 3.1 MVP 允许能力

- 本地 APK/PE 文件静态分析；
- 文件 hash、类型、大小识别；
- APK Manifest、权限、组件、证书、DEX 字符串线索；
- PE Header、Section、Import、Export、熵、可疑 API 线索；
- IOC 提取；
- 敏感信息脱敏；
- evidence-based finding；
- Markdown 报告；
- 审计日志；
- 安全测试。

### 3.2 MVP 禁止能力

- 执行 APK/EXE/DLL；
- Wine/模拟器/adb 启动样本；
- Frida/objection 动态 Hook；
- 联网运行样本；
- 远程 URL 拉取样本；
- 自动漏洞利用；
- 投递链、持久化、免杀、EDR/AV 绕过；
- 凭据/token/session 窃取指导；
- 绕过登录、支付、授权、anti-debug/root 检测等动态攻击辅助。

## 4. 开发顺序调整建议

原计划是先做 Router/Workspace/IOC，再 PE/APK Analyzer。审计后建议调整为：

```text
M0: Policy + Tool Runner + Workspace 安全骨架
M1: Security Test Harness
M2: Router + File Identification
M3: String/IOC Extractor + Masker
M4: PE Analyzer MVP
M5: APK Analyzer MVP
M6: Finding Engine + Report Engine
M7: doctor + Docker baseline + 文档
```

关键变化：

- 在接入 jadx/apktool/strings 等外部工具前，必须先完成 Tool Runner 与路径防护。
- 在生成报告前，必须先完成 Sensitive Data Masker。
- 在加入 LLM 总结前，必须先实现 evidence schema，防止无证据结论。

## 5. 开发准入检查表

进入编码前，计划必须包含以下任务：

- [ ] Policy Engine：Allow / Deny / Require-Approval 策略；
- [ ] Tool Runner：argv-only、命令白名单、参数白名单、timeout、输出限制；
- [ ] Workspace：路径归一化、symlink 防护、workspace 内写入约束；
- [ ] Audit Logger：events.jsonl；
- [ ] Sensitive Data Masker：token、URL query、路径、邮箱脱敏；
- [ ] Security Tests：执行拒绝、命令注入、路径穿越、symlink、zip bomb、secret masking、HTML/Markdown escaping；
- [ ] Analyzer Plugin Interface：APK/PE 插件不直接 shell；
- [ ] Report Engine：事实/推断/建议分区；
- [ ] Doctor：工具存在性与版本检查；
- [ ] Docker Baseline：至少提供推荐容器运行方案。

## 6. PM 门禁结论

### Gate Status: CONDITIONAL PASS

可以进入下一阶段，但不是直接开始写业务 Analyzer，而是进入：

> **受控 MVP 实现计划编写阶段。**

开发计划必须优先落地安全骨架，再接入 APK/PE 分析器。任何开发 Agent 如果跳过 Policy、Tool Runner、Workspace 防护，直接调用外部工具，PM 应拦截重工。

## 7. 审计备注

本次审计未发现项目方向不可行的问题；主要问题是原始文档安全约束粒度不足。补充 v0.2 安全策略后，项目已经具备进入实现计划阶段的基础。

下一步建议加载 writing-plans 技能，生成 TDD 风格的分阶段实现计划。
