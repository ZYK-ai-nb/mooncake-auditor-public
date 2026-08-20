# CSPKit

CSPKit 是一个纯 MoonBit 实现的 Content-Security-Policy 解析、审计与差异分析工具库。它面向 MoonBit WebAssembly 应用、静态站点生成器、安全检查工具、API 网关和教学项目，提供可复用的 CSP 策略处理能力。

## 选题独特性

在确定选题前，已检查 Mooncakes 模块列表中的 `csp`、`content-security-policy`、`permissions-policy`、`feature-policy`、`security.txt` 等关键词。其中 `csp` 与 `content-security-policy` 均为 0 命中。CSPKit 不做通用 HTTP 框架，也不做泛泛的字符串封装，而是聚焦 CSP 这一安全策略文本的解析、风险审计、fallback 计算和策略 diff。

## 解决的问题

CSP 能限制脚本、样式、图片、frame 等资源来源，但实际策略经常包含 `*`、`'unsafe-inline'`、`'unsafe-eval'`、缺失 `default-src`、重复指令、`'none'` 与其他源混用等问题。CSPKit 把策略字符串解析成结构化数据，并输出可测试、可机器读取的审计结果，帮助 MoonBit 项目在发布前检查安全策略。

## 适用场景

- MoonBit 静态站点或文档工具生成 CSP 时做发布前检查。
- WebAssembly 网关或边缘服务需要审计响应头。
- API mock、CI 工具、安全教学项目需要可复现的 CSP 解析示例。
- 包作者需要不依赖外部运行时的安全策略分析基础库。

## 安装

Mooncakes 包名：

```text
ZYK-ai-nb/cspkit
```

在 MoonBit 项目中添加依赖：

```bash
moon add ZYK-ai-nb/cspkit
```

在 `moon.pkg` 中导入：

```moonbit
import {
  "ZYK-ai-nb/cspkit" @cspkit
}
```

## 最小使用示例

```moonbit
let policy = @cspkit.parse_policy(
  "default-src 'self'; script-src 'self' 'unsafe-inline'",
).unwrap()

let findings = policy.audit()
println(findings.length())
println(policy.blocking_findings().length())
```

## 本地运行

```bash
moon check
moon build
moon test
moon run cmd/main
```

示例输出：

```text
directives=3
blocking=1
added=2
changed=1
header=default-src 'self'; script-src 'self' 'nonce-demo'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
score=100 grade=A penalty=0 bonus=13
templates=23 valid=23 clean=21 risky=2
```

## 核心功能

- `parse_policy`：解析 CSP 字符串为 `Policy`。
- `Policy::directive` / `directives_named` / `contains`：查询指令。
- `Policy::effective_sources`：计算 fetch directive 的 `default-src` fallback。
- `Policy::audit`：输出结构化风险 Finding。
- `Policy::blocking_findings`：筛选高风险问题。
- `diff_policy`：比较两个策略的新增、删除和变更指令。
- `Policy::to_header`：输出规范化策略字符串。
- `classify_source_expression`：识别 source expression 的类型、信任等级、scheme、host、port 和 path。
- `directive_spec` / `known_directive_specs`：提供 CSP 指令目录、分类和 fallback 元数据。
- `Policy::score`：输出策略评分、等级、扣分项和加分项。
- `Policy::hardening_recommendations`：生成可机器读取的加固建议。
- `Policy::audit_text_report` / `audit_markdown_report` / `audit_json_report`：生成文本、Markdown 和可转义的 JSON 审计报告。
- `all_policy_templates`：提供静态站点、SPA、WASM、管理后台、支付页、上传页等策略模板。
- `audit_rule_catalog_report`：提供审计规则目录和修复说明。

## 支持范围

- CSP 指令按分号拆分，指令名 ASCII 小写规范化。
- source expression 按 ASCII 空白拆分，保留原始大小写。
- 识别 `'self'`、`'none'`、nonce、hash、scheme、host、wildcard、`data:`、`blob:` 等 source expression。
- 检查重复指令、缺失基线指令、通配符、HTTP 明文源、`data:` 风险源、`'unsafe-inline'`、`'unsafe-eval'`、`'none'` 混用。
- 对 fetch directives 提供 `default-src` fallback。
- 比较两份策略的 added、removed、changed。
- 按 Finding、source、directive coverage 计算策略分数。
- 输出文本、Markdown 和可转义的 JSON 报告。
- 提供 20 个以上可解析策略模板和规则目录。

## 工程规模

当前 MoonBit 源码非空行数为 4390 行，其中去掉 `///` 和 `//` 注释后的非注释代码为 4048 行。核心代码覆盖解析、审计、source 分类、指令目录、评分、报告、模板和规则目录，不使用空函数或无意义代码堆叠。

## 暂不支持范围

- 不解析 HTML meta 标签或网络响应。
- 不实现浏览器完整 CSP 执行引擎。
- 不校验 nonce/hash 的真实加密摘要。
- 不处理 Report-To JSON、HTTP 日期或远程上报。
- 不包含浏览器兼容性数据库。

## 测试与验收命令

```bash
moon fmt --check
moon info
moon check
moon check --deny-warn
moon build
moon test
moon test --deny-warn
moon run cmd/main
moon login
moon publish --dry-run
```

## 验收材料索引

- [项目申报书](PROJECT_APPLICATION.md)
- [验收清单](docs/acceptance.md)
- [测试记录](docs/testing-record.md)
- [本地验收自查报告](docs/local-self-review-2026-08-20.md)
- [开发记录](docs/development-record.md)
- [设计说明](docs/design.md)
- [选题调研](docs/research.md)
- [发布记录](docs/release.md)
- [更新日志](CHANGELOG.md)
- [第三方说明](THIRD_PARTY.md)

## Mooncakes

- 包名：`ZYK-ai-nb/cspkit`
- 当前版本：`0.1.0`
- 仓库地址：`https://github.com/ZYK-ai-nb/mooncake-auditor-public.git`
- 发布流程：`moon login` 后执行 `moon publish --dry-run`，确认通过后执行 `moon publish`。
- 发布状态：`0.1.0` 已完成 `moon publish`，服务器返回 `200 OK`；GitHub `main` 分支已同步，远端 Actions 已通过。

## 维护边界

CSPKit 的长期边界是 CSP 策略文本解析、审计、fallback 计算和策略 diff。项目不会扩展成通用 HTTP 框架、浏览器执行引擎或网络扫描器，以保持包体小、测试明确、后续维护成本可控。

## 开源许可证与第三方说明

本项目采用 Apache-2.0 许可证。核心代码为 MoonBit 原生实现，不移植第三方源码，不包含图片、音频、字体或来源不明测试数据。

## 贡献与安全

- 贡献流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 安全问题处理方式见 [SECURITY.md](SECURITY.md)。
