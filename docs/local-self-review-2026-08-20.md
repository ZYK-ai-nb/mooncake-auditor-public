# 2026-08-20 本地验收自查报告

本报告记录 2026-08-20 对 `mooncake-auditor-public` 的最终验收自查结果，项目包名为 `ZYK-ai-nb/cspkit`。本地检查、GitHub 同步、远端 CI 和 Mooncakes 发布均已复核。

## 总体判断

项目已具备完整的验收基础：MoonBit 工程可构建、测试可运行、示例可执行、README 和申报材料完整、CI 已配置且远端通过、许可证清晰、开发记录可追踪，MoonBit 非注释源码超过 4k 行，包已发布到 mooncakes.io。本报告按 8 月黑客松规则整理，官方最终判断仍以验收人员和提交材料为准。

已完成的外部事项：

- GitHub Desktop 使用 `ZYK-ai-nb` 将 `main` 推送到公开仓库；
- GitHub Actions 对最终提交 `5c93f82` 执行成功；
- MoonBit 账号 `ZYK-ai-nb` 执行 `moon publish`，服务器返回 `200 OK`，包版本为 `0.1.0`。

## 本地检查结果

| 检查项 | 结果 |
| --- | --- |
| MoonBit 项目配置 | 通过，根目录包含 `moon.mod` 和 `moon.pkg` |
| 包名 | `ZYK-ai-nb/cspkit` |
| 远端仓库 | `https://github.com/ZYK-ai-nb/mooncake-auditor-public.git` |
| Git 提交数 | 超过 10 次本地提交，均为有效功能、测试或工程文档变更 |
| 当前分支 | `main` |
| 本地相对远端 | 与 `origin/main` 完全同步，领先 0 次 |
| MoonBit 工具链 | `moon 0.1.20260803`，`moonc 0.10.6` |
| MoonBit 非空源码 | 4390 行 |
| MoonBit 非注释代码 | 4048 行 |
| 格式检查 | `moon fmt --check` 通过 |
| 包元数据检查 | `moon info` 通过 |
| 普通检查 | `moon check` 通过 |
| 无警告检查 | `moon check --deny-warn` 通过 |
| 构建 | `moon build` 通过 |
| 普通测试 | `moon test` 通过，38/38 |
| 无警告测试 | `moon test --deny-warn` 通过，38/38 |
| 示例运行 | `moon run cmd/main` 正常 |
| 敏感信息扫描 | 未发现其他人信息、手机号、QQ 邮箱或旧项目标识 |

本机环境提示：当前 `moonc` 为 0.10.6，低于建议的 0.10.7；建议提交前在实际验收环境使用最新 MoonBit 工具链。尝试全目标测试时，`wasm` 和 `wasm-gc` 均通过，JavaScript 目标因本机未安装 `node.exe` 无法启动；这不影响仓库当前 `preferred_target = "wasm"` 的默认检查，CI 的 Ubuntu 环境会执行项目配置的默认检查。

## 示例输出

```text
directives=3
blocking=1
added=2
changed=1
header=default-src 'self'; script-src 'self' 'nonce-demo'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
score=100 grade=A penalty=0 bonus=13
templates=23 valid=23 clean=21 risky=2
```

## 有效功能范围

项目不是空代码堆叠，新增代码围绕 CSPKit 的核心边界展开：

- CSP 策略解析；
- 指令查询和 fallback 计算；
- source expression 分类；
- CSP 指令目录；
- 审计规则目录；
- 安全评分；
- 加固建议；
- 文本、Markdown、可转义 JSON 报告；
- 策略 diff；
- 23 个内置策略模板；
- 38 个可运行测试。

## 不需要登录 GitHub Desktop 也能完成的事项

- 本地代码开发和文档完善；
- 本地 Git 提交；
- 本地构建、测试、示例运行；
- 本地敏感信息扫描；
- 本地代码行数统计；
- 生成源码压缩包和 Git bundle 备份；
- 准备申报书、测试记录、开发记录、发布记录和验收报告。

## 最终提交提醒

代码验收所需的 GitHub 同步、远端 CI 和 Mooncakes 发布已经完成。提交时只需填写官方表单要求的公开 GitHub 仓库链接、Mooncakes 包名和申报材料；GitHub Release、About、Topics 属于可选展示项，不是本地代码阻塞。

## 账号安全提醒

不要用其他人的 GitHub Desktop 账号推送本仓库。推送账号、仓库 owner、提交作者和参赛者最好保持一致，均为 `ZYK-ai-nb`，这样评审看到的贡献关系最清楚。当前本地提交未被修改，推送前无需重新登录其他账号。
