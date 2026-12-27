# 首次恢复卷采集失败的证据边界

`build-ci/chain/test-vh31_rc_/` 保留 686 个原始文件，共 33,395,770 字节。
`failure.json` 的 SHA-256 为 `afc058fad71190b0b99bc33aa0b5b16036cb600a40fd265dcb61dfc8eb5731cb`。
采集器报告 `HOLD`，原因为 `PID 1 panic: unexpected panic site`。
没有完整的 `result.json` 或随报告生成的文件摘要表。禁止用[后续完整观测](BSD_INVENTORY.md)补齐本次采样。

[vh31_rc_.sha256](vh31_rc_.sha256) 是**事后从保留目录独立计算**的摘要表，82,311 字节，
SHA-256 为 `964f1871d6355ecac24ac5501f6b1ac42b346c6f0df210fe750c323647036d86`。
它可验证清点之后的完整性，无法追溯证明清点前没有变动。
不收录目录外的 handoff 文件、内核或原始卷。保留的原始日志仅供本地核验。

在 Git 工作树根目录执行。SOURCE 指向包含 build-ci 的原工作区根。只含该目录及其上级路径的独立导出可追加 `--isolated`。

~~~sh
python3 -B -m archive_budget.failure_inventory "$SOURCE" --check
python3 -B -m archive_budget.failure_inventory "$SOURCE" --failure-sums | cmp archive_budget/vh31_rc_.sha256 -
OPD_FAILURE_SOURCE="$SOURCE" python3 -B -Werror -m unittest archive_budget.test_failure_inventory
~~~

检查通过仍报告 `replayable=false`。校验器不产生完整结果，不进行启动或回放。
