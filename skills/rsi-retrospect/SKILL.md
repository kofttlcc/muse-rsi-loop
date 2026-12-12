---
name: rsi-retrospect
description: 執行每日或手動本地復盤演化：結算滿 24 小時之合格交付成品、將重複出現的事實與專題規範升級為作用域護欄、維護持久化隱藏快照，並支援經驗與規則記憶包匯出與異地還原。
---

# 本地復盤演化與記憶包管理（Retrospect）

當執行每日定期復盤排程或手動整理近期成果與退件教訓時，請先參閱 `references/attribution_rules.md`，並執行：

```sh
CLI="../../scripts/muse_rsi_cli.py"
[ -f "$CLI" ] || CLI="$HOME/.muse-rsi/engine/scripts/muse_rsi_cli.py"
python3 -B "$CLI" retrospect --cwd "$(pwd)" --json
```

（若為定時排程自動觸發，請加上 `--auto` 參數，確保該次復盤本身不計入交付計分。）

## 記憶檢視、治理與遷移指令

- 查看系統健康與經驗卡統計：`python3 -B "$CLI" govern status --json`
- 新增指定維度經驗卡（`PREF` 偏好／`FACT` 事實／`TOPIC` 專題）：
  `python3 -B "$CLI" govern add --dimension <PREF|FACT|TOPIC> --title "<標題>" --rule "<規則>" [--topic-tags tag1,tag2] [--deliverable-types presentation,research_report]`
- 停用過時經驗卡：`python3 -B "$CLI" govern retire --id <card_id>`
- 匯出脫敏可攜記憶包：`python3 -B "$CLI" bundle export --out "<輸出路徑.json>"`
- 匯入還原記憶包：`python3 -B "$CLI" bundle import --in "<記憶包路徑.json>"`
