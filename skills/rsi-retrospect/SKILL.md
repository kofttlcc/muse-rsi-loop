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

- 查看系統健康、經驗卡統計、版本遷移與雙重自檢：
  - `python3 -B "$CLI" govern status --cwd "$(pwd)" --json`（統一單一來源提案統計：`approval_rate = approved / (approved + rejected)`、`triggered_blocks` 僅涵蓋 `log`/`stop` 攔截且獨立 `gate` 嚴格唯讀，並回報有效 24 小時待確認回饋數與快照隔離狀態）
  - `python3 -B "$CLI" govern audit [--auto-migrate] --cwd "$(pwd)" --json`（預設嚴格唯讀健檢；加上 `--auto-migrate` 會無損遷移任何有效整數 `schema_version < 2` 之舊檔並補齊技能印記）
  - `python3 -B "$CLI" govern migrate --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern selftest --json`
- 新增指定維度經驗卡（`PREF` 偏好／`FACT` 事實／`TOPIC` 專題；五大標準交付類型為 `presentation`、`research_report`、`visual_dashboard`、`scheduled_tracking`、`daily_proposal`）：
  `python3 -B "$CLI" govern add --dimension <PREF|FACT|TOPIC> --title "<標題>" --rule "<規則>" [--topic-tags tag1,tag2] [--deliverable-types presentation,research_report] [--keywords kw1,kw2]`
- 註冊自訂專題分類與關鍵詞（擴充開工召回字詞庫）：
  `python3 -B "$CLI" govern add-topic --tag "<專題代號>" --keywords "<詞1,詞2>" --cwd "$(pwd)" --json`
- 檢視與審批半自動演化提案（護欄草稿、重複卡合併、90 天未用汰換；退回提案受 14 天冷卻期與證據增量重開機制保護）及誤攔監測：
  - `python3 -B "$CLI" govern proposals --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern approve-proposal --id "<提案ID>" --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern reject-proposal --id "<提案ID>" [--reason "<退回原因>"] --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern report-false-block --rule-id "<規則ID>" [--note "<說明>"] --cwd "$(pwd)" --json`
- 處理 24 小時待確認回饋、停用過時經驗卡或撤銷誤計回饋：
  - `python3 -B "$CLI" govern confirm-feedback [--session-id "<會話ID>"] --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern dismiss-feedback [--session-id "<會話ID>"] --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern retire --id "<card_id>" --cwd "$(pwd)" --json`
  - `python3 -B "$CLI" govern undo-feedback [--session-id "<會話ID>"] [--episode-id "<回合ID>"] --cwd "$(pwd)" --json`
- 隔離與備份安全說明：
  - 設定 `MUSE_RSI_DATA_DIR` 進行沙盒測試時，快照嚴格限縮於 `<MUSE_RSI_DATA_DIR>/.muse-rsi/snapshot.json`，絕不觸碰真實工作區快照；覆寫客製化技能前亦會自動備份至 `~/.muse-rsi/data/backups/`（保留最新 5 份）。
- 匯出脫敏可攜記憶包（支援 `.zip` 與 `.json`）：
  `python3 -B "$CLI" bundle export --out "<輸出路徑.zip|.json>" --cwd "$(pwd)" --json`
- 匯入還原記憶包（預設 `--mode merge` 安全合併保留本地活躍會話；亦可指定 `--mode replace` 覆蓋還原並自動預留備份）：
  `python3 -B "$CLI" bundle import --in "<記憶包路徑.zip|.json>" --mode <merge|replace> [--skip-invalid-rules] --cwd "$(pwd)" --json`
