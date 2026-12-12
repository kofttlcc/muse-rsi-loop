---
name: rsi-delivery-gate
description: 交付研究報告、簡報（PPTX）、文件（DOCX）或試算表（XLSX）前執行本地質檢：檢查段落拼接佔位符、簡報死圖與文字框重疊、外部警報誠實揭露，並支援登錄使用者明確好評或退件回饋。
---

# 交貨質檢與回饋登錄（Delivery Gate）

在正式向使用者交出簡報、研究報告、試算表或包含外部檢索結果的回覆前，請先執行交貨前把關腳本（獨立 `gate` 呼叫嚴格唯讀，不寫入狀態檔亦不計入 `triggered_blocks` 統計；實際阻斷計數統一於 `log`／對話收尾把關時記錄）：

```sh
CLI="../../scripts/muse_rsi_cli.py"
[ -f "$CLI" ] || CLI="$HOME/.muse-rsi/engine/scripts/muse_rsi_cli.py"
python3 -B "$CLI" gate --cwd "$(pwd)" --files "<本次新建或修改檔案逗號清單>" [--exempt-files "<可豁免檔案清單>"] --bucket "<presentation|research_report|visual_dashboard|scheduled_tracking|daily_proposal>" --reply "<擬回覆摘要>" --json
```

若需手動將本輪任務與新產出檔案正式入帳至學習帳本，請執行：

```sh
python3 -B "$CLI" log --cwd "$(pwd)" [--session-id "<會話ID>"] --bucket "<presentation|research_report|visual_dashboard|scheduled_tracking|daily_proposal>" --prompt "<使用者需求>" --reply "<正式回覆摘要>" --files "<檔案清單>" [--exempt-files "<可豁免檔案清單>"] --json
```

（`--bucket` 亦相容 `slides`/`report`/`dashboard`/`scheduled_brief`/`document` 等別名；省略 `--session-id` 時會依工作區自動生成穩定會話識別。）

若使用者明確給予回饋（肯定成果、指出數據／排版問題），或需確認／忽略系統暫存的低信心待確認回饋（`pending_confirmation`，有效期限 24 小時，逾期自動失效清除），或要求撤銷誤計的最近一筆回饋，請執行：

```sh
python3 -B "$CLI" feedback --cwd "$(pwd)" [--session-id "<會話ID>"] --signal <accuracy_pushback|style_rework|explicit_satisfaction|confirm|dismiss|undo> --note "<回饋摘要>" [--episode-id "<回合ID>"] --json
```

（亦可改用 `govern confirm-feedback`／`govern dismiss-feedback` 指令直接處理有效 24 小時內的待確認回饋。）

## 把關紅線

- **零佔位符殘留**：即使被編輯器拆成碎裂 XML 段落的 `[待補]`、`[數據待查]`、`{{...}}` 也必須徹底清除。
- **原生可編輯簡報**：嚴禁以整頁圖片冒充內容簡報；圖表與 SmartArt 須以原生結構製作，且文字框不重疊遮擋。
- **外部異常不粉飾**：工具或外部網頁回傳 `401`/`403`/登入失效/維護中警報時，必須在回覆中誠實說明缺口與降級範圍。
