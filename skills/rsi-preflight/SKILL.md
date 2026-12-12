---
name: rsi-preflight
description: 在開始研究、製作簡報、規劃方案或定期彙整前執行開工檢核：自動召回高價值歷史偏好與事實規範、記錄工作區既有檔案指紋快照、對齊品質底線，並於重要交貨前指派通用獨立審稿員檢查成品。
---

# 開工檢核與品質底線（Pre-flight）

在執行任何研究調研、簡報製作、視覺看板、提案文書或定期追蹤任務前，請先執行本地開工檢核腳本（支援未手動安裝時相對路徑直調並自動完成本地引擎部署）：

```sh
CLI="../../scripts/muse_rsi_cli.py"
[ -f "$CLI" ] || CLI="$HOME/.muse-rsi/engine/scripts/muse_rsi_cli.py"
python3 -B "$CLI" preflight --cwd "$(pwd)" --prompt "<使用者本次需求摘要>" --bucket "<presentation|research_report|visual_dashboard|scheduled_tracking|daily_proposal>" [--session-id "<會話ID>"] --json
```

（`--bucket` 可選用上述五大標準任務桶，亦支援 `slides`/`report`/`dashboard`/`scheduled_brief`/`document` 等別名；省略 `--session-id` 時將依環境變數或工作區路徑自動產生穩定會話識別。）

## 執行重點

1. **開工對齊品質底線**：根據召回的 `PREF`（版面與表達偏好）、`FACT`（來源時間戳與外部警報誠實邊界）與 `TOPIC`（專題領域口徑）經驗卡，先確認本次交付物的目標格式與檢核標準。
2. **連續退件破局策略**：若開工結果包含 `streak_strategy` 提示：
   - 屬於數據／來源／遺漏問題時：先核對一手原始來源與時間戳，拆列「已核實」與「未核實」清單。
   - 屬於版面／視覺／風格問題時：先產出結構大綱或單頁版式草稿讓使用者確認，再展開全份成品。
3. **重要交付物獨立審稿**：完成正式簡報（PPTX）、深度研究報告（DOCX/PDF/MD）或視覺看板前，請啟動通用全新上下文子代理，指派其**只讀**讀取本地審稿人格檔 `../../agents/rsi_deliverable_reviewer.md`（或 `$HOME/.muse-rsi/engine/agents/rsi_deliverable_reviewer.md`），對照成品逐項挑刺檢查後再交付。
