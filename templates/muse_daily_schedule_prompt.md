[MUSE_AUTO_RETROSPECT_RUN]

請執行每日定期自我復盤與記憶整理（本次為自動化排程復盤，交付類型歸類為 `scheduled_tracking`，不計入一般交付計分）：

1. 呼叫本地離線復盤引擎完成 24 小時滿期交付結算、重複問題歸因、演化提案整理與隱藏快照同步：
   ```sh
   CLI="$HOME/.muse-rsi/engine/scripts/muse_rsi_cli.py"
   [ -f "$CLI" ] || CLI="./scripts/muse_rsi_cli.py"
   python3 -B "$CLI" retrospect --auto --cwd "$(pwd)" --json
   ```
   （若排程流程需執行開工檢核或彙整入帳，請搭配 `--bucket scheduled_tracking` 與 `--session-id "<排程會話ID>"`；省略 `--session-id` 時將依工作區自動生成穩定會話識別。）
2. 嚴格以固定四段式白話摘要回報結果：
   - **本期結論摘要**：本次結算合格交付數、新發現或升格之重點經驗／待審提案數量。
   - **關鍵指標與變化對比表**：活躍 `PREF` / `FACT` / `TOPIC` 記憶卡數量、交貨護欄數與異常退件趨勢。
   - **異常預警與待確認事項**：是否有連續退件或待人工核准之新護欄／合併／汰換提案候選。
   - **下一步建議行動**：建議調整、核准或停用的記憶項目（無則寫「系統運作健康，暫無需介入」）。
