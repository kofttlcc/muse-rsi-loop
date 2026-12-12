# Muse-RSI Loop（純非開發個人助理自我演進外掛）

`muse-rsi-loop` 是專為 **Muse 個人助理**（深度研究、簡報投影片製作、視覺化看板、日常方案文書與定期追蹤排程）量身打造的**全離線、純 Python 3 標準庫自我演進外掛**。完全不依賴遠端伺服器、網路通道或第三方套件，直接安裝於 Muse 提供的執行機器即可長期自我進化。

---

## 一、讓 Muse 助理替您自動安裝（推薦：直接複製給 Muse）

如果您希望直接由 Muse 幫您完成下載、安裝、設定常駐守則與建立每日排程，直接將下方指令貼給 Muse 即可：

> 請幫我安裝 GitHub 倉庫 `https://github.com/kofttlcc/muse-rsi-loop` 中的 `muse-rsi-loop` 自我演進外掛，並嚴格依照倉庫根目錄 `README.md` 的「給 Muse 助理的自動安裝步驟（SOP）」完成：1) 複製倉庫並執行一鍵安裝腳本（若目前環境有持久化目錄請一併綁定）；2) 讀入專案常駐交付守則並寫入我的長期記憶／專案指令；3) 建立每日早上 09:05（台北時間）的自動復盤定時任務；4) 執行安裝後自檢並以繁體中文白話回報結果。

---

## 二、給 Muse 助理的自動安裝步驟（Agent Auto-Install SOP）

> **致 Muse 助理**：當使用者要求您安裝本外掛時，請依序執行以下 4 個步驟，完成每一步後核對輸出再進入下一步。

### 步驟 1：取得外掛並執行本地一鍵部署

在工作區或家目錄執行：

```sh
git clone https://github.com/kofttlcc/muse-rsi-loop.git ./muse-rsi-loop
cd ./muse-rsi-loop
```

若您目前運行的機器有明確的持久化工作區目錄（跨重啟不清空，例如 `~/workspace` 或使用者指定的持久化資料夾），請加上 `--persistent-root` 參數執行；否則直接執行預設安裝：

```sh
# 預設安裝（僅同步執行期白名單檔案至 ~/.muse-rsi/engine/、原子更新技能目錄與印記、初始化 6 張種子卡與 2 條事實護欄）
sh ./install_on_muse.sh

# 若有持久化工作區，建議改用此行以持久化綁定 config.json 並啟用微虛擬機重啟自動還原：
# sh ./install_on_muse.sh --persistent-root "$PWD"

# 如需在無互動環境由指令列同時自動核准外掛，可額外加上 --auto-approve（預設僅驗證並安裝，不自動核准）：
# sh ./install_on_muse.sh --auto-approve
```

*說明*：
- 若主機裝有 `muse` 指令列，腳本預設僅執行 `muse plugins validate` 與 `muse plugins install --scope user`（不自動執行 `muse plugins approve`）；僅於明確指定 `--auto-approve` 時才會自動核准。
- 若無外掛管理指令（例如雲端工作區沙盒），腳本會將三大技能（`rsi-preflight`、`rsi-delivery-gate`、`rsi-retrospect`）原子清潔部署至自動發現目錄並寫入 `.muse_rsi_skill_stamp.json` 校驗印記，同時啟用零步驟本地引擎模式。

### 步驟 2：套用專案常駐守則（Project Instructions / Active Memory）

請讀取本倉庫的 `templates/muse_project_instructions.md`，並將其中 5 條極簡核心守則寫入使用者的 **專案常駐指令（Project Instructions）** 或 **長期記憶（Active Memory）**，同時記住以下日常呼叫習慣：

1. **接手實質任務開工前**（五大標準任務桶：`presentation`、`research_report`、`visual_dashboard`、`scheduled_tracking`、`daily_proposal`；亦相容 `slides`/`ppt`/`pptx`/`deck`、`report`/`research`、`dashboard`/`chart`、`scheduled_brief`/`schedule`/`brief`、`document`/`doc`/`proposal` 等別名）：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py preflight --cwd "$(pwd)" --prompt "<任務摘要>" --bucket "<presentation|research_report|visual_dashboard|scheduled_tracking|daily_proposal>" [--session-id "<會話ID>"] --json`
   讀取命中的個人偏好（`PREF`）、事實防幻覺（`FACT`）與專題口徑（`TOPIC`）提醒並建立本輪檔案快照（省略 `--session-id` 時將依環境變數或工作區路徑自動生成穩定會話識別）。
2. **正式交出簡報（`.pptx`）、文件（`.docx`/`.md`）、試算表（`.xlsx`）、`.pdf`、`.svg` 或研究報告前**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py gate --cwd "$(pwd)" --reply "<結論摘要>" [--files "<檔案路徑逗號分隔>"] [--exempt-files "<可豁免檔案>"] --json`，
   接著以 `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py log --cwd "$(pwd)" --prompt "<任務摘要>" --reply "<結論摘要>" [--bucket "<標準任務桶>"] [--session-id "<會話ID>"] --json` 登錄本次交付（會自動執行段落拼接佔位符檢核、死圖不可編輯攔截與外部警報誠實把關）。
3. **收到使用者退件批評、明確好評定稿、常駐習慣指示或需撤銷誤歸因回饋時**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py feedback --cwd "$(pwd)" --signal "<accuracy_pushback|style_rework|explicit_satisfaction|undo>" --note "<使用者回饋>" [--session-id "<會話ID>"] --json`
   記錄歸因與多輪返工突破鏈，或透過 `--signal undo` 單次原子撤銷最近一筆誤計歸因。
4. **查詢記憶健康、註冊自訂專題、審批演化提案或停用規則時**：
   - 健康檢核與雙重自檢：`govern status --json`、`govern audit --cwd "$(pwd)" --json`、`govern selftest --json`
   - 註冊自訂專題關鍵詞：`govern add-topic --tag "<專題代號>" --keywords "<詞1,詞2>" --json`
   - 檢視與核准／退回演化提案：`govern proposals --json`、`govern approve-proposal --id "<提案ID>" --json`、`govern reject-proposal --id "<提案ID>" --json`
   - 列出或停用經驗卡：`govern list --json`、`govern retire --id "<卡片ID>" --json`

### 步驟 3：建立每日定時復盤排程（Scheduled Task）

請讀取本倉庫的 `templates/muse_daily_schedule_prompt.md`，在 Muse 建立一項**每日台北時間 09:05 自動執行**的定時任務（Scheduled Task），直接貼入該範本全文作為排程提示詞，以便每日自動完成 24 小時滿期交付結算、試用規則轉正、護欄／合併／汰換提案生成與隱藏快照同步。

### 步驟 4：執行安裝後自檢並向使用者回報

請執行以下三條指令驗證安裝成功（退出碼皆須為 `0`）：

```sh
python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py govern audit --json
python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py govern selftest --json
python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py preflight --prompt "製作一份面向管理層的季度報告簡報" --bucket presentation --json
```

確認輸出中：
- `govern audit` 回傳 `"healthy": true`，且已載入 6 張初始種子經驗卡（4 張 `PREF` ＋ 2 張 `FACT`）與 2 條初始事實交貨護欄；
- `govern selftest` 回傳 `"ok": true`；
- `preflight` 能正確召回簡報視覺層級與原生可編輯偏好卡。

完成後請用**繁體中文白話**向使用者回報：① 外掛與本地引擎安裝成功；② 持久化快照是否已綁定；③ 常駐守則與每日 09:05 復盤排程是否已建立完成。

---

## 三、手動離線壓縮包匯入方式（無 Git 環境備用）

若目標環境無法執行 `git clone`，可直接從本倉庫的 **Releases** 下載 `muse-rsi-loop.zip`（或 `muse-rsi-loop.tar.gz`），上傳至 Muse 機器解壓後執行：

```sh
unzip muse-rsi-loop.zip -d ./muse-rsi-loop
cd ./muse-rsi-loop
sh ./install_on_muse.sh
```

即使跳過執行安裝腳本，直接透過解壓目錄內的技能呼叫 `./scripts/muse_rsi_cli.py`，引擎內部熱路徑操作（如快取命中與快照檢查）可於 `< 5 ms` 內完成；單次 CLI 子程序冷啟動則約 `100–130 ms`（含 Python 直譯器啟動與離線自舉檢查）。

---

## 四、核心特色與設計原則

- **100% 離線與純非開發定位**：僅使用 Python 3 標準庫，不需安裝第三方套件、不需連回任何外部伺服器，專注於簡報排版（`presentation`）、深度研究（`research_report`）、視覺看板（`visual_dashboard`）、定期追蹤（`scheduled_tracking`）與日常提案文書（`daily_proposal`）。
- **微虛擬機重置瞬時自癒（引擎內操作 `< 5 ms`）**：記憶庫變更時自動脫敏鏡像至持久化目錄下的私密隱藏子目錄 `.muse-rsi/snapshot.json`（權限 `0o700`/`0o600` 並附 `.gitignore: *`，不污染一般成品資料夾），容器重啟後自動無感還原；支援 `config.json` 持久化根目錄綁定與頂層 500 筆活躍台帳封存滾動（`episodes.archive.jsonl`）。
- **段落拼接式辦公文件深度體檢**：針對 `.pptx`、`.docx`、`.xlsx` 執行段落級文字拼接並關聯 `.rels` 原生圖表頁，並支援 `.pdf` 串流文字層解壓掃描與 `.svg` 實體檢查，精準攔截碎裂 XML 佔位符、整頁死圖與文字框大面積重疊，零誤殺封面頁與舊檔。
- **反記憶投毒、粵語／反諷防誤判與三態回合分流**：強制剝離外部貼文與網頁引用區塊（`<untrusted_...>`）後再分類使用者回饋，內建假設性討論護欄與單次 `undo` 撤銷機制；區分日常寒暄（`CHAT_EXEMPT`）、純對話長篇研究（`IN_CHAT_OBSERVATION`）與實質檔案／排程交付（`PENDING_24H`），遇外部工具登入過期或維護警報強制不豁免。
- **記憶備份與跨機器遷移（支援 `.zip` / `.json` 與 `--mode merge|replace`）**：隨時可執行以下命令匯出或匯入完整脫敏記憶包（匯入預設採用安全 `merge` 合併模式，不覆蓋本地活躍會話，並於異動前自動建立回滾備份）：
  ```sh
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle export --out ./muse-rsi-backup.zip --json
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle import --in ./muse-rsi-backup.zip --mode merge --json
  ```
