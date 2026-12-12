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
# 預設安裝（會自動同步固定引擎至 ~/.muse-rsi/engine/、複製技能至 ~/.config/muse/skills/ 與 ~/workspace/skills/，並初始化 6 張種子卡與 2 條事實護欄）
sh ./install_on_muse.sh

# 若有持久化工作區，建議改用此行以啟用微虛擬機重啟自動還原（會於該目錄建立私密隱藏子目錄 .muse-rsi/snapshot.json）：
# sh ./install_on_muse.sh --persistent-root "$PWD"
```

*說明*：
- 若主機裝有 `muse` 指令列，腳本會自動執行 `muse plugins validate`、`muse plugins install --scope user` 與 `muse plugins approve muse-rsi-loop`。
- 若無外掛管理指令（例如雲端工作區沙盒），腳本會自動將三大技能（`rsi-preflight`、`rsi-delivery-gate`、`rsi-retrospect`）部署至自動發現目錄，並啟用零步驟本地引擎模式。

### 步驟 2：套用專案常駐守則（Project Instructions / Active Memory）

請讀取本倉庫的 `templates/muse_project_instructions.md`，並將其中 5 條極簡核心守則寫入使用者的 **專案常駐指令（Project Instructions）** 或 **長期記憶（Active Memory）**，同時記住以下日常呼叫習慣：

1. **接手實質任務開工前**（深度研究、簡報、視覺看板、報告、排程）：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py preflight --prompt "<任務摘要>" --bucket "<slides|report|dashboard|scheduled_brief|document>" --json`
   讀取命中的個人偏好（`PREF`）、事實防幻覺（`FACT`）與專題口徑（`TOPIC`）提醒並建立本輪檔案快照。
2. **正式交出簡報（`.pptx`）、文件（`.docx`/`.md`）、試算表（`.xlsx`）或研究報告前**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py gate --reply "<結論摘要>" --json`（若有新生成檔案可附 `--files "<檔案路徑逗號分隔>"`），
   接著以 `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py log --prompt "<任務摘要>" --reply "<結論摘要>" --json` 登錄本次交付（會自動執行段落拼接佔位符檢核、死圖不可編輯攔截與外部警報誠實把關）。
3. **收到使用者退件批評、明確好評定稿或常駐習慣指示時**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py feedback --signal "<accuracy_pushback|style_rework|explicit_satisfaction>" --note "<使用者回饋>" --json`
   記錄歸因與多輪返工突破鏈。
4. **使用者在對話中說「停用某條規則」或查詢記憶狀態時**：呼叫
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py govern status --json`（列出卡片用 `govern list --json`，停用規則用 `govern retire --id "<規則ID>" --json`）。

### 步驟 3：建立每日定時復盤排程（Scheduled Task）

請讀取本倉庫的 `templates/muse_daily_schedule_prompt.md`，在 Muse 建立一項**每日台北時間 09:05 自動執行**的定時任務（Scheduled Task），直接貼入該範本全文作為排程提示詞，以便每日自動完成 24 小時滿期交付結算、試用規則轉正、護欄演化與隱藏快照同步。

### 步驟 4：執行安裝後自檢並向使用者回報

請執行以下兩條指令驗證安裝成功（兩條退出碼皆須為 `0`）：

```sh
python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py govern status --json
python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py preflight --prompt "製作一份面向管理層的季度報告簡報" --bucket slides --json
```

確認輸出中：
- 已載入 6 張初始種子經驗卡（4 張 `PREF` ＋ 2 張 `FACT`）與 2 條初始事實交貨護欄；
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

即使跳過執行安裝腳本，直接透過解壓目錄內的技能呼叫 `./scripts/muse_rsi_cli.py`，引擎也會在首次執行時 `< 5ms` 內全自動完成本地自舉部署。

---

## 四、核心特色與設計原則

- **100% 離線與純非開發定位**：僅使用 Python 3 標準庫，不需安裝第三方套件、不需連回任何外部伺服器，專注於簡報排版、深度研究、視覺看板、日常文書與定期排程。
- **微虛擬機重置瞬時自癒（`< 3ms`）**：記憶庫變更時自動脫敏鏡像至持久化目錄下的私密隱藏子目錄 `.muse-rsi/snapshot.json`（權限 `0o700`/`0o600` 並附 `.gitignore: *`，不污染一般成品資料夾），容器重啟後自動無感還原。
- **段落拼接式辦公文件深度體檢**：針對本輪新產出之 `.pptx`、`.docx`、`.xlsx` 執行段落級文字拼接並關聯 `.rels` 原生圖表頁，精準攔截碎裂 XML 佔位符、整頁死圖無可編輯文字與文字框大面積重疊，零誤殺封面頁、章節頁與舊檔。
- **反記憶投毒與三態回合分流**：強制剝離外部貼文與網頁引用區塊（`<untrusted_...>`）後再分類使用者回饋；區分日常寒暄（`CHAT_EXEMPT`）、純對話長篇研究（`IN_CHAT_OBSERVATION`）與實質檔案／排程交付（`PENDING_24H`），遇外部工具登入過期或維護警報強制不豁免。
- **記憶備份與跨機器遷移**：隨時可執行以下命令匯出或匯入完整脫敏記憶包：
  ```sh
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle export --out ./muse-rsi-backup.zip --json
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle import --in ./muse-rsi-backup.zip --json
  ```
