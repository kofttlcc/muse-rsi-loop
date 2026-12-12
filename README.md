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
- **自訂技能自動備份保護**：安裝腳本與背景同步覆寫既有的目標技能目錄（`~/.config/muse/skills/rsi-*` 或 `~/workspace/skills/rsi-*`）前，會採三方雜湊比對（現行目錄雜湊 vs 新版雜湊 vs 本地／部署印記雜湊）；若偵測到使用者曾自行修改過技能內容，會先將舊目錄自動備份至 `~/.muse-rsi/data/backups/`（權限 `0o700`，每個技能保留最新 5 份）再進行覆寫，絕不靜默遺失客製化設定。
- **沙盒隔離保護（`MUSE_RSI_DATA_DIR`）**：當以環境變數 `MUSE_RSI_DATA_DIR` 指定獨立資料目錄且未另外指定 `MUSE_PERSISTENT_ROOT`（或 `config.json` 未綁定該資料目錄）時，快照會嚴格隔離於 `<MUSE_RSI_DATA_DIR>/.muse-rsi/snapshot.json`，絕不跨界讀寫真實工作區的 `.muse-rsi/snapshot.json`，亦不覆寫本機 `~/.muse-rsi/engine/`。

### 步驟 2：套用專案常駐守則（Project Instructions / Active Memory）

請讀取本倉庫的 `templates/muse_project_instructions.md`，並將其中 5 條極簡核心守則寫入使用者的 **專案常駐指令（Project Instructions）** 或 **長期記憶（Active Memory）**，同時記住以下日常呼叫習慣：

1. **接手實質任務開工前**（五大標準任務桶：`presentation`、`research_report`、`visual_dashboard`、`scheduled_tracking`、`daily_proposal`；亦相容 `slides`/`ppt`/`pptx`/`deck`、`report`/`research`、`dashboard`/`chart`、`scheduled_brief`/`schedule`/`brief`、`document`/`doc`/`proposal` 等別名）：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py preflight --cwd "$(pwd)" --prompt "<任務摘要>" --bucket "<presentation|research_report|visual_dashboard|scheduled_tracking|daily_proposal>" [--session-id "<會話ID>"] --json`
   讀取命中的個人偏好（`PREF`）、事實防幻覺（`FACT`）與專題口徑（`TOPIC`）提醒並建立本輪檔案快照（省略 `--session-id` 時將依環境變數或工作區路徑自動生成穩定會話識別）。
2. **正式交出簡報（`.pptx`）、文件（`.docx`/`.md`）、試算表（`.xlsx`）、`.pdf`、`.svg` 或研究報告前**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py gate --cwd "$(pwd)" --reply "<結論摘要>" [--files "<檔案路徑逗號分隔>"] [--exempt-files "<可豁免檔案>"] --json`，
   接著以 `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py log --cwd "$(pwd)" --prompt "<任務摘要>" --reply "<結論摘要>" [--bucket "<標準任務桶>"] [--session-id "<會話ID>"] --json` 登錄本次交付（會自動執行段落拼接佔位符檢核、死圖不可編輯攔截與外部警報誠實把關）。
3. **收到使用者退件批評、明確好評定稿、確認／忽略低信心待確認回饋，或需撤銷誤歸因回饋時**：執行
   `python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py feedback --cwd "$(pwd)" --signal "<accuracy_pushback|style_rework|explicit_satisfaction|confirm|dismiss|undo>" --note "<使用者回饋>" [--session-id "<會話ID>"] --json`
   記錄歸因與多輪返工突破鏈；當系統將疑似假設性／元討論回饋標記為低信心待確認（`pending_confirmation`，有效期限 24 小時，逾期自動過期清除）時，可透過 `feedback --signal confirm|dismiss`（或 `govern confirm-feedback`／`govern dismiss-feedback`）正式確認或忽略，亦可透過 `--signal undo` 單次原子撤銷最近一筆誤計歸因。
4. **查詢記憶健康、升級資料結構、註冊自訂專題、審批演化提案或回報護欄誤攔時**：
   - 健康檢核、資料遷移與雙重自檢：
     - `govern status --json`（統一單一來源的提案核准率 `approved / (approved + rejected)`、護欄誤攔率與待確認回饋數摘要；其中 `triggered_blocks` 僅計入 `log`/`stop` 實際攔截次數，獨立 `gate` 呼叫維持嚴格唯讀）
     - `govern audit [--auto-migrate] --cwd "$(pwd)" --json`（預設嚴格唯讀健檢；僅於明確加上 `--auto-migrate` 時安全無損遷移任何有效整數 `schema_version < 2` 之舊檔並補齊技能印記，仍嚴拒損壞或非法版本檔案）
     - `govern migrate --cwd "$(pwd)" --json`（主動將舊版記憶檔無損升級至最新結構並同步快照）
     - `govern selftest --json`
   - 確認或忽略低信心待確認回饋：`govern confirm-feedback [--session-id "<會話ID>"] --json`、`govern dismiss-feedback [--session-id "<會話ID>"] --json`
   - 註冊自訂專題關鍵詞：`govern add-topic --tag "<專題代號>" --keywords "<詞1,詞2>" --json`
   - 檢視與核准／退回演化提案（遭退回之提案受 14 天冷卻期保護，須滿 14 天且累積新增證據後才會自動重開新版提案）：
     - `govern proposals --json`
     - `govern approve-proposal --id "<提案ID>" --json`
     - `govern reject-proposal --id "<提案ID>" --reason "<退回原因>" --json`
   - 回報護欄誤攔與列出／停用經驗卡：
     - `govern report-false-block --rule-id "<規則ID>" [--note "<說明>"] --json`
     - `govern list --json`、`govern retire --id "<卡片ID>" --json`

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

即使跳過執行安裝腳本，直接透過解壓目錄內的技能呼叫 `./scripts/muse_rsi_cli.py`，引擎內部熱路徑操作（含全 28 檔 SHA-256 內容校驗之自舉檢查約 `1.5 ms`、微虛擬機重置快照還原約 `1.6 ms`）皆可於 `< 5 ms` 內完成；單次 CLI 子程序執行中位數則維持 `govern status` `< 150 ms`、`preflight` `< 150 ms`（含 Python 直譯器啟動與離線自舉檢查）。

---

## 四、核心特色與設計原則

- **100% 離線與純非開發定位**：僅使用 Python 3 標準庫，不需安裝第三方套件、不需連回任何外部伺服器，專注於簡報排版（`presentation`）、深度研究（`research_report`）、視覺看板（`visual_dashboard`）、定期追蹤（`scheduled_tracking`）與日常提案文書（`daily_proposal`）。
- **微虛擬機重置瞬時自癒與沙盒隔離（引擎內操作 `< 5 ms`）**：記憶庫變更時自動脫敏鏡像至持久化目錄下的私密隱藏子目錄 `.muse-rsi/snapshot.json`（權限 `0o700`/`0o600` 並附 `.gitignore: *`，不污染一般成品資料夾），容器重啟後自動無感還原；支援 `config.json` 持久化根目錄與資料目錄雙向綁定、頂層 500 筆活躍台帳封存滾動（`episodes.archive.jsonl`），以及 `MUSE_RSI_DATA_DIR` 嚴格快照與引擎隔離（不觸碰真實工作區快照與本機引擎），並於覆寫客製技能前自動備份至 `~/.muse-rsi/data/backups/`。
- **段落拼接式辦公文件深度體檢**：針對 `.pptx`、`.docx`、`.xlsx` 執行段落級文字拼接並關聯 `.rels` 原生圖表頁，並支援 `.pdf` 串流文字層解壓掃描與 `.svg` 實體檢查，精準攔截碎裂 XML 佔位符、整頁死圖與文字框大面積重疊，零誤殺封面頁與舊檔。
- **反記憶投毒、粵語／反諷防誤判、可操作待確認與三態回合分流**：強制剝離外部貼文與網頁引用區塊（`<untrusted_...>`）後再分類使用者回饋，內建第三方假設與元討論護欄、24 小時自動過期的 `pending_confirmation`（支援 `confirm`/`dismiss`）與單次 `undo` 撤銷機制；區分日常寒暄（`CHAT_EXEMPT`）、純對話長篇研究（`IN_CHAT_OBSERVATION`）與實質檔案／排程交付（`PENDING_24H`），遇外部工具登入過期或維護警報強制不豁免。
- **記憶備份與跨機器遷移（支援 `.zip` / `.json` 與 `--mode merge|replace`）**：隨時可執行以下命令匯出或匯入完整脫敏記憶包（匯入預設採用安全 `merge` 合併模式，不覆蓋本地活躍會話，並於異動前自動建立回滾備份）：
  ```sh
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle export --out ./muse-rsi-backup.zip --json
  python3 -B ~/.muse-rsi/engine/scripts/muse_rsi_cli.py bundle import --in ./muse-rsi-backup.zip --mode merge --json
  ```

---

## 五、能力邊界與本質限制（必讀）

為避免過度期待，本外掛的設計邊界與已知限制明確揭露如下：

### 1. 離線規則與輕量本地相似度（無語義向量模型）

本外掛堅持 100% 離線與零第三方套件，因此回饋歸因與經驗卡召回採用**關鍵字匹配、內建中／英／粵雙語同義詞表與中文雙字組（CJK 2-gram）重疊**，**不包含大型語義向量模型（embedding）或雲端深度語義理解**。

- **本機 12 筆語料實測對照（12 張個人化卡片＋6 張種子卡，量測指標 `Hit@3`）**：
  - 語料涵蓋直述中文、中英粵混雜與同義改寫（如 `slide deck / crowded`、`儀表板 / chart`、`weekly brief`、`TBD / placeholder`、`editable`），以及無共同詞根的純抽象改寫（如以「做得賞心悅目、版面清爽舒服一點」對應「配色上限三色並留白」）。
  - **純字面關鍵字子字串比對**：`5 / 12`（`41.7%`）
  - **v1.2.0 雙語同義詞＋雙字組相似度**：`11 / 12`（`91.7%`）
- **本質邊界**：跨同義詞與跨語種改寫的召回率顯著提升，但面對**完全沒有共享字組或同義詞對應的純抽象表達**（例如上例中的純抽象風格描述），系統仍會漏抓；遇到反覆出現的新領域術語時，建議透過 `govern add-topic` 主動擴充專題關鍵詞。

### 2. 事件掛鉤在 Muse 環境屬軟性約束

- `hooks/hooks.json` 內建的對話前／對話後掛鉤採**異常放行（fail-open）**策略，任何腳本例外或逾時都不會中斷正常對話。
- 在不具備原生系統層強制攔截掛鉤的 Muse 個人助理環境中，掛鉤機制屬於**軟性約束**；核心防線的實際生效，仰賴步驟 2 寫入的專案常駐指令（`templates/muse_project_instructions.md`）與三大技能（`rsi-preflight`、`rsi-delivery-gate`、`rsi-retrospect`）主動呼叫 CLI 執行檢核與登錄，並非作業系統層級的硬性強制攔截。

### 3. 啟動耗時實測對照與 CI 基準門檻

以下為同一台 Linux ARM64 主機上以隔離模式（`python3 -I -B`）執行 5 次熱啟動取中位數的實測演進：

| 版本 | `govern status --json` 中位數 | `preflight --json` 中位數 | 備註 |
| --- | ---: | ---: | --- |
| `v1.0.0` | `~125 ms` | `~121 ms` | 初版輕量架構 |
| `v1.1.0` | `~193 ms` | `~191 ms` | 功能擴充後單體模組載入變重 |
| `v1.2.0` | **`56.97 ms`** | **`96.85 ms`** | 模組拆分＋按需延遲載入＋純 `os.path` 熱路徑 |
| `v1.2.1` | **`< 65 ms`** | **`< 110 ms`** | 全 28 檔 SHA-256 自舉校驗＋嚴格 `MUSE_RSI_DATA_DIR` 隔離＋CI 硬門檻把關 |

- **引擎內部熱路徑實測（5 次中位數）**：含全 28 檔 SHA-256 內容雜湊校驗之快取命中自舉檢查 **`< 2.5 ms`**（門檻 `< 5 ms`）；微虛擬機清空重置後的 4 類狀態檔快照自癒還原 **`~1.6 ms`**（門檻 `< 3 ms`）。
- **本機目標與 CI 硬性延遲門檻**：本機優化目標維持單次 CLI 呼叫 **`< 150 ms`**；自動化 CI 與本地延遲基準檢查採硬性斷言門檻——`govern status` 中位數 **`<= 150 ms`**、`preflight` 中位數 **`<= 180 ms`**，超過即直接阻斷發佈。

### 4. 適用與不適用情境

- **適用情境**：重視 100% 離線與資料不出機、希望 Muse 長期記住個人簡報版面／研究口徑／定時早報偏好、並在正式交件前自動防堵佔位符殘留、整頁死圖、文字重疊與忽略外部異常警報的日常知識工作。
- **不適用情境**：需要開放式深層語義向量檢索、需要跨多人雲端即時協作同步、或要求平台層強制硬阻斷（無法靠常駐指令與自主體檢約束）的高管制場景。
