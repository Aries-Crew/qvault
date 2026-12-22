#!/usr/bin/env bash
# .asp/checks/adr-draft.sh — ADR Draft 禁 commit(asp-gate.yaml id: adr-draft)
#
# 血緣:v4 session-audit.sh A3(TD-004 戰場驗證 regex)遷出(asp-ng issue #32 S8a);
# 鐵則「ADR 未定案禁止實作」自 SessionStart 動態 deny 升為 commit 閘硬強制。
# L0 ruleset 就位後移除(asp-gate-schema.md 落地裁定 6 的 v0.2 過渡承接)。
#
# 用法:adr-draft.sh [專案根目錄]
#   缺參數取 ${ASP_GATE_PROJ:-.};無 ADR 目錄(docs/adr、docs/ADR、adr 擇先)
#   → exit 200(skip 契約)**除非** repo 宣告 asp_level ≥ D(asp-gate.yaml 的
#   level_gate: D;#360)——宣告 D 級即取消缺件豁免,無 ADR 目錄轉紅。
#
# 只擋含生產代碼的變更集(#1179,自 #971 拆出):Draft 在冊**且這一次的變更集
# 含白名單外的路徑**才擋。只動文件的變更集(新寫一份 Draft ADR、更新 ADR 索引、
# 寫 PR 描述)放行——寫文件不是實作,而擋住寫文件等於擋住把 ADR 推向定案的唯一
# 動作。**鐵則語意一字不動**(`policies/iron-rules.yaml` IR-3 的 `claim:` 仍是
# 「ADR 仍為 Draft 時不得實作」):放寬的是掃描面(同票同批改 IR-3 的 `scope:`)。
#   白名單:`ASP_ADR_DRAFT_DOC_ONLY`(常數,宣告在本檔一處,下方)。
#   變更集算不出來時**照舊擋**並說出是哪一種情境(fail-closed,#583)。
#   「這一次的變更集」怎麼取,見下方 `_changeset`——**兩個消費端取法不同**:
#   gate/CI 取 staged 或 `<base>...HEAD`;in-session(`ASP_GATE_COMMAND` 有值)取
#   index ∪ 工作樹 ∪ 未追蹤檔——`git commit -a` 與 `git commit <pathspec>` 不經
#   index,而 `git add <未追蹤> && git commit` 連工作樹的已追蹤面都繞過
#   (#1179 QA 第 1、3 輪)。路徑一律錨回**專案根**(QA F5):三面都先取 **repo 根**
#   相對路徑(未追蹤那一面靠 `--full-name -- :/`,理由見 `_changeset` 該處)再剝
#   `rev-parse --show-prefix`,剝不掉的(repo 根在專案根之外)標 `CS_OUTSIDE` 而
#   永遠不命中白名單(#1242 QA 第 1 輪 F1:三面不同錨時未追蹤那一面會被誤標)。
#
# 狀態判定錨定「狀態/Status label」,支援兩種格式,正文 legend 不誤判(TD-004):
#   表格 cell:`| **狀態** | `Draft` |`、`| 狀態 | Draft(待確認) |`
#   blockquote:`> 狀態:Draft v0.8|日期:...`(值段至首個 | 為界)
#
# 輸出(薄 hook/session-audit 以前綴解析):
#   ❌ Draft ADR:<basename> …  → exit 1(blocker)
#   ⚠️  FIRM ADR:<basename> …  → exit 0(advisory:允許 commit,需 Verification Evidence)
#   ⚠️  Retrospective ADR:<basename> … → exit 0(advisory:證據鏈歸 retrospective-evidence)
#   ⏸  Parked ADR:<basename> … → exit 0(advisory:擱置中,非在途)
#
# 第三個狀態值 `Retrospective`(issue #361;設計源 docs/d-level-onboarding.md §3.2):
# 考古 epic 的回溯 ADR 必須標 `Retrospective` 而**不得標 `Accepted`**——它記的是
# 重建的歷史,不是當下的裁定。此處只認得這個值並把讀者指向證據鏈檢查;既有兩值
# (`Draft` 紅、`FIRM` ⚠️)的語意一字不動。
#
# 第四個狀態值 `Parked`(eks-infra#610 裁定,2026-09-03):刻意擱置、未簽、不刪、
# 不在途的 ADR。與 Draft 的差別是**沒有人正在實作它**——Draft 紅是因為「定案前
# 不得寫生產代碼」,Parked 的前提是「根本不會有人寫」,故 advisory 不擋 commit。
# 復活時把狀態改回 Draft,本檢查即恢復硬擋。
#
# 為什麼要「認得」而不是讓它落進 else:落進 else 就與 `Accepted` 同待遇,而這兩者
# 恰恰是設計要分開的一組。狀態值一旦有第三種語意,沉默的相等就是漂移的起點。
#
# 檔名 glob(eks-infra#610,2026-09-03 放寬):除 `ADR-*.md`/`adr-*.md` 外,同時
# 吃 `NNN-標題.md`(eks-infra 慣例,83 份;放寬前對該 repo 命中 0——「Draft 禁
# 實作」鐵則在那裡從未有過機械支撐)。同時排除 `000-template.md`(範本,狀態
# 設計上就是 Draft;用精確檔名而非 `*template*` 寬匹配,避免誤豁免真 ADR)。
set -u

# 等級感知(#360):缺件豁免是否仍成立由 .asp/lib/level-gate.sh 判定;缺該檔
# (vendoring 不完整)時退回現行豁免——理由與那一行 ⚠️ 見該檔抬頭「缺檔處置」。
_LG="$(dirname "${BASH_SOURCE[0]}")/../lib/level-gate.sh"
if [ -f "$_LG" ]; then
  # shellcheck source=../lib/level-gate.sh
  . "$_LG"
else
  asp_level_gate() { [ -f "$3/.ai_profile" ] && printf '⚠️  %s: 等級感知停用——缺 .asp/lib/level-gate.sh(vendoring 不完整),維持缺件豁免\n' "$1" >&2; return 1; }
fi

# ── 變更集的 base:判定本體在 `.asp/lib/gate-base.sh`(#851)────────────────
# 取法照抄同族最完整的範本 `.asp/checks/test-mutex.sh`(:186-:208),**出口不照抄**:
# 那一支在「宣告了 base 卻解不出」與「無 staged 亦無範圍」時 `exit 200`(略過),
# 本支的 fail-closed 方向是**擋**——「把 diff 弄成算不出來」正是繞過鐵則三的那條
# 新路,而它在略過的版本裡是綠的(#583;#1179 AC-1)。
_GB="$(dirname "${BASH_SOURCE[0]}")/../lib/gate-base.sh"
if [ -f "$_GB" ]; then
  # shellcheck source=../lib/gate-base.sh
  . "$_GB"
else
  # vendoring 不完整:退回只認 GITHUB_BASE_REF(理由見 gate-base.sh 檔頭)。
  echo "⚠️  adr-draft: 缺 .asp/lib/gate-base.sh(vendoring 不完整),只認 GITHUB_BASE_REF" >&2
  asp_gate_base() {
    ASP_BASE_REF=""; ASP_BASE_DECL="${GITHUB_BASE_REF:-}"; ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
    [ -n "$ASP_BASE_DECL" ] || return 2
    git -C "${1:-.}" rev-parse --verify --quiet "origin/${ASP_BASE_DECL}^{commit}" >/dev/null 2>&1 || return 1
    ASP_BASE_REF="origin/$ASP_BASE_DECL"
  }
fi

# ── 白名單:放行的變更集**只能**由這些路徑組成(#1179)─────────────────────
# 形狀由主管層**提議**,核准歸使用者——落點是合併那一刻(決策 96 裁定 F:決策權
# 配置類主管層只能提議;門別逐字「PR 由主管層驗證後交使用者合併」)。
#
# 一處宣告、逐列釘住(測試:`tests/test_adr_draft.py` 的白名單那一組)。要放寬就
# 在這裡補一列,不要去改比對器——改比對器的放寬沒有人看得見。
#
# 兩列的 glob 深度**刻意不同**(語意見 `_glob_to_re`:`**` 跨層、`*` 只吃一層):
#   `docs/**/*.md`  docs 下任何深度的 md(含 `docs/adr/` 的 Draft ADR 與 ADR 索引)。
#                   **不含 repo 根的 md**:`README.md` / `AGENTS.md` / `CHANGELOG.md`
#                   接不到,故「新寫一份 Draft ADR + 順手改 AGENTS.md」仍被擋。
#                   這是裁定不是 bug,方向與 fail-closed 一致(寧可擋)。
#   `.asp/pr/*.md`  今天的形態是 `.asp/pr/<票號>.md` **一層**;`*` 不跨 `/`,故將來
#                   若出現 `.asp/pr/<票>/…` 會落到「擋」那一側——那時補一列,
#                   而不是讓它靜默變嚴(留這行註解就是為了那一天不用重新推一次)。
ASP_ADR_DRAFT_DOC_ONLY=(
  'docs/**/*.md'
  '.asp/pr/*.md'
)

# glob → ERE:`**/` 跨零到多層、`**` 跨層、`*` 只吃一層(不跨 `/`),`.` 轉義。
# 為什麼自己寫一份而不用 bash 的樣式比對:`[[ $p == docs/*.md ]]` 的 `*` 本來就
# 跨 `/`,兩種深度語意用同一個符號表達不出來——而本票的白名單正好一列要跨、
# 一列不准跨,那個差別就是上面 `.asp/pr/*.md` 那一行註解在守的東西。
_glob_to_re() {
  local glob="$1" re=""
  while [ -n "$glob" ]; do
    case "$glob" in
      '**/'*) re="${re}(.*/)?"      ; glob="${glob#\*\*/}" ;;
      '**'*)  re="${re}.*"          ; glob="${glob#\*\*}" ;;
      '*'*)   re="${re}[^/]*"       ; glob="${glob#\*}" ;;
      '.'*)   re="${re}\\."         ; glob="${glob#.}" ;;
      *)      re="${re}${glob:0:1}" ; glob="${glob:1}" ;;
    esac
  done
  printf '%s' "$re"
}

_doc_only_path() {  # $1=變更集裡的一條路徑;在白名單上 → 0
  local p="$1" g re
  for g in "${ASP_ADR_DRAFT_DOC_ONLY[@]}"; do
    re="$(_glob_to_re "$g")"
    [[ "$p" =~ ^${re}$ ]] && return 0
  done
  return 1
}

# 變更集取法,逐態(#1179 AC-1):
#   in-session(`ASP_GATE_COMMAND` 有值)→ index ∪ 工作樹 ∪ **未追蹤檔**,見下方長註解
#   staged 非空                → staged
#   rc 0(宣告的 base 解得出)  → `${ASP_BASE_REF}...HEAD`
#   rc 1(宣告了卻解不出)      → 算不出來 → 擋
#   rc 2 而 staged 也空        → 看得到的只有整棵樹,那不是變更集 → 擋
#   受檢卷不是 git 工作樹      → 算不出來 → 擋(與上一格分開說,#1179 QA F4)
CS_MODE=""   # in-session | staged | ci-range
CS_WHY=""    # 算不出來時:是哪一種情境(逐字進輸出)
CS_PATHS=""

#: 錨不回專案根的路徑(消費端的 repo 巢狀在另一棵樹裡)前綴這一段再比白名單。
#: 白名單的樣式是 `^…$` 錨定的,帶上它即**永遠不命中** → 落在「擋」那一側。
#: 為什麼要這一格:專案根是 `sub/` 而 repo 根另有一份 `docs/x.md` 時,拿 repo 根
#: 相對路徑去比會把**專案外**的檔誤判成「專案內的文件」(#1179 QA F5)。
#: 三面(index、工作樹、未追蹤檔)**都**會落到這一格:專案根之外的未追蹤檔也算
#: 進變更集並由此標記 → 擋(#1242 QA 第 1 輪 F1 裁定的那一格;測試逐則釘住)。
#: 這一格只會讓它**擋得更多**:錨得回去的路徑逐位元組不經這裡。
CS_OUTSIDE="«專案根之外»/"

_changeset() {  # 算得出來 → 0 且 CS_PATHS 一行一路徑;算不出來 → 1 且 CS_WHY 有值
  local diff="" prefix="" raw p out=""
  # 不是 git 工作樹要**自己說**:壓進下面 rc 2 那一格的話,印出來的會是「無 staged
  # 變更亦無宣告的 base」——擋對了,情境說錯了(#1179 QA F4)。
  if ! git -C "$BASE" rev-parse --git-dir >/dev/null 2>&1; then
    CS_WHY="受檢卷不是 git 工作樹(${BASE})——沒有變更集可算"
    return 1
  fi
  # 路徑的錨:`git diff` 印的是 **repo 根**相對路徑,而白名單是以**專案根**為錨
  # 寫的。兩者不同時(`ASP_GATE_PROJ` 指到子目錄、或消費端巢狀在另一棵樹裡)
  # 要把路徑錨回專案根,否則只動文件的變更集也會被擋(#1179 QA F5)。
  prefix="$(git -C "$BASE" rev-parse --show-prefix 2>/dev/null)" || prefix=""
  if [ -n "${ASP_GATE_BASE_SHA:-}" ]; then
    # #880:broker 代發(有宿主記錄的起點)時**不看 index、也不看工作樹**——推出去的
    # 是 commit,而這兩面都是 worker 寫得到的:留一個 md 就能讓這一支誤判成「只動文件」。
    :
  elif [ -n "${ASP_GATE_COMMAND:-}" ]; then
    # ── in-session(設這一格的只有 `.asp/hooks/pretooluse-asp-gate.sh`)────────
    # **index 不等於 `git commit` 要寫進去的那一組檔**(#1179 QA F1):`git commit -a`
    # 與 `git commit <pathspec>` 兩形都不經 index。只看 index 的話,Draft 在冊時
    # 只要 index 裡剛好只有一份文件,就會放行一筆帶生產代碼的 commit——方向是
    # fail-open,與本票的 fail-closed 紀律(#583)相反,而且是本票**新開的**洞
    # (修前無條件擋,不可能發生)。
    #
    # 故這一側取 index ∪ 已追蹤檔的工作樹變更(`diff HEAD`)。那是上述所有形態的
    # **超集**:`commit`(index)、`commit -a`(已追蹤的工作樹變更)、
    # `commit <pathspec>` / `--include` / `--only`(前兩者的子集)都蓋得到,
    # 故只會擋得更多、不會漏。**刻意不去解析 argv**:那會是第三份 git 命令列
    # 解析(`git-guard.sh`、hook 的 python 解析器已各有一份),而解錯的方向之一
    # 就是把 pathspec 當成選項參數吃掉——那又回到 fail-open。
    #
    # **未追蹤檔也要算進去**(#1179 QA 第 3 輪 F1):hook 在整條 Bash 指令執行
    # **之前**評估,於是 `git add <未追蹤的生產代碼> && git commit` 這一形裡,
    # 那份 src 在評估的當下既不在 index(還沒 add)也不在 `diff HEAD`(未追蹤)
    # ——只取「已追蹤」的兩面對它完全隱形,而那是最常見的繞過形。
    # `--exclude-standard` 讓 `.gitignore` 照算:被忽略的檔 `git add` 不進去
    # (除非 `-f`),把它們算進來只會製造假紅。
    #
    # 代價誠實記:Draft 在冊期間,工作樹裡**任何**未 stage 或未追蹤且不在白名單
    # 上的檔,都會讓純文件的 `git commit` 也被擋。方向與 fail-closed 一致
    # (寧可擋),出口是 `ASP_ADR_OK=1`(hook 會留痕)、把那筆改動收乾淨,
    # 或把它加進 `.gitignore`。
    diff="$(
      git -C "$BASE" -c core.quotePath=false diff --staged --name-status 2>/dev/null
      git -C "$BASE" -c core.quotePath=false diff HEAD --name-status 2>/dev/null
      # `?` 那一欄只是把 `ls-files` 的單欄輸出湊成 name-status 的形狀,好讓下面
      # 同一條 awk 管線處理;狀態字母本身不參與判定。
      #
      # `--full-name -- :/` 兩個都是**路徑錨**,不是順手加的(#1242 QA 第 1 輪 F1):
      #   `--full-name`  缺它時 `ls-files` 印的是 **cwd(= 專案根)**相對路徑,而
      #                  上面兩面 `git diff` 印的是 **repo 根**相對;下方 :265-:271
      #                  的剝前綴對三面一律施行,於是巢狀佈局(專案根 ≠ repo 根)下
      #                  這一面剝不掉前綴 → 被標成「專案根之外」→ 白名單的 `^…$`
      #                  永遠不命中 → **擋的正是本票要放行的主情境**(新寫一份
      #                  Draft ADR 本身就是未追蹤檔)。帶上它三面同錨。
      #   `-- :/`        缺它時 `ls-files` 只掃 cwd **以下**,於是專案根之外的未追蹤
      #                  檔對這一面隱形,而上面兩面 `git diff` 看得到整個 repo——
      #                  `git add ../evil.py && git commit` 就落在那個差裡。帶上它
      #                  之後三面範圍也同一個:專案根之外的路徑照樣進變更集,由
      #                  下方的 `CS_OUTSIDE` 標記成不命中白名單 → 擋(fail-closed)。
      git -C "$BASE" -c core.quotePath=false ls-files --others --exclude-standard --full-name -- :/ 2>/dev/null \
        | sed 's/^/?\t/'
    )"
    if [ -z "$diff" ]; then
      CS_WHY="in-session:index、工作樹與未追蹤檔都沒有東西——沒有變更集可算"
      return 1
    fi
    CS_MODE="in-session(index ∪ 工作樹 ∪ 未追蹤檔)"
  else
    diff="$(git -C "$BASE" -c core.quotePath=false diff --staged --name-status 2>/dev/null || true)"
    [ -n "$diff" ] && CS_MODE="staged"
  fi
  if [ -z "$CS_MODE" ]; then
    asp_gate_base "$BASE"
    case $? in
      0)
        CS_MODE="ci-range"
        if ! diff="$(git -C "$BASE" -c core.quotePath=false diff --name-status "${ASP_BASE_REF}...HEAD" 2>/dev/null)"; then
          CS_WHY="無法計算 ${ASP_BASE_REF}...HEAD(base 來源:${ASP_BASE_FROM})"
          return 1
        fi
        ;;
      1)
        CS_WHY="宣告了 base(${ASP_BASE_FROM}=${ASP_BASE_DECL})卻解不出 ref"
        return 1
        ;;
      *)
        CS_WHY="無 staged 變更亦無宣告的 base——看得到的只有整棵樹,那不是變更集"
        return 1
        ;;
    esac
  fi
  if [ -z "$diff" ]; then
    CS_WHY="範圍解得出但變更集為空(模式:${CS_MODE})"
    return 1
  fi
  # 第 2 欄起全取:`R`/`C` 有兩側,把 `docs/x.md` 改名成 `src/x.py` 的那一筆,
  # 兩端都要受白名單管(只看目的端的話,改名出 docs 就成了放行路)。
  #
  # 上面三面都帶 `-c core.quotePath=false`:缺省的 `core.quotePath` 會把非 ASCII
  # 路徑印成 `"docs/\303\251.md"`(帶引號與八進位轉義),那種形狀接不到白名單
  # → 一份中文檔名的 Draft ADR 會被誤擋。方向雖然是 fail-closed,但那是假紅。
  # 仍帶引號的殘餘形態(路徑含 `"` 或換行)維持落在「擋」那一側,不另解轉義。
  # `!seen[$0]++`:聯集那一格同一條路徑會出現兩次(index 與工作樹各一),去重只是
  # 讓訊息乾淨,判定與去重前相同。
  raw="$(printf '%s\n' "$diff" \
    | awk -F'\t' '{ for (i = 2; i <= NF; i++) if ($i != "") print $i }' \
    | awk '!seen[$0]++')"
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if [ -n "$prefix" ]; then
      if [ "${p#"$prefix"}" != "$p" ]; then
        p="${p#"$prefix"}"            # repo 根相對 → 專案根相對
      else
        p="${CS_OUTSIDE}${p}"         # 錨不回專案根 → 永遠不命中白名單(QA F5)
      fi
    fi
    out="${out}${p}"$'\n'
  done <<< "$raw"
  CS_PATHS="$out"
  if [ -z "$(printf '%s' "$CS_PATHS" | tr -d '[:space:]')" ]; then
    CS_WHY="變更集算得出來卻解不出路徑(模式:${CS_MODE})"
    return 1
  fi
  return 0
}

BASE="${1:-${ASP_GATE_PROJ:-.}}"
ADR_DIR=""
for d in "$BASE/docs/adr" "$BASE/docs/ADR" "$BASE/adr"; do
  [ -d "$d" ] && ADR_DIR="$d" && break
done
if [ -z "$ADR_DIR" ]; then
  if asp_level_gate adr-draft D "$BASE" "無 ADR 目錄($BASE/docs/adr)" "ADR/RFC 鏈" "補上 docs/adr/"; then
    exit 1
  fi
  echo "⏭  adr-draft: 無 ADR 目錄($BASE/docs/adr),略過"
  exit 200
fi

# TD-004:錨定 label cell,值段任意包裝(反引號/粗體/註記)皆命中;正文散提不匹配。
TABLE_RE='\|[[:space:]]*\*{0,2}(狀態|Status)\*{0,2}[[:space:]]*\|[^|]*'
QUOTE_RE='^>[[:space:]]*\*{0,2}(狀態|Status)\*{0,2}[[:space:]]*[::][^|]*'

DRAFT_ADRS=()
FIRM_ADRS=()
RETRO_ADRS=()
PARKED_ADRS=()
while IFS= read -r adr_file; do
  [ -f "$adr_file" ] || continue
  if grep -qiE "${TABLE_RE}\bDraft\b" "$adr_file" 2>/dev/null \
     || grep -qiE "${QUOTE_RE}\bDraft\b" "$adr_file" 2>/dev/null; then
    DRAFT_ADRS+=("$(basename "$adr_file")")
  elif grep -qiE "${TABLE_RE}\bFIRM\b" "$adr_file" 2>/dev/null \
       || grep -qiE "${QUOTE_RE}\bFIRM\b" "$adr_file" 2>/dev/null; then
    FIRM_ADRS+=("$(basename "$adr_file")")
  elif grep -qiE "${TABLE_RE}\bRetrospective\b" "$adr_file" 2>/dev/null \
       || grep -qiE "${QUOTE_RE}\bRetrospective\b" "$adr_file" 2>/dev/null; then
    RETRO_ADRS+=("$(basename "$adr_file")")
  elif grep -qiE "${TABLE_RE}\bParked\b" "$adr_file" 2>/dev/null \
       || grep -qiE "${QUOTE_RE}\bParked\b" "$adr_file" 2>/dev/null; then
    PARKED_ADRS+=("$(basename "$adr_file")")
  fi
done < <(find "$ADR_DIR" \( -name "ADR-*.md" -o -name "adr-*.md" -o -name "[0-9][0-9][0-9]-*.md" \) ! -name "000-template.md" 2>/dev/null | sort)

for f in ${FIRM_ADRS[@]+"${FIRM_ADRS[@]}"}; do
  echo "⚠️  FIRM ADR:$f — 允許 commit,需附 Verification Evidence(A3.2)"
done

for f in ${RETRO_ADRS[@]+"${RETRO_ADRS[@]}"}; do
  echo "⚠️  Retrospective ADR:$f — 允許 commit;決策列的證據鏈由 retrospective-evidence 檢查"
done

for f in ${PARKED_ADRS[@]+"${PARKED_ADRS[@]}"}; do
  echo "⏸  Parked ADR:$f — 允許 commit;擱置中非在途,復活時改回 Draft 即恢復硬擋"
done

if [ "${#DRAFT_ADRS[@]}" -gt 0 ]; then
  # 變更集只在這裡才算:Draft 不在冊時本支一個 git 呼叫都不發,那條路徑逐位元組
  # 與 #1179 之前相同(ADR 全為 Accepted 的 repo 不因本票多一次 diff)。
  OFFENDERS=""
  OFFENDER_N=0
  # 列舉上限:gate 的輸出會進 CI log 與 job summary,一個幾百檔的範圍(消費端第一次
  # onboard 即此形)會把整頁洗掉。**上限不靜默**——總數照印,只有枚舉被截。
  OFFENDER_CAP=20
  if _changeset; then
    while IFS= read -r _p; do
      [ -n "$_p" ] || continue
      if ! _doc_only_path "$_p"; then
        OFFENDER_N=$((OFFENDER_N + 1))
        [ "$OFFENDER_N" -le "$OFFENDER_CAP" ] && OFFENDERS="${OFFENDERS}${OFFENDERS:+、}$_p"
      fi
    done <<< "$CS_PATHS"
    if [ "$OFFENDER_N" -eq 0 ]; then
      echo "✅ adr-draft: Draft ADR 在冊(${DRAFT_ADRS[*]}),但這一次的變更集只動文件,放行(模式:${CS_MODE};白名單:${ASP_ADR_DRAFT_DOC_ONLY[*]})"
      exit 0
    fi
  fi
  for f in "${DRAFT_ADRS[@]}"; do
    echo "❌ Draft ADR:$f — ADR 未定案禁止實作(鐵則 A3.1),定案或改 status 後再 commit"
  done
  if [ "$OFFENDER_N" -gt 0 ]; then
    _more=""
    [ "$OFFENDER_N" -gt "$OFFENDER_CAP" ] \
      && _more="(只列前 ${OFFENDER_CAP} 條,共 ${OFFENDER_N} 條)"
    echo "   └ 這一次的變更集含白名單外的路徑(模式:${CS_MODE};${OFFENDER_N} 條)${_more}:${OFFENDERS}"
  else
    echo "   └ 變更集算不出來,照舊擋(fail-closed,#583):${CS_WHY}"
  fi
  exit 1
fi
exit 0
