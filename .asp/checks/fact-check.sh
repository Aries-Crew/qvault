#!/usr/bin/env bash
# .asp/checks/fact-check.sh — 外部事實查證記錄的 gate 化(asp-gate.yaml id: fact-check)
#
# 動機(issue #279):鐵則四「外部事實一律先驗證再寫入」是全機最高頻的 ASP 行為
# (72 份 `.asp-fact-check.md`),卻完全由散文支撐——無腳本、無 hook,而
# `~/.claude/CLAUDE.md` 點名的 `asp-fact-verify` skill 已於 v4.2 移除:規則指向
# 不存在之物。本檢查把「記錄本身可機械驗的部分」接上 gate。
#
# 三層漸進(ADR-002 決策 7):
#   層 1 blocker:`.asp-fact-check.md` 在,但五欄表格格式損壞(欄數/日期欄)
#   層 2 warning:查證列日期逾 N 天(預設 180)——事實會過期,記錄不會自己知道
#   層 3 warning:diff 觸碰依賴檔 / 第三方 action / pin SHA / 外部 URL,
#                 但本次沒有新增任何查證列
#
# 層 3 取 warning 起步,比照 `sast-opengrep`(asp-gate.yaml)。記取 #107 教訓:
# **「這次該不該查證」本質是語意判斷,gate 只能驗近似**——依賴檔改了卻沒新增
# 查證列,可能是查證早就做過(前次記錄仍有效),也可能是真的沒查。近似判定當
# blocker 會製造「為了過閘而補假列」的反向誘因,那比沒有檢查更糟。起步只讓它
# 可見;要升 blocker 得先有連續綠的實績,同 sast-opengrep 的升級路徑。
#
# 用法:fact-check.sh [repo 根目錄]
#   缺參數取 ${ASP_GATE_PROJ:-.};無 `.asp-fact-check.md` → exit 200(skip 契約)。
#   層 1 命中 → exit 1;只有層 2/層 3 命中 → 印 ⚠️ 但 exit 0。
#
# 環境變數:
#   ASP_FACT_CHECK_MAX_AGE_DAYS  層 2 門檻天數(預設 180)
#   ASP_FACT_CHECK_NOW           層 2 的「今天」(YYYY-MM-DD),供測試釘死時間
#   ASP_FACT_CHECK_STALE_EXIT    層 2 命中時的退出碼(預設 0 = gate 行為不變)
#
# `ASP_FACT_CHECK_STALE_EXIT` 的用途(#64 S14):同一項語意在 gate 與 L0 cron 兩處
# 的**訊號強度**不同——gate 是打字當下的提醒(近似判定當 blocker 會誘發補假列,
# 見上方層 2/3 的取捨),cron 是「沒有人在鍵盤前」的紅旗,該紅就紅。訊號強度是
# 情境參數,判定不是:什麼算逾期、逾期的是哪幾列,仍只有這一份實作(決策 10)。
# 排程呼叫端為 `asp audit fact-check`,它設 3 並只讀退出碼、不 grep 本檔的散文。
#
# 已知上限(裁定記帳,寫在這裡而不是 commit 訊息裡):
#   - 層 1 只驗**形狀**(欄數、日期欄可解析),驗不了「這列的內容是真的」——
#     那需要重跑查證來源,屬 nightly/cron 家族,且多數來源要網路與憑證。
#   - 層 3 的觸發判定是近似:內容型的外部事實(讀了一篇文件就寫進 ADR)不碰
#     依賴檔也不帶 URL,本檢查看不見。買的是「防低努力/半無意」,不是防蓄意。
set -u

ROOT="${1:-${ASP_GATE_PROJ:-.}}"
DOC_REL=".asp-fact-check.md"
DOC="$ROOT/$DOC_REL"

if [ ! -f "$DOC" ]; then
  echo "⏭  fact-check: 無 $DOC_REL($DOC),略過"
  exit 200
fi

MAX_AGE="${ASP_FACT_CHECK_MAX_AGE_DAYS:-180}"
FAIL=0
WARN=0

# 事實點摘要印出來時的截斷上限,單位是**字元**(見 utf8_head)。
LABEL_MAX_CHARS=40

# ── 層 1:五欄表格形狀 ────────────────────────────────────────────
# 「事實表」= 表頭含「日期」欄的表格。以此辨識而非「檔內第一張表」:記錄檔容許
# 前面有說明性的小表,而表頭被改壞到連「日期」都不見時,下方的 found_fact=0
# 分支照樣紅——辨識條件放寬不等於漏接。
DATES=""          # 每列一筆:<YYYY-MM-DD><TAB><事實點摘要>
found_fact=0
in_tab=0          # 0=表外 1=已見表頭待分隔列 2=表身
is_fact=0
hdr_line=0
lineno=0

# 欄數:去掉起訖的 `|` 後數剩下的分隔符。逃脫的 `\|` 先換成 US 控制碼,
# 否則「聲稱值」欄裡的 regex(如 `sk-(proj\|svcacct)-`)會被當成多切一欄。
cells_of() {
  local s="$1" inner n
  s="${s//\\|/$'\037'}"
  inner="${s#|}"
  inner="${inner%|}"
  n="$(printf '%s' "$inner" | tr -cd '|' | wc -c)"
  printf '%s' "$((n + 1))"
}

last_cell_of() {
  local s="$1" inner
  s="${s//\\|/$'\037'}"
  inner="${s#|}"
  inner="${inner%|}"
  inner="${inner##*|}"
  inner="${inner#"${inner%%[![:space:]]*}"}"
  inner="${inner%"${inner##*[![:space:]]}"}"
  printf '%s' "$inner"
}

# 取前 N 個**字元**(UTF-8 字元邊界對齊);不足 N 個就全給。
#
# #729:這裡原本是 `printf '%.40s'`,而 bash 的精度以**位元組**計——中文一字
# 3 位元組,截在第 40 位元組上必切進某個字元中間,輸出即**非法 UTF-8**。兩條路
# 經過它,後果不同(PR #738 複審更正了初版「逾期 → broker 崩」的說法):
#   - 層 2 的逾期清單:只有「有列逾期」時才走到(本 repo 到最舊查證列 +181 天
#     才第一次走到)。它 exit 0,在 gate 裡被 `run_check` 丟掉,**到不了** broker;
#     炸的是**直接**以嚴格解碼讀本檢查輸出的人(本 repo 的測試即此形)。
#   - 層 1 的錯誤訊息(欄數 / 日期欄不合):exit 1,gate 照樣透傳——受檢工作卷裡
#     一列格式錯、首欄又是長中文,**任何一天**都會讓 broker 以嚴格解碼讀 gate
#     輸出時丟 `UnicodeDecodeError`(不在它的 except 元組裡,沒人接的 traceback,
#     #725 同族)。
#
# 自己掃 UTF-8 的續接位元組(0x80–0xBF)找字元邊界,而**不**靠 `${s:0:N}` 的字元
# 語意:後者只在 locale 是 UTF-8 時才成立,而 systemd 服務的現場沒有 LANG
# (gate 由 broker 起,environment 不帶 locale)。這裡**明示** LC_ALL=C 取位元組
# 語意,判定因此與環境 locale 無關——同一份記錄檔在哪裡跑都切在同一個位置。
#
# 寬度語意:上限仍是 `LABEL_MAX_CHARS`,單位由位元組改為字元,人讀的那一行仍是
# 「摘要的前 N 個字」(純 ASCII 的摘要逐位元組不變)。
#
# 已知邊界:來源**自己**就非法時(續接位元組落在字元起頭)原樣透傳、不計數——
# 本函式治的是「截斷造出來的非法序列」,不是「記錄檔本身壞了」;後者的兜底在讀
# gate 輸出的那一側(`broker.decode_check_output`,縱深的第二層)。
utf8_head() {
  local max="$1" s="$2" i=0 n=0 b
  # 位元組語意;`local` 的賦值即刻生效,函式返回時還原(bash 對 LC_* 有特殊處理)
  local LC_ALL=C LANG=C
  while [ "$i" -lt "${#s}" ]; do
    b="${s:i:1}"
    case "$b" in
      [$'\x80'-$'\xbf']) ;;            # 續接位元組:跟著前一個字元走,不計數
      *)
        [ "$n" -lt "$max" ] || break   # 下一個字元會超出上限 → 切在這個邊界上
        n=$((n + 1))
        ;;
    esac
    i=$((i + 1))
  done
  printf '%s' "${s:0:i}"
}

first_cell_of() {
  local s="$1" inner
  s="${s//\\|/$'\037'}"
  inner="${s#|}"
  inner="${inner%%|*}"
  inner="${inner#"${inner%%[![:space:]]*}"}"
  inner="${inner%"${inner##*[![:space:]]}"}"
  utf8_head "$LABEL_MAX_CHARS" "$inner"
}

is_separator() {
  # 分隔列:欄內只有 `-`、`:` 與空白,且至少一個 `-`
  case "$1" in *-*) ;; *) return 1 ;; esac
  [ -z "$(printf '%s' "$1" | tr -d ' \t:|-')" ]
}

while IFS= read -r raw || [ -n "$raw" ]; do
  lineno=$((lineno + 1))
  line="${raw#"${raw%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"

  case "$line" in
    '|'*) ;;
    *)
      if [ "$in_tab" = 1 ] && [ "$is_fact" = 1 ]; then
        echo "❌ fact-check: $DOC_REL:$hdr_line 表頭下方缺分隔列(\`|---|\`),表格不成立"
        FAIL=1
      fi
      in_tab=0
      is_fact=0
      continue
      ;;
  esac

  n="$(cells_of "$line")"

  if [ "$in_tab" = 0 ]; then
    in_tab=1
    hdr_line=$lineno
    is_fact=0
    case "$line" in *日期*) is_fact=1 ;; esac
    if [ "$is_fact" = 1 ]; then
      found_fact=1
      if [ "$n" -ne 5 ]; then
        echo "❌ fact-check: $DOC_REL:$lineno 查證表表頭為 $n 欄,應為五欄(事實點/聲稱值/驗證來源/驗證結果/日期)"
        FAIL=1
      fi
    fi
    continue
  fi

  if [ "$in_tab" = 1 ]; then
    in_tab=2
    if is_separator "$line"; then
      if [ "$is_fact" = 1 ] && [ "$n" -ne 5 ]; then
        echo "❌ fact-check: $DOC_REL:$lineno 分隔列為 $n 欄,與五欄表頭不符"
        FAIL=1
      fi
      continue
    fi
    if [ "$is_fact" = 1 ]; then
      echo "❌ fact-check: $DOC_REL:$lineno 表頭下方缺分隔列(\`|---|\`),表格不成立"
      FAIL=1
    fi
    # 不 continue:這一列同時是表身第一列,照表身規則驗下去
  fi

  [ "$is_fact" = 1 ] || continue

  if [ "$n" -ne 5 ]; then
    echo "❌ fact-check: $DOC_REL:$lineno 查證列為 $n 欄,應為五欄:$(first_cell_of "$line")"
    FAIL=1
    continue
  fi
  d="$(last_cell_of "$line")"
  case "$d" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *)
      echo "❌ fact-check: $DOC_REL:$lineno 日期欄非 YYYY-MM-DD(得「$d」):$(first_cell_of "$line")"
      FAIL=1
      continue
      ;;
  esac
  DATES="${DATES}${d}	$(first_cell_of "$line")
"
done < "$DOC"

if [ "$in_tab" = 1 ] && [ "$is_fact" = 1 ]; then
  echo "❌ fact-check: $DOC_REL:$hdr_line 表頭下方缺分隔列(\`|---|\`),表格不成立"
  FAIL=1
fi

if [ "$found_fact" -eq 0 ]; then
  # 檔在、卻找不到任何帶「日期」欄的表 = 記錄形態壞掉(或被改成散文)。
  # 這是最該紅的一種「格式損壞」:看起來有記錄,實際上機械讀不到任何一列。
  echo "❌ fact-check: $DOC_REL 找不到五欄查證表(表頭需含「日期」欄)"
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  echo "   格式為機械可讀的前提:五欄 | 事實點 | 聲稱值 | 驗證來源 | 驗證結果 | 日期 |,日期為 YYYY-MM-DD"
  exit 1
fi

ROWS="$(printf '%s' "$DATES" | grep -c . || true)"

# ── 層 2:查證列過期 ──────────────────────────────────────────────
NOW_EPOCH=""
if now_raw="$(date -u -d "${ASP_FACT_CHECK_NOW:-now}" +%s 2>/dev/null)"; then
  NOW_EPOCH="$now_raw"
fi

STALE=""
STALE_N=0
if [ -n "$NOW_EPOCH" ] && [ -n "$DATES" ]; then
  while IFS="$(printf '\t')" read -r d label; do
    [ -n "$d" ] || continue
    then_epoch="$(date -u -d "$d" +%s 2>/dev/null || true)"
    [ -n "$then_epoch" ] || continue
    age=$(((NOW_EPOCH - then_epoch) / 86400))
    if [ "$age" -gt "$MAX_AGE" ]; then
      STALE_N=$((STALE_N + 1))
      STALE="${STALE}    $d(逾 $age 天):$label
"
    fi
  done <<EOF
$DATES
EOF
fi

STALE_EXIT="${ASP_FACT_CHECK_STALE_EXIT:-0}"
STALE_HIT=0
if [ "$STALE_N" -gt 0 ]; then
  echo "⚠️  fact-check: $STALE_N 列查證逾 $MAX_AGE 天——外部事實會過期,記錄不會自己知道"
  printf '%s' "$STALE"
  echo "   → 重跑該列的驗證來源後更新日期;已不適用者標記作廢並註明原因"
  WARN=$((WARN + 1))
  STALE_HIT=1
fi

# ── 層 3:diff 觸碰外部事實面,卻沒有新增查證列 ──────────────────
# 變更集來源與 test-mutex 同一套(staged → 宣告的 base 範圍 → 無),差別在:此處取不到
# 變更集只讓層 3 靜默略過,層 1/層 2 仍已判定完畢。base 的判定本體在
# `.asp/lib/gate-base.sh`(#851:修前只認 `GITHUB_BASE_REF`,broker 代發路徑上層 3 恆略過)。
_GB="$(dirname "${BASH_SOURCE[0]}")/../lib/gate-base.sh"
if [ -f "$_GB" ]; then
  # shellcheck source=../lib/gate-base.sh
  . "$_GB"
else
  # vendoring 不完整:退回只認 GITHUB_BASE_REF(理由見 gate-base.sh 檔頭)。
  echo "⚠️  fact-check: 缺 .asp/lib/gate-base.sh(vendoring 不完整),只認 GITHUB_BASE_REF" >&2
  asp_gate_base() {
    ASP_BASE_REF=""; ASP_BASE_DECL="${GITHUB_BASE_REF:-}"; ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
    [ -n "$ASP_BASE_DECL" ] || return 2
    git -C "${1:-.}" rev-parse --verify --quiet "origin/${ASP_BASE_DECL}^{commit}" >/dev/null 2>&1 || return 1
    ASP_BASE_REF="origin/$ASP_BASE_DECL"
  }
fi
DIFFARGS=""
MODE=""
# #880:broker 代發時不看 index(同 test-mutex:worker 留一個 staged 檔就能跳過範圍)。
if [ -z "${ASP_GATE_BASE_SHA:-}" ] \
   && [ -n "$(git -C "$ROOT" diff --staged --name-only 2>/dev/null || true)" ]; then
  DIFFARGS="--staged"
  MODE="staged"
elif asp_gate_base "$ROOT"; then
  DIFFARGS="${ASP_BASE_REF}...HEAD"
  MODE="ci-range"
fi

if [ -n "$DIFFARGS" ]; then
  NAMES="$(git -C "$ROOT" diff "$DIFFARGS" --name-only 2>/dev/null || true)"
  # 排除記錄檔自己:補一列記錄本身帶 URL,自觸發會讓「補記錄」反而換來警示,
  # 誘因整個反過來。另排除渲染物 header 的 `source sha256:` 與 `renderer sha256:`
  # (#605 第二個錨點)——兩者都是渲染器自己算出來的 64 位 hex,每次改檢查清單 /
  # 改渲染器必變,不是外部事實;不排掉的話 pin SHA 觸發會在每一次 render 後空放一槍。
  ADDED="$(git -C "$ROOT" diff "$DIFFARGS" -U0 -- . ":(exclude)$DOC_REL" 2>/dev/null |
    grep '^+' | grep -v '^+++ ' | grep -vE '(source|renderer) sha256:' || true)"

  TRIGGERS=""
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$(basename -- "$p")" in
      pyproject.toml | uv.lock | poetry.lock | requirements.txt | requirements-*.txt | \
        package.json | package-lock.json | pnpm-lock.yaml | yarn.lock | \
        go.mod | go.sum | Cargo.toml | Cargo.lock | Gemfile | Gemfile.lock | \
        Dockerfile | *.Dockerfile)
        TRIGGERS="${TRIGGERS}    依賴檔:$p
" ;;
    esac
  done <<EOF
$NAMES
EOF

  if printf '%s' "$ADDED" | grep -qE '^\+.*uses:[[:space:]]*[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@'; then
    TRIGGERS="${TRIGGERS}    第三方 action(uses: …@…)
"
  fi
  if printf '%s' "$ADDED" | grep -qE '^\+.*([0-9a-f]{40}|sha256:[0-9a-f]{64})'; then
    TRIGGERS="${TRIGGERS}    pin SHA(40 位 commit 或 sha256 digest)
"
  fi
  if printf '%s' "$ADDED" | grep -qE '^\+.*https?://'; then
    TRIGGERS="${TRIGGERS}    外部 URL
"
  fi

  if [ -n "$TRIGGERS" ]; then
    NEW_ROWS="$(git -C "$ROOT" diff "$DIFFARGS" -- "$DOC_REL" 2>/dev/null |
      grep -cE '^\+\|.*[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]*\|?[[:space:]]*$' || true)"
    if [ "${NEW_ROWS:-0}" -eq 0 ]; then
      echo "⚠️  fact-check: 本次變更觸碰外部事實面,但 $DOC_REL 無新增查證列($MODE)"
      printf '%s' "$TRIGGERS"
      echo "   → 已查證過(前次記錄仍有效)請忽略;否則先驗證再寫入,並補一列記錄(鐵則四)"
      WARN=$((WARN + 1))
    fi
  fi
fi

if [ "$WARN" -eq 0 ]; then
  echo "✅ fact-check: $DOC_REL 五欄格式完整($ROWS 列查證,無逾 $MAX_AGE 天者)"
fi

# 層 3 永不抬碼:它是**近似**判定(見檔頭已知上限),而近似判定當紅旗會製造
# 「補假列換綠燈」的反向誘因——那比沒有檢查更糟。抬的只有層 2,它是確定性的
# 日期比較。
if [ "$STALE_HIT" -eq 1 ] && [ "$STALE_EXIT" != "0" ]; then
  exit "$STALE_EXIT"
fi
exit 0
