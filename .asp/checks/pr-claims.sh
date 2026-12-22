#!/usr/bin/env bash
# .asp/checks/pr-claims.sh — PR 描述裡**宣稱**的那幾句,機器對得起來的那一半
# (asp-gate.yaml id: pr-claims,#885)
#
# ## 為什麼有這一格
#
# 同一類 review 意見在至少 4 張 PR 的複審裡重複出現(`.asp/pr/852.md:69`、
# `868.md:66`、`876.md:56-57`、`878.md:49`):PR 描述引的測試名不在樹上、
# `檔案:行號` 對不上。準則 §5「同一句 review 意見出現第二次,就把它變成自動檢查」。
# 判的是 `doc-claims`(審查規範的七個條目之一)**可機械化的那一半**;要讀懂碼才
# 判得出的那一半仍由 reviewer 承(`skills/asp-review-standards/SKILL.md`)。
#
# ## 判定範圍:**這一次變更集裡的** `.asp/pr/*.md`
#
# `.asp/pr/*.md` 是 append-only 的歷史紀錄:#852 那份描述的是**當時**的 `tests/`,
# 之後任何改名、刪測試、重排行號都會讓它對不上,而沒有人做錯事——改歷史 PR 紀錄
# 本身就是造假。實證:`.asp/pr/683.md` 逐字寫「`test_no_existing_test_file_was_touched`
# 換成兩支不隨 base 漂的」,那句話是**真的**,而那支測試確實已不在樹上。
# 故受檢面 = 變更集內新增/修改的那幾份(比照 `python-lint` 的「只掃改到的檔」;
# asp-gate.yaml 對那一格逐字記著人裁 2026-10-08「掃全庫的 blocker 會讓它們之後
# 每張 worker 票都擋在舊碼上」)。**歷史檔不回填**(比照 #182/#203 的相容讀取)。
# 一份 md 與它描述的碼同一個 commit,行號的比對因此才成立。
#
# 範圍來源(base 判定在 `.asp/lib/gate-base.sh`,與 python-lint / gitleaks 同一份):
#   1. 宣告了 base(broker 的 ASP_GATE_BASE_SHA / ASP_GATE_BASE 優先,CI 的
#      GITHUB_BASE_REF 次之)→ `<base>...HEAD` 內新增/修改的 `.asp/pr/*.md`,
#      **內容取 HEAD 的 git 物件**
#   2. 宣告了 base 卻解不出 → 判出(說出是判不出來,不冒充零命中)
#   3. 沒宣告 base、有 staged → staged 的那幾份,內容取 index 的 git 物件
#   4. 都沒有 → **skip 200**(沒跑)。這裡刻意不退回掃全庫:全庫 = 145 份歷史
#      紀錄,那份清單永遠修不完,而 warning 級的噪音是 #107 那一課的另一面
#      (補假列是一種反應,學會忽略整格是另一種)
#   `ASP_PR_CLAIMS_ALL=1` 時改掃樹上全部 `.asp/pr/*.md`——**只給量數字用**
#   (AC-3 要的那個命中數);形制原同 `rule-hits-reconcile` 的 `ASP_RULE_HITS_ALL`,
#   該支已隨 ADR-004 決策 5 刪除(#1815)。
#
# ## 引用文法(AC-1):只認反引號包起來的 token
#
# 2026-10-13 在 develop 上實跑過 naive 形:145 份 md 擷到 2201 個相異 `test_*`,
# 其中 305 個在 `tests/` 找不到 `def`,而扣掉三類機械性假命中(測試**檔名**、
# 斷行/省略造成的**真 def 前綴**、`pytest_configure` 這種**無詞界子串**)之後只剩
# 幾十個——照字面實作約八成是假命中。故文法寫死五條:
#   ① 詞界:token 前一個字元不得是 `[A-Za-z0-9_]`(擋 `pytest_configure` →
#      `test_configure`、`.pytest_cache` → `test_cache`)
#   ② 排除 code fence 與引用塊(md 會原文引 log 與票文,那些不是作者的宣稱)
#   ③ 只認反引號 code span 內的 token(含 span 內的 `tests/x.py::test_y` 形;
#      裸寫在散文裡的 node-id 不擷取)。code span 是寫的人刻意加的標記,而這一格
#      要的正是「有人刻意宣稱了這一支」
#   ④ 參數化形 `test_x[case]` 去括號再比
#   ⑤ 比對端 = `tests/` 內**任何縮排**的 `def test_<name>` / `async def`
#      (class 內的方法與參數化的本體都算得到)
# 另外兩類**不判、只記數**:token 等於某支測試**檔名**的 stem(`tests/test_x.py`
# 的 `test_x`),以及 token 是某個真 def 的**前綴**(散文把長測試名斷行或以 `…`
# 省略,naive regex 擷到半截)。
#
# ## `檔案:行號`(AC-2):只判指向本樹的路徑
#
# `.asp/pr/*.md` 會引**別的 repo** 的路徑(消費端 `astroicers/security-weekly-mcp`、
# Augur、上游 `actions/runner` 的 `src/Runner.Listener/…`),也會引裸檔名
# (`runtime.py:11144` 這種錨點)與家目錄路徑(`~/.claude/CLAUDE.md:45`)。那些在
# 本樹上永遠不存在,判出來是雜訊,故「指向本樹」取**所在目錄**為判準:
#   * 帶 `/` 的 → **它的所在目錄必須在本樹上**,否則不判(別的 repo 的路徑、
#     以及早已不存在的舊版面;2026-10-13 全史實測:3 筆路徑命中裡 2 筆是上游
#     `actions/runner` 的檔、1 筆是 `.asp/scripts/` 這個早已搬掉的目錄)
#   * 不帶 `/` 的 → 必須是樹根上的既有檔,否則不判(裸檔名不是路徑宣稱)
#   * 判三種:**所在目錄在而該檔不在**樹上、檔在而**行號超出檔案行數**、
#     以及**第 0 行**(`:0`、`:00`——行號自 1 起算,第 0 行不存在;#955 複審)
#   * 範圍形 `x.py:56-57` 取較大的那一端
#   * 判出的訊息印 **md 裡的原始寫法**(`:0099` 印成 `:0099`),不印去前導零後的
#     值:比位數要去零(`:0000000008` 是第 8 行),而印去零後的值會讓人拿訊息
#     回頭搜尋 md 原文時對不上(#955 複審)
# 不判的那幾筆**計數後報出來**(不靜默丟掉):靜默的過濾與「沒有」長得一樣。
# 已知邊界(誠實記):消費端的路徑若與本樹的目錄**逐段**相同,本格會把它當成本樹
# 的宣稱而判出。範圍限在變更集內 + severity: warning 是這一條的配套。
# 另一條已知邊界:擷取 regex 要求路徑帶副檔名,`Makefile:12`、`Dockerfile:3` 這類
# 無副檔名的宣稱**不擷取**(放寬會讓 `foo:1` 這類散文錨點大量進來)。
#
# ## 退出碼
#   0   —— 範圍內的宣稱逐句對得上(或範圍內沒有 `.asp/pr/*.md`)
#   1   —— 有對不上的宣稱;或宣告了 base 卻解不出(判不出就說判不出)
#   200 —— 沒宣告 base 也沒有 staged(沒跑,不冒充通過)
#   201 —— 沒有對不上的,但有一部分判不出:範圍內的 md 有讀不到的(連結、取不到
#          物件),或引用了測試名而取不到 def 清單。ci.sh 對 201 顯示 ⚠️ 並透傳輸出;
#          回 0 的話 ci.sh 只印 ✅ 而丟掉「整道不判」那幾行,判不出就成了看不見
set -u

PROJ="${ASP_GATE_PROJ:-.}"
PR_DIR=".asp/pr"

LIST="$(mktemp)"
RECS="$(mktemp)"
DEFS="$(mktemp)"
STEMS="$(mktemp)"
TREE_FILES="$(mktemp)"
BLOB="$(mktemp)"
trap 'rm -f "$LIST" "$RECS" "$DEFS" "$STEMS" "$TREE_FILES" "$BLOB"' EXIT

# ── 範圍判定 ────────────────────────────────────────────────────────────────
_GB="$(dirname "${BASH_SOURCE[0]}")/../lib/gate-base.sh"
if [ -f "$_GB" ]; then
  # shellcheck source=../lib/gate-base.sh
  . "$_GB"
else
  # vendoring 不完整:退回只認 GITHUB_BASE_REF(理由見 gate-base.sh 檔頭)。
  echo "⚠️  pr-claims: 缺 .asp/lib/gate-base.sh(vendoring 不完整),只認 GITHUB_BASE_REF" >&2
  asp_gate_base() {
    ASP_BASE_REF=""; ASP_BASE_DECL="${GITHUB_BASE_REF:-}"; ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
    [ -n "$ASP_BASE_DECL" ] || return 2
    git -C "${1:-.}" rev-parse --verify --quiet "origin/${ASP_BASE_DECL}^{commit}" >/dev/null 2>&1 || return 1
    ASP_BASE_REF="origin/$ASP_BASE_DECL"
  }
fi

# REV 為空 = 比對端取 index;否則取該 tree-ish。
REV="HEAD"
if [ -n "${ASP_PR_CLAIMS_ALL:-}" ]; then
  SCOPE="樹上全部 ${PR_DIR}/*.md(ASP_PR_CLAIMS_ALL=1;只給量數字用)"
  if ! git -C "$PROJ" ls-tree -r -z --name-only HEAD -- "$PR_DIR" >"$LIST" 2>/dev/null; then
    echo "⚠️  pr-claims: 列不出 ${PR_DIR}(git ls-tree 失敗)"
    exit 1
  fi
else
  asp_gate_base "$PROJ"
  case $? in
    0)
      SCOPE="${ASP_BASE_REF}...HEAD(來源:${ASP_BASE_FROM})"
      if ! git -C "$PROJ" diff -z --name-only --diff-filter=ACMRT \
          "${ASP_BASE_REF}...HEAD" -- "$PR_DIR" >"$LIST" 2>/dev/null; then
        echo "⚠️  pr-claims: 算不出 ${SCOPE} 的變更集(git diff 失敗;沒有共同祖先?)"
        echo "   判不出就說判不出:這一輪對 PR 描述的宣稱什麼都沒保證"
        exit 1
      fi
      ;;
    1)
      echo "⚠️  pr-claims: 宣告了 base(${ASP_BASE_FROM}=${ASP_BASE_DECL})卻解不出 ref——算不出這一次的變更集"
      echo "   判不出就說判不出:這一輪對 PR 描述的宣稱什麼都沒保證"
      exit 1
      ;;
    *)
      if [ -n "$(git -C "$PROJ" diff --staged --name-only 2>/dev/null || true)" ]; then
        SCOPE="staged"
        REV=""
        if ! git -C "$PROJ" diff --staged -z --name-only --diff-filter=ACMRT \
            -- "$PR_DIR" >"$LIST" 2>/dev/null; then
          echo "⚠️  pr-claims: 算不出 staged 的變更集(git diff 失敗)"
          exit 1
        fi
      else
        echo "⏭  pr-claims: 沒宣告 base 也沒有 staged 變更,略過——判定範圍是**變更集內**的 ${PR_DIR}/*.md"
        echo "   (全庫 = append-only 的歷史紀錄,拿它對今天的樹問話會長出一份永遠修不完的清單;"
        echo "    要量那個數:ASP_PR_CLAIMS_ALL=1)"
        exit 200
      fi
      ;;
  esac
fi

mapfile -t -d '' FILES <"$LIST"
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "✅ pr-claims: 變更集沒有 ${PR_DIR}/*.md($SCOPE)"
  exit 0
fi

# ── 比對端:樹上的測試 def、測試檔名 stem、樹上的檔案清單 ────────────────────
DEF_RE='^[[:space:]]*(async[[:space:]]+)?def[[:space:]]+test_[A-Za-z0-9_]+'
if [ -n "$REV" ]; then
  git -C "$PROJ" grep -h -E "$DEF_RE" "$REV" -- 'tests/' 2>/dev/null \
    | sed -E 's/.*def[[:space:]]+(test_[A-Za-z0-9_]+).*/\1/' | sort -u >"$DEFS"
  git -C "$PROJ" ls-tree -r --name-only "$REV" >"$TREE_FILES" 2>/dev/null
else
  git -C "$PROJ" grep -h --cached -E "$DEF_RE" -- 'tests/' 2>/dev/null \
    | sed -E 's/.*def[[:space:]]+(test_[A-Za-z0-9_]+).*/\1/' | sort -u >"$DEFS"
  git -C "$PROJ" ls-files >"$TREE_FILES" 2>/dev/null
fi
if [ ! -s "$TREE_FILES" ]; then
  echo "⚠️  pr-claims: 取不到比對端(${REV:-index} 上的檔案清單為空)"
  echo "   判不出就說判不出:這一輪對 PR 描述的宣稱什麼都沒保證"
  exit 1
fi
# 測試**檔名**的 stem:`tests/` 底下任何 `test_*` 檔,**不限副檔名**——
# `tests/test_gate_schema.sh`(bash 側的 smoke)與 `tests/test_x.py` 同樣會被散文引用,
# 只認 `.py` 的話前者會被判成一支不存在的函式(實測於本票自己的 PR 描述上)。
sed -nE -e 's#^tests/(.*/)?(test_[A-Za-z0-9_]+)\.[A-Za-z0-9]+$#\2#p' \
        -e 's#^tests/(.*/)?(test_[A-Za-z0-9_]+)$#\2#p' "$TREE_FILES" | sort -u >"$STEMS"

declare -A IS_DEF=() IS_STEM=() IN_TREE=() IS_DIR=() NLINES=()
while read -r n; do IS_DEF["$n"]=1; done <"$DEFS"
while read -r n; do IS_STEM["$n"]=1; done <"$STEMS"
while read -r p; do
  IN_TREE["$p"]=1
  d="$p"
  while [ "$d" != "${d%/*}" ]; do   # 逐層祖先目錄都進集合
    d="${d%/*}"
    [ -n "${IS_DIR[$d]+x}" ] && break
    IS_DIR["$d"]=1
  done
done <"$TREE_FILES"

# ── 擷取:逐份 md 餵進同一支 awk,輸出正規化紀錄 ──────────────────────────────
#
# 兩種紀錄(TAB 分隔):
#   T <md> <行號> <test token>
#   P <md> <行號> <路徑> <行號宣稱>
# awk 只做**擷取**,不做比對:比對要查 git 物件與檔案清單,留在 bash 這一側,
# 兩件事混在一支 awk 裡的話,「擷取錯了」與「比對錯了」分不出來。
EXTRACT='
function note(kind, a, b) { printf "%s\t%s\t%d\t%s\t%s\n", kind, MD, FNR, a, b }
{
  line = $0
  if (line ~ /^[ \t]*>/) next                       # 引用塊:不是作者的宣稱
  if (line ~ /^[ \t]*(```|~~~)/) { fence = !fence; next }
  if (fence) next                                   # code fence:原文引來的 log / 票文
  n = split(line, part, "`")
  for (i = 2; i <= n; i += 2) {                      # 偶數段 = 反引號之間
    span = part[i]

    s = span                                         # ① test token
    while (match(s, /test_[A-Za-z0-9_]+/)) {
      st = RSTART; len = RLENGTH
      pre = (st == 1) ? "" : substr(s, st - 1, 1)
      if (pre !~ /[A-Za-z0-9_]/) note("T", substr(s, st, len), "")
      s = substr(s, st + len)
    }

    t = span                                         # ② 檔案:行號
    while (match(t, /[.A-Za-z0-9_][A-Za-z0-9_.\/-]*\.[A-Za-z0-9_-]+:[0-9]+(-[0-9]+)?/)) {
      st = RSTART; len = RLENGTH
      pre = (st == 1) ? "" : substr(t, st - 1, 1)
      ref = substr(t, st, len)
      t = substr(t, st + len)
      if (pre ~ /[A-Za-z0-9_\/~.-]/) continue        # 詞界:家目錄形與路徑中段不算起點
      cut = index(ref, ":")
      path = substr(ref, 1, cut - 1)
      claim = substr(ref, cut + 1)
      if (match(claim, /-[0-9]+$/))                  # 範圍形取較大的那一端
        claim = substr(claim, RSTART + 1)
      note("P", path, claim)
    }
  }
}'

MDS=0; UNREAD=0
for f in "${FILES[@]}"; do
  case "$f" in "$PR_DIR"/*.md) ;; *) continue ;; esac
  # 檔名原樣進 log 前去掉控制字元:含換行的檔名能在 Actions log 起一行
  # `::warning::` 偽造 annotation。比對與取物件仍用原名 `$f`。
  fs="$(printf '%s' "$f" | tr -d '\000-\037\177')"
  if [ -n "$REV" ]; then
    entry="$(git -C "$PROJ" ls-tree "$REV" -- ":(top,literal)$f")"   # <mode> blob <sha>\t<path>
    mode="${entry%% *}"; rest="${entry#* * }"; sha="${rest%%$'\t'*}"
  else
    entry="$(git -C "$PROJ" ls-files -s -- ":(top,literal)$f")"      # <mode> <sha> <stage>\t<path>
    mode="${entry%% *}"; rest="${entry#* }"; sha="${rest%% *}"
  fi
  case "$mode" in
    100644|100755) ;;
    120000)
      echo "⚠️  pr-claims: $fs 是連結(symlink)形態——不跟隨、不判(同 python-lint 對連結的處置)"
      UNREAD=$((UNREAD + 1)); continue ;;
    *)
      echo "⚠️  pr-claims: 取不到 $fs 的 git 物件(mode=${mode:-空})"
      UNREAD=$((UNREAD + 1)); continue ;;
  esac
  if ! git -C "$PROJ" cat-file blob "$sha" >"$BLOB" 2>/dev/null; then
    echo "⚠️  pr-claims: 取不到 $fs 的 blob($sha)"
    UNREAD=$((UNREAD + 1)); continue
  fi
  # 經環境變數傳名,不用 `awk -v`:`-v` 會解讀反斜線跳脫,字面的 `\r` 進 awk 後
  # 又變回真的控制字元(上面那道 tr 白濾)。ENVIRON 原樣取值。
  MD="$fs" awk 'BEGIN { MD = ENVIRON["MD"] }'"$EXTRACT" <"$BLOB" >>"$RECS"
  MDS=$((MDS + 1))
done

if [ "$MDS" -eq 0 ]; then
  if [ "$UNREAD" -gt 0 ]; then
    echo "⚠️  pr-claims: 變更集內 ${UNREAD} 份 ${PR_DIR}/*.md 讀不到(上面逐份點名)——判不出,不是對上($SCOPE)"
    exit 201
  fi
  echo "✅ pr-claims: 變更集沒有 ${PR_DIR}/*.md($SCOPE)"
  exit 0
fi

# ── 比對 ────────────────────────────────────────────────────────────────────
_line_count() {  # 路徑 → 該檔在受檢樹上的行數(含最後一行無換行者);快取
  local p="$1"
  if [ -z "${NLINES[$p]+x}" ]; then
    local n
    n="$(git -C "$PROJ" cat-file blob "${REV}:$p" 2>/dev/null \
      | awk 'END { print NR + 0 }')"
    # 取不到內容時回 0(= 下方判成「這一道不判」),不留空字串:空字串進 `[ -eq ]`
    # 會讓那一支算式出錯,而出錯的算式在 if 鏈上長得跟「沒超出」一樣(靜默 fail-open)。
    NLINES["$p"]="${n:-0}"
  fi
  printf '%s' "${NLINES[$p]}"
}

T_SEEN=0; T_OK=0; T_STEM=0; T_PREFIX=0
P_SEEN=0; P_OK=0; P_OFFTREE=0; P_UNJUDGED=0
FINDINGS=0
while IFS=$'\t' read -r kind md lineno a b; do
  case "$kind" in
    T)
      T_SEEN=$((T_SEEN + 1))
      if [ ! -s "$DEFS" ]; then
        continue                                     # def 清單取不到:這一道不判(見下方結論行)
      elif [ -n "${IS_DEF[$a]+x}" ]; then
        T_OK=$((T_OK + 1))
      elif [ -n "${IS_STEM[$a]+x}" ]; then
        T_STEM=$((T_STEM + 1))                       # 測試檔名,不是函式:不判
      elif grep -qE "^${a}." "$DEFS"; then
        T_PREFIX=$((T_PREFIX + 1))                   # 真 def 的前綴(斷行 / 省略):不判
      else
        echo "⚠️  $md:$lineno 引用的測試不在樹上:\`$a\`(tests/ 內找不到 \`def $a\`)"
        FINDINGS=$((FINDINGS + 1))
      fi
      ;;
    P)
      P_SEEN=$((P_SEEN + 1))
      case "$a" in
        */*) [ -n "${IS_DIR[${a%/*}]+x}" ] || { P_OFFTREE=$((P_OFFTREE + 1)); continue ; } ;;
        *)   [ -n "${IN_TREE[$a]+x}" ]     || { P_OFFTREE=$((P_OFFTREE + 1)); continue ; } ;;
      esac
      if [ -z "${IN_TREE[$a]+x}" ]; then
        echo "⚠️  $md:$lineno 引用的路徑不在樹上:\`$a:$b\`(所在目錄 \`${a%/*}/\` 在)"
        FINDINGS=$((FINDINGS + 1))
      else
        count="$(_line_count "$a")"
        raw="$b"                                      # md 裡的原始寫法:訊息印它
        b="${b#"${b%%[!0]*}"}"; b="${b:-0}"           # 去前導零再比位數(`:0008` 是第 8 行)
        if [ "$count" -eq 0 ]; then
          echo "ℹ️  $md:$lineno 讀不到 \`$a\` 的內容(空檔或取不到 blob)——行號那一道不判"
          P_UNJUDGED=$((P_UNJUDGED + 1))
        elif [ "$b" = "0" ]; then
          # 第 0 行:去零後是 0,**不會**超出檔案行數,於是修前落進 else(記成
          # 「對上」)。而檔案行號自 1 起算——第 0 行不存在,那是一句對不上的宣稱。
          echo "⚠️  $md:$lineno 引用的行號不存在:\`$a:$raw\`(行號自 1 起算,沒有第 0 行;該檔共 $count 行)"
          FINDINGS=$((FINDINGS + 1))
        elif [ "${#b}" -gt 9 ] || [ "$b" -gt "$count" ]; then
          # 位數先判:超過 intmax 的行號會讓 `[ -gt ]` 出錯,而出錯的算式在 if 鏈上
          # 落進 else(記成對上)。九位數以上的行號不可能在檔案行數之內。
          echo "⚠️  $md:$lineno 引用的行號超出檔案行數:\`$a:$raw\`(該檔共 $count 行)"
          FINDINGS=$((FINDINGS + 1))
        else
          P_OK=$((P_OK + 1))
        fi
      fi
      ;;
  esac
done <"$RECS"

echo "🔍 pr-claims: 掃 ${MDS} 份 ${PR_DIR}/*.md($SCOPE;內容取 ${REV:-index} 的 git 物件)"
if [ -s "$DEFS" ]; then
  echo "   test token:${T_SEEN} 個(對上 ${T_OK};不判:測試檔名 ${T_STEM}、真 def 前綴 ${T_PREFIX})"
else
  echo "   test token:${T_SEEN} 個——**整道不判**:${REV:-index} 的 tests/ 裡找不到任何 \`def test_*\`"
  echo "   (非 pytest 的 repo 本來就沒有這一道;判不出就說判不出,不冒充對上)"
fi
echo "   檔案:行號:${P_SEEN} 個(對上 ${P_OK};不判:非本樹路徑 ${P_OFFTREE}、讀不到內容 ${P_UNJUDGED})"
if [ "$FINDINGS" -gt 0 ]; then
  echo "⚠️  pr-claims: ${FINDINGS} 句宣稱對不上樹(上面逐句點名)"
  echo "   → 改描述讓它對得上,或改碼讓宣稱成真;歷史紀錄不回填,本格只看變更集內的 md"
  exit 1
fi
if [ "$UNREAD" -gt 0 ] || { [ "$T_SEEN" -gt 0 ] && [ ! -s "$DEFS" ]; }; then
  echo "⚠️  pr-claims: 讀得到的宣稱都對得上,但有一部分判不出(讀不到的 md ${UNREAD} 份;" \
       "test token 整道不判:$([ "$T_SEEN" -gt 0 ] && [ ! -s "$DEFS" ] && echo 是 || echo 否))"
  exit 201
fi
echo "✅ pr-claims: 範圍內的宣稱逐句對得上"
exit 0
