#!/usr/bin/env bash
# .asp/checks/unicode-safety.sh — 人眼讀不到的 Unicode 字元掃描(asp-gate.yaml id: unicode-safety)
#
# 血緣:#1017(ECC 借鏡評估 A2;判準借 ECC `scripts/ci/check-unicode-safety.js`,
# 模式落地、不引依賴)。它是決策 52/87「全文人審」的機械前置:零寬空白、bidi 覆寫、
# Tag block 這一族字元,LLM 讀得到、人看不到(ASCII smuggling),人審再認真也補不上。
#
# ## 判定本體是同目錄的 `unicode_safety.py`,本檔只負責把它叫起來
#
# 第一版走 skill-verify 的薄殼形(`py-interp.sh` → `asp gate unicode-safety`),
# 獨立複審與 sandbox PoC 抓到它綁在 asp CLI 的直譯器鏈上:gate home 沒有
# `src/asp_cli`、PATH 又沒有 `asp` 時(測試治具的 tmp gate home、消費端 CI)直接紅,
# 系統 python 3.10 也被 asp 的版本門擋下。這支檢查是純 stdlib 字元表查找,不該有那些
# 相依——同 `vendor-verify` 的立場:**消費端不裝 asp 也要跑得動**。故判定住
# `.asp/checks/unicode_safety.py`(隨檢查 vendoring;**vendoring 時要連它一起帶**,
# 缺檔即紅),本檔以 `python3 -I` 跑它:`-I` 不讀 PYTHONPATH、不把 cwd 放進
# sys.path——受檢卷放一份 `unicodedata.py` 也換不掉判定。
# `asp skill adopt` 用同一份判定(`src/asp_cli/unicode_safety.py` 是載入器,不是第二份)。
#
# ## 兩個輸入面:樹,與 commit 訊息(#1029)
#
# commit 訊息也是人要讀、LLM 也會讀的文字(QA brief、審查、`git log` 進 prompt),
# 同一族字元同樣藏得進去。實錄:PR #1026 的獨立複審自己漏過一次——訊息本文被工具
# 解出真 U+200B,gate 與 `test_this_repo_is_clean` 都抓不到(兩者都只看樹),是複審者
# 以 Grep 掃證據檔才看見。故本檔把同一份判定多餵一個輸入面:
#
#   `git log --no-merges -z --format=%H%n%B <範圍>` | `python3 -I unicode_safety.py --commit-messages`
#
# **判定一行都不新增**(#1029 AC-3):訊息與樹走的是同一支 `scan_text`。新增的是
# 這裡的情境判定:
#
#   * range 情境(宣告了 base)→ 驗 `<base>..HEAD` 內**所有**非 merge commit 的訊息。
#     base 的那一問**不自寫第三套**,轉給 `.asp/lib/gate-base.sh`(`python-lint` 的
#     同一個用法):第一順位是 broker 代發時宿主記錄的 `ASP_GATE_BASE_SHA`——
#     `origin/<base>` 是**名字**,住在被檢查者寫得到的卷裡,實測連完整 ref 路徑
#     也被騙(#880)。宣告了卻解不出 → fail-closed 判紅(#583)。
#   * 非 range 情境(本機 gate、非 PR job)→ 驗**最近一筆**,與 commit-format 的
#     同一種情境判定(#583):`log -1 --no-merges --first-parent`。
#   * merge commit 一律豁免:訊息由 forge 產生,照 commit-format 的裁定。
#   * 既有歷史不掃(只掃範圍內),無存量清理。
#
# 受檢卷不是 git 工作樹、或淺 clone / 空 repo 而沒有非 merge commit 時,**訊息面
# 說一句就過**(樹那一面照掃);但**宣告了範圍卻驗不到**是紅,不是略過。
#
# `git log` 讀的是受檢卷(`git -C <受檢樹根>`):信任面沿用 commit-format /
# fact-check 的宣告——repo-local `.git/config` 與 hooks 由 #758 的允許清單管,
# 落點 `tests/test_git_config_exec.py`。
#
# 用法:unicode-safety.sh [受檢樹根]
#   缺參數取 ${ASP_GATE_PROJ:-.}。掃整棵樹(跳 .git / .venv / node_modules 等),
#   二進位與非 UTF-8 檔不掃;**文字副檔名**卻讀成二進位者判紅;再掃本次範圍內的
#   commit 訊息。任一面命中 → exit 1(blocker);兩面皆乾淨 → exit 0。
#
# **無 python3 一律判紅,不略過**:blocker 級檢查不得因缺工具停用(#631 的紀律)。
# 任何 python3(3.8+)都行——判定本體不吃 asp、不吃第三方套件。
# 本 repo 2026-10-18 基準為 0 命中、175 檔帶 U+FE0F(⚠️ 的變體選擇子,放行),
# 故不設寬限期。
set -u

BASE="${1:-${ASP_GATE_PROJ:-.}}"
# 不用 dirname:消費端最小 PATH(只有 bash 與 python3)也要跑得動。
_HERE="${BASH_SOURCE[0]%/*}"; [ "$_HERE" = "${BASH_SOURCE[0]}" ] && _HERE=.
BODY="$_HERE/unicode_safety.py"

if [ ! -d "$BASE" ]; then
  echo "❌ unicode-safety: 受檢樹不是目錄($BASE)"
  exit 1
fi

if [ ! -f "$BODY" ]; then
  echo "❌ unicode-safety: 判定本體缺席($BODY)——vendoring .asp/checks/ 時要連 unicode_safety.py 一起帶"
  echo "   → 缺它就不掃,不掃就不審(決策 52/87);blocker 不因缺檔停用"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "❌ unicode-safety: 無 python3——掃描器跑不了"
  echo "   → 略過等於停用掃描:人眼讀不到的字元有沒有進 repo,此刻無人答得出"
  exit 1
fi

RC=0

# ---- 輸入面一:受檢樹 ----
python3 -I "$BODY" --checkout "$BASE" || RC=1

# ---- 輸入面二:commit 訊息(#1029)----
# base 判定在 .asp/lib/gate-base.sh(不自寫第三套;同 python-lint)。
_GB="$_HERE/../lib/gate-base.sh"
if [ -f "$_GB" ]; then
  # shellcheck source=../lib/gate-base.sh
  . "$_GB"
else
  # vendoring 不完整:退回只認 GITHUB_BASE_REF(理由見 gate-base.sh 檔頭)。
  echo "⚠️  unicode-safety: 缺 .asp/lib/gate-base.sh(vendoring 不完整),只認 GITHUB_BASE_REF" >&2
  asp_gate_base() {
    ASP_BASE_REF=""; ASP_BASE_DECL="${GITHUB_BASE_REF:-}"; ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
    [ -n "$ASP_BASE_DECL" ] || return 2
    git -C "${1:-.}" rev-parse --verify --quiet "origin/${ASP_BASE_DECL}^{commit}" >/dev/null 2>&1 || return 1
    ASP_BASE_REF="origin/$ASP_BASE_DECL"
  }
fi

# 記錄串走管線,不落地成檔:NUL 進不了 shell 變數,而 mktemp 在只有 bash 與
# python3 的最小 PATH 上不一定在(消費端形)。兩段的退出碼各自要:git 的那一段
# 答「範圍驗不驗得到」(fail-closed 的依據),python 的那一段答「有沒有命中」。
_scan_messages() {                       # 用法:_scan_messages <git log 的範圍參數…>
  git -C "$BASE" log --no-merges -z --format="$FMT" "$@" 2>/dev/null \
    | python3 -I "$BODY" --commit-messages
  _PS=("${PIPESTATUS[@]}")
  _GIT_RC="${_PS[0]}"
  _PY_RC="${_PS[1]}"
}
FMT='%H%n%B'
_DECLARED="${ASP_GATE_BASE_SHA:-}${ASP_GATE_BASE:-}${GITHUB_BASE_REF:-}"

if ! command -v git >/dev/null 2>&1; then
  # 缺 git 的待遇照「宣告了沒有」分:宣告了範圍卻驗不到是紅,沒宣告(本機、
  # 消費端非 PR job)則訊息面說一句就過——樹那一面不吃 git,照掃。
  if [ -n "$_DECLARED" ]; then
    echo "❌ unicode-safety: 宣告了受檢範圍卻無 git——取不到 commit 訊息"
    echo "   fail-closed:驗不到受檢物時不冒充通過(#583)"
    RC=1
  else
    echo "ℹ️  unicode-safety: 無 git,commit 訊息面未掃(只掃了樹)"
  fi
else
  asp_gate_base "$BASE"
  case $? in
    0)
      RANGE="${ASP_BASE_REF}..HEAD"
      if ! git -C "$BASE" rev-list -n 1 "$RANGE" >/dev/null 2>&1; then
        echo "❌ unicode-safety: 算不出 ${RANGE} 的 commit 訊息(來源:${ASP_BASE_FROM};HEAD 讀不到,或沒有共同祖先?)"
        echo "   fail-closed:驗不到這一次的 commit 訊息時不冒充通過(#583)"
        RC=1
      else
        echo "🔍 unicode-safety: 掃 commit 訊息 ${RANGE}(來源:${ASP_BASE_FROM};merge commit 的訊息由 forge 產生,豁免)"
        _scan_messages "$RANGE"
        if [ "$_GIT_RC" -ne 0 ]; then
          echo "❌ unicode-safety: 讀 ${RANGE} 的 commit 訊息失敗(git log rc=${_GIT_RC})"
          echo "   fail-closed:驗不到這一次的 commit 訊息時不冒充通過(#583)"
          RC=1
        fi
        [ "$_PY_RC" -eq 0 ] || RC=1
      fi
      ;;
    1)
      echo "❌ unicode-safety: 宣告了 base(${ASP_BASE_FROM}=${ASP_BASE_DECL})卻解不出 ref——驗不到這一次的 commit 訊息"
      echo "   fail-closed:驗不到受檢物時不冒充通過(#583)"
      RC=1
      ;;
    *)
      # 非 range 情境:受檢集合是最近一筆,與 commit-format 同一種(#583)。
      if ! git -C "$BASE" rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
        echo "ℹ️  unicode-safety: 無 commit 可驗(${BASE} 不是 git 工作樹,或分支未誕生)——只掃了樹"
      else
        echo "🔍 unicode-safety: 掃最近一筆 commit 訊息(非 range 情境,與 commit-format 同一種;merge commit 豁免)"
        _scan_messages -1 --first-parent
        if [ "$_GIT_RC" -ne 0 ]; then
          echo "ℹ️  unicode-safety: 讀不到最近一筆的訊息(git log rc=${_GIT_RC};淺 clone?)——只掃了樹"
        else
          [ "$_PY_RC" -eq 0 ] || RC=1
        fi
      fi
      ;;
  esac
fi

exit $RC
