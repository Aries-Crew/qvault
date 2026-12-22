#!/usr/bin/env bash
# .asp/lib/asp-level.sh — `.ai_profile` 的 asp 等級宣告讀取器(bash 實作;#357)
#
# 設計源:docs/d-level-onboarding.md §1(#334 核准);ADR-000 §19 採用四級與祖父條款。
# **判定規則的那一份住 `src/asp_cli/level.py`**;本檔是第二份實作,存在的理由與
# `.asp/hooks/pretooluse-asp-gate.sh` 內聯 `_is_consumer()` 相同——gate 與 hook 是
# bash,且必須能在沒有 asp CLI 的機器上獨立運作(#326 介面契約 §1.3:判定來源一份,
# 讀取器可有兩實作)。兩份實作由 tests/fixtures/asp_level/ 的 conformance 表逐案對
# 答案(tests/test_asp_level.py),分岔即紅。
#
# 用法:asp-level.sh [--field level|joined] [.ai_profile 路徑]
#   缺路徑取 ${ASP_GATE_PROJ:-.}/.ai_profile
#
# 退出碼契約(與 Python 實作相同):
#   0  有答案 —— stdout 為宣告值(A|B|C|D、YYYY-MM-DD)或 `undeclared`
#   2  宣告非法(枚舉外 / 基準日形狀壞)—— stderr 列出合法值,stdout 空
#   64 用法錯
#   未宣告刻意取 rc 0:AC 明訂「不報錯」,且 `.ai_profile` 命中約 100 個從未導入
#   asp 的 repo(#326 實測),對它們必須零波及。要分三態的呼叫端讀 stdout。
#   非法取 2 而非 1:與 bash 自身的一般性失敗分開——打錯字要能跟「腳本自己爛了」
#   區別開。
#
# 也可被 source(gate/hook 直接用函式,免開子行程):
#   . .asp/lib/asp-level.sh; asp_level_read "$proj/.ai_profile" || ...
#
# 邊界(§1.2 轉正):**只認 `asp_` 前綴的頂層欄位**。v4 死欄 `level:` 不讀、不遷移、
# 永不被當成宣告——把它當宣告等於替一個從未 onboard 的 repo 憑空蓋章。

#: ADR-000 §19 採用四級。與 asp_cli.level.LEVELS 同源,由測試釘住。
ASP_LEVELS="A B C D"
#: 「沒有宣告」的 stdout 記號;與四個等級字母不相撞。
ASP_UNDECLARED="undeclared"

asp_level_usage() {
  cat <<'USAGE'
用法:asp-level.sh [--field level|joined] [.ai_profile 路徑]
  缺路徑取 ${ASP_GATE_PROJ:-.}/.ai_profile
  stdout:宣告值 或 `undeclared`;rc 0=有答案、2=宣告非法、64=用法錯
USAGE
}

# asp_level_raw <檔案> <欄位名> —— 印出頂層欄位的原始值(無此欄則印空)
#
# 三條刻意的窄,與 Python 實作逐條對齊:
#   ① `^欄位:` 錨在行首 = **只認頂層**;縮排行是別的 mapping 底下的鍵,不是宣告。
#   ② `-m1` 取第一筆——重複宣告的偵測屬 lint 職責(profile-lint.sh),
#      讀取器只需給出確定的答案。
#   ③ 先剝行尾 CR:CRLF 檔的值會是 `D<CR>`,那既不等於 D 也不是空——不剝的話
#      Windows 上編輯過的 .ai_profile 會整批被判成非法宣告。
asp_level_raw() {
  local file="$1" name="$2" line value
  [ -f "$file" ] || return 0
  line=$(grep -m1 -e "^${name}:" -- "$file" 2>/dev/null) || return 0
  line="${line%$'\r'}"
  value="${line#*:}"
  # 行內註解:取 YAML 那條規則(`#` 前需有空白才起註解),故值裡的 `#` 不被誤斬
  case "$value" in
    *[[:space:]]'#'*) value="${value%%[[:space:]]'#'*}" ;;
  esac
  value="${value#"${value%%[![:space:]]*}"}"      # 去前導空白
  value="${value%"${value##*[![:space:]]}"}"      # 去尾隨空白
  case "$value" in                                # 剝一層引號
    '"'*'"') value="${value#\"}"; value="${value%\"}" ;;
    "'"*"'") value="${value#\'}"; value="${value%\'}" ;;
  esac
  printf '%s' "$value"
}

# asp_level_read <檔案> —— 印出等級或 `undeclared`;枚舉外 → stderr + return 2
asp_level_read() {
  local file="$1" value lv
  value=$(asp_level_raw "$file" "asp_level")
  if [ -z "$value" ]; then
    printf '%s\n' "$ASP_UNDECLARED"
    return 0
  fi
  for lv in $ASP_LEVELS; do
    if [ "$value" = "$lv" ]; then
      printf '%s\n' "$value"
      return 0
    fi
  done
  printf '❌ asp_level: 非法宣告值 %s——合法值:%s(fail-closed:等級宣告的錯字不得被當成「未宣告」放行)\n' \
    "$value" "${ASP_LEVELS// /|}" >&2
  return 2
}

# asp_level_joined <檔案> —— 印出祖父條款基準日或 `undeclared`;形狀壞 → return 2
#
# **只驗形狀不驗日曆**(`2026-02-31` 過得了):bash 無可攜的日曆驗證(`date -d`
# 為 GNU 方言),而兩實作必須逐案同答案。已知上限,不是漏做。
asp_level_joined() {
  local file="$1" value mm dd
  value=$(asp_level_raw "$file" "asp_joined")
  if [ -z "$value" ]; then
    printf '%s\n' "$ASP_UNDECLARED"
    return 0
  fi
  case "$value" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *) asp_level_joined_err "$value"; return 2 ;;
  esac
  mm="${value:5:2}"; dd="${value:8:2}"
  if [ "$((10#$mm))" -lt 1 ] || [ "$((10#$mm))" -gt 12 ] \
     || [ "$((10#$dd))" -lt 1 ] || [ "$((10#$dd))" -gt 31 ]; then
    asp_level_joined_err "$value"
    return 2
  fi
  printf '%s\n' "$value"
}

asp_level_joined_err() {
  printf '❌ asp_joined: 非法基準日 %s——合法形狀:YYYY-MM-DD(月 01–12、日 01–31;fail-closed:祖父條款基準日決定哪些產物受完整規則管轄,讀不準即整條分流失準)\n' \
    "$1" >&2
}

asp_level_main() {
  local field="level" profile="" arg
  while [ "$#" -gt 0 ]; do
    arg="$1"
    case "$arg" in
      -h|--help) asp_level_usage; return 0 ;;
      --field)
        if [ "$#" -lt 2 ]; then
          printf '❌ --field 缺值\n' >&2; asp_level_usage >&2; return 64
        fi
        field="$2"; shift 2 ;;
      --field=*) field="${arg#--field=}"; shift ;;
      --) shift; [ "$#" -gt 0 ] && profile="$1"; break ;;
      -*) printf '❌ 未知選項 %s\n' "$arg" >&2; asp_level_usage >&2; return 64 ;;
      *) profile="$arg"; shift ;;
    esac
  done
  [ -n "$profile" ] || profile="${ASP_GATE_PROJ:-.}/.ai_profile"
  case "$field" in
    level)  asp_level_read "$profile" ;;
    joined) asp_level_joined "$profile" ;;
    *) printf '❌ 未知欄位 %s(可用:joined、level)\n' "$field" >&2
       asp_level_usage >&2; return 64 ;;
  esac
}

# 被 source 時只裝載函式,不執行——gate/hook 免為一次讀取開子行程。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -u
  asp_level_main "$@"
  exit $?
fi
