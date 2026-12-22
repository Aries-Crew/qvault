#!/usr/bin/env bash
# .asp/lib/level-gate.sh — 「缺件豁免是否仍成立」的判定與轉紅訊息(#360)
#
# 設計源:docs/d-level-onboarding.md §4(#334 核准)。ADR-000 §19 的採用四級由
# `.asp/lib/asp-level.sh`(#357)讀出,本檔只多做兩件事:序數比較,與**自證來源的
# 轉紅訊息**。
#
# ## 只翻一條 skip:缺件
#
# §4.1:severity 不變(三支仍是 blocker),變的只有 skip 條件。今天三支的
# 「缺件即豁免」存在的理由是消費端零波及;宣告 D 級就是**取消這個豁免的授權**。
# **缺件 ≠ 缺工具**——`roadmap-ref.sh` 的 `command -v uv` 是環境能力不足,提升它
# 只會讓一個沒裝 CLI 的 repo 永遠紅著,而它自己修不好。故呼叫端只在「缺件」那一
# 條分支呼叫本函式。
#
# ## 為什麼訊息要自證來源
#
# §4.2:不含「因為什麼而紅」的紅燈,對消費端與略過無異——兩者都不會導向修復
# 動作。故轉紅訊息一律含:宣告值(`asp_level: D`)、該級的具備項名稱、兩條解除
# 路徑(降級宣告 / 補上缺件),以及規則出處(asp-gate.yaml 的 `level_gate`)。
#
# ## 缺檔處置(呼叫端的 fallback)
#
# 三支檢查以 `[ -f ] || 定義 no-op` 的形狀載入本檔:**缺本檔時維持現行豁免**,
# 不轉紅。vendoring 不完整不該讓消費端整批 blocker 紅——那是 `vendor-verify` 的
# 職責,而「檢查因為缺一個 lib 而永遠紅」是消費端自己修不好的紅燈。但若
# `.ai_profile` 存在(即這個 repo 有可能宣告過等級),呼叫端出一行 ⚠️ 說明等級
# 感知為何沒作用——否則一個宣告了 D 級的 repo 會靜默拿回舊行為,而它不會知道。
#
# ## 用法(被 source;不作為獨立指令)
#
#   . "$(dirname "${BASH_SOURCE[0]}")/../lib/level-gate.sh"
#   asp_level_gate <check-id> <required> <proj> <缺件描述> <具備項> <補救>
#     回 0 = 豁免失效,呼叫端印完訊息後 exit 1
#     回 1 = 維持現行豁免,呼叫端照舊 skip 200(輸出逐字不變)

# 讀取器與本檔同批 vendoring;判定來源一份(§1.3),此處不重寫解析。
# shellcheck source=./asp-level.sh
. "$(dirname "${BASH_SOURCE[0]}")/asp-level.sh"

# asp_level_ord <等級> —— 印出序數:未宣告/不在枚舉 = 0,A=1 … D=4
#
# 序數**由 ASP_LEVELS 的順序推導**,不另立對照表:多一張表就多一處會漂的帳,
# 而這一處漂掉的後果是「宣告 C 的 repo 被 D 級的閘擋住」。與 Python 面的
# `asp_cli.level.level_ord()` 由 tests/test_level_gate.py 逐級對答案。
asp_level_ord() {
  local want="$1" lv i=0
  for lv in $ASP_LEVELS; do
    i=$((i + 1))
    [ "$lv" = "$want" ] && { printf '%s' "$i"; return 0; }
  done
  printf '0'
}

# asp_level_gate <check-id> <required> <proj> <缺件描述> <具備項> <補救>
asp_level_gate() {
  local id="$1" required="$2" proj="$3" missing="$4" capability="$5" remedy="$6"
  local declared rc
  declared=$(asp_level_read "$proj/.ai_profile"); rc=$?
  if [ "$rc" -ne 0 ]; then
    # 宣告非法(枚舉外)→ fail-closed(§1.2)。讀取器已把合法值列到 stderr;
    # 此處補上「是哪一支檢查因此紅」,否則消費端只看到一句沒有主詞的錯誤。
    printf '❌ %s: .ai_profile 的 asp_level 宣告非法,無法判定缺件豁免是否仍成立\n' "$id"
    printf '   —— fail-closed:打錯的等級宣告不得被當成「未宣告」放行(來源:asp-gate.yaml 的 level_gate: %s)\n' "$required"
    return 0
  fi
  [ "$(asp_level_ord "$declared")" -ge "$(asp_level_ord "$required")" ] || return 1
  printf '❌ %s:%s,而 .ai_profile 宣告 asp_level: %s(%s 級具備項:%s)\n' \
    "$id" "$missing" "$declared" "$required" "$capability"
  printf '   —— 兩條解除路徑:降級 asp_level 宣告,或%s(規則來源:asp-gate.yaml 的 level_gate: %s;設計:docs/d-level-onboarding.md §4)\n' \
    "$remedy" "$required"
  return 0
}
