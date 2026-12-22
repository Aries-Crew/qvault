#!/usr/bin/env bash
# .asp/lib/gate-base.sh — 「受檢範圍的 base 是誰」的唯一一份判定(#851)
#
# 兩個來源,**顯式宣告勝過環境殘留**:
#   1. `ASP_GATE_BASE`——broker 代發(`broker.build_gate_env`)針對**這一個工作卷**的宣告
#   2. `GITHUB_BASE_REF`——CI PR job 環境裡撿到的
# runtime 跑在自架 runner 上,broker 有可能在一個 Actions 環境裡對**別的 repo 的工作卷**
# 跑 gate,那時 `GITHUB_BASE_REF` 講的是另一個 repo 的 base,故 1 優先。
# ref 的解法:`origin/<base>` 優先(CI 與工作卷的常態),只有本地 ref 可用時也認。
#
# ## 為什麼抽出來
#
# 這套判定原本只寫在 `gitleaks.sh`。`test-mutex.sh` 與 `fact-check.sh` 層 3 各寫了一份
# 只認 `GITHUB_BASE_REF` 的,而代發時工作卷沒有 staged 變更——於是在 broker 路徑上
# test-mutex 回 200、fact-check 層 3 靜默略過,自動層缺席而沒有人看得到
# (#851;`docs/loop-engineering-lens.md` N2)。三支同病,收成一份。
#
# ## 用法(被 source;不作為獨立指令)
#
#   asp_gate_base <proj>
#   rc 0:已宣告且解得出 → `ASP_BASE_REF`(可直接放進 range;broker 代發時是 SHA)、
#         `ASP_BASE_DECL`、`ASP_BASE_FROM`
#   rc 1:宣告了卻解不出 → `ASP_BASE_DECL`、`ASP_BASE_FROM` 有值,`ASP_BASE_REF` 為空
#   rc 2:兩個來源都沒設
#
# 解不出時該 fail-closed 還是略過,由呼叫端依自己的契約決定(gitleaks 判紅、
# test-mutex 回 200、fact-check 層 3 靜默)——本檔只回答「base 是誰」。
#
# ## 缺檔處置(呼叫端的 fallback)
#
# 呼叫端以 `[ -f ]` 判斷後載入,缺本檔時定義行內樁:樁只認 `GITHUB_BASE_REF` 與
# `origin/<base>`,即抽出前 test-mutex / fact-check 的行為,並在 stderr 說一行。
# 這個降級只會發生在 vendoring 不完整的消費端 CI 上,而那裡的來源本來就是
# `GITHUB_BASE_REF`;`ASP_GATE_BASE` 只由 broker 設,而 broker 跑的是 gate home
# (asp-ng 自己)的檢查,本檔一定在。
# **gitleaks 例外**:它修前就認 `ASP_GATE_BASE`,只認 `GITHUB_BASE_REF` 的樁對它是
# 退步——缺本檔而 `ASP_GATE_BASE` 有值時它直接判紅,不退回空掃的 staged(#851 複審)。

# ## 宿主記錄的起點優先於任何名字(#880)
# `origin/<base>` 是**名字**,住在被檢查者寫得到的工作卷裡:改寫
# `refs/remotes/origin/<base>`,或植入同名 tag(簡寫解析時 tags 先於 remotes),
# 範圍就縮成只剩最後一筆——「加憑證、再刪掉」的那一筆不被掃,卻隨歷史推出去
# (實測,連完整 ref 路徑也被騙)。broker 代發時以 `ASP_GATE_BASE_SHA` 給宿主記錄、
# 不在容器掛載內的起點(`workspace.json` 的 `base_sha`);有它就**只**用它——解不出
# 即 rc 1(宣告了卻解不出),不退回名字。CI 與人手跑 gate 沒有它,行為不變。
#
# ## 自己 exec 的 git 不讀受檢步驟寫得到的全域 / 系統設定(#1732)
# 本檔被 `.` 進 **gate 自己的 shell**(`require_trusted_config` 的預檢)與
# `.asp/checks/*.sh`,兩邊都是 gate 自己的碼,而容器的 `HOME`/`TMPDIR` 都是 `/tmp`
# 且在各支檢查之間留著:前一支檢查寫一份 `/tmp/.gitconfig`,下面這兩支 `rev-parse`
# 就讀它(`[log] date = bogus` 一類已實測改得動判定,`trace2.normalTarget` 能寫進
# gate 的 stdout)。故逐處帶 `GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1`
# ——與渲染物上的 `render.GIT_CONFIG_SEAL` 同一格,守衛是
# `tests/test_gate_precheck_git_seal.py`(含本檔)。
# **受檢步驟自己的 git 不受影響**:這是呼叫點的 env 前綴,沒有 export。
asp_gate_base() {
  local proj="${1:-.}" cand
  ASP_BASE_REF=""
  ASP_BASE_DECL=""
  ASP_BASE_FROM=""
  if [ -n "${ASP_GATE_BASE_SHA:-}" ]; then
    ASP_BASE_DECL="$ASP_GATE_BASE_SHA"
    ASP_BASE_FROM="ASP_GATE_BASE_SHA(宿主記錄的起點,broker 代發路徑)"
    # 只收完整的物件名:縮寫或任何別的字串都可能被同名 ref 遮蔽。
    case "$ASP_GATE_BASE_SHA" in
      *[!0-9a-f]*) return 1 ;;
    esac
    case "${#ASP_GATE_BASE_SHA}" in
      40|64) ;;
      *) return 1 ;;
    esac
    if GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$proj" rev-parse --verify --quiet "${ASP_GATE_BASE_SHA}^{commit}" >/dev/null 2>&1; then
      ASP_BASE_REF="$ASP_GATE_BASE_SHA"
      return 0
    fi
    return 1
  fi
  if [ -n "${ASP_GATE_BASE:-}" ]; then
    ASP_BASE_DECL="$ASP_GATE_BASE"
    ASP_BASE_FROM="ASP_GATE_BASE(broker 代發路徑)"
  elif [ -n "${GITHUB_BASE_REF:-}" ]; then
    ASP_BASE_DECL="$GITHUB_BASE_REF"
    ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
  else
    return 2
  fi
  for cand in "origin/$ASP_BASE_DECL" "$ASP_BASE_DECL"; do
    if GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$proj" rev-parse --verify --quiet "${cand}^{commit}" >/dev/null 2>&1; then
      ASP_BASE_REF="$cand"
      return 0
    fi
  done
  return 1
}
