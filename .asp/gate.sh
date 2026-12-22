#!/usr/bin/env bash
# ⚠️ 由 `asp render gate` 產生 — 勿手改(單一事實源:asp-gate.yaml)
# source sha256: 7e7a7634a4aad1caa4999af6c534676c5cdd535bddc6002b01acf02e9998fda0
# renderer sha256: 79afcad25c856c7376762fa998fa81a161cd81254a629e7b1d17560d665ec0b6
# ↑ 渲染器座標(#605):src/asp_cli/render.py+schema.py 的內容雜湊——asp-gate.yaml 沒動而渲染器動了時,只有這一行會變
# gate 子集:secrets, commit-format, python-lint, adr-draft, fact-check, unicode-safety, render-drift, vendor-verify
set -u
if [ -n "${ASP_GATE_MARKERS:-}" ] && [ -z "${ASP_GATE_NONCE_FILE:-}" ]; then
  _nf="$(mktemp "${TMPDIR:-/tmp}/asp-gate-nonce.XXXXXX" 2>/dev/null)" || _nf="${TMPDIR:-/tmp}/asp-gate-nonce.$$"
  if printf '%s' "${ASP_GATE_MARKERS}" > "$_nf" 2>/dev/null; then
    unset ASP_GATE_MARKERS
    export ASP_GATE_NONCE_FILE="$_nf"
    _sh="${BASH:-}"
    case "$_sh" in /*) ;; *) _sh="/bin/bash" ;; esac
    exec "$_sh" "$0" "$@"
  fi
  rm -f "$_nf" 2>/dev/null || true
  if [ "${ASP_GATE_REQUIRE_NONDUMPABLE:-}" != "1" ]; then echo "⚠️  標記 nonce 搬不進一次性檔(TMPDIR 寫不進?),本趟降級回 environ 投遞——標記照印、判定不變,而會執行受檢卷內容的檢查這一趟讀得回它(#1618 已記的邊界)"; fi
fi
_GATE_NONCE="${ASP_GATE_MARKERS:-}"
if [ -n "${ASP_GATE_NONCE_FILE:-}" ]; then
  _nfd="${ASP_GATE_NONCE_FILE%/*}"
  _nfb="${ASP_GATE_NONCE_FILE##*/}"
  if [ "$_nfd" = "${TMPDIR:-/tmp}" ] && [ "${_nfb#asp-gate-nonce.}" != "$_nfb" ]; then
    _GATE_NONCE="$(cat "${ASP_GATE_NONCE_FILE}" 2>/dev/null || true)"
    rm -f "${ASP_GATE_NONCE_FILE}" 2>/dev/null || true
  else
    echo "⚠️  標記 nonce 的一次性檔那一格指到本渲染物的命名空間之外(不是 TMPDIR 下帶 asp-gate-nonce. 前綴的那一份),故**不讀**它——那個檔的內容不進 gate 的輸出;本趟標記一行都不印,判定與退出碼不變(#1701)"
  fi
fi
_GATE_NONDUMP_REQ="${ASP_GATE_REQUIRE_NONDUMPABLE:-}"
unset ASP_GATE_REQUIRE_NONDUMPABLE
_GATE_REFUSE=0
_GATE_REFUSE_CAUSE=""
_GATE_REFUSE_FORM=""
if [ -n "$_GATE_NONCE" ] && [ "$_GATE_NONDUMP_REQ" = "1" ]; then
  if [ "$EUID" = "0" ]; then
    _GATE_REFUSE=1; _GATE_REFUSE_CAUSE="gate 以 root 跑,受檢步驟也是 root(#1710)"
    _GATE_REFUSE_FORM="root"
    echo "⛔ gate 以 root(EUID 0)跑——受檢步驟同樣是 root,讀得到 gate 的一切;本趟一支檢查都不跑(#1710)"
  elif [ "$$" != "1" ]; then
    _GATE_REFUSE=1; _GATE_REFUSE_CAUSE="gate 不是容器的 PID 1(例如帶了 --init;#1710)"
    _GATE_REFUSE_FORM="not-pid1"
    echo "⛔ gate 不是容器的 PID 1(例如 --init)——PID 1 那一支可被同 uid 讀取、收尾的 kill 也不會發動;本趟一支檢查都不跑(#1710)"
  elif [ ! -e "/proc/$$/mem" ] || [ -O "/proc/$$/mem" ]; then
    _GATE_REFUSE=1; _GATE_REFUSE_CAUSE="gate 行程可被同 uid 讀取(dumpable;#1710)"
    _GATE_REFUSE_FORM="dumpable"
    echo "⛔ gate 行程可被同 uid 讀取(dumpable)——受檢步驟讀得到 nonce、寫得進 gate 的 stdout;本趟一支檢查都不跑(#1710:入口不是 root 擁有的 0111 bash,或宿主 suid_dumpable=1)"
  elif [ -n "${ASP_GATE_MARKERS:-}" ]; then
    _GATE_REFUSE=1; _GATE_REFUSE_CAUSE="nonce 仍在 environ 裡(降級投遞;#1710)"
    _GATE_REFUSE_FORM="degraded-nonce"
    echo "⛔ 標記 nonce 走了降級投遞(仍在 environ 裡),gate exec 出去的子行程讀得到它;容器路徑在這一形下一支檢查都不跑(#1710)"
  fi
fi
STRICT="${ASP_GATE_STRICT:-0}"
WARNINGS=0
UNRUN_BLOCKERS=0
UNRUN_IDS=""
RED_BLOCKERS=0
RED_IDS=""
UNRUN_FAILCLOSED=0
ALL_CHECKS=('secrets' 'commit-format' 'python-lint' 'adr-draft' 'fact-check' 'unicode-safety' 'render-drift' 'vendor-verify')
_SUM_SEEN=" "

# ---- 可觀測性(全部 env-guarded;未設 GITHUB_* 時本機輸出逐字不變)----
_on_actions() { [ "${GITHUB_ACTIONS:-}" = "true" ]; }
_group()    { if _on_actions; then echo "::group::$1"; fi; }
_endgroup() { if _on_actions; then echo "::endgroup::"; fi; }
_ann() {  # level id message —— 失敗浮到 PR conversation 與 Checks 分頁
  if _on_actions; then printf '::%s title=%s::%s\n' "$1" "$2" "$3"; fi
}
_sum() {  # id 結果 —— 同一 id 只記一列
  case "$_SUM_SEEN" in *" $1 "*) return 0 ;; esac
  _SUM_SEEN="$_SUM_SEEN$1 "
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '| %s | %s |\n' "$1" "$2" >> "$GITHUB_STEP_SUMMARY"
  fi
}
_sum_open() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { echo "### gate 檢查"; echo; echo "| check | 結果 |"; echo "| --- | --- |"; } >> "$GITHUB_STEP_SUMMARY"
  fi
}
_sum_close() {  # 整份沒跑完時,剩下沒跑的那幾支要在表格裡看得見
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    for _c in "${ALL_CHECKS[@]}"; do
      case "$_SUM_SEEN" in *" $_c "*) continue ;; esac
      printf '| %s | ⛔ 未執行(gate 未跑完) |\n' "$_c" >> "$GITHUB_STEP_SUMMARY"
    done
  fi
}
_sum_open
trap _sum_close EXIT

# ---- 機器標記(#683;僅在 ASP_GATE_MARKERS 非空時印;#1618:每一行帶該格的值 = 本次執行的 nonce)----
_marks_on() { [ -n "$_GATE_NONCE" ]; }
_mark() {  # id sev rc status —— 代發路徑據此答出「哪一支紅」
  if _marks_on; then printf 'asp:gate-check/%s id=%s sev=%s rc=%s status=%s\n' "$_GATE_NONCE" "$1" "$2" "$3" "$4"; fi
}
# 該支檢查的原始輸出夾在兩行之間——diagnostics 本身是多行且不受控,沒有邊界就只能猜它在哪裡結束。
_out_begin() { if _marks_on; then printf 'asp:gate-out-begin/%s %s\n' "$_GATE_NONCE" "$1"; fi; }
_out_end() { if _marks_on; then printf 'asp:gate-out-end/%s %s\n' "$_GATE_NONCE" "$1"; fi; }
_refuse_mark() {  # form —— 拒跑的實際成因(#1762;四形各一個碼)
  if _marks_on; then printf 'asp:gate-refuse/%s form=%s\n' "$_GATE_NONCE" "$1"; fi
}

_run_untrusted() {  # 受檢方控制的命令 —— 一律在 nonce 之外執行(#1618)
  ( unset ASP_GATE_MARKERS ASP_GATE_NONCE_FILE; "$@" )
}

_reap_untrusted() {  # id —— 受檢步驟留下的行程一律收掉(#1710;只在容器形)
  if [ "$_GATE_NONDUMP_REQ" = "1" ] && [ -n "$_GATE_NONCE" ] && [ "$$" = "1" ] && [ "$PPID" = "0" ]; then
    local p n=0
    for p in /proc/[0-9]*; do
      case "${p#/proc/}" in 1) ;; *) n=$((n+1)) ;; esac
    done
    kill -KILL -1 2>/dev/null || true
    if [ "$n" -gt 0 ]; then
      echo "⚠️  $1:收掉受檢步驟留下的 $n 個行程(#1710)"
      printf 'asp:gate-reap/%s id=%s n=%s\n' "$_GATE_NONCE" "$1" "$n"
    fi
  fi
}

skip() { echo "⏭  $1: 略過($2)"; _sum "$1" "⏭ 略過"; }

_blocker_red() {  # id —— 一支 blocker 判紅:記帳,不早退(#1139)
  RED_BLOCKERS=$((RED_BLOCKERS+1))
  RED_IDS="$RED_IDS $1"
}

_unrun_blocker() {  # id 成因 failclosed —— 一支 blocker 級檢查沒跑成(#654)
  # 「沒跑」與「跑了、通過」在判定上不等價,故不得共用結論行與退出碼。
  # 本函式是**唯一**的入口:缺工具那條、前置條件缺席那條都走它,
  # 新增一支宣告了前置條件的 blocker 因此不必再登記一次。
  UNRUN_BLOCKERS=$((UNRUN_BLOCKERS+1))
  UNRUN_IDS="$UNRUN_IDS $1"
  _sum "$1" "⛔ 未執行(blocker)"
  if [ "$3" = "1" ]; then
    UNRUN_FAILCLOSED=1
    _ann error "$1" "blocker 未執行($2)——已宣告前置條件,整份不放行"
  else
    _ann warning "$1" "blocker 未執行($2)——gate 對這個面向什麼都沒保證"
  fi
}

missing_blocker() {  # id 腳本路徑 —— blocker 級檢查不得因缺檔而停用
  _ann error "$1" "檢查腳本缺席($2)——blocker 級檢查不得因缺檔而停用"
  _sum "$1" "❌ 檢查腳本缺席"
  _mark "$1" blocker 1 missing
  echo "❌ BLOCKER $1: 檢查腳本缺席($2)——blocker 級檢查不得因缺檔而停用"
  _blocker_red "$1"
}

require_inputs() {  # id severity 前置條件... —— 缺席即依 severity 處置(路徑 #587;cmd:<工具> #631)
  local id="$1" sev="$2"; shift 2
  if [ "$_GATE_REFUSE" = "1" ]; then return 0; fi
  local p missing=""
  for p in "$@"; do
    case "$p" in
      cmd:*) if ! command -v "${p#cmd:}" >/dev/null 2>&1; then missing="$missing ${p#cmd:}(工具未安裝)"; fi ;;
      *) if [ ! -e "$p" ]; then missing="$missing $p"; fi ;;
    esac
  done
  if [ -z "$missing" ]; then return 0; fi
  if [ "$sev" = "blocker" ]; then
    _unrun_blocker "$id" "前置條件缺席(${missing# })" 1
    _mark "$id" "$sev" 1 missing
    echo "⛔ BLOCKER $id: 前置條件缺席(${missing# })——規則庫缺席是該有的東西不見了,工具缺席是這台機器沒裝;blocker 級兩者皆不得略過(略過等於這支檢查在這台機器上不存在),故本支**未執行**且整份不放行(結論行與退出碼說出來,不在這裡早退)"
    return 1
  fi
  skip "$id" "前置條件缺席(${missing# })"
  _mark "$id" "$sev" 200 missing
  return 1
}

run_check() {  # id severity required_bin own cmd...
  local id="$1" sev="$2" req="$3" own="$4"; shift 4
  if [ "$_GATE_REFUSE" = "1" ]; then
    if [ "$sev" = "blocker" ]; then
      _unrun_blocker "$id" "$_GATE_REFUSE_CAUSE" 1
      _mark "$id" "$sev" 1 missing
      skip "$id" "$_GATE_REFUSE_CAUSE"
      return 0
    fi
    skip "$id" "$_GATE_REFUSE_CAUSE"
    _mark "$id" "$sev" 200 skip
    return 0
  fi
  if ! command -v "$req" >/dev/null 2>&1; then
    if [ "$sev" = "blocker" ]; then
      _unrun_blocker "$id" "工具未安裝:$req" "$STRICT"
      _mark "$id" "$sev" 1 missing
      skip "$id" "工具未安裝:$req(vendoring 由 P2 base image 落地)"
      return 0
    fi
    skip "$id" "工具未安裝:$req(vendoring 由 P2 base image 落地)"
    _mark "$id" "$sev" 200 skip
    return 0
  fi
  # 輸出捕捉後透傳(issue #33):失敗必印診斷。退出碼契約(200 = 沒跑、
  # 201 = 跑了但依設計不判紅)**僅 ASP 自有檢查(builtin-script)適用**
  # ——第三方工具若回這兩個數應依 severity 處置(own=0),否則 blocker 會
  # 靜默 fail-open(issue #46;新增的 201 有完全相同的風險,故同一個閘)
  local out rc
  out="$(_run_untrusted "$@" 2>&1)"; rc=$?
  _reap_untrusted "$id"
  out="${out//asp:gate-/asp:gate⟨中和⟩-}"
  _group "$id"
  if [ "$rc" -eq 200 ] && [ "$own" = "1" ]; then
    _out_begin "$id"
    [ -n "$out" ] && printf "%s\n" "$out" || skip "$id" "子檢查自報跳過"
    _out_end "$id"
    _sum "$id" "⏭ 略過"
    _mark "$id" "$sev" "$rc" skip
  elif [ "$rc" -eq 201 ] && [ "$own" = "1" ]; then
    _out_begin "$id"
    if [ -n "$out" ]; then printf "%s\n" "$out"; fi
    _out_end "$id"
    echo "⚠️  $id(已判定未擋)"
    _sum "$id" "⚠️ 已判定未擋"
    _ann warning "$id" "已判定但依設計不擋(rc=$rc)——跑了、有發現,不判紅"
    _mark "$id" "$sev" "$rc" judged-not-blocking
  elif [ "$rc" -eq 0 ]; then
    echo "✅ $id"; _sum "$id" "✅ 通過"
    _mark "$id" "$sev" "$rc" ok
  else
    _out_begin "$id"
    [ -n "$out" ] && printf "%s\n" "$out"
    _out_end "$id"
    case "$sev" in
      blocker) _sum "$id" "❌ BLOCKER"; _ann error "$id" "blocker 檢查失敗(rc=$rc)"
               _mark "$id" "$sev" "$rc" blocker
               echo "❌ BLOCKER $id"; _blocker_red "$id" ;;
      warning) _sum "$id" "⚠️ warning"; _ann warning "$id" "warning 檢查失敗(rc=$rc)"
               _mark "$id" "$sev" "$rc" warning
               echo "⚠️  $id(warning)"; WARNINGS=$((WARNINGS+1)) ;;
      *)       _sum "$id" "ℹ️ info"; _mark "$id" "$sev" "$rc" info
               echo "ℹ️  $id(info)" ;;
    esac
  fi
  _endgroup
}

_conclude() {  # 結論行 —— 「通過」要說得起(#654);紅燈一次看全(#1139)
  if [ "$_GATE_REFUSE" = "1" ]; then
    _refuse_mark "$_GATE_REFUSE_FORM"
    if [ "$UNRUN_BLOCKERS" -gt 0 ]; then
      echo "⛔ 有 $UNRUN_BLOCKERS 支 blocker 未執行(${UNRUN_IDS# })——這幾個面向本輪什麼都沒保證"
    fi
    echo "gate 未完整執行(warnings=$WARNINGS)——$_GATE_REFUSE_CAUSE,一支檢查都沒跑,不放行"
    exit 202
  fi
  if [ "$RED_BLOCKERS" -gt 0 ]; then
    if [ "$UNRUN_BLOCKERS" -gt 0 ]; then
      echo "⛔ 有 $UNRUN_BLOCKERS 支 blocker 未執行(${UNRUN_IDS# })——這幾個面向本輪什麼都沒保證"
    fi
    echo "❌ gate 未通過:有 $RED_BLOCKERS 支 blocker 判紅(${RED_IDS# });warnings=$WARNINGS"
    exit 1
  fi
  if [ "$UNRUN_BLOCKERS" -eq 0 ]; then
    echo "gate 通過(warnings=$WARNINGS)"
    exit 0
  fi
  echo "⛔ 有 $UNRUN_BLOCKERS 支 blocker 未執行(${UNRUN_IDS# })——這幾個面向本輪什麼都沒保證"
  if [ "$UNRUN_FAILCLOSED" = "1" ]; then
    echo "gate 未完整執行(warnings=$WARNINGS)——未執行者之中有已宣告 requires 的 blocker,不放行"
    exit 202
  fi
  echo "gate 通過但不完整(warnings=$WARNINGS)——未執行者皆未宣告 requires,依宣告式刀口(#631)不翻紅;要它擋就在 asp-gate.yaml 上替它宣告"
  exit 0
}

# 整合分支宣告(asp-gate.yaml 的 integration_ref)——住 .asp/checks/ 的
# builtin-script 讀不到 asp-gate.yaml,由此取得**同一份**宣告,
# 而不是各自再宣告一次(#604)。
export ASP_GATE_INTEGRATION_REF='develop'

if require_inputs 'secrets' blocker 'cmd:gitleaks'; then
  run_check 'secrets' blocker 'gitleaks' 0 'gitleaks' 'detect' '--no-git' '--redact' '-v'
fi
_check_commit_format() {  # PR 情境驗範圍內所有非 merge commit;工作卷情境驗 <ASP_GATE_WORK_SHA>..HEAD ^<ASP_GATE_BASE_SHA>(work sha 未宣告時 <ASP_GATE_BASE_SHA>..HEAD,兩者皆未宣告時 origin/develop..HEAD);本機非 PR 情境驗最近一筆
  local range msgs bad=0 exempt=0 n=0 line sha m bsha_ok=0 wsha_ok=0 by_base=0 excl=
  if [ -n "${GITHUB_BASE_REF:-}" ]; then
    # PR 情境:範圍判定與 .asp/checks/test-mutex.sh 同一種
    range="origin/${GITHUB_BASE_REF}..HEAD"
    if ! msgs="$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" log --no-merges --format="%H%x09%s" "$range" 2>/dev/null)"; then
      echo "PR 情境(GITHUB_BASE_REF=${GITHUB_BASE_REF})判不出範圍 ${range}——取不到 base ref(檢出深度不足?)"
      echo '   fail-closed:驗不到 PR 自己的 commit 時不冒充通過(#583)'
      return 1
    fi
    if [ -z "$msgs" ]; then
      echo "PR 情境(GITHUB_BASE_REF=${GITHUB_BASE_REF})的 ${range} 內零筆非 merge commit——無受檢物"
      echo '   fail-closed:驗不到 PR 自己的 commit 時不冒充通過(#583)'
      return 1
    fi
  elif [ -n "${ASP_GATE_PROJ:-}" ]; then
    # 工作卷情境(broker 代發前快檢):受檢集合是**本世產出**
    if [ -n "${ASP_GATE_BASE_SHA:-}" ]; then
      # broker 宣告的宿主錨定 base(#911;規則同 .asp/lib/gate-base.sh)
      case "$ASP_GATE_BASE_SHA" in
        *[!0-9a-f]*) bsha_ok=0 ;;
        *) case "${#ASP_GATE_BASE_SHA}" in 40|64) bsha_ok=1 ;; *) bsha_ok=0 ;; esac ;;
      esac
      if [ "$bsha_ok" -ne 1 ] || ! GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" rev-parse --verify --quiet "${ASP_GATE_BASE_SHA}^{commit}" >/dev/null 2>&1; then
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})宣告了 ASP_GATE_BASE_SHA=${ASP_GATE_BASE_SHA},卻不是可用的 commit(需 40/64 位小寫十六進位且解得出)——判不出範圍"
        echo '   fail-closed:宣告了範圍卻算不出來時不冒充通過,也不退回 origin/<整合分支>(#911)'
        return 1
      fi
      range="${ASP_GATE_BASE_SHA}..HEAD"
      by_base=1
    else
      # 未宣告:範圍取自 asp-gate.yaml 的 integration_ref 宣告(#604 同軸)
      range='origin/develop..HEAD'
    fi
    if [ -n "${ASP_GATE_WORK_SHA:-}" ]; then
      # 本世新增的下界(#1494):宿主錨定的遠端 work 分支 head
      case "$ASP_GATE_WORK_SHA" in
        *[!0-9a-f]*) wsha_ok=0 ;;
        *) case "${#ASP_GATE_WORK_SHA}" in 40|64) wsha_ok=1 ;; *) wsha_ok=0 ;; esac ;;
      esac
      if [ "$wsha_ok" -ne 1 ] || ! GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" rev-parse --verify --quiet "${ASP_GATE_WORK_SHA}^{commit}" >/dev/null 2>&1; then
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})宣告了 ASP_GATE_WORK_SHA=${ASP_GATE_WORK_SHA},卻不是可用的 commit(需 40/64 位小寫十六進位且解得出)——判不出本世新增的範圍"
        echo '   fail-closed:宣告了下界卻算不出來時不冒充通過,也不退回 <base_sha>..HEAD(#1494)'
        return 1
      fi
      if ! GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" merge-base --is-ancestor "$ASP_GATE_WORK_SHA" HEAD >/dev/null 2>&1; then
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})的 ASP_GATE_WORK_SHA=${ASP_GATE_WORK_SHA} 不是 HEAD 的祖先(分岔,或 HEAD 讀不到)"
        echo '   fail-closed:宿主只在遠端 work head 是 HEAD 的祖先時才宣告這一格,判不出本世新增了哪幾筆時不冒充通過(#1494)'
        return 1
      fi
      range="${ASP_GATE_WORK_SHA}..HEAD"
      by_base=1
      if [ "$bsha_ok" -eq 1 ]; then excl="^${ASP_GATE_BASE_SHA}"; fi
    fi
    if ! msgs="$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" log --no-merges --format="%H%x09%s" "$range" ${excl:+"$excl"} 2>/dev/null)"; then
      if [ "$by_base" -eq 1 ]; then
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})判不出範圍 ${range}${excl:+ ${excl}}——base 解得出,但 HEAD 讀不到(分支未誕生或指向不存在的 ref?)"
      elif ! GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})判不出範圍 ${range}${excl:+ ${excl}}——HEAD 讀不到(分支未誕生或指向不存在的 ref?)"
      else
        echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})判不出範圍 ${range}${excl:+ ${excl}}——取不到整合分支 ref"
      fi
      echo '   fail-closed:驗不到工作卷自己的 commit 時不冒充通過(改在 gate 的 checkout 上驗就是 #642 的假綠)'
      return 1
    fi
    if [ -z "$msgs" ]; then
      echo "工作卷情境(ASP_GATE_PROJ=${ASP_GATE_PROJ})的 ${range}${excl:+ ${excl}} 內零筆非 merge commit——無受檢物"
      return 200
    fi
  else
    # 非 PR 情境:行為不變(受檢集合仍是最近一筆)
    msgs="$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" log -1 --no-merges --first-parent --format="%H%x09%s" 2>/dev/null)"
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    sha="${line%%	*}"
    m="${line#*	}"
    n=$((n + 1))
    if printf '%s' "$m" | grep -qE '^(feat|fix|docs|refactor|test|chore|ci|revert)(\([a-z0-9_-]+\))?: .+'; then
      continue
    fi
    if [ "$by_base" -eq 0 ] && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" merge-base --is-ancestor "$sha" 'origin/develop' 2>/dev/null; then
      echo "⚠ 已併入,無法在此補救:$m"
      exempt=$((exempt + 1))
    else
      echo "❌ commit 訊息不合慣例:$m"
      bad=1
    fi
  done <<< "$msgs"
  if [ "$bad" -ne 0 ]; then
    echo '   慣例(asp-gate.yaml commit-format pattern):^(feat|fix|docs|refactor|test|chore|ci|revert)(\([a-z0-9_-]+\))?: .+'
    return 1
  fi
  if [ "$exempt" -ne 0 ]; then
    echo '   慣例(asp-gate.yaml commit-format pattern):^(feat|fix|docs|refactor|test|chore|ci|revert)(\([a-z0-9_-]+\))?: .+'
    echo '   上列已在 origin/develop 上——在這個位置上的補救只剩改寫已共用的歷史,而那是鐵則禁止的動作,故只報不擋(#601)'
    echo "::warning title=commit-format::放行了 $exempt 筆已併入的歷史違規(無法在此補救);新違規仍會擋"
    return 201
  fi
  echo "$n 筆非 merge commit 訊息合慣例"
}
if [ -z "${GITHUB_BASE_REF:-}" ] && [ -z "${ASP_GATE_PROJ:-}" ] && [ -z "$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${ASP_GATE_PROJ:-.}" log -1 --no-merges --first-parent --format=%s 2>/dev/null)" ]; then
  skip 'commit-format' '無非 merge commit 可驗(淺 clone;非 PR 情境)'
else
  run_check 'commit-format' blocker git 1 _check_commit_format
fi
if require_inputs 'python-lint' blocker "${ASP_GATE_HOME:-.}/policies/ruff.toml" 'cmd:ruff'; then
  if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/python-lint.sh" ]; then
    run_check 'python-lint' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/python-lint.sh"
  else
    missing_blocker 'python-lint' '.asp/checks/python-lint.sh'
  fi
fi
if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/adr-draft.sh" ]; then
  run_check 'adr-draft' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/adr-draft.sh"
else
  missing_blocker 'adr-draft' '.asp/checks/adr-draft.sh'
fi
if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/fact-check.sh" ]; then
  run_check 'fact-check' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/fact-check.sh"
else
  missing_blocker 'fact-check' '.asp/checks/fact-check.sh'
fi
if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/unicode-safety.sh" ]; then
  run_check 'unicode-safety' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/unicode-safety.sh"
else
  missing_blocker 'unicode-safety' '.asp/checks/unicode-safety.sh'
fi
if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/render-drift.sh" ]; then
  run_check 'render-drift' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/render-drift.sh"
else
  missing_blocker 'render-drift' '.asp/checks/render-drift.sh'
fi
if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/vendor-verify.sh" ]; then
  run_check 'vendor-verify' blocker bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/vendor-verify.sh"
else
  missing_blocker 'vendor-verify' '.asp/checks/vendor-verify.sh'
fi

_conclude
