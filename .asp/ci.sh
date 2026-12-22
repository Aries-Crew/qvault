#!/usr/bin/env bash
# ⚠️ 由 `asp render ci` 產生 — 勿手改(單一事實源:asp-gate.yaml)
# source sha256: e42b23a5f5b3c92b1d34e3a686c52892d4377a7ca7e7be53b11c679cd856f519
# renderer sha256: 79afcad25c856c7376762fa998fa81a161cd81254a629e7b1d17560d665ec0b6
# ↑ 渲染器座標(#605):src/asp_cli/render.py+schema.py 的內容雜湊——asp-gate.yaml 沒動而渲染器動了時,只有這一行會變
# ci 子集(layer:ci 的 builtin-script):pr-claims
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
  echo "⚠️  標記 nonce 搬不進一次性檔(TMPDIR 寫不進?),本趟降級回 environ 投遞——標記照印、判定不變,而會執行受檢卷內容的檢查這一趟讀得回它(#1618 已記的邊界)"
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
STRICT="${ASP_GATE_STRICT:-0}"
WARNINGS=0
UNRUN_BLOCKERS=0
UNRUN_IDS=""
UNRUN_FAILCLOSED=0
ALL_CHECKS=('pr-claims')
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
    { echo "### ci 檢查"; echo; echo "| check | 結果 |"; echo "| --- | --- |"; } >> "$GITHUB_STEP_SUMMARY"
  fi
}
_sum_close() {  # blocker 早退後剩下沒跑的那幾支,要在表格裡看得見
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    for _c in "${ALL_CHECKS[@]}"; do
      case "$_SUM_SEEN" in *" $_c "*) continue ;; esac
      printf '| %s | ⛔ 未執行(前一支 blocker 早退) |\n' "$_c" >> "$GITHUB_STEP_SUMMARY"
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

_run_untrusted() {  # 受檢方控制的命令 —— 一律在 nonce 之外執行(#1618)
  ( unset ASP_GATE_MARKERS ASP_GATE_NONCE_FILE; "$@" )
}

skip() { echo "⏭  $1: 略過($2)"; _sum "$1" "⏭ 略過"; }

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
  exit 1
}

run_check() {  # id severity required_bin own cmd...
  local id="$1" sev="$2" req="$3" own="$4"; shift 4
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
               echo "❌ BLOCKER $id"; _endgroup; exit 1 ;;
      warning) _sum "$id" "⚠️ warning"; _ann warning "$id" "warning 檢查失敗(rc=$rc)"
               _mark "$id" "$sev" "$rc" warning
               echo "⚠️  $id(warning)"; WARNINGS=$((WARNINGS+1)) ;;
      *)       _sum "$id" "ℹ️ info"; _mark "$id" "$sev" "$rc" info
               echo "ℹ️  $id(info)" ;;
    esac
  fi
  _endgroup
}

_conclude() {  # 結論行 —— 「通過」要說得起(#654)
  if [ "$UNRUN_BLOCKERS" -eq 0 ]; then
    echo "ci 檢查通過(warnings=$WARNINGS)"
    exit 0
  fi
  echo "⛔ 有 $UNRUN_BLOCKERS 支 blocker 未執行(${UNRUN_IDS# })——這幾個面向本輪什麼都沒保證"
  if [ "$UNRUN_FAILCLOSED" = "1" ]; then
    echo "ci 檢查未完整執行(warnings=$WARNINGS)——未執行者之中有已宣告 requires 的 blocker,不放行"
    exit 202
  fi
  echo "ci 檢查通過但不完整(warnings=$WARNINGS)——未執行者皆未宣告 requires,依宣告式刀口(#631)不翻紅;要它擋就在 asp-gate.yaml 上替它宣告"
  exit 0
}

if [ -f "${ASP_GATE_HOME:-.}/.asp/checks/pr-claims.sh" ]; then
  run_check 'pr-claims' warning bash 1 bash "${ASP_GATE_HOME:-.}/.asp/checks/pr-claims.sh"
else
  skip 'pr-claims' '檢查腳本未落地(.asp/checks/pr-claims.sh)'
  _mark 'pr-claims' warning 200 missing
fi

_conclude
