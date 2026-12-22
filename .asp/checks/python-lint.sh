#!/usr/bin/env bash
# .asp/checks/python-lint.sh — 只對本次變更集裡的 .py 跑 ruff(asp-gate.yaml id: python-lint,#852)
#
# ## 為什麼只看變更集
#
# broker 代發前的 gate 讀的是 **asp-ng 自己**的 asp-gate.yaml,對**所有**受治理 repo
# 一體適用。2026-10-08 實測:security-weekly-mcp 的 main 有 23 個命中、Augur 3 個——
# 掃全庫的 blocker 會讓那兩個 repo 之後的每一張 worker 票都擋在 worker 沒寫過的舊碼上。
# 本檢查要擋的是**以後**,故受檢面 = 這一次動到的檔。
# 代價:動到一支本來就有違規的檔,要順手修(多半 `ruff check --fix` 即可)。
#
# ## 變更集來源(base 判定在 .asp/lib/gate-base.sh)
#
#   1. 宣告了 base(broker 的 ASP_GATE_BASE 優先,CI 的 GITHUB_BASE_REF 次之)
#      → `<base>...HEAD` 內新增/修改/改名/換型別的 .py,**內容取 HEAD 的 git 物件**
#   2. 宣告了 base 卻解不出,或算變更集的 git 失敗 → fail-closed 判紅
#   3. 沒宣告 base、有 staged → staged 的 .py,**內容取 index 的 git 物件**
#   4. 都沒有(本機手跑、什麼都沒 stage)→ 掃整個受檢專案的工作樹,並說出這是全庫
#
# **宣告的 base 勝過 staged、內容取 git 物件而不讀工作樹**(#852 複審 N3):代發路徑
# 不 stage,而工作卷是 worker 寫得到的——staged 優先的話,留一支 staged 的非 .py 檔就
# 能讓範圍縮成 staged;讀工作樹的話,commit 一支違規檔再把工作樹改乾淨,ruff 看到的
# 是乾淨版本而推出去的是違規版本。gitleaks 同取「宣告的 base 優先、掃 git 物件」。
#
# **連結一律判紅、不跟隨**(#852 複審 N1):受檢方 commit 一支指向宿主檔的 symlink
# `x.py`,讀工作樹的 ruff 會以宿主身分跟過去讀(私鑰、gh 憑證),內容以語法錯誤的
# 原始碼片段印進 gate 輸出、再進代發 notes。取 git 物件時 symlink 只是一個 mode 120000
# 的 blob,這裡看到就判紅——同 gitleaks.sh 對 .gitleaksignore 連結的處置。
#
# ## 規則錨 gate home
#
# `--config ${ASP_GATE_HOME}/policies/ruff.toml`:受檢卷自己的 pyproject 改不到規則
# (同 opengrep 規則自持於 policies)。不 cd 進受檢卷(#805 的營運約束);`--no-cache`
# 不在 gate home 留 `.ruff_cache`。不帶 `--force-exclude`:ruff 的預設 exclude 會讓
# `dist/`、`.venv/`、`node_modules/` 底下的 .py 靜默略過——受檢面由變更集決定,不由目錄名決定。
#
# ## 行內豁免不生效
#
# 受檢檔裡的 `# noqa` / `# ruff: noqa` 一律不算數(`--ignore-noqa`,見下方 RUFF)——
# 寫豁免的人就是被檢的人(gitleaks 以 `--ignore-gitleaks-allow` 關掉的同一類)。
# #852 原本留著它(AC-3 要刻意寫法以行內 noqa 附理由標明);#805 合流時人裁改關
# (2026-10-11),刻意的例外改寫成不觸發的形態,或在 gate home 的 policies/ruff.toml
# 豁免(那一份由人 merge)。
#
# ## 退出碼
#   0 —— 受檢的 .py 零命中,或變更集裡沒有 .py
#   1 —— 有命中;受檢檔是連結;base 解不出;變更集算不出;ruff 執行錯誤;缺規則檔 / ruff
set -u
PROJ="${ASP_GATE_PROJ:-.}"
CONFIG="${ASP_GATE_HOME:-.}/policies/ruff.toml"
# `--ignore-noqa`(#805 × #852 合流):受檢物寫一行 `# noqa: <代碼>` 就能讓尺失效——
# 那是「受檢方改得動判它的尺」(config_trust 的 inline_disable)。刻意的例外改由
# gate home 的 policies/ruff.toml 豁免(人審)。2026-10-11 實測三個消費端受影響的
# noqa 為 0、asp-ng 2 處(已改寫成不觸發)。
RUFF=(ruff check --config "$CONFIG" --no-cache --quiet --ignore-noqa)

if [ ! -f "$CONFIG" ]; then
  echo "❌ python-lint: 缺規則檔 $CONFIG"
  exit 1
fi
if ! command -v ruff >/dev/null 2>&1; then
  echo "❌ python-lint: 未安裝 ruff(CI 由 asp-ci 的 vendoring 步驟放進 PATH;本機見 docs/runtime-deploy.md)"
  exit 1
fi

_GB="$(dirname "${BASH_SOURCE[0]}")/../lib/gate-base.sh"
if [ -f "$_GB" ]; then
  # shellcheck source=../lib/gate-base.sh
  . "$_GB"
else
  # vendoring 不完整:退回只認 GITHUB_BASE_REF(理由見 gate-base.sh 檔頭)。
  echo "⚠️  python-lint: 缺 .asp/lib/gate-base.sh(vendoring 不完整),只認 GITHUB_BASE_REF" >&2
  asp_gate_base() {
    ASP_BASE_REF=""; ASP_BASE_DECL="${GITHUB_BASE_REF:-}"; ASP_BASE_FROM="GITHUB_BASE_REF(CI PR 情境)"
    [ -n "$ASP_BASE_DECL" ] || return 2
    git -C "${1:-.}" rev-parse --verify --quiet "origin/${ASP_BASE_DECL}^{commit}" >/dev/null 2>&1 || return 1
    ASP_BASE_REF="origin/$ASP_BASE_DECL"
  }
fi

LIST="$(mktemp)"
BLOB="$(mktemp)"
trap 'rm -f "$LIST" "$BLOB"' EXIT

asp_gate_base "$PROJ"
case $? in
  0)
    SCOPE="${ASP_BASE_REF}...HEAD(來源:${ASP_BASE_FROM})"
    WHERE="HEAD"
    if ! git -C "$PROJ" diff -z --name-only --diff-filter=ACMRT "${ASP_BASE_REF}...HEAD" -- '*.py' >"$LIST" 2>/dev/null; then
      echo "❌ python-lint: 算不出 ${SCOPE} 的變更集(git diff 失敗;沒有共同祖先?)"
      echo "   fail-closed:驗不到受檢物時不冒充通過(#583)"
      exit 1
    fi
    ;;
  1)
    echo "❌ python-lint: 宣告了 base(${ASP_BASE_FROM}=${ASP_BASE_DECL})卻解不出 ref——驗不到這一次的變更集"
    echo "   fail-closed:驗不到受檢物時不冒充通過(#583)"
    exit 1
    ;;
  *)
    if [ -n "$(git -C "$PROJ" diff --staged --name-only 2>/dev/null || true)" ]; then
      SCOPE="staged"
      WHERE="index"
      if ! git -C "$PROJ" diff --staged -z --name-only --diff-filter=ACMRT -- '*.py' >"$LIST" 2>/dev/null; then
        echo "❌ python-lint: 算不出 staged 的變更集(git diff 失敗)"
        exit 1
      fi
    else
      echo "ℹ️  python-lint: 沒有宣告 base 也沒有 staged 變更——掃整個受檢專案的工作樹($PROJ)"
      out="$("${RUFF[@]}" "$PROJ" 2>&1)"
      rc=$?
      [ "$rc" -eq 0 ] && { echo "✅ python-lint: 全庫零命中"; exit 0; }
      printf '%s\n' "$out"
      if [ "$rc" -eq 1 ]; then
        echo "❌ python-lint: 有命中(多半可用 \`ruff check --config $CONFIG --fix <檔>\` 修)"
      else
        echo "❌ python-lint: ruff 執行錯誤(rc=$rc)——不是命中,看上面的訊息"
      fi
      exit 1
    fi
    ;;
esac

mapfile -t -d '' FILES <"$LIST"
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "✅ python-lint: 變更集沒有 .py($SCOPE)"
  exit 0
fi
echo "🔍 python-lint: 掃 ${#FILES[@]} 支 .py($SCOPE;內容取 ${WHERE} 的 git 物件)"

# 逐檔取 mode 與 blob:連結判紅、子模組略過、一般檔把 blob 經 stdin 餵給 ruff。
LINKS=()
HITS=0
ERRS=0
for f in "${FILES[@]}"; do
  if [ "$WHERE" = "HEAD" ]; then
    # 逐檔查詢一律字面比對:`x[A].py` 當 pathspec 會配到 `xA.py`(#852 複審)。
    # 只用在這兩處——`git diff -- '*.py'` 本來就要萬用字元,全域設 literal 會讓它永遠空。
    # `top`:diff 回的是相對 repo 根的路徑,PROJ 若是子目錄也要對得上。
    entry="$(git -C "$PROJ" ls-tree HEAD -- ":(top,literal)$f")"   # <mode> blob <sha>\t<path>
    mode="${entry%% *}"; rest="${entry#* * }"; sha="${rest%%$'\t'*}"
  else
    entry="$(git -C "$PROJ" ls-files -s -- ":(top,literal)$f")"  # <mode> <sha> <stage>\t<path>
    mode="${entry%% *}"; rest="${entry#* }"; sha="${rest%% *}"
  fi
  case "$mode" in
    120000) LINKS+=("$f"); continue ;;
    160000) continue ;;                                        # 子模組:不是這一格的受檢物
    100644|100755) ;;
    *) echo "❌ python-lint: 取不到 $f 的 git 物件(${entry:-空})"; ERRS=$((ERRS + 1)); continue ;;
  esac
  if ! git -C "$PROJ" cat-file blob "$sha" >"$BLOB" 2>/dev/null; then
    echo "❌ python-lint: 取不到 $f 的 blob($sha)"
    ERRS=$((ERRS + 1))
    continue
  fi
  # 不帶 --force-exclude:ruff 的預設 exclude 會讓 dist/、.venv/、node_modules/ 底下的檔
  # **靜默略過**(2026-10-08 實測 rc=0),等於給受檢方一個放違規碼的地方(#852 複審)。
  out="$("${RUFF[@]}" --stdin-filename="$f" - <"$BLOB" 2>&1)"
  rc=$?
  case "$rc" in
    0) ;;
    1) printf '%s\n' "$out"; HITS=$((HITS + 1)) ;;
    *) printf '%s\n' "$out"; echo "❌ python-lint: ruff 對 $f 執行錯誤(rc=$rc)"; ERRS=$((ERRS + 1)) ;;
  esac
done

if [ "${#LINKS[@]}" -gt 0 ]; then
  echo "❌ python-lint: 變更集裡有連結(symlink)形態的 .py——不跟隨、判紅(#852 複審 N1):"
  printf '   %s\n' "${LINKS[@]}"
fi
if [ "$HITS" -gt 0 ]; then
  echo "❌ python-lint: ${HITS} 支有命中(多半可用 \`ruff check --config $CONFIG --fix <檔>\` 修;行內 \`# noqa\` 不生效——刻意的例外改寫成不觸發的形態,或在 gate home 的 policies/ruff.toml 豁免)"
fi
if [ "${#LINKS[@]}" -gt 0 ] || [ "$HITS" -gt 0 ] || [ "$ERRS" -gt 0 ]; then
  exit 1
fi
echo "✅ python-lint: 零命中"
exit 0
