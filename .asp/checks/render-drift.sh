#!/usr/bin/env bash
# .asp/checks/render-drift.sh — committed 渲染物漂移檢查(asp-gate.yaml id: render-drift)
#
# 血緣:v4 session-audit.sh Iron Rule A 的信任外移承接(asp-ng issue #32 S1):
# 本地 sha256 自證(hook 驗 hook)退場,改由 Forge rulesets/CODEOWNERS(改動走人審)
# + 本檢查(渲染物與單一事實源一致,「漂移即 P0」——ADR-000 §7)組成完整性保證。
#
# **三軸(#605 兩軸;#677 補第三軸)**:渲染物 = render(asp-gate.yaml, renderer),
# 而在比對內容之前還有一問——「該存在的那一份,在不在」。
#   軸 A 來源座標    header 的 `source sha256:` == asp-gate.yaml 的實際 sha256
#   軸 B 渲染器座標  header 的 `renderer sha256:` == 現行渲染器的座標
#   軸 C 目標存在性  asp-gate.yaml **宣告了**的渲染目標,檔案要在
#
# 軸 C 的病灶(#677 重現步驟):修前本檔比的是「**存在的**檔案內容對不對」,
# 逐檔 `[ -f "$p" ] || continue`。於是 `rm .asp/nightly.sh` 之後整份對帳說「一致」
# ——整個渲染目標不見了,印的是綠燈。一份不在的渲染物不會漂移,它只是不存在,
# 而「不存在」在人眼前與「一致」長得一模一樣(同族:#654 工具缺席即略過、
# #666 全 skip 仍綠——三張都是宣告面與執行面之間沒有連結)。
#
# 軸 C 的判準來源,明訂(消費端未必渲染全部目標,故這一問不能用猜的):
#   ① 顯式優先:`asp-gate.yaml` 頂層 `render_targets: [<id>, …]`(選填欄,
#      schema.py 的 `RENDER_TARGETS_FIELD`)——寫了就以它為準,一個不多一個不少。
#   ② 未寫:由 `checks[].layer` 導出——宣告了某一層的檢查,該層的渲染物就該在
#      (對映表的散文面住 docs/asp-gate-schema.md §Layer 語意對映,程式面住
#      `render.py` 的 `RENDER_TARGETS`,本檔的 `PRESENCE_TABLE` 是它的 bash 複算)。
#   **反向保證**:未宣告該層檢查、也未列該目標的 repo 不會因此判紅——一個從來
#   沒有 nightly 檢查的消費端,不會因為上游有 nightly 而突然全紅。
# 只有軸 A 時本檢查**結構上盲目**:yaml 沒動、渲染器改了 → sha 不變 → 永遠綠,
# 而樹上那份 `.asp/gate.sh` 已不是現行渲染器的產出。asp-ng 自己有測試逼著同批
# 重渲,消費端沒有——它的 asp-gate.yaml 可能好幾個月沒動,上游每改一次渲染器
# 它就更舊一格而收不到任何訊號(#605 票文)。
#
# 用法:render-drift.sh [專案根目錄]
#   缺參數取 ${ASP_GATE_PROJ:-.}。驗 committed 渲染物:.asp/gate.sh、.asp/ci.sh、
#   .asp/nightly.sh、.mega-linter.yml、.github/workflows/asp-ci.yml(存在且帶
#   header 者才驗;無 header = 非渲染物)。
#   無 asp-gate.yaml / 無渲染物可驗 → exit 200(skip 契約);漂移 → exit 1。
#   **判紅優先於任何 skip(#723)**:已判到的紅不因「零渲染物」或「軸 B 驗不到」
#   而被早退吞掉——宣稱 skip 卻其實有 finding,就是「通過」涵蓋了「沒判」(#654)。
#   `render-drift.sh --targets` 印出渲染目標表(id / 落點 / 承載層 / 是否預設導出)。
#   **軸 B 取不到現行渲染器 → exit 200 而非 exit 0**:那一面驗不到,不冒充一致。
#
# 軸 C 的邊界,逐條誠實記:
#   ① `.mega-linter.yml` 與 `.github/workflows/asp-ci.yml` **預設不納入存在性判準**
#      (`PRESENCE_TABLE` 的 auto 欄為 0),顯式列進 `render_targets:` 才驗。理由分別是
#      「它是 lint 設定不是執行載體,本檔自 #383 起明文容許手寫」與**自指**——
#      asp-ci.yml 不在的話,本檢查自己就不會在消費端 PR 段跑,那一格判定沒有承載能力。
#   ② `.github/workflows/asp-nightly.yml` 相反,預設納入:它是 nightly 層**唯一**的
#      排程載體,不在即「宣告了 nightly 檢查而它永遠不會跑」(#124 蒸發的形狀)。
#      代價誠實記:補它要人代推一次(§10 紅線,App 無 `workflows` 權限),要退出
#      這一格的消費端就寫 `render_targets:`。
#   ③ 本軸只問「在不在」,不問內容——內容是軸 A/B 的事。一份手寫的同名檔過得了
#      軸 C,但過不了軸 A(渲染物必帶 header 那一格)。
#
# 軸 B 的邊界,逐條誠實記:
#   ① 座標涵蓋 `src/asp_cli/render.py` + `schema.py`(定義在 `render.py` 的
#      `RENDERER_SOURCES`,本檔的 `renderer_coord()` 是它的 bash 複算)。經由
#      schema 間接影響輸出的改動(例:`level.py` 的 LEVELS)看不到。
#   ② `.github/workflows/asp-ci.yml` **刻意不帶渲染器座標**——理由同 #290 不帶
#      source sha:凡改渲染器就會改到 workflow,而 App 依 §10 紅線推不了
#      workflow,那類票會原樣重演 #290 的死鎖。它的渲染器漂移由 asp-ng 自身 CI
#      的 same-source-render-check(全檔 diff)與 tests/test_ci_render.py 的逐
#      位元組釘死承擔;消費端側那一格無訊號,是**已知邊界**(.asp/pr/605.md)。
#   ③ 消費端多半取不到渲染器 → 本檢查在那一側對軸 B 只會 skip。那一側的落後
#      訊號由 `renderer-upstream`(ci 層、warning,與 vendor-upstream /
#      skill-upstream 同分層同進場慣例)承擔,不由本檢查冒充。
set -u

BASE="${1:-${ASP_GATE_PROJ:-.}}"

# >>> presence-axis(#677 軸 C;tests/test_render_drift.py 的變異驗證以本標記對
# 之間的區塊為切除目標——切掉即還原成只驗「存在的檔案內容對不對」的舊版,用以
# 證明舊版對「整個渲染目標不見」印綠燈。切除後剩下的腳本必須仍是合法 bash:故
# 軸 C 的表、函式與判定全部住在標記對內,軸 A / 軸 B 一個字都不依賴它們。)
#
# 渲染目標表 = `render.py` 的 `RENDER_TARGETS` 的 bash 複算,每行
#   <id> <落點> <承載層,逗號分隔> <auto:未寫 render_targets 時是否自動導出>
# 兩側相等由 tests/test_render_drift.py 釘住(任一側加一列或改一欄即紅)。
PRESENCE_TABLE="gate .asp/gate.sh gate 1
ci .asp/ci.sh ci 1
megalinter .mega-linter.yml gate,ci 0
ci-workflow .github/workflows/asp-ci.yml gate,ci 0
nightly .asp/nightly.sh nightly 1
nightly-workflow .github/workflows/asp-nightly.yml nightly 1"

if [ "${1:-}" = "--targets" ]; then
  printf '%s\n' "$PRESENCE_TABLE"
  exit 0
fi

# 顯式宣告的目標 id(頂層 `render_targets:`;行內 `[a, b]` 與區塊 `- a` 兩形都吃)。
# 值以裸字或雙/單引號書寫,註解容許;解析只到下一個頂層鍵為止。
presence_declared() {
  awk '
    /^render_targets:[ \t]*(#.*)?$/ { inb = 1; next }
    /^render_targets:/ {
      rest = $0; sub(/^render_targets:[ \t]*/, "", rest); print rest; inb = 1; next
    }
    inb && /^[ \t]*#/ { next }
    inb && /^[ \t]*-/ { v = $0; sub(/^[ \t]*-[ \t]*/, "", v); print v; next }
    inb { exit }
  ' "$1" | sed 's/#.*//' | tr -d "\"'" | tr -s ' \t,[]' '\n' | grep -v '^$'
}
# <<< presence-axis

SRC="$BASE/asp-gate.yaml"
if [ ! -f "$SRC" ]; then
  echo "⏭  render-drift: 無 asp-gate.yaml($SRC),略過"
  exit 200
fi
if ! command -v sha256sum >/dev/null 2>&1; then
  echo "⏭  render-drift: sha256sum 缺,略過"
  exit 200
fi

WANT=$(sha256sum "$SRC" | cut -d' ' -f1)
FOUND=0
FAIL=0

# >>> presence-axis(軸 C 的判定本體:宣告了的渲染目標,檔案在不在)
#
# 為什麼排在內容比對**之前**:一份不在的渲染物不會漂移,它只是不存在;先問
# 「在不在」才問「對不對」。判紅一律不降級成 skip(同軸 B 的「判紅優先」裁定)。
P_EXPLICIT=0        # 1 = asp-gate.yaml 顯式寫了 render_targets:
P_WANT=""           # 該存在的目標 id(空白分隔)
P_TOTAL=0           # 判定項數
P_MISSING=0         # 不在的項數
P_HOW=""            # 判準怎麼來的(輸出要說得出來源)

if grep -qE '^render_targets:' "$SRC"; then
  P_EXPLICIT=1
  P_HOW="asp-gate.yaml 的 render_targets: 顯式宣告"
  P_WANT=$(presence_declared "$SRC" | tr '\n' ' ')
  for id in $P_WANT; do
    if ! printf '%s\n' "$PRESENCE_TABLE" | awk -v i="$id" '$1 == i { f = 1 } END { exit !f }'; then
      echo "❌ render-drift: render_targets 宣告了不存在的渲染目標「$id」"
      echo "   合法值:$(printf '%s\n' "$PRESENCE_TABLE" | awk '{ printf "%s%s", (n++ ? " " : ""), $1 }')"
      echo "   → 拼錯一個字而靜默不驗,正是本軸要治的那一種失效:故 fail-closed"
      FAIL=1
    fi
  done
else
  P_HOW="asp-gate.yaml 的 checks[].layer 導出(未寫 render_targets:)"
  # 只認「行首縮排 + layer: <值>」且整行到此為止的形——notes 之類的長字串裡
  # 出現同樣的字不算宣告。
  P_LAYERS=" $(grep -E '^[[:space:]]*layer:[[:space:]]*[a-z]+[[:space:]]*$' "$SRC" \
    | awk '{ print $2 }' | sort -u | tr '\n' ' ')"
fi

while read -r p_id p_path p_layers p_auto; do
  [ -n "$p_id" ] || continue
  p_want=0
  if [ "$P_EXPLICIT" -eq 1 ]; then
    case " $P_WANT " in *" $p_id "*) p_want=1 ;; esac
  elif [ "$p_auto" = "1" ]; then
    # 承載層有任一層被宣告 → 這份渲染物該存在
    p_old_ifs="$IFS"; IFS=','
    for p_l in $p_layers; do
      case "$P_LAYERS" in *" $p_l "*) p_want=1 ;; esac
    done
    IFS="$p_old_ifs"
  fi
  [ "$p_want" -eq 1 ] || continue
  P_TOTAL=$((P_TOTAL + 1))
  [ -f "$BASE/$p_path" ] && continue
  P_MISSING=$((P_MISSING + 1))
  FAIL=1
  echo "❌ render-drift: 宣告的渲染目標**整個不存在**:$p_id → $p_path"
  echo "   判準:$P_HOW"
  echo "   一份不在的渲染物不會漂移——修前它逐檔 continue,於是刪掉整份反而是綠的(#677)"
  case "$p_path" in
    .github/workflows/*)
      echo "   → 跑 \`asp render $p_id\` 後提交;這份是 workflow,依 §10 紅線須由人代推"
      echo "     (App 一律無 workflows 權限;消費端若不由 asp 管這一份,寫 render_targets: 明示)"
      ;;
    *)
      echo "   → 跑 \`asp render $p_id\` 後提交(消費端若不渲染這一份,寫 render_targets: 明示)"
      ;;
  esac
done <<PRESENCE_EOF
$PRESENCE_TABLE
PRESENCE_EOF

if [ "$P_MISSING" -gt 0 ]; then
  echo "❌ render-drift: $P_MISSING/$P_TOTAL 個宣告的渲染目標不在位——**宣告面與執行面斷開**"
  exit 1
fi
if [ "$P_TOTAL" -eq 0 ]; then
  echo "⏭  render-drift: 存在性軸零判定項(未宣告任何渲染目標)——零判定項不是通過"
else
  echo "✅ render-drift: 宣告的渲染目標皆在位($P_TOTAL/$P_TOTAL;判準:$P_HOW)"
fi
# <<< presence-axis

# >>> renderer-axis(#605 軸 B;tests/test_render_drift.py 的變異驗證以本標記
# 對之間的區塊為切除目標——切掉即還原成只有軸 A 的舊版,用以證明舊版漏得掉
# 「渲染器改了但 yaml 沒改」。切除後剩下的腳本必須仍是合法 bash:故軸 B 的
# 狀態變數、函式與判定全部住在標記對內,軸 A 一個字都不依賴它們。)
#: 帶渲染器座標的渲染物(asp-ci.yml 不在內,理由見檔頭邊界②)
COORD_ARTIFACTS=" .asp/gate.sh .asp/ci.sh .asp/nightly.sh .mega-linter.yml "
R_WANT=""      # 現行渲染器的座標;空 = 這一面驗不到
R_HOW=""       # 座標怎麼取到的(輸出要說得出來源)
R_ELIGIBLE=0   # 應帶座標的渲染物件數
R_JUDGED=0     # 真的比成的項數

# 渲染器座標的 bash 複算:與 `render.py` 的 `renderer_sha()` 同一個定義——
# 每行 `<檔名> <sha256>`(檔名字典序)組成清單文字,再對清單取 sha256。
# 兩側同值由 tests/test_render_drift.py 釘住(定義漂了就紅)。
renderer_coord() {
  local d="$1" n h manifest=""
  for n in render.py schema.py; do
    [ -f "$d/$n" ] || return 3
    h=$(sha256sum "$d/$n" | cut -d' ' -f1) || return 3
    manifest="$manifest$n $h
"
  done
  printf '%s' "$manifest" | sha256sum | cut -d' ' -f1
}

# 取得管道三選一(判定不換,管道可換;形態同 vendor-upstream):
#   ASP_RENDERER_DIR    指定 asp_cli 套件目錄(內含 render.py / schema.py)
#   樹內 src/asp_cli    asp-ng 自己與任何帶原始碼的 checkout
#   ASP_RENDERER_ID_CMD 自備命令,印出座標(缺省 `asp render renderer-id`)
if [ -n "${ASP_RENDERER_DIR:-}" ]; then
  if R_WANT=$(renderer_coord "$ASP_RENDERER_DIR"); then
    R_HOW="ASP_RENDERER_DIR=$ASP_RENDERER_DIR"
  else
    R_WANT=""
  fi
elif [ -d "$BASE/src/asp_cli" ]; then
  if R_WANT=$(renderer_coord "$BASE/src/asp_cli"); then
    R_HOW="樹內 $BASE/src/asp_cli"
  else
    R_WANT=""
  fi
elif [ -n "${ASP_RENDERER_ID_CMD:-}" ]; then
  # 刻意不 quote:允許帶參數的命令(同 ASP_VENDOR_FETCH 的用法)
  # shellcheck disable=SC2086
  if R_WANT=$($ASP_RENDERER_ID_CMD 2>/dev/null); then
    R_HOW="ASP_RENDERER_ID_CMD=$ASP_RENDERER_ID_CMD"
  else
    R_WANT=""
  fi
elif command -v asp >/dev/null 2>&1; then
  if R_WANT=$(asp render renderer-id 2>/dev/null); then
    R_HOW="已安裝的 asp CLI(asp render renderer-id)"
  else
    R_WANT=""
  fi
fi
case "$R_WANT" in
  *[!0-9a-f]* | "") R_WANT="" ;;   # 非 64 位 hex 一律當取不到,不拿垃圾去比
  *) [ "${#R_WANT}" -eq 64 ] || R_WANT="" ;;
esac
# <<< renderer-axis

# asp-ci.yml **刻意不再帶 sha 錨點**(#290;#383 §2.6 定調為永久不得回收——
# 修後 workflow 與源無關,掛 sha 錨點的宣稱恆假,比不掛更糟)。清單保留該檔
# 是為了相容既有消費端(舊渲染物仍帶 header 者照驗);新渲染物無 header 即
# 自動略過。其漂移由 asp-ng 自身 CI 的全檔 diff + 人的 PR 審查承擔。
# 錨點改由 .asp/ci.sh 承接(#383):ci 層檢查清單自此住那一份,且它 worker 推得動。
# .asp/nightly.sh(#124)同理納入:它也是**被實際執行**的渲染物,且 nightly 是
# 唯一跑 mutation 與 quarantine 續跑的地方——那份清單一漂,漂掉的是「哪些測試
# 今晚會被跑到」,而 nightly 的輸出沒有人逐日讀,漂了不會有人發現。
for f in ".asp/gate.sh" ".asp/ci.sh" ".asp/nightly.sh" ".mega-linter.yml" ".github/workflows/asp-ci.yml"; do
  p="$BASE/$f"
  [ -f "$p" ] || continue
  got=$(grep -m1 -oE 'source sha256: [0-9a-f]{64}' "$p" 2>/dev/null | awk '{print $3}')
  if [ -z "$got" ]; then
    # .asp/gate.sh 與 .asp/ci.sh 是**被實際執行**的渲染物,必帶 header:原本無
    # header 即逐檔跳過,只要另一檔仍帶 header 就整體回報一致——刪 header 即可
    # 讓竄改的渲染物過關(補審 BLOCKER-2;#383 把 ci.sh 一併納入,它自本票起
    # 是 CI 唯一的 ci 層執行路徑)。另兩者容許手寫(非渲染的 lint 設定、無錨點
    # 的 workflow),維持不驗。
    case "$f" in
      ".asp/gate.sh"|".asp/ci.sh"|".asp/nightly.sh")
        echo "❌ render-drift: $f 無 'source sha256:' header——渲染物必帶來源標記,疑遭手改或取代"
        FOUND=1
        FAIL=1
        ;;
    esac
    continue
  fi
  FOUND=1
  if [ "$got" != "$WANT" ]; then
    echo "❌ render-drift: $f 的 source sha256 與 asp-gate.yaml 不符——渲染物漂移即 P0,重跑 asp render gate / asp render ci 後提交"
    FAIL=1
  fi

  # >>> renderer-axis(軸 B 的逐檔判定)
  if [ -n "$R_WANT" ]; then
    case "$COORD_ARTIFACTS" in
      *" $f "*)
        R_ELIGIBLE=$((R_ELIGIBLE + 1))
        rgot=$(grep -m1 -oE 'renderer sha256: [0-9a-f]{64}' "$p" 2>/dev/null | awk '{print $3}')
        if [ -z "$rgot" ]; then
          echo "❌ render-drift: $f 無 'renderer sha256:' 座標——**renderer 側落後**:"
          echo "   這份渲染物早於「渲染器開始記錄座標」的那一版(#605),來源側沒有改變"
          echo "   → 重跑 asp render gate / asp render ci / asp render nightly 後提交"
          FAIL=1
        else
          R_JUDGED=$((R_JUDGED + 1))
          if [ "$rgot" != "$R_WANT" ]; then
            echo "❌ render-drift: $f 的 renderer 座標與現行渲染器不符——**renderer 側落後**,不是來源側改了"
            echo "   渲染物記   $rgot"
            echo "   現行渲染器 $R_WANT($R_HOW)"
            echo "   → asp-gate.yaml 一個位元組都沒變也會發生:渲染器改了而這份渲染物沒重渲"
            echo "   → 重跑 asp render gate / asp render ci / asp render nightly 後提交"
            FAIL=1
          fi
        fi
        ;;
    esac
  fi
  # <<< renderer-axis
done

# >>> fail-before-skip(#723)
# 判紅優先於「這一面驗不到」(同 vendor-upstream #586):軸 A 判到了漂移就是判到了,
# 不因軸 B 失聯而降級成 skip。
# #723 把同一句話套滿:也不因**在場零份渲染物**而降級成 skip。判紅的來源不限於
# 逐檔迴圈——宣告面的判定(例:render_targets 宣告了枚舉外的 id)在零渲染物時
# 一個檔都不會進迴圈,`FOUND` 仍是 0;這道檢查若站在那個 skip 早退之後,那格紅
# 就被吞成「略過」,正是 #654 在治的那一族(「通過」涵蓋了「沒判」)。故本區塊
# 必須站在**所有** skip 早退之前。
# tests/test_render_drift.py 的變異驗證以本標記對與下方 `no-artifacts-skip` 標記
# 對為支點:把兩塊對調即還原成 #723 之前的舊順序,用以證明舊順序吞得掉那一格。
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
# <<< fail-before-skip

# >>> no-artifacts-skip
if [ "$FOUND" -eq 0 ]; then
  echo "⏭  render-drift: 無 committed 渲染物可驗,略過"
  exit 200
fi
# <<< no-artifacts-skip

echo "✅ render-drift: 渲染物與單一事實源(asp-gate.yaml)一致"

# >>> renderer-axis(軸 B 的 skip 契約與綠燈說明)
if [ -z "$R_WANT" ]; then
  echo "⏭  render-drift: 略過——渲染器座標這一面**驗不到**(本機取不到現行渲染器),不冒充一致"
  echo "   軸 A(來源座標)已一致;軸 B 問的是「這份渲染物是不是**現行渲染器**產的」,本次沒量到"
  echo "   取得管道:ASP_RENDERER_DIR(asp_cli 套件目錄)/ 樹內 src/asp_cli / ASP_RENDERER_ID_CMD / 已安裝的 asp CLI"
  echo "   消費端側的「落後上游 renderer」訊號由 renderer-upstream(ci 層,warning)承擔"
  exit 200
fi
if [ "$R_ELIGIBLE" -eq 0 ]; then
  echo "⏭  render-drift: 略過——軸 B 判得動卻零比對項(在場渲染物皆不在帶座標之列)"
  echo "   帶座標者:${COORD_ARTIFACTS# };asp-ci.yml 刻意不帶(#290 死鎖,見本檔檔頭邊界②)"
  exit 200
fi
echo "✅ render-drift: 渲染器座標一致($R_JUDGED/$R_ELIGIBLE 項;座標取自 $R_HOW)"
# <<< renderer-axis

exit 0
