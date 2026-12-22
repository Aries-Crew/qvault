"""隱形 Unicode 字元掃描——「全文人審」的機械前置(asp-gate.yaml id: unicode-safety;#1017)。

## 這一支在治什麼

決策 52 / 87 把外部內容的信任建立在**全文人審**上;`policies/skill-adopt-checklist.md`
§B 要審查者「逐檔讀完」。但有一族字元人眼讀不到:零寬空白、bidi 覆寫、Tag block
(U+E0000–E007F)。把指令藏進這些字元裡,LLM 讀得到、人看不到——「ASCII smuggling」
就是這一招。人審再認真也補不上這一格,故它必須是機械的,而且要排在人讀之前。

判準借 ECC `scripts/ci/check-unicode-safety.js`(`docs/ecc-borrow-eval.md` A2),
**模式落地、不引依賴**:純 stdlib,一支 Python 檔。

## 掃什麼、不掃什麼(誠實記)

* 擋的清單在 ``BANNED_RANGES``,逐段附名;**判準**見下面「擋的是哪一族」。
* **放行** U+200C(ZWNJ)、U+200D(ZWJ):本 repo 的 ZWJ 是 emoji 序列的黏合劑,
  擋它就是把每份文件裡的 emoji 序列判紅——護欄會被整條關掉。代價:這兩個也是
  零寬字元,**本掃描對它們不設防**;要補得先有「emoji 序列內才放行」的判定,而
  stdlib 的 ``unicodedata`` 沒有 Extended_Pictographic 屬性可查。
* **U+FE00–FE0F(VS1–16)只放行「緊跟在可見字元之後的單一個」**(#1628,2026-11-19
  人裁;見下面「VS1–16 收到單一形」那一節):⚠️ = U+26A0 + U+FE0F 照過,而連續兩個
  以上、或不接在可見字元之後的 VS 判紅。
* ECC 另擋 emoji 本身;asp-ng 不擋——它們在這裡是輸出慣例,不是風險。
* 二進位(含 NUL)與非 UTF-8 的檔略過不掃:它們不是人要讀的文字。**例外**:副檔名
  是文字類(``TEXT_SUFFIXES``)卻含 NUL 或不是 UTF-8 → 判紅——否則一個前綴 NUL 的
  ``.md`` 就躲過 gate(獨立複審 #1026)。
* U+00AD(SOFT HYPHEN)放行:排版文字常見,只在斷行處顯示;列在 ``TOLERATED``。
* **檔首的單一 BOM 放行,只在 gate 掃樹時**(2026-10-20 使用者裁定):Windows
  PowerShell 5.1 要靠檔首 BOM 才會把 UTF-8 讀對,Augur 的 ``monitoring/windows/*.ps1``
  就是實例。行中、緊接的第二個、後面某一行行首的 U+FEFF 照擋。skill adopt 走
  ``scan_text`` 的預設(嚴格),檔首 BOM 照擋——見 ``LEADING_BOM``(#1061 複審)。

## 擋的是哪一族:`Default_Ignorable_Code_Point` ∪ `Cf` 減 `TOLERATED`(#1585)

前兩版是**逐個點名**:ECC 借來的 11 段,加獨立複審(#1026)補的 5 段。點名註定漏
——PR #1552(#1546)的主管層獨立複審實跑打穿:在值的隨機段每 15 字插一個
U+180B / U+FFA0 / U+1D173,這 16 段一個都認不出來,而那三個依 CSS Text 規範
**瀏覽器渲染時必須隱藏**。漏的是 19 個已指派的 DI 碼位(U+17B4–17B5、U+180B–180D、
U+180F、U+FFA0、U+1BCA0–1BCA3、U+1D173–1D17A),最刺眼的是 U+3164(HANGUL FILLER)
有收而它的半形版 U+FFA0 沒收。

故 #1585 起換判準,不再是「再補幾個」:

    BANNED_RANGES == Default_Ignorable_Code_Point ∪ Cf − TOLERATED

* **為什麼是這兩個屬性取聯集**:DI 的定義就是「渲染時必須隱藏」;`Cf` 是格式字元。
  兩邊互有出入——漏收的那 19 個裡有 7 個(U+17B4–17B5、U+180B–180D、U+180F、U+FFA0)
  的 general category 是 ``Mn`` 或 ``Lo`` **不是** ``Cf``(掃 ``Cf`` 不夠),而
  U+FFF9–FFFB、U+13430–1343F 與 prepended concatenation mark 那一族是 ``Cf``
  **卻被 DI 排除**(掃 DI 也不夠)。
* **`Cf` 那一半的理據不是「渲染時必須隱藏」,誠實記**:上游把 prepended
  concatenation mark(U+0600–0605、U+06DD、U+070F、U+0890–0891、U+08E2、U+110BD、
  U+110CD)排除在 DI 之外,理由逐字是「exceptional format characters that **should
  be visible**」——對這 13 個碼位,上面那句 DI 的理據正好相反,它們是靠 ``Cf``
  那一半進來的(票文與主管層 2026-11-16 的裁定都明示收 `Cf` 全集)。同理
  U+17B4–17B5(高棉)與 U+180B–180D / U+180F(蒙古文變體選擇子)在**真的以那些
  文字書寫**的檔案裡是合法字元。擋它們的理由因此不是「人眼讀不到」而是
  「本 repo(與受治理的消費端)不寫那些文字,而它們是便宜的夾帶載體」——
  代價是:**有阿拉伯文 / 敘利亞文 / 蒙古文 / 高棉文文件的 repo,這支 blocker 會判紅**,
  而本檢查只有 ``TOLERATED`` 與檔首 BOM 兩種放行、沒有逐檔豁免機制。處置與
  legacy 編碼檔那一格同形:本 repo 基準 0(2026-11-17 實查),消費端有存量就在
  onboarding 時先處置或在自己那份判定本體加 ``TOLERATED``。
* **``TOLERATED`` 一格不動**(主管層 2026-11-16 裁定;#1628 同樣一格不動——它加的是
  ``scan_text`` 的上下文判準,不是把 VS 移出本表,見下節):那 19 個碼位(U+200C、
  U+200D、U+00AD、U+FE00–FE0F)的放行理由見下一節與 ``TOLERATED``;本 repo
  2026-11-17 實查 **307 個檔**帶 U+FE0F(⚠️ = U+26A0 + U+FE0F)。收它等於把
  那 307 個檔判紅,而護欄會被整條關掉。故判準寫成「減 ``TOLERATED``」,
  **不是**放寬——那四族修前修後都放行,逐格相同。
* **連保留(``Cn``)的 DI 碼位一起收**:AC 要的是「所有**已指派**的」,本表取的是
  上游 ``DerivedCoreProperties.txt`` 的 DI 全集(含保留),故是它的超集。理由是
  一致性——修前的 Tag block(U+E0000–E007F)與 VS17–256(U+E0100–E01EF)兩段
  本來就把其中的保留碼位一起擋了,把保留碼位挑出來反而要多一條說不出理由的例外;
  代價是 3738 個保留碼位進表,而它們在版控樹上恆為 0 命中(2026-11-17 實查 1124 檔)。
* **清單不手抄**:``tests/test_unicode_safety.py`` 的「#1585」那一節自
  ``unicodedata``(``Cf`` 與 general category)加 ``tests/fixtures/ucd/`` 下那份
  上游屬性檔(``Other_Default_Ignorable_Code_Point`` / ``Variation_Selector`` /
  ``Prepended_Concatenation_Mark``——這三個 ``unicodedata`` 查不到)**重算一次**本表,
  集合不等即紅。節錄檔釘的版本是 15.0.0(2026-11-17 實查的執行環境版本,登記在
  ``.asp-fact-check.md``);節錄檔與執行環境不同版時,那個**等式**沒有意義(算的是
  兩版的差集)故 skip,而「有沒有漏收」改由兩支**不吃版本的單向檢查**恆跑地守
  (`test_every_cf_in_this_interpreter_is_judged_regardless_of_version` 與
  `test_the_vendored_di_material_is_judged_regardless_of_version`;主管層獨立複審
  第 1 輪 M1)。
* **威脅在渲染端那一版 Unicode,不在開發者的直譯器**:一個碼位會不會「人眼看不到」,
  取決於**讀的人**用的瀏覽器 / GitHub 怎麼渲染它,而那依的是它們那一版的
  `Default_Ignorable` 與 `Cf` 表——與本機 ``python3`` 內建的 ``unicodedata`` 是哪一版
  無關。兩個推論:① 本表寧寬不窄(這也是連保留碼位一起收的理由之一);② 節錄檔釘
  版本是為了讓**對帳可重現**,不是對威脅面的陳述,故版本不符時該停的是等式而不是
  漏收那一問。主管層 2026-11-18 在 Python 3.14 / Unicode 16.0.0 上實跑本表:
  ``[c for c in range(0x110000) if category(c) == 'Cf' and not is_banned(c)
  and c not in TOLERATED]`` → ``[]``(Unicode 16 沒有新增的 ``Cf`` 漏在表外)。
* **與遮罩器那一側不必相同**(主管層同一則裁定):``src/asp_cli/secrets.py`` 的
  ``INVISIBLE_RANGES`` 收的是 DI ∪ ``Cf`` 的**全集**(4206 個碼位),本表是它減掉
  ``TOLERATED`` 後的 4187 個。兩邊問的不是同一件事——遮罩器問「渲染時看不見嗎」
  (看不見就該丟,U+FE0F 照丟),gate 問「容忍它出現在版控檔案裡嗎」(⚠️ 要留)。
  本表是那一側的真子集,故那一側的漂移守衛(``tests/test_secrets_mask.py``:
  正本有而它沒跟上即紅)照舊綠。

## VS1–16 收到單一形:序列判紅、單個照放行(#1628)

#1608 把 VS1–16 整段放進 ``TOLERATED``,理由是 ⚠️(U+26A0 + U+FE0F)是合法內容。
PR #1625(#1615)的主管層複審指出那個放行面被低估了:**連續的 VS1–16 每個字元藏
4 bit,夾帶得進任意長度的隱形內容**(變體選擇子夾帶手法),而 triage 貼在票上的
留言會被逐字引用進下一輪的模型簡報(``src/asp_cli/triage.py`` 的
``render_split_suggest`` 那一句)——那是一條把隱形內容帶進模型輸入的路。

**2026-11-19 使用者裁定(三案選 (b)「只收序列」)**:

* 緊跟在**可見字元**之後的**單一** VS1–16 照放行(⚠️ 這一形);
* **連續兩個以上**的 VS、或**不接在可見字元之後**的 VS(開頭、換行後、空白後、
  零寬字元後)判紅。
* 實查的代價:2026-11-18 逐檔實測全樹 1142 個版控檔,帶 U+FE00–FE0F 的有
  **313 檔、共 921 處**,而**連續兩個以上的 VS 零處、不接在可見字元後的 VS 也零處**
  ——故這個判準在今天的樹上**誤紅為零**(它只擋今天不存在的那一形)。
* 判準落在 ``vs_run_is_banned`` 與 ``is_visible_base``,只由 ``scan_text`` 呼叫。

**上下文判定只住 ``scan_text`` 一處**(同一則裁定的第二半;先例是
``allow_leading_bom`` 那一格位置例外):

* ``is_banned(codepoint)`` 的對外契約**一字不動**——它有三個讀者(``skill_adopt``、
  triage 的中和面、``src/asp_cli/secrets.py`` 的漂移守衛),而「逐字元、無上下文」
  正是它們接得上的那個形;
* 故 ``_needs_esc`` / ``esc_untrusted`` 照舊逐字元、映射仍是單射(``esc_untrusted``
  的第四個設計裁定),VS1–16 在**跳脫面**仍整段放行。
* **已知殘留(誠實記)**:一段連續 VS 經 triage 的中和面(``neutralise_untrusted``)
  仍**原樣**上票面、並原樣進下一輪簡報。本票收的是**版控樹與 commit 訊息**那一面
  (gate 的掃描面),不是中和面。要連那一面一起收,得裁「``_needs_esc`` 改成字串級」
  ——那會動到 triage 的逐字元中和與還原性,屬另一張票。
  同一筆殘留另記在 ``src/asp_cli/triage.py`` 的 ``neutralise_untrusted`` docstring
  與 ``.asp/pr/1628.md``。
* ``src/asp_cli/secrets.py`` 的 ``INVISIBLE_RANGES`` 那一側**本票不動**:它今天就已經
  收 VS1–16(逐字說明「收得比正本寬是刻意的」——遮罩器問的是「渲染時看不見嗎」),
  故那一側的漂移守衛(本表 ⊆ 它)照舊綠。

**消費端判紅時怎麼處置(與上面 ``Cf`` / DI 那一族不同)**:上面那一族的處置是「在該
repo 的判定本體加 ``TOLERATED``」,而**這一條加 ``TOLERATED`` 無效**——VS1–16 本來就
在 ``TOLERATED`` 上,判它的是 ``scan_text`` 的**擺法**那一層,而那一層不讀 ``TOLERATED``
(逐碼位那張表只回答「這個碼位本身判不判紅」)。處置只有一種:**把那一段 VS 從檔案裡
刪掉或改寫**(連續兩個以上 → 只留合法的那一個;不接可見字元的 → 在它前面補回基底字元,
或整個刪掉)。真有存量而不想清的消費端,要改的是 ``vs_run_is_banned`` 本身——那是**改
判準**,不是加豁免。本 repo 今天零命中,故這是記帳而非待清存量。同一段記在
``asp-gate.yaml`` 的 ``unicode-safety`` notes。

**已知上限:「可見」是 ``isprintable() and not isspace()``,不是「畫得出墨」**
(PR #1677 主管層獨立複審第 1 輪點名)。U+2800 BRAILLE PATTERN BLANK 四問全過卻渲染成
空白,故 ``U+2800 VS U+2800 VS …`` 這個交錯形在票面上整串看不見而本判準放行;同族的
U+3164 / U+115F(HANGUL FILLER)在 ``BANNED_RANGES`` 上,當不了載體。交錯形與空白字形
載體依人裁是**已記帳的殘留**,由主管層另開後續票承接——現狀釘在
``tests/test_unicode_safety.py::test_a_blank_shaped_carrier_is_still_accepted_as_a_visible_base``。

## 這一份住 `.asp/checks/`,不住 `src/asp_cli/`

它隨檢查 vendoring、只吃 stdlib、任何 python3(3.8+)都跑得動——消費端不裝 asp 也要
能跑(同 `vendor-verify` 的立場)。第一版把它放在 `src/asp_cli/` 並經 py-interp 薄殼呼叫,
sandbox PoC 抓到:gate home 沒有 src、PATH 沒有 asp 時整支紅。**不要在這裡 import asp_cli**。

## 兩個輸入面:樹,與 commit 訊息(#1029)

樹那一面掃的是檔案內容;**commit 訊息也是人要讀、LLM 也會讀的文字**(QA brief、
審查、`git log` 進 prompt),同一族字元同樣藏得進去。實錄:PR #1026 的獨立複審
自己漏過一次——訊息本文被工具解出真 U+200B,gate 與 ``test_this_repo_is_clean``
都抓不到(兩者都只看樹),是複審者以 Grep 掃證據檔才看見。

故本檔多一個入口 ``--commit-messages``:讀 stdin 上的 ``git log -z --format=%H%n%B``
記錄串,對每一筆訊息跑**同一份** ``scan_text``(見 ``scan_commit_messages``)。
判定一份都不新增——新增的只有輸入面。範圍與情境判定(range / 非 range)住
`.asp/checks/unicode-safety.sh`,base 的那一問轉給 `.asp/lib/gate-base.sh`。

## 兩個入口

* gate:`.asp/checks/unicode-safety.sh` 以 ``python3 -I`` 跑本檔**兩次**——一次掃
  整棵受檢樹、一次掃本次範圍內的 commit 訊息(blocker;本 repo 2026-10-18 基準為
  0 命中,故不設寬限)。
* adopt:``skill_adopt.plan()`` 取回上游檔案後、印全文給人審**之前**先過
  ``scan_text``——命中即 ``AdoptError``,人不必去讀一份他讀不到全部的東西。
  `src/asp_cli/unicode_safety.py` 是**載入器**,呼叫時才把本檔載進來;不是第二份。
"""
from __future__ import annotations

import argparse
import os
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

#: (起, 迄, 說明)。迄為含。前 11 段借 ECC;接著 5 段是獨立複審(#1026)補的同族
#: 不可見格式字元,2026-10-18 實查本 repo 基準同為 0;最後 18 段是 #1585 依判準
#: **DI ∪ `Cf` 減 ``TOLERATED``** 補齊的(見檔頭「擋的是哪一族」)。
#:
#: **逐段分寫而不合併相鄰段**:判定只看聯集(``is_banned`` 查的是本表展開成的碼位
#: 集合 ``_BANNED_CODEPOINTS``,段界進不了判定),段界只影響
#: ``describe`` 印出來的那一句。合併會讓既有 15 段的段名消失(U+2062 的「隱形數學
#: 運算子」變成「WORD JOINER…NOMINAL DIGIT SHAPES」),而 #1585 是純加嚴:既有的
#: 每一格——判定與診斷——逐格不動。
BANNED_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x200B, 0x200B, "ZERO WIDTH SPACE"),
    (0x2060, 0x2060, "WORD JOINER"),
    (0xFEFF, 0xFEFF, "ZERO WIDTH NO-BREAK SPACE(BOM 形)"),
    (0x202A, 0x202E, "bidi 嵌入/覆寫(LRE/RLE/PDF/LRO/RLO)"),
    (0x2066, 0x2069, "bidi 隔離(LRI/RLI/FSI/PDI)"),
    (0x2061, 0x2064, "隱形數學運算子(FUNCTION APPLICATION…INVISIBLE PLUS)"),
    (0x180E, 0x180E, "MONGOLIAN VOWEL SEPARATOR(零寬)"),
    (0x115F, 0x1160, "HANGUL CHOSEONG/JUNGSEONG FILLER(零寬)"),
    (0x3164, 0x3164, "HANGUL FILLER(零寬)"),
    (0xE0000, 0xE007F, "Tag block(Unicode 5.1 起棄用;ASCII smuggling 的標準載體)"),
    (0xE0100, 0xE01EF, "Variation Selectors Supplement(VS17–256)"),
    (0x200E, 0x200F, "bidi 標記(LRM/RLM;零寬)"),
    (0x061C, 0x061C, "ARABIC LETTER MARK(零寬)"),
    (0x034F, 0x034F, "COMBINING GRAPHEME JOINER(零寬)"),
    (0x206A, 0x206F, "棄用格式控制(inhibit/activate swapping、nominal digit shapes…)"),
    (0xFFF9, 0xFFFB, "interlinear annotation 控制字元"),
    # ---- #1585:DI ∪ `Cf` 減 `TOLERATED` 的差額(48 個已指派 + 3738 個保留)----
    # 上面 16 段是「逐個點名」的產物,而點名註定漏:#1546 的主管層獨立複審在值的
    # 隨機段每 15 字插一個 U+180B / U+FFA0 / U+1D173,這一支一個都認不出來。
    (0x0600, 0x0605, "阿拉伯數字記號(ARABIC NUMBER SIGN…NUMBER MARK ABOVE;Cf)"),
    (0x06DD, 0x06DD, "ARABIC END OF AYAH"),
    (0x070F, 0x070F, "SYRIAC ABBREVIATION MARK"),
    (0x0890, 0x0891, "ARABIC POUND / PIASTRE MARK ABOVE"),
    (0x08E2, 0x08E2, "ARABIC DISPUTED END OF AYAH"),
    (0x17B4, 0x17B5, "KHMER VOWEL INHERENT AQ / AA(零寬;general category Mn)"),
    (0x180B, 0x180D, "MONGOLIAN FREE VARIATION SELECTOR ONE…THREE"),
    (0x180F, 0x180F, "MONGOLIAN FREE VARIATION SELECTOR FOUR"),
    (0x2065, 0x2065, "保留的 DI 碼位(<reserved-2065>;夾在 2060–2064 與 2066–206F 之間)"),
    (0xFFA0, 0xFFA0, "HALFWIDTH HANGUL FILLER(U+3164 的半形版,零寬)"),
    (0xFFF0, 0xFFF8, "保留的 DI 碼位(<reserved-FFF0>…<reserved-FFF8>)"),
    (0x110BD, 0x110BD, "KAITHI NUMBER SIGN"),
    (0x110CD, 0x110CD, "KAITHI NUMBER SIGN ABOVE"),
    (0x13430, 0x1343F, "埃及象形文字格式控制(EGYPTIAN HIEROGLYPH VERTICAL JOINER…;Cf)"),
    (0x1BCA0, 0x1BCA3, "SHORTHAND FORMAT 控制字元(LETTER OVERLAP…UP STEP)"),
    (0x1D173, 0x1D17A, "MUSICAL SYMBOL BEGIN/END 系列(BEGIN BEAM…END PHRASE;Cf)"),
    (0xE0080, 0xE00FF, "保留的 DI 碼位(Tag block 與 VS17–256 之間的缺口)"),
    (0xE01F0, 0xE0FFF, "保留的 DI 碼位(VS17–256 之後到 plane 14 末端)"),
)

#: VS1–16 的碼位界(含)。**單一事實源**:``TOLERATED`` 的那 16 格、``describe``
#: 的段名、與 ``scan_text`` 的序列判準(#1628)都自這裡取,不各寫一份範圍。
VS1_16_RANGE: tuple[int, int] = (0xFE00, 0xFE0F)

#: ``VS1_16_RANGE`` 展開成碼位集合(16 個),供 ``scan_text`` 的內迴圈做 O(1) 查表
#: (同 ``_BANNED_CODEPOINTS`` 的取捨:那是每個字元都要跑一次的東西)。
VS1_16: frozenset[int] = frozenset(range(VS1_16_RANGE[0], VS1_16_RANGE[1] + 1))

#: 放行但屬零寬 / 不可見的一族——文件化,讓讀者知道這裡沒設防。
#:
#: **本表是逐碼位的**(``is_banned`` 的那一面);VS1–16 在本表上,而 ``scan_text``
#: 另有一層**上下文**判準只放行「緊跟可見字元的單一個」(#1628,見 ``vs_run_is_banned``)
#: ——兩者不衝突:本表說的是「這個碼位本身不判紅」,那一層說的是「這一串的擺法判紅」。
TOLERATED: dict[int, str] = {
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER(emoji 序列黏合劑)",
    0x00AD: "SOFT HYPHEN(排版常見,只在斷行處顯示)",
    **{cp: f"VARIATION SELECTOR-{cp - VS1_16_RANGE[0] + 1}"
       for cp in range(VS1_16_RANGE[0], VS1_16_RANGE[1] + 1)},
}

#: 「文字副檔名卻含 NUL」判紅而非跳過(#1026 複審):跳過等於「一個前綴 NUL 的 .md
#: 就躲過 gate」。無副檔名或二進位副檔名的檔仍視為二進位不掃。
TEXT_SUFFIXES: frozenset[str] = frozenset({
    ".md", ".markdown", ".txt", ".rst", ".yaml", ".yml", ".toml", ".json", ".ini", ".cfg",
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".html", ".css",
    ".xml", ".svg", ".csv", ".env", ".lock", ".sql", ".rb", ".go", ".rs", ".java", ".c",
    ".h", ".cpp", ".hpp", ".cs", ".php", ".pl", ".ps1", ".bat", ".tf", ".hcl", ".proto",
})

#: 無副檔名卻是文字的檔名(`Path(".env").suffix` 是空字串,靠 suffix 蓋不到)。
TEXT_NAMES: frozenset[str] = frozenset({
    ".env", ".gitignore", ".gitattributes", ".editorconfig", ".dockerignore",
    "Dockerfile", "Makefile", "CODEOWNERS", "LICENSE", "VERSION",
})

#: NUL 命中的假 codepoint 標籤(NUL 本身是 0;`describe` 對它回固定說明)。
NUL_NOTE = "NUL(文字副檔名的檔含二進位位元組;整檔未掃)"


def is_text_named(p: Path) -> bool:
    """文字副檔名,或已知無副檔名的文字檔名(`.env`、`Dockerfile` …)。"""
    return p.suffix.lower() in TEXT_SUFFIXES or p.name in TEXT_NAMES or p.name.startswith(".env.")

#: 掃樹時跳過的目錄名(任一層級)。
SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".ruff_cache", ".pytest_cache", ".mypy_cache",
})

RC_OK = 0
RC_HIT = 1
RC_USAGE = 2


@dataclass(frozen=True)
class Hit:
    rel: str
    line: int
    col: int
    codepoint: int

    @property
    def label(self) -> str:
        return f"U+{self.codepoint:04X} {describe(self.codepoint)}"


#: VS1–16 命中時 ``describe`` 多說的那一句(#1628):判它的不是碼位本身(它在
#: ``TOLERATED`` 上),而是**擺法**——訊息要指得出單一形仍放行,否則讀到這一行的人
#: 會跑去把 ⚠️ 從文件裡拿掉。
VS_CONTEXT_NOTE = "(連續兩個以上、或不接在可見字元之後;緊跟可見字元的單一個仍放行)"


def describe(codepoint: int) -> str:
    """字元的說明:先取 ``BANNED_RANGES`` 的段名,再退回 ``unicodedata.name``。

    VS1–16 多附 ``VS_CONTEXT_NOTE``:它不在 ``BANNED_RANGES`` 上,走到這裡只可能是
    ``scan_text`` 的上下文判準判了它(#1628),而那一句要說出判的是擺法。
    """
    if codepoint == 0:
        return NUL_NOTE
    for lo, hi, note in BANNED_RANGES:
        if lo <= codepoint <= hi:
            return note
    name = unicodedata.name(chr(codepoint), "<unnamed>")
    if codepoint in VS1_16:
        return name + VS_CONTEXT_NOTE
    return name


#: ``BANNED_RANGES`` 展開成碼位集合(4187 個),供 ``is_banned`` 做 O(1) 查表。
#:
#: **為什麼不留原本的「逐段比區間」**:那是 ``scan_text`` 內迴圈裡的每一個字元都要
#: 跑一次的東西,成本隨段數線性長。2026-11-17 實測掃本 repo 的樹(1118 個檔):
#: 16 段逐段比 **34.8 秒**、34 段 **57.3 秒**、集合查表 **3.2 秒**——#1585 補完清單
#: 的代價因此不是「慢 22 秒」而是「比修前快一個數量級」。展開的成本
#: 是 import 時一次 4187 個整數(毫秒級),不是 `unicodedata` 掃全 Unicode 那種
#: 0.3 秒(同 ``src/asp_cli/secrets.py`` 那張表的取捨,方向相同)。
#:
#: 單一事實源仍是 ``BANNED_RANGES``:本集合自它展開,段名與判定不會各記一份。
_BANNED_CODEPOINTS: frozenset[int] = frozenset(
    cp for lo, hi, _ in BANNED_RANGES for cp in range(lo, hi + 1))


def is_banned(codepoint: int) -> bool:
    return codepoint in _BANNED_CODEPOINTS


def is_visible_base(ch: str) -> bool:
    """``ch`` 是變體選擇子**依附得上**的那種「可見字元」嗎(#1628 判準的前半)。

    VS 的用途是挑前一個字元的呈現形(⚠️ = U+26A0 + U+FE0F),故「合法的單一 VS」
    的前提是它前面真有一個**佔得出字形**的字元。四族不算:

    * ``TOLERATED`` 上的(含 VS 自己與 ZWNJ / ZWJ / SOFT HYPHEN)——自己就是零寬;
    * ``BANNED_RANGES`` 上的——本檔判紅的那一族,它們也看不見;
    * 空白(``str.isspace()``,含 U+00A0 / U+3000 與換行類)——佔不出字形;
    * 不可列印(``str.isprintable()`` 為假)——控制字元那一族。

    判準自 ``TOLERATED`` 與 ``is_banned`` 取,**不另列第二份清單**:那兩張表長一格,
    本函式自動跟上。
    """
    cp = ord(ch)
    if cp in TOLERATED or is_banned(cp):
        return False
    return ch.isprintable() and not ch.isspace()


def vs_run_is_banned(prev: str | None, run_len: int) -> bool:
    """一串長 ``run_len`` 的連續 VS1–16(它前面那個字元是 ``prev``)判紅嗎(#1628)。

    2026-11-19 使用者裁定(三案取 (b)「只收序列」):**緊跟在可見字元之後的單一個
    照放行**;**連續兩個以上**、或**不接在可見字元之後**(``prev is None`` = 整段
    文字或該行的開頭、空白後、零寬字元後)判紅。

    為什麼連續兩個就判:連續的 VS1–16 每個字元藏 4 bit,**夾帶得進任意長度的隱形
    內容**,而合法用法(emoji 呈現選擇子、keycap 序列)一個基底字元只接一個。
    """
    return run_len != 1 or prev is None or not is_visible_base(prev)


#: 檔首的 BOM(U+FEFF 恰為整段文字的第一個字元)是**編碼標記**,不是夾帶,故放行
#: (2026-10-20 使用者裁定)。實錄:Augur 的 `monitoring/windows/*.ps1` 含中文,而
#: Windows PowerShell 5.1 要靠檔首 BOM 才會把 UTF-8 讀對——拿掉它腳本就讀成亂碼。
#: 放行面**只有這一格**:行中、緊接在後的第二個、或後面某一行行首的 U+FEFF 照擋。
#:
#: **放行只在 gate 掃樹時生效**(``scan_tree`` 帶 ``allow_leading_bom=True``)。``scan_text``
#: 預設嚴格,因為 skill adopt 也用它,而 adopt 後面的 script 偵測(``startswith("#!")``)與
#: frontmatter 解析(首行 ``== "---"``)都不認得 BOM——放行的話,BOM + shebang 會被判成
#: 「沒有 script」、BOM 開頭的 SKILL.md 會被誤讀(#1061 獨立複審 F1、F2)。使用者的裁定
#: 針對的是消費端 repo 被 gate 掃樹,不是外部 skill 的人審關卡。
LEADING_BOM = 0xFEFF


def scan_text(text: str, rel: str = "<text>", *,
              allow_leading_bom: bool = False) -> list[Hit]:
    """掃一段文字;回傳命中(1-based 行、欄)。

    兩層判準,各有自己的單一事實源:

    * **逐字元**:``is_banned``(``BANNED_RANGES`` 展開的那張表)。
    * **上下文**:VS1–16 的那一串(``vs_run_is_banned``;#1628)。本檔**只有這一處**
      帶上下文的判定,先例是 ``allow_leading_bom`` 那一格位置例外;``is_banned``
      的對外契約仍是逐字元、無上下文(它有三個讀者,見檔頭那一節)。整串判紅時
      **串裡每一個** VS 各記一筆命中——診斷要指得出夾帶串有多長。

    ``allow_leading_bom=True`` 時,檔首的單一 BOM 不算(見 ``LEADING_BOM``);預設嚴格。
    被剝掉的那個 BOM 不是「可見字元」,故緊接在它後面的 VS 照判紅(與剝之前同解)。
    """
    hits: list[Hit] = []
    line = 1
    col = 0
    if allow_leading_bom and text[:1] == chr(LEADING_BOM):
        text = text[1:]
        col = 1                       # 後面的字元欄號照原檔計(BOM 佔第 1 欄)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            col = 0
            i += 1
            continue
        col += 1
        cp = ord(ch)
        if is_banned(cp):
            hits.append(Hit(rel=rel, line=line, col=col, codepoint=cp))
            i += 1
            continue
        if cp in VS1_16:
            # 一整串連續的 VS 一次判:VS 不在 ``LINE_BREAKS`` 上,故一串不跨行,
            # 欄號用加法推得(``col`` 此刻是這一串第一個字元的欄號)。
            end = i
            while end < n and ord(text[end]) in VS1_16:
                end += 1
            run = end - i
            if vs_run_is_banned(text[i - 1] if i else None, run):
                hits.extend(Hit(rel=rel, line=line, col=col + k,
                                codepoint=ord(text[i + k])) for k in range(run))
            col += run - 1
            i = end
            continue
        i += 1
    return hits


def _read_text(path: Path) -> str | None:
    """二進位(含 NUL)或非 UTF-8 → None(不是人要讀的文字,不掃)。"""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_tree(root: Path) -> tuple[list[Hit], int]:
    """掃整棵樹(跳過 ``SKIP_DIRS`` 與 symlink)。回 (命中, 掃過的檔數)。"""
    hits: list[Hit] = []
    scanned = 0
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS
                             and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            rel = str(p.relative_to(root))
            text = _read_text(p)
            if text is None:
                # 文字副檔名卻讀成二進位:NUL 判紅(不是跳過),非 UTF-8 一樣報——
                # 兩者都是「這份檔人讀不到全部」。
                if is_text_named(p):
                    scanned += 1
                    hits.append(Hit(rel=rel, line=1, col=1, codepoint=0))
                continue
            scanned += 1
            hits.extend(scan_text(text, rel=rel, allow_leading_bom=True))
    return hits, scanned


#: ``str.splitlines()`` 的切行字元**全集**——2026-10-24 掃 ``range(0x110000)`` 實測,
#: 恰十個。``\r\n`` 由 ``\r`` 與 ``\n`` 兩格涵蓋,不另列。
#:
#: 為什麼這張表要在這裡逐字列出來:下游 ``broker.parse_gate_checks`` 是
#: ``out.splitlines()`` 之後比對 ``asp:gate-`` 前綴,故「一個檔名能不能偽造一行機器
#: 標記」這個問題,答案就是這張表上任一個字元能不能原樣穿過本檔的輸出。
#: ``.asp/gate.sh`` 的 ``_esc_untrusted``(``render.UNTRUSTED_ESC_NON_ASCII``)只**手補**
#: 非 ASCII 的三個(NEL / LS / PS),因為 ASCII 那七個由 ``printf '%q'`` 包掉;
#: **Python 面沒有 %q**,十個都得自己轉——其中 ``\n`` 與 ``\r`` 是最好造的那兩個。
LINE_BREAKS: tuple[str, ...] = (
    "\n", "\v", "\f", "\r", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029",
)

#: 跳脫字元自己要先跳脫,否則 ``a\nb``(字面兩個字元)與真的換行印成同一行字。
ESC_CHAR = "\\"

#: 可讀的短形(其餘走 ``\xXX`` / ``\uXXXX`` / ``\UXXXXXXXX``)。判紅訊息是給人讀的,
#: ``\n`` 比 ``\x0a`` 好認。
_ESC_SHORT: dict[int, str] = {
    0x5C: "\\\\", 0x09: "\\t", 0x0A: "\\n", 0x0B: "\\v", 0x0C: "\\f", 0x0D: "\\r",
}


def _needs_esc(ch: str) -> bool:
    """跳脫字元自己、``LINE_BREAKS`` 上的十個、任何不可列印字元,以及**本檔判紅的
    每一個碼位**(#1615)。

    ``str.isprintable()`` 已涵蓋那十個(Cc / Zl / Zp),``LINE_BREAKS`` 仍明著列進
    條件:這一格的單一事實源是**那張表**,不是 CPython 某一版對「可列印」的定義。

    **為什麼還要多問一次 ``is_banned``**(PR #1608 / #1585 複審查到):Python 的
    「可列印」問的是 general category(不可列印 = Cc / Cf / Cs / Co / Cn / Zl / Zp /
    Zs),而本檔判紅的那一族裡有 **251 個碼位**的 category 是 ``Mn`` 或 ``Lo``
    ——#1585 新收的 U+17B4–17B5(高棉)、U+180B–180D、U+180F(蒙古文變體選擇子)、
    U+FFA0,與既有的 U+3164、U+115F–1160、U+034F、VS17–256(U+E0100–E01EF)。
    它們在 Python 眼中**可列印**(2026-11-18 逐碼位實測 ``isprintable()`` 皆為真),
    於是修前原樣穿過本函式,而渲染時人眼看不到。漏的不是 gate 的掃描面(那一側
    走 ``is_banned``,收得完整),是這支跳脫器的三個消費端:``format_hits`` 印的
    受檢路徑、``skill adopt`` 的拒收訊息、以及 triage 貼在票上的不可信欄位
    (``src/asp_cli/triage.py`` 的 ``neutralise_untrusted`` 轉手 ``esc_untrusted``)。

    **判準只有一份**:這裡問的是 ``is_banned``(``BANNED_RANGES`` 展開成的那張表),
    不是第二份字面清單——``BANNED_RANGES`` 新增一段即自動納入中和,本函式不必動。
    **是真包含而不是相等**:``LINE_BREAKS`` 上的 ``\\n`` / ``\\t`` / ``\\r`` 在檔案裡
    合法、不在判紅集上,而它們必須跳脫(多行就偽造得出一整行 gate 標記,#1160)。
    **``TOLERATED`` 照放行**:那 19 格不在判紅集上,故 U+FE00–FE0F(可列印的變體
    選擇子)仍原樣穿過——這是**刻意的已知放行**,收它等於把路徑與票面上每個
    ⚠️(U+26A0 + U+FE0F)印成 ``\\ufe0f``;其餘三格(U+200C / 200D / 00AD)是 ``Cf``,
    Python 判不可列印,修前修後都跳脫。

    **已知殘留:VS1–16 的序列形在本函式仍原樣通過**(#1628,2026-11-19 使用者裁定
    的第二半)。gate 的掃描面自該票起多一層上下文判準——連續兩個以上、或不接在
    可見字元之後的 VS1–16 判紅(``scan_text`` → ``vs_run_is_banned``)——而**本函式
    不跟**:裁定逐字是「上下文判定只住 ``scan_text`` 一處,``is_banned(codepoint)``
    對外契約一字不動,triage 中和面與 ``esc_untrusted`` 照舊逐字元、單射」。理由是
    上面第四個設計裁定(映射單射、還原得回原值)與 ``is_banned`` 那三個逐字元的讀者。
    **代價**:一段連續 VS 經 ``src/asp_cli/triage.py`` 的 ``neutralise_untrusted``
    仍原樣上票面、原樣進下一輪簡報(那一支的 docstring 記同一筆)。於是放行面與
    gate 掃描那一側**不再逐格相同**:逐碼位那一層相同(同一份 ``TOLERATED``),
    擺法那一層只有掃描面有。要連這一面一起收 = 把 ``_needs_esc`` 改成字串級,屬另
    一張票。
    """
    return (ch == ESC_CHAR or ch in LINE_BREAKS or not ch.isprintable()
            or is_banned(ord(ch)))


def _esc_char(ch: str) -> str:
    cp = ord(ch)
    short = _ESC_SHORT.get(cp)
    if short is not None:
        return short
    if cp < 0x100:
        return f"\\x{cp:02x}"
    if cp < 0x10000:
        return f"\\u{cp:04x}"
    return f"\\U{cp:08x}"


def esc_untrusted(s: str) -> str:
    """受檢方控制的字串 → 偽造不了標記行的單行形(#1160;同族 #901)。

    病灶:本檔把**受檢樹裡找到的路徑**原樣印出(``format_hits`` 印 ``h.rel``),
    ``.asp/gate.sh`` 的 ``run_check`` 把檢查輸出原樣轉印(那一層的原樣轉印是刻意的
    ——診斷本來就不可控地多行),而 ``broker.parse_gate_checks`` 以 ``splitlines()``
    逐行讀。檔名夾一個 ``LINE_BREAKS`` 上的字元,一個檔名就在 broker 眼中變成多行,
    於是偽造得出 ``asp:gate-out-end``(把這一支的診斷提早收攤)與
    ``asp:gate-check id=… status=ok``(無中生有一支檢查)。

    四個設計裁定**繼承** ``render._untrusted_esc_fn`` 的 docstring(#901),不另裁:

    * **不靠 ``_out_begin`` / ``_out_end`` 夾起來就算了**——標記是自己人對自己人的
      通道,``parse_gate_checks`` 的已知邊界逐字寫著它不是對不可信輸入的防線
      (區塊內出現一行 ``asp:gate-out-end <同一個 id>`` 就提早收攤)。夾起來只是把
      同一個偽造面往裡搬一層。
    * **轉義而不是刪掉**——判紅訊息要指得出是**哪一份**檔;砍掉控制字元會讓兩個
      不同的路徑印成同一行字。
    * **一般路徑一字不改**——不含跳脫字元、不可列印字元、也不含本檔判紅的碼位
      (#1615)時原樣回傳,故本票之前就綠的輸出逐位元組相同(AC-3「既有測試一字
      不改仍綠」的前提)。
    * **還原得回原值**——轉義面蓋住跳脫字元自己,故映射是單射;人把它貼回 Python
      字串字面就是原值。

    **為什麼 Python 這一側自己有一支,而這不是「另立第二套」**:``_esc_untrusted``
    是 bash 函式、住在 gate 渲染物裡;本檔檔頭逐字「不要在這裡 import asp_cli」,
    ``asp-gate.yaml`` 逐字「純 stdlib,隨檢查 vendoring」,腳本以 ``python3 -I`` 跑它
    (不讀 PYTHONPATH、cwd 不進 sys.path)——那支 bash 函式在這裡呼不到。要守的單一
    事實源是 ``LINE_BREAKS`` 那張字元表與上面那四個裁定,不是函式本體。
    """
    if not any(_needs_esc(ch) for ch in s):
        return s
    return "".join(_esc_char(ch) if _needs_esc(ch) else ch for ch in s)

#: commit 訊息那一面的 ``rel``:物件名取前 12 位(AC-1 的輸出格式
#: ``<sha[:12]>:<line>:<col> U+XXXX``)。縮寫長度固定,不隨 git 的 core.abbrev 浮動
#: ——輸出格式是契約的一部分,受檢卷的設定改不動它。
SHA_ABBREV = 12

#: 記錄串的格式:``git log -z --format=%H%n%B``——每筆 ``<物件名>\n<訊息本文>``,
#: 以 NUL 結尾。分隔用 NUL 是因為訊息本文含換行也含空行,任何**可見**的分隔字元
#: 都能被訊息自己冒充(而「訊息可以寫任何字」正是這一面要掃的理由)。
COMMIT_STREAM_FORMAT = "%H%n%B"
_SHA_LENGTHS = (40, 64)                   # SHA-1 / SHA-256 的物件名
_HEX = frozenset("0123456789abcdef")


def parse_commit_stream(data: str) -> list[tuple[str, str]]:
    """把 ``git log -z --format=%H%n%B`` 的輸出切成 ``[(物件名, 訊息)]``。

    每筆的第一行必須是物件名;不是即 ``ValueError``——那表示記錄串切不開(訊息本文
    裡出現了 NUL),而猜著切就是把一筆訊息的後半當成「另一筆沒有 sha 的訊息」掃。
    說「判不出來」比猜一個答案誠實(呼叫端據此 fail-closed)。
    """
    records: list[tuple[str, str]] = []
    for rec in data.split("\0"):
        if not rec.strip("\n"):          # 最後一筆的 NUL 之後是空字串
            continue
        sha, _, msg = rec.partition("\n")
        if len(sha) not in _SHA_LENGTHS or not set(sha) <= _HEX:
            raise ValueError(
                f"commit 記錄串切不開:每筆應以物件名起首,讀到 {sha[:40]!r}")
        records.append((sha, msg))
    return records


def scan_commit_messages(records: list[tuple[str, str]]) -> list[Hit]:
    """對每一筆 commit 訊息跑**同一份** ``scan_text``(#1029)。

    ``rel`` 取物件名前 ``SHA_ABBREV`` 位,輸出於是與樹那一面同形
    (``<sha[:12]>:<line>:<col> U+XXXX``),人與 `git show` 都接得上。

    **不放行檔首 BOM**:``LEADING_BOM`` 的放行是 PowerShell 的編碼標記(檔案要靠它
    才被讀對),commit 訊息沒有那個需求——訊息開頭的一個 U+FEFF 在 `git log` 裡
    一樣看不見,照擋(同 adopt 那一面的嚴格)。
    """
    hits: list[Hit] = []
    for sha, msg in records:
        hits.extend(scan_text(msg, rel=sha[:SHA_ABBREV]))
    return hits


def format_hits(hits: list[Hit], limit: int = 50) -> str:
    """逐條一行;超過 ``limit`` 條只印前面的,末行說還有幾條。

    路徑過 ``esc_untrusted``:``h.rel`` 是受檢方取的檔名,夾一個換行類字元就偽造得出
    一行 gate 機器標記(#1160)。**只改輸出面**——``Hit.rel`` 仍是原值,命中集合不受
    影響。
    """
    lines = [f"❌ unicode-safety: {esc_untrusted(h.rel)}:{h.line}:{h.col} {h.label}"
             for h in hits[:limit]]
    if len(hits) > limit:
        lines.append(f"   … 另有 {len(hits) - limit} 處未列")
    return "\n".join(lines)


def _main_commit_messages(data: str) -> int:
    """``--commit-messages``:掃 stdin 上的記錄串。範圍由呼叫端(薄殼腳本)決定。

    零筆不是紅:**範圍與情境判定在呼叫端**,而樹那一面已經跑過——這裡只說出
    「訊息面這一輪沒有受檢物」,不冒充掃過(呼叫端的 fail-closed 看的是 git 的
    退出碼,不是這裡的筆數)。
    """
    try:
        records = parse_commit_stream(data)
    except ValueError as e:
        print(f"❌ unicode-safety: {e}", file=sys.stderr)
        return RC_USAGE
    if not records:
        print("ℹ️  unicode-safety: commit 訊息面零筆受檢物"
              "(範圍內只有 merge commit,或淺 clone / 空 repo)")
        return RC_OK
    hits = scan_commit_messages(records)
    if hits:
        print(format_hits(hits))
        print(f"❌ unicode-safety: {len(hits)} 處隱形字元,{len({h.rel for h in hits})} 筆 commit "
              f"訊息——commit 訊息也是人要讀、LLM 也會讀的文字(QA brief、審查、"
              f"`git log` 進 prompt),同一族字元藏在裡面一樣看不見(#1029)")
        print("   訊息已進 commit 物件,改它要改寫歷史:未推送前 "
              "`git commit --amend` / `git rebase -i`,已推送請見 AGENTS.md 鐵則")
        return RC_HIT
    print(f"✅ unicode-safety: 掃 {len(records)} 筆 commit 訊息,無隱形字元"
          "(merge commit 的訊息由 forge 產生,照 commit-format 豁免;由呼叫端排除)")
    return RC_OK


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="asp gate unicode-safety",
        description="掃受檢樹裡人眼讀不到的 Unicode 字元(零寬、bidi 覆寫、Tag block)")
    ap.add_argument("--checkout", default=".", help="受檢樹的根(缺省當前目錄)")
    ap.add_argument("--commit-messages", action="store_true",
                    help="改掃 stdin 上的 commit 訊息記錄串(格式見 COMMIT_STREAM_FORMAT),不掃樹")
    args = ap.parse_args(argv)
    if args.commit_messages:
        return _main_commit_messages(sys.stdin.read())
    root = Path(args.checkout)
    if not root.is_dir():
        print(f"❌ unicode-safety: 受檢樹不是目錄:{esc_untrusted(str(root))}", file=sys.stderr)
        return RC_USAGE
    hits, scanned = scan_tree(root)
    if hits:
        print(format_hits(hits))
        files = len({h.rel for h in hits})
        print(f"❌ unicode-safety: {len(hits)} 處隱形字元,{files} 檔——人眼讀不到的字元"
              f"不得進 repo(它正是全文人審看不到的那一格;#1017)")
        return RC_HIT
    print(f"✅ unicode-safety: 掃 {scanned} 檔,無隱形字元"
          f"(ZWNJ / ZWJ / SOFT HYPHEN、緊跟可見字元的單一 VS1–16"
          f"(連續兩個以上判紅,#1628)與檔首的單一 BOM 放行,"
          f"見 .asp/checks/unicode_safety.py 檔頭)")
    return RC_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
