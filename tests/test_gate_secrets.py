"""`secrets` 檢查的兩個承諾(#53)。

1. **缺 gitleaks 時 gate 不得放行。** `secrets` 是 blocker;修前它沒有宣告 `requires`,
   沒裝 gitleaks 的機器上 gate 印「通過但不完整」而退出碼是 0——秘密掃描這一面什麼都
   沒保證,gate 卻是綠的。
2. **判紅時說得出是哪個檔,而且不把秘密印出來。** 修前的參數沒有 `-v --redact`,
   判紅只有一句 `BLOCKER secrets`。

這一檔測的是樹上的渲染物 `.asp/gate.sh` 與它的宣告,不是 `qvault_core`。跑 gate 的三格
都在一份拋棄式的工作卷副本裡跑,不寫版控中的檔;gitleaks 用假的(記參數、回指定退出碼),
所以沒裝 gitleaks 的機器上也一格都不略過。
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

#: gate 讀的環境變數;測試不繼承呼叫端的值(CI 的 PR job 會帶 GITHUB_BASE_REF)。
#: `GITHUB_STEP_SUMMARY` / `GITHUB_ACTIONS` 也要剝:gate 看到前者會往那個檔追加結果表,
#: 看到後者會印 `::group::` 等 workflow 指令——測試裡的 gate 不是這個 job 的 gate。
STRIP = ("GITHUB_BASE_REF", "ASP_GATE_BASE", "ASP_GATE_BASE_SHA", "ASP_GATE_HOME",
         "ASP_GATE_PROJ", "ASP_GATE_STRICT", "ASP_GATE_MARKERS",
         "GITHUB_STEP_SUMMARY", "GITHUB_ACTIONS")


def _git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True,
                   text=True, env={**os.environ, **GIT_ENV})


@pytest.fixture
def workcopy(tmp_path):
    """版控中的檔複製一份,另起一個只有一筆 commit 的 repo(淺 clone 的 CI 上也能用)。"""
    files = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "-z"], check=True,
                           capture_output=True).stdout.decode().split("\0")
    dst = tmp_path / "wc"
    for rel in filter(None, files):
        src = REPO_ROOT / rel
        if not src.is_file():
            continue
        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst / rel)
    _git(dst, "init", "-q", "-b", "main")
    _git(dst, "add", "-A")
    _git(dst, "commit", "-q", "-m", "chore: baseline")
    return dst


def _run_gate(cwd, path):
    env = {k: v for k, v in os.environ.items() if k not in STRIP}
    env["PATH"] = path
    return subprocess.run(["bash", ".asp/gate.sh"], cwd=str(cwd), capture_output=True,
                          text=True, env=env)


def _path_without(tool, tmp_path):
    """PATH 上看不到 `tool`,其餘工具照舊。

    放著 `tool` 的目錄整個拿掉,再把該目錄裡**其他**的可執行檔用符號連結補回來
    (gitleaks 與 bash 同住一個目錄時,只拿掉目錄會連 bash 一起不見而假紅)。
    """
    keep, shadow = [], tmp_path / "path-shadow"
    for d in filter(None, os.environ.get("PATH", "").split(os.pathsep)):
        if not os.access(os.path.join(d, tool), os.X_OK):
            keep.append(d)
            continue
        shadow.mkdir(exist_ok=True)
        for name in os.listdir(d):
            src = os.path.join(d, name)
            if name != tool and os.access(src, os.X_OK) and not (shadow / name).exists():
                os.symlink(src, shadow / name)
    if shadow.exists():
        keep.append(str(shadow))
    return os.pathsep.join(keep)


def _fake_gitleaks(tmp_path, exit_code, stdout=""):
    """PATH 最前面放一支假的 gitleaks:把收到的參數逐行記下來,印指定的輸出,回指定的退出碼。

    用假的而不是真的,這樣沒裝 gitleaks 的機器(CI 的 tests job)上這幾格照跑、不略過。
    回傳 (PATH, 參數紀錄檔)。
    """
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    argv_log = tmp_path / "gitleaks-argv.txt"
    out_file = tmp_path / "gitleaks-stdout.txt"
    out_file.write_text(stdout, encoding="utf-8")
    script = bindir / "gitleaks"
    script.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
        f"cat '{out_file}'\n"
        f"exit {exit_code}\n", encoding="utf-8")
    script.chmod(0o755)
    return str(bindir) + os.pathsep + os.environ.get("PATH", ""), argv_log


def _secrets_lines(out):
    return [ln for ln in out.splitlines() if "secrets" in ln]


def test_gate_is_not_green_when_gitleaks_is_missing(workcopy, tmp_path):
    """#53 AC-1:PATH 上沒有 gitleaks → gate 非零退出,而且點名是 secrets 缺工具。"""
    path = _path_without("gitleaks", tmp_path)
    assert shutil.which("gitleaks", path=path) is None
    assert shutil.which("bash", path=path) is not None
    r = _run_gate(workcopy, path)
    out = r.stdout + r.stderr
    assert r.returncode != 0, "缺 gitleaks 時 gate 仍回 0:\n" + out
    blocked = [ln for ln in _secrets_lines(out) if "BLOCKER secrets" in ln]
    assert blocked, "沒有任何一行把 secrets 判成 blocker:\n" + out
    assert any("gitleaks" in ln for ln in blocked), blocked
    assert "gate 通過" not in out, out


def _declared(key):
    """`asp-gate.yaml` 的 secrets 區塊裡,以 `key:` 開頭的那一行(不含 notes、origin 等散文欄)。

    讀原始文字而不是解析 YAML——專案的相依清單裡沒有 YAML 解析器(AGENTS.md 鐵律 2)。
    """
    text = (REPO_ROOT / "asp-gate.yaml").read_text(encoding="utf-8")
    block = text.split("  - id: secrets", 1)[1].split("  - id:", 1)[0]
    lines = [ln.strip() for ln in block.splitlines() if ln.strip().startswith(f"{key}:")]
    assert len(lines) == 1, (key, lines)
    return lines[0]


def test_the_declaration_names_the_tool_and_the_redact_flag():
    """宣告面:只看 `args:` 與 `requires:` 兩行。

    第一版比對整個區塊的子字串,而同區塊的 `notes:` 自己就寫著 `--redact` 與
    `cmd:gitleaks`——把 args 裡的 `--redact` 拿掉,那個版本照樣綠(複審第 1 輪 F1)。
    """
    assert "--redact" in _declared("args"), _declared("args")
    assert "-v" in _declared("args").replace(",", " ").replace("]", " ").split(), _declared("args")
    assert "cmd:gitleaks" in _declared("requires"), _declared("requires")


def test_the_rendered_gate_actually_passes_redact_to_gitleaks(workcopy, tmp_path):
    """執行面:樹上的 `.asp/gate.sh` 真的把 `--redact` 交給 gitleaks。

    宣告寫了不代表渲染物有帶(改了 asp-gate.yaml 而渲染物沒跟上、或有人手改 gate.sh)。
    少了這個旗標,下次命中時完整的秘密會被印進 gate 的輸出與 CI 的 log。
    """
    path, argv_log = _fake_gitleaks(tmp_path, exit_code=0)
    r = _run_gate(workcopy, path)
    out = r.stdout + r.stderr
    assert argv_log.exists(), "gate 沒有呼叫 gitleaks:\n" + out
    argv = argv_log.read_text(encoding="utf-8").split("\n")
    assert "--redact" in argv, argv
    assert "-v" in argv, argv
    assert argv[:2] == ["detect", "--no-git"], argv
    assert "✅ secrets" in out, out


def test_a_finding_blocks_the_gate_and_its_report_reaches_the_output(workcopy, tmp_path):
    """#53 AC-2 的 gate 那一半:gitleaks 回非零 → secrets 判 blocker,而且它印的報告(檔名)傳得出來。

    「值真的被遮掉」是 gitleaks 自己的行為,由上一格釘住我們有把 `--redact` 交給它;
    用真的 gitleaks 植入假 token 的實測記在 PR #54 的描述與複審報告,不在這裡重跑。
    """
    report = "Finding:     token = REDACTED\nFile:        docs/planted-probe.md\nLine:        1\n"
    path, _ = _fake_gitleaks(tmp_path, exit_code=1, stdout=report)
    r = _run_gate(workcopy, path)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert any("BLOCKER secrets" in ln for ln in out.splitlines()), out
    assert "docs/planted-probe.md" in out, "判紅了但 gitleaks 的報告沒有傳出來:\n" + out


def test_running_the_gate_here_does_not_write_the_callers_step_summary(workcopy, tmp_path,
                                                                        monkeypatch):
    """測試跑 gate 不得把結果寫進呼叫端的 `GITHUB_STEP_SUMMARY`。

    `.asp/gate.sh` 在那個變數非空時會往該檔追加一張結果表。CI 的 tests job 帶著它;
    不剝掉的話,這一檔用假 gitleaks 跑出來的「secrets ❌ BLOCKER」會出現在 tests job
    的 summary 上——job 是綠的,看 summary 的人卻以為秘密掃描判紅(複審第 2 輪 F1)。
    """
    summary = tmp_path / "caller-step-summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    path, _ = _fake_gitleaks(tmp_path, exit_code=1, stdout="File: docs/x.md\n")
    r = _run_gate(workcopy, path)
    assert any("BLOCKER secrets" in ln for ln in (r.stdout + r.stderr).splitlines())
    assert not summary.exists() or summary.read_text(encoding="utf-8") == "", (
        "gate 寫進了呼叫端的 step summary:\n" + summary.read_text(encoding="utf-8"))
    assert "::group::" not in r.stdout, "gate 以為自己在 Actions 上(GITHUB_ACTIONS 沒有剝掉)"
