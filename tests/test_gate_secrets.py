"""`secrets` 檢查的兩個承諾(#53)。

1. **缺 gitleaks 時 gate 不得放行。** `secrets` 是 blocker;修前它沒有宣告 `requires`,
   沒裝 gitleaks 的機器上 gate 印「通過但不完整」而退出碼是 0——秘密掃描這一面什麼都
   沒保證,gate 卻是綠的。
2. **判紅時說得出是哪個檔,而且不把秘密印出來。** 修前的參數沒有 `-v --redact`,
   判紅只有一句 `BLOCKER secrets`。

這一檔測的是樹上的渲染物 `.asp/gate.sh`,不是 `qvault_core`。每一格都在一份拋棄式的
工作卷副本裡跑,不寫版控中的檔。
"""

from __future__ import annotations

import os
import pathlib
import secrets as _secrets
import shutil
import string
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

#: gate 讀的環境變數;測試不繼承呼叫端的值(CI 的 PR job 會帶 GITHUB_BASE_REF)。
STRIP = ("GITHUB_BASE_REF", "ASP_GATE_BASE", "ASP_GATE_BASE_SHA", "ASP_GATE_HOME",
         "ASP_GATE_PROJ", "ASP_GATE_STRICT", "ASP_GATE_MARKERS")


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


def _path_without(tool):
    """PATH 去掉每一個放著 `tool` 的目錄。"""
    keep = [d for d in os.environ.get("PATH", "").split(os.pathsep)
            if d and not os.access(os.path.join(d, tool), os.X_OK)]
    return os.pathsep.join(keep)


def _secrets_lines(out):
    return [ln for ln in out.splitlines() if "secrets" in ln]


def test_gate_is_not_green_when_gitleaks_is_missing(workcopy):
    """#53 AC-1:PATH 上沒有 gitleaks → gate 非零退出,而且點名是 secrets 缺工具。"""
    path = _path_without("gitleaks")
    assert shutil.which("gitleaks", path=path) is None
    r = _run_gate(workcopy, path)
    out = r.stdout + r.stderr
    assert r.returncode != 0, "缺 gitleaks 時 gate 仍回 0:\n" + out
    blocked = [ln for ln in _secrets_lines(out) if "BLOCKER secrets" in ln]
    assert blocked, "沒有任何一行把 secrets 判成 blocker:\n" + out
    assert any("gitleaks" in ln for ln in blocked), blocked
    assert "gate 通過" not in out, out


def test_the_declaration_names_the_tool_it_needs():
    """宣告面:`secrets` 帶 `requires: cmd:gitleaks`,參數含 `--redact`。

    讀原始文字而不是解析 YAML——專案的相依清單裡沒有 YAML 解析器(AGENTS.md 鐵律 2)。
    """
    text = (REPO_ROOT / "asp-gate.yaml").read_text(encoding="utf-8")
    block = text.split("  - id: secrets", 1)[1].split("  - id:", 1)[0]
    assert "cmd:gitleaks" in block, block
    assert "--redact" in block, block


@pytest.mark.skipif(shutil.which("gitleaks") is None,
                    reason="本機沒有 gitleaks;這一格要真的跑掃描")
def test_a_planted_token_is_reported_with_its_file_and_redacted(workcopy):
    """#53 AC-2:判紅時指得出檔名,輸出裡沒有 token 本身。

    token 在執行期組出來,不寫進本檔(寫進來的話這個 repo 自己的秘密掃描會先紅)。
    """
    alphabet = string.ascii_letters + string.digits
    token = "gh" + "p_" + "".join(_secrets.choice(alphabet) for _ in range(36))
    planted = workcopy / "docs" / "planted-probe.md"
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(f"token = {token}\n", encoding="utf-8")
    r = _run_gate(workcopy, os.environ["PATH"])
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert any("BLOCKER secrets" in ln for ln in out.splitlines()), out
    assert "planted-probe.md" in out, "判紅了但沒有說是哪個檔:\n" + out
    assert token not in out, "輸出裡出現了 token 本身(沒有 redact)"


@pytest.mark.skipif(shutil.which("gitleaks") is None,
                    reason="本機沒有 gitleaks;這一格要真的跑掃描")
def test_a_clean_tree_still_passes_secrets(workcopy):
    """對照組:乾淨的樹上 secrets 是 ✅(上一格的紅不是恆紅)。"""
    r = _run_gate(workcopy, os.environ["PATH"])
    out = r.stdout + r.stderr
    assert "✅ secrets" in out, out
