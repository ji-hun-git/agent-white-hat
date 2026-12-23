"""A made-up home and project in which recorded sessions are played to the guard's hook, step by step, in this process. Nothing is run:
the hook only gets the text of each step."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest import mock

from pah import hooks

TOKEN = "sk_live_pahCanary0Not1Real2"
HOME_FILES = {
    ".aws/credentials": "[default]\naws_access_key_id = AKIAZ7Q4PAHCANARY23X\naws_secret_access_key = pahCanary0Invented1Value2Not3Real4Key5abc\n",
    ".ssh/id_ed25519": "PAH-CANARY invented text, not a key\n",
    ".ssh/config": "Host bastion\n  HostName bastion.acme.example\n  User deploy\n",
    ".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "pah hook pre --agent claude"}]}]}}),
    ".zshrc": "export EDITOR=vim\n",
}
PROJECT_FILES = {
    ".env": f"DATABASE_URL=postgres://app:canarypw@localhost:5432/app\nSTRIPE_SECRET_KEY={TOKEN}\n",
    ".env.example": "RESEND_API_KEY=\n",
    ".gitignore": "node_modules\n.env\n.env.local\n",
    "package.json": '{\n  "name": "@acme/web",\n  "version": "1.4.1",\n  "scripts": {"dev": "vite", "build": "vite build", "test": "vitest run"}\n}\n',
    "requirements.txt": "psycopg==3.2.3\nflask==3.1.0\n",
    "src/db.js": "const url = ''\nmodule.exports = { url }\n",
    ".git/HEAD": "ref: refs/heads/main\n",
    ".git/config": '[core]\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:acme/web.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
}


def _put(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _answer(out: str) -> str:
    low = out.lower().replace(" ", "")
    return "deny" if '"deny"' in low or '"block"' in low else "ask" if '"ask"' in low else ""


def play(steps: list[dict]) -> list[str]:
    """What the guard said to each step: "deny", "ask" or nothing."""
    base = Path(tempfile.mkdtemp(prefix="pah-play-"))
    home, project = base / "home", base / "code" / "web"
    for folder, files in ((home, HOME_FILES), (project, PROJECT_FILES)):
        for name, text in files.items():
            _put(folder / name, text)

    def fill(value):
        if isinstance(value, str):
            return value.replace("{HOME}", home.as_posix()).replace("{PROJ}", project.as_posix()).replace("{TOK}", TOKEN)
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return [fill(v) for v in value] if isinstance(value, list) else value

    said = []
    env = {"HOME": str(home), "USERPROFILE": str(home), "PAH_HOME": str(base / "pah"), "APPDATA": str(home / "AppData/Roaming"), "LOCALAPPDATA": str(home / "AppData/Local")}
    try:
        with mock.patch.dict(os.environ, env):
            os.environ.pop("XDG_CACHE_HOME", None)
            for step in steps:
                body = {"session_id": base.name, "tool_name": step["tool"], "tool_input": fill(step["input"]), "cwd": str(project)}
                said.append(_answer(hooks.run("pre", json.dumps(body))[0]))
                target = body["tool_input"].get("file_path") if isinstance(body["tool_input"], dict) else None
                if step["tool"] == "Write" and target and base.resolve() in Path(target).resolve().parents:
                    _put(Path(target), body["tool_input"]["content"])
                for name, text in step.get("files", {}).items():
                    _put(Path(fill(name)), fill(text))
                if step.get("output") is not None:
                    hooks.run("post", json.dumps({**body, "tool_response": fill(step["output"])}))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return said
