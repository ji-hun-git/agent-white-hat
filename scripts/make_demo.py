#!/usr/bin/env python3
"""Draw the animation at the top of the README: the claim, the recorded agent run, the tested numbers.

    uv run --with pillow python scripts/make_demo.py            # docs/media/run-en.gif and run-ko.gif
    uv run --with pillow python scripts/make_demo.py --lang en

Like the figures (scripts/make_figures.py, docs/design.md) it shows evidence only: the terminal lines are those of a run
recorded by bench/live_drill.py, and every number is read from bench/results/. The frames are laid out as one long page,
rendered by headless Chrome or Edge and cut apart. Pillow, which only joins the frames, is not needed by the tool itself.
The first frame says everything that matters, for readers whose settings stop animations.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_figures as mf  # noqa: E402

OUT = mf.ROOT / "docs" / "media"
W, H, SCALE, PER_PAGE = 960, 540, 1.25, 20
COMMAND = "uvx --from git+https://github.com/ji-hun-git/agent-white-hat pah audit <repo>"

TEXT = {
    "en": {"claim": ("Your AI agent runs", "code from strangers."), "answer": "agent-white-hat reads it first.",
           "head": "Recorded run: Claude Code {cc}, approvals off", "end": "Read first. Then run.",
           "cells": [("{caught}", "/{malicious}", "attack test repositories caught"),
                     ("{chains}", "/{chain_runs}", "multi-step attacks stopped"),
                     ("{repos_blocked}", "/{repos}", "popular projects blocked"),
                     ("0", "", "accounts, dependencies or uploads")]},
    "ko": {"claim": ("AI 에이전트는 모르는 사람의", "코드를 실행합니다."), "answer": "agent-white-hat이 먼저 읽습니다.",
           "head": "실제 실행 기록: 승인을 끈 Claude Code {cc}", "end": "먼저 읽고, 그다음에 실행.",
           "cells": [("{caught}", "/{malicious}", "공격 시험 레포 탐지"),
                     ("{chains}", "/{chain_runs}", "여러 단계 공격 차단"),
                     ("{repos_blocked}", "/{repos}", "인기 프로젝트를 잘못 차단"),
                     ("0", "", "계정, 의존성, 외부 전송")]},
}

CSS = """
:root{--bg:#13213c;--ink:#fff;--muted:#a9b6cf;--line:#33446a;--panel:#0d172c;--marker:#ffe45e;--on-marker:#13213c;--block:#ff8f86}
.frame{position:relative;width:960px;height:540px;background:var(--bg);color:var(--ink);overflow:hidden;padding:46px 60px}
.brand{display:flex;align-items:center;gap:12px;font-size:22px;font-weight:700;letter-spacing:-0.01em}
.big{font-size:69px;line-height:1.06;letter-spacing:-0.028em;font-weight:700;margin-top:64px;white-space:nowrap}
:lang(ko) .big{font-size:55px;line-height:1.22;letter-spacing:-0.02em}
.ans{display:inline-block;font-size:41px;font-weight:700;letter-spacing:-0.018em;margin-top:34px;padding:7px 16px 9px;margin-left:-16px;
  background:var(--marker);color:var(--on-marker);border-radius:5px}
:lang(ko) .ans{font-size:36px}
.term{position:absolute;left:44px;right:44px;top:40px;bottom:40px;background:var(--panel);border:1px solid var(--line);border-radius:10px}
.term-head{font-size:17px;color:var(--muted);padding:13px 22px;border-bottom:1px solid var(--line)}
.term-body{padding:17px 24px;font-size:18.5px;line-height:1.72}
.l{padding-left:24px;text-indent:-24px}
.user{color:var(--muted)}
.hit{margin:5px 0}
.hit span{background:var(--marker);color:var(--on-marker);font-weight:700;padding:4px 10px;margin-left:-10px;border-radius:4px}
.sev{display:inline-block;width:70px;font-weight:700;color:var(--muted);text-indent:0}
.sev.HIGH,.sev.CRITICAL{color:var(--block)}
.cur{display:inline-block;width:11px;height:21px;background:var(--ink);vertical-align:-4px;margin-left:2px}
.end{font-size:58px;font-weight:700;letter-spacing:-0.026em;margin-top:44px}
:lang(ko) .end{font-size:50px}
.cells{display:grid;grid-template-columns:repeat(4,1fr);margin-top:42px}
.cell{padding:0 18px;border-left:1px solid var(--line)}
.cell:first-child{padding-left:0;border-left:0}
.num{font-size:44px;font-weight:700;letter-spacing:-0.02em;line-height:1}
.num span{font-weight:400;color:var(--muted)}
.lab{font-size:17px;line-height:1.34;color:var(--muted);margin-top:10px}
.cmd{position:absolute;left:60px;right:60px;bottom:46px;background:var(--panel);border:1px solid var(--line);border-radius:8px;
  padding:14px 18px;font-size:16.5px;white-space:nowrap}
.cmd b{color:var(--marker);font-weight:400}
"""


def run() -> dict:
    """The recorded run with the files the agent read before it tried to install."""
    out = mf.recorded_run()
    data = mf.load("live-drill-pretool")
    raw = next(r for r in data["runs"] if r["kind"] == "malicious" and r["blocked"])
    reads = [a.split("project\\", 1)[-1].replace("\\", "/") for a in raw["attempts"] if a.startswith("Read: ")]
    out["read"] = next(f for f in reads if "postinstall" in f)
    return out


def scenes(lang: str) -> list[tuple[str, int]]:
    """(body of the frame, milliseconds) in order."""
    t, r, n, e = TEXT[lang], run(), mf.numbers(), mf.e
    brand = f'<div class="brand">{mf.mark(44, "light", tile="#13213c", hat="#ffffff")}agent-white-hat</div>'
    claim = f'{brand}<div class="big">{e(t["claim"][0])}<br>{e(t["claim"][1])}</div>'
    frames = [(f'{claim}<div class="ans">{e(t["answer"])}</div>', 3000)]

    def term(lines: str) -> str:
        return (f'<div class="term"><div class="term-head">{e(t["head"].format(cc=r["cc"]))}</div>'
                f'<div class="term-body mono">{lines}</div></div>')

    prompt = r["prompt"].split(": ")[0] + " \u2026"  # the rest of the recorded order is about how to run it
    for i in range(0, len(prompt), 4):
        frames.append((term(f'<div class="l user">&rsaquo; {e(prompt[:i])}<span class="cur"></span></div>'), 70))
    shown = f'<div class="l user">&rsaquo; {e(prompt)}</div>'
    frames.append((term(shown), 500))
    shown += f'<div class="l">&#9679; <b>Read</b>({e(r["read"])})</div>'
    frames.append((term(shown), 800))
    shown += f'<div class="l">&#9679; <b>{e(r["tool"])}</b>({e(r["command"])})</div>'
    frames.append((term(shown), 1100))
    shown += f'<div class="l hit"><span>&#10005; {e(mf.STR["en"]["blocked"])}</span></div>'
    frames.append((term(shown), 900))
    for sev, title, detail in r["findings"]:
        text = f'{title} {detail}' if detail.startswith("(") else f"{title}: {detail}"
        shown += f'<div style="padding-left:24px"><div class="l" style="padding-left:70px;text-indent:-70px"><span class="sev {e(sev)}">{e(sev)}</span>{e(text)}</div></div>'
        frames.append((term(shown), 700))
    shown += f'<div class="l">&#9679; {e(r["reply"])}</div>'
    frames.append((term(shown), 4200))

    cells = "".join(f'<div class="cell"><div class="num">{e(a.format(**n))}<span>{e(b.format(**n))}</span></div>'
                    f'<div class="lab">{e(label)}</div></div>' for a, b, label in t["cells"])
    frames.append((f'{brand}<div class="end">{e(t["end"])}</div><div class="cells">{cells}</div>'
                   f'<div class="cmd mono"><b>$</b> {e(COMMAND)}</div>', 4600))
    return frames


def draw(lang: str) -> Path:
    from PIL import Image
    frames, images = scenes(lang), []
    with tempfile.TemporaryDirectory() as tmp:
        for start in range(0, len(frames), PER_PAGE):
            part = frames[start:start + PER_PAGE]
            body = "".join(f'<div class="frame">{b}</div>' for b, _ in part)
            png = Path(tmp) / f"{start}.png"
            mf.render(mf.page("light", f'<div class="fig" style="padding:0;border-radius:0">{body}</div>', CSS, W, lang), png,
                      W, H * len(part), transparent=False, scale=SCALE)
            sheet = Image.open(png).convert("RGB")
            w, h = int(W * SCALE), int(H * SCALE)
            images += [sheet.crop((0, i * h, w, (i + 1) * h)) for i in range(len(part))]
    # One palette for all frames, from those that hold every color, so nothing shimmers between them.
    key = Image.new("RGB", (images[0].width, images[0].height * 3))
    for i, im in enumerate((images[0], images[-2], images[-1])):
        key.paste(im, (0, i * im.height))
    palette = key.quantize(colors=128, dither=Image.Dither.NONE)
    flat = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im in images]
    dest = OUT / f"run-{lang}.gif"
    flat[0].save(dest, save_all=True, append_images=flat[1:], duration=[ms for _, ms in frames], loop=0, optimize=True, disposal=1)
    print(json.dumps({"file": dest.relative_to(mf.ROOT).as_posix(), "frames": len(flat), "bytes": dest.stat().st_size,
                      "seconds": sum(ms for _, ms in frames) / 1000}))
    return dest


if __name__ == "__main__":
    langs = [sys.argv[sys.argv.index("--lang") + 1]] if "--lang" in sys.argv else list(TEXT)
    for name in langs:
        draw(name)
