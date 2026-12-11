"""Render the highlight reel of the red-team page to MP4, frame by frame, so the video is
smooth on any machine. Needs Playwright with a Chromium browser and ffmpeg on PATH:

    python -m janus redteam --video
"""
from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path

from .view import OUT as PAGE

VIDEO = PAGE.parent / "janus_redteam.mp4"


async def _frames(page: Path, work: Path, fps: int, speed: float, browser: str | None) -> int:
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        kw = {"executable_path": browser} if browser else {}
        b = await p.chromium.launch(args=["--no-sandbox"], **kw)
        pg = await b.new_page(viewport={"width": 1500, "height": 900})
        await pg.goto(page.as_uri() + "?reel")
        await pg.wait_for_timeout(800)
        n = await pg.evaluate("() => order.length")
        dur = await pg.evaluate("() => EPDUR")
        per = max(2, int(dur / speed * fps))
        i = 0
        for k in range(n):
            for f in range(per):
                await pg.evaluate(f"() => janusSeek({k}, {dur * f / per})")
                await pg.screenshot(path=str(work / f"{i:05d}.jpg"), type="jpeg", quality=85)
                i += 1
        for _ in range(fps * 3):  # hold the final summary for three seconds
            await pg.screenshot(path=str(work / f"{i:05d}.jpg"), type="jpeg", quality=85)
            i += 1
        await b.close()
        return i


def record(fps: int = 12, speed: float = 2.0, browser: str | None = None, out: Path = VIDEO) -> Path:
    work = out.parent / "_frames"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    asyncio.run(_frames(PAGE, work, fps, speed, browser))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(fps),
                    "-i", str(work / "%05d.jpg"), "-c:v", "libx264", "-preset", "veryfast",
                    "-crf", "23", "-pix_fmt", "yuv420p", str(out)], check=True)
    shutil.rmtree(work, ignore_errors=True)
    return out
