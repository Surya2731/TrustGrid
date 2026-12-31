"""Make the demo GIF of the documentation again (PLT-07).

    backend/.venv/bin/python scripts/make_demo_gif.py [--out FILE] [--keep FOLDER]

It starts TRUSTGRID on free ports with a throwaway folder and the small demo, lets a browser walk
through it (demo_frames.mjs), and puts the pictures together with a caption below each. All of it is
synthetic. It needs what `make setup` installs, and `pdftoppm` (package
poppler-utils) for the page of the report. Look at the result before you publish it.
"""

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
LARGEST = 8_000_000  # bytes; larger ones load slowly on a page
BAR = 44  # pixels for the caption
DARK, LIGHT, MARK = "#0f172a", "#ffffff", "#7dd3fc"


def free_ports() -> list[int]:
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
    ports = [int(one.getsockname()[1]) for one in held]
    for one in held:
        one.close()
    return ports


def take_pictures(folder: Path, work: Path) -> None:
    ports = free_ports()
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRUSTGRID_")}
    env["TRUSTGRID_DATA_DIR"] = str(work / "data")
    env["TRUSTGRID_DB_URL"] = f"sqlite:///{(work / 'data' / 'trustgrid.db').as_posix()}"
    node_folder = ROOT / ".tools" / "node" / "bin"
    env["PATH"] = f"{node_folder}{os.pathsep}{env.get('PATH', '')}"
    output = work / "output.txt"
    launcher = [sys.executable, str(ROOT / "scripts" / "trustgrid.py"), "run", "--demo"]
    launcher += ["--profile", "small", "--api-port", str(ports[0]), "--ui-port", str(ports[1])]
    with output.open("wb") as file:
        server = subprocess.Popen(launcher, env=env, stdout=file, stderr=subprocess.STDOUT)  # noqa: S603
    try:
        deadline = time.monotonic() + 300
        while "Press Ctrl-C to stop." not in output.read_text(encoding="utf-8"):
            if server.poll() is not None or time.monotonic() > deadline:
                raise SystemExit(f"TRUSTGRID did not start:\n{output.read_text(encoding='utf-8')}")
            time.sleep(0.5)
        node = shutil.which("node", path=env["PATH"]) or "node"
        frames = str(ROOT / "scripts" / "demo_frames.mjs")
        site = f"http://127.0.0.1:{ports[1]}"
        subprocess.run([node, frames, site, str(folder)], env=env, check=True)  # noqa: S603
    finally:
        server.send_signal(signal.SIGINT)
        server.wait(60)


def page_of(report: Path, size: tuple[int, int]) -> Image.Image:
    """The top of the first page of the report, on a grey desk."""
    tool = shutil.which("pdftoppm")
    if not tool:
        raise SystemExit("pdftoppm is missing (package poppler-utils)")
    picture = report.with_name("report")
    command = [tool, "-png", "-singlefile", "-r", "110", str(report), str(picture)]
    subprocess.run(command, check=True)  # noqa: S603
    page = Image.open(picture.with_suffix(".png")).convert("RGB")
    desk = Image.new("RGB", size, "#94a3b8")
    desk.paste(page, ((size[0] - page.width) // 2, 24))
    return desk


def with_caption(picture: Image.Image, caption: str) -> Image.Image:
    frame = Image.new("RGB", (picture.width, picture.height + BAR), DARK)
    frame.paste(picture, (0, 0))
    draw = ImageDraw.Draw(frame)
    font, middle = ImageFont.load_default(size=19), picture.height + BAR // 2
    draw.text((16, middle), caption, font=font, fill=LIGHT, anchor="lm")
    note = "Synthetic data"
    draw.text((picture.width - 16, middle), note, font=font, fill=MARK, anchor="rm")
    return frame


def assemble(folder: Path, out: Path) -> tuple[float, int]:
    frames: list[dict[str, Any]] = json.loads((folder / "frames.json").read_text(encoding="utf-8"))
    size = Image.open(folder / frames[0]["file"]).size
    pictures = []
    for frame in frames:
        path = folder / frame["file"]
        picture = page_of(path, size) if path.suffix == ".pdf" else Image.open(path).convert("RGB")
        pictures.append(with_caption(picture, frame["caption"]))
    small = [p.quantize(colors=128, dither=Image.Dither.NONE) for p in pictures]
    seconds = [frame["seconds"] for frame in frames]
    small[0].save(
        out,
        save_all=True,
        append_images=small[1:],
        duration=[round(s * 1000) for s in seconds],
        loop=0,
        optimize=True,
    )
    return sum(seconds), len(frames)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "portfolio" / "demo.gif")
    parser.add_argument("--keep", type=Path, help="an empty folder to keep the pictures in")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="trustgrid-gif-") as name:
        work = Path(name)
        folder = args.keep or work / "pictures"
        folder.mkdir(parents=True, exist_ok=True)
        take_pictures(folder.resolve(), work)
        seconds, count = assemble(folder, work / "demo.gif")
        made = (work / "demo.gif").stat().st_size
        if made > LARGEST:
            raise SystemExit(f"The GIF is {made / 1e6:.1f} MB, more than {LARGEST / 1e6:.0f}")
        shutil.copyfile(work / "demo.gif", args.out)
    print(f"{args.out}: {count} pictures, {seconds:.0f} seconds, {made / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
