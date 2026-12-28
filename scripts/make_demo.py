"""Gera `docs/demo.gif` a partir da saída real do PenteFino em um projeto de exemplo.

Uso: `pip install pillow`, depois `python scripts/make_demo.py`.
"""

import io
import re
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from rich.console import Console

from pentefino.core import engine
from pentefino.reporters import terminal

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "docs" / "demo.gif"
COLUMNS = 84
ROWS = 30
PADDING = 18
BAR = 30
BACKGROUND = (22, 22, 20)
FOREGROUND = (224, 222, 214)
MUTED = (130, 127, 118)
COLORS = {
    31: (240, 98, 88),
    32: (112, 190, 100),
    33: (230, 180, 80),
    36: (92, 190, 196),
    37: (245, 244, 240),
    41: (190, 45, 35),
}
FONTS = (
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
)
_SGR = re.compile(r"\x1b\[([0-9;]*)m")

Style = tuple[tuple[int, int, int], tuple[int, int, int] | None]
Line = list[tuple[str, Style]]


def sample_project(folder: Path) -> None:
    """Falhas de mentira. A chave é montada aqui para não existir inteira no repositório."""
    fake_key = "AKIA" + "Q7ZP2M4XN8RT5WJC"
    (folder / "config.py").write_text(f'AWS_KEY = "{fake_key}"\n', encoding="utf-8")
    (folder / "app.py").write_text(
        "from flask import request\n\n\n"
        "def buscar(cursor):\n"
        '    nome = request.args["nome"]\n'
        "    cursor.execute(f\"SELECT * FROM clientes WHERE nome = '{nome}'\")\n",
        encoding="utf-8",
    )
    (folder / "painel.js").write_text(
        "export function mostrar(el, usuario) {\n"
        "  el.innerHTML = `<b>${usuario.nome}</b>`\n"
        "}\n",
        encoding="utf-8",
    )


def report() -> list[Line]:
    with tempfile.TemporaryDirectory() as folder:
        sample_project(Path(folder))
        result = engine.scan(Path(folder), history=False, dependencies=False)
    console = Console(
        record=True,
        force_terminal=True,
        color_system="standard",
        legacy_windows=False,
        width=COLUMNS,
        file=io.StringIO(),
    )
    terminal.render(result, console)
    return [parse(line) for line in console.export_text(styles=True).rstrip().split("\n")]


def parse(line: str) -> Line:
    """Converte os códigos de cor do terminal em trechos coloridos."""
    pieces: Line = []
    color, background, dim = FOREGROUND, None, False
    position = 0
    for match in [*_SGR.finditer(line), None]:
        end = match.start() if match else len(line)
        if text := line[position:end]:
            pieces.append((text, (MUTED if dim else color, background)))
        if match is None:
            break
        position = match.end()
        for code in (int(c or 0) for c in match[1].split(";")):
            if code == 0:
                color, background, dim = FOREGROUND, None, False
            elif code == 2:
                dim = True
            elif 30 <= code <= 37:
                color = COLORS.get(code, FOREGROUND)
            elif 40 <= code <= 47:
                background = COLORS.get(code)
    return pieces


def load_font() -> ImageFont.FreeTypeFont:
    for path in FONTS:
        if Path(path).exists():
            return ImageFont.truetype(path, 15)
    sys.exit("Nenhuma fonte de largura fixa encontrada.")


def frame(lines: list[Line], font: ImageFont.FreeTypeFont) -> Image.Image:
    cell = font.getlength("M")
    height = 20
    size = (int(cell * COLUMNS) + 2 * PADDING, ROWS * height + 2 * PADDING + BAR)
    image = Image.new("RGB", size, BACKGROUND)
    draw = ImageDraw.Draw(image)
    for index, color in enumerate((COLORS[31], COLORS[33], COLORS[32])):
        left = PADDING + index * 20
        draw.ellipse((left, 12, left + 11, 23), fill=color)
    for row, line in enumerate(lines[-ROWS:]):
        x = float(PADDING)
        y = BAR + PADDING + row * height
        for text, (color, background) in line:
            width = cell * len(text)
            if background:
                draw.rectangle((x, y, x + width, y + height - 2), fill=background)
            draw.text((x, y), text, font=font, fill=color)
            x += width
    return image


def main() -> None:
    font = load_font()
    output = report()
    command = "pentefino scan ."
    prompt: tuple[str, Style] = ("$ ", (COLORS[32], None))
    frames: list[Image.Image] = []
    durations: list[int] = []

    def add(lines: list[Line], milliseconds: int) -> None:
        frames.append(frame(lines, font))
        durations.append(milliseconds)

    for size in range(len(command) + 1):
        add([[prompt, (command[:size], (FOREGROUND, None))]], 600 if size == 0 else 70)
    typed: list[Line] = [[prompt, (command, (FOREGROUND, None))], []]
    add(typed, 700)
    for count in range(1, len(output) + 1):
        add(typed + output[:count], 90 if output[count - 1] else 450)
    durations[-1] = 6000

    TARGET.parent.mkdir(exist_ok=True)
    palette = [image.convert("P", palette=Image.Palette.ADAPTIVE, colors=32) for image in frames]
    palette[0].save(
        TARGET,
        save_all=True,
        append_images=palette[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"{TARGET} ({len(frames)} quadros, {TARGET.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
