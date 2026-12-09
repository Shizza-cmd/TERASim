from pathlib import Path
import html

root = Path(__file__).resolve().parent / "devlog"
files = [
    "README.md",
    "2026-10-22-project-born.md",
    "2026-10-26-arbiter-login.md",
    "2026-10-29-hydra.md",
    "2026-10-29-characters.md",
    "2026-10-29-lobby-patch.md",
    "2026-11-20-character-creation-done.md",
    "2026-11-20-smoke.md",
    "2026-11-20-select-user.md",
    "2026-12-09-enter-world.md",
    "2026-12-09-on-the-ground.md",
    "2026-12-09-walk-jump.md",
]

parts = []
for name in files:
    text = (root / name).read_text(encoding="utf-8")
    parts.append(
        f'<!-- file: {name} -->\n<pre class="md">{html.escape(text)}</pre>'
    )

body = "\n<hr/>\n".join(parts)
doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8"/>
<title>TERASim devlog — bundle for AI</title>
<meta name="description" content="Chronological TERASim notes/devlog markdown dump for another model."/>
</head>
<body>
<p>TERASim <code>notes/devlog</code> — записи по порядку. Сырой Markdown внутри каждого блока.</p>
{body}
</body>
</html>
"""

out = Path(__file__).resolve().parent / "devlog-for-ai.html"
out.write_text(doc, encoding="utf-8")
print(out, "bytes", out.stat().st_size, "files", len(files))
