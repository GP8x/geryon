#!/usr/bin/env python3
"""Repository lint rules that the compiler can't enforce.

Usage: check.py <repo-root>

Rules:
  ghidra-constant  Ghidra versions, DB/.sla format versions, decompiler marshal IDs and
                   similar release-specific values must come from compatibility profiles,
                   never from literals in Geryon code.
  raw-color       Colors come from theme tokens, so no color literals in code.
  raw-keys         Key bindings come from keymap files, so no key-sequence
                   literals in code.
  raw-size         The interface's sizes come from the design values (space(), the text roles,
                   metrics::, the radii), so no margin, spacing or font size set by hand in the
                   GUI's code.
  raw-font         Code is in the code font: code_font() or code_face() from geryon/ui/fonts.hh, so
                   no font asked for as "monospace" and no system one of fixed width.
  raw-toml         toml++ comes through geryon/base/toml.hh, which makes bad input a parse
                   error; every translation unit must see the same definitions.
  raw-dialog       What the GUI says and asks goes through geryon/ui/messages.hh (a toast, a
                   card, a prompt, a quick pick, a picker, swatches), so no toolkit message box,
                   input dialog or color dialog.
  raw-menu         What drops down is one card with one kind of row: a menu is an ItemMenu
                   (geryon/ui/item_menu.hh), a field's completions are Completions
                   (geryon/ui/drop_down.hh), so no plain QMenu is made and no QCompleter used.
  panel-button     A panel's bar is made of the shared parts (geryon/ui/panel_bar.hh): bar_icon() or
                   bar_button(), bar_chip() and ChoiceChip, so no panel makes a tool button by hand.
  raw-tooltip      Every tooltip is the shared card (libs/ui/src/theme/tips.hh), which reads
                   nothing as markup, so none drawn by the toolkit.
  dialog-frame     A dialog of the app's is a FormDialog (geryon/ui/form_dialog.hh) or a card of
                   messages.hh, whose frame has the margins, the buttons' order and the accent, so
                   no QDialog of its own and no QDialogButtonBox.
  prompt-hint      A prompt (messages.hh: Prompt) that checks or follows what's typed, or asks again
                   when it's refused, has a hint, so that why the value won't do has a line to
                   stand in and every card that asks for a value has one shape.
  delete-icon      What deletes has the bin; the cross closes or takes away.
  theme-token      A color asked for by name is one the themes have (the list in
                   libs/ui_core/src/theme.cc), so that none is a blank one at run time.
  action-map       Every CodeBrowser action (tools/ghidra-compat/data/codebrowser-actions.json) has
                   a row in docs/action-map.md, and a row's commands are in
                   docs/reference/commands.md; a row with none says why.

A line can opt out with a justified comment:  // lint:allow(<rule>): <reason>
"""

import pathlib
import re
import sys

CODE_DIRS = ("apps", "libs")
CODE_SUFFIXES = {".cc", ".hh", ".cpp", ".hpp", ".h"}
# Theme and keymap code is where colors and key sequences legitimately live.
COLOR_ALLOWED = ("libs/ui/src/theme/", "resources/themes/")
KEYS_ALLOWED = ("libs/ui/src/keymap/", "resources/keymaps/")
TOML_ALLOWED = ("libs/base/include/geryon/base/toml.hh",)
# The GUI's code, where sizes come from the design values; the style code and the font settings
# are where they are made.
SIZE_SCOPE = ("libs/ui/", "apps/geryon/")
SIZE_ALLOWED = ("libs/ui/src/theme/", "libs/ui/src/fonts.cc")
# The GUI's code, where messages and prompts come from the shared frame.
DIALOG_SCOPE = ("libs/ui/", "apps/geryon/")
# messages.cc makes the shared frame; window_chrome.cc frames whatever toolkit dialog still shows.
DIALOG_ALLOWED = ("libs/ui/src/messages.cc", "libs/ui/src/window_chrome.cc")
# The panels, whose bars are made of the shared parts.
PANEL_SCOPE = ("libs/ui/src/panels/", "libs/ui/src/overlays/overlays_panel.cc", "libs/ui/src/project_panel.cc",
               "libs/ui/src/tasks_panel.cc")

# Where the app's own kinds of menu and completion are made.
MENU_ALLOWED = ("libs/ui/src/item_menu.cc", "libs/ui/src/drop_down.cc")
# The names of the themes' colors, and the calls that ask for one by its name.
TOKENS = "libs/ui_core/src/theme.cc"
TOKEN = re.compile(r'"([a-z]+\.[a-z0-9_.]*[a-z0-9])"')
TOKEN_ASKED = re.compile(r"\b(?:themed|theme_color|color_of|color|ink|drawn)\(")
# The two frames, the only ones to make a dialog of the toolkit's.
FRAME_ALLOWED = ("libs/ui/include/geryon/ui/form_dialog.hh", "libs/ui/src/form_dialog.cc", "libs/ui/src/messages.cc")

RULES = [
    ("ghidra-constant", re.compile(r'"1[0-9]\.[0-9]+(\.[0-9]+)?"'),
     "Ghidra version literal; use geryon::compat profiles"),
    ("ghidra-constant", re.compile(r"\b[A-Z_]*(DB_VERSION|FORMAT_VERSION|UPGRADE_REQUIRED_BEFORE_VERSION)\s*=\s*\d"),
     "release-specific version constant; use geryon::compat profiles"),
    ("ghidra-constant", re.compile(r"\b(ElementId|AttributeId)\s*[({]\s*\"[A-Za-z_0-9]+\"\s*,\s*\d+"),
     "decompiler marshal ID literal; use the profile's element_ids/attribute_ids"),
    ("raw-toml", re.compile(r"#include\s*<toml\+\+/"), "include geryon/base/toml.hh, not toml++"),
    ("raw-dialog", re.compile(r"\b(QMessageBox|QInputDialog)\b"),
     "toolkit message box or input dialog; use geryon/ui/messages.hh"),
    ("raw-dialog", re.compile(r"\bQColorDialog::getColor\b"),
     "toolkit color dialog; use pick_tint from geryon/ui/messages.hh"),
    ("raw-dialog", re.compile(r"\bQProgressDialog\b"),
     "toolkit progress box; run the work as a task (geryon/ui/background_copy.hh) or under ProgressCard"),
    ("raw-menu", re.compile(r"\bnew\s+QMenu\b|\bQMenu\s+[A-Za-z_]+\s*[;({]|\bmake_(unique|shared)<QMenu>"),
     "a toolkit menu; make an ItemMenu (geryon/ui/item_menu.hh)"),
    ("raw-menu", re.compile(r"\bQCompleter\b"), "a toolkit completer; use Completions or a DropList (geryon/ui/drop_down.hh)"),
    ("raw-tooltip", re.compile(r"\bQToolTip\b"), "toolkit tooltip; use Tips from theme/tips.hh"),
    ("dialog-frame", re.compile(r"\bQDialogButtonBox\b"),
     "a dialog's own row of buttons; use FormDialog's footer (geryon/ui/form_dialog.hh)"),
    ("dialog-frame", re.compile(r":\s*public\s+QDialog\b|\bnew\s+QDialog\b|\bQDialog\s+(?!Q)\w+\s*[;({]"),
     "a bare dialog; use FormDialog (geryon/ui/form_dialog.hh) or a card of geryon/ui/messages.hh"),
    ("raw-color", re.compile(r"QColor\s*\(\s*(\d|\"#|Qt::)"), "color literal; use a theme token"),
    ("raw-color", re.compile(r"\"#[0-9a-fA-F]{6}([0-9a-fA-F]{2})?\""), "color literal; use a theme token"),
    ("raw-color", re.compile(r"\bQt::(white|black|red|darkRed|green|darkGreen|blue|darkBlue|cyan|"
                              r"darkCyan|magenta|darkMagenta|yellow|darkYellow|gray|darkGray|lightGray)\b"),
     "named Qt color; use a theme token"),
    ("raw-color", re.compile(r"\bQColorConstants::"), "named Qt color; use a theme token"),
    ("raw-size", re.compile(r"\bset(ContentsMargins|Spacing|HorizontalSpacing|VerticalSpacing)\s*\((?=[^;]*\b[1-9])"),
     "margin or spacing set by hand; use space(), metrics:: or a named measure"),
    ("raw-size", re.compile(r"\bset(PointSizeF?|PixelSize|Bold|Weight)\s*\("),
     "font size or weight set by hand; use role_font() or set_text_role()"),
    ("raw-size", re.compile(r"\b(padding|margin|border-radius|font-size)\s*:\s*[1-9][0-9]*px"),
     "size in a widget's own style sheet; the shell's style sheet has the sizes"),
    ("raw-font", re.compile(r"\"[Mm]onospace\"|font-family\s*:\s*monospace|\bQFontDatabase::FixedFont\b|\bsetStyleHint\s*\(\s*QFont::(Monospace|TypeWriter)\b"),
     "another font than the code views'; use code_font() or code_face() from geryon/ui/fonts.hh"),
    ("panel-button", re.compile(r"\bnew QToolButton\b"),
     "tool button made by hand in a panel; use bar_icon(), bar_button(), bar_chip() or ChoiceChip"),
    ("delete-icon", re.compile(r"icon\(\"x\"[^)]*\),\s*(QObject::)?tr\(\"Delete\b|\btr\(\"Delete\b[^\n]*,\s*\"x\""),
     "a command that deletes with the cross; its icon is \"trash\""),
    ("status-message", re.compile(r"\bshowMessage\s*\("),
     "a message over the status bar hides where the cursor is; use MainWindow::say() or geryon/ui/messages.hh"),
    ("raw-keys", re.compile(r"QKeySequence\s*\(\s*(\"|Qt::)|QKeySequence::fromString\s*\(|setShortcut\s*\(\s*(\"|Qt::)"),
     "key sequence literal; bind keys through keymap files"),
]

# A prompt being filled in, what it's asked with, and how far down that is looked for.
PROMPT = re.compile(r"\b(?:ui::)?Prompt (\w+);")
PROMPT_ASKED = re.compile(r"\b(?:prompt(?:_number|_pair)?|ask|(?:prompt|ask)_until_done)\(")
PROMPT_LINES = 80
# messages.cc makes the card; the gallery shows its shapes, one without a hint among them.
PROMPT_ALLOWED = ("libs/ui/src/messages.cc", "libs/ui/src/component_gallery.cc")

ALLOW = re.compile(r"lint:allow\(([a-z-]+)\):\s*\S")


def code_part(line: str) -> str:
    """The line without a trailing // comment (documentation examples aren't code)."""
    in_string = False
    i = 0
    while i < len(line) - 1:
        c = line[i]
        if c == "\\" and in_string:
            i += 2
            continue
        if c == '"':
            in_string = not in_string
        elif not in_string and line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def allowed_by_path(rule: str, rel: str) -> bool:
    if rule == "raw-color":
        return rel.startswith(COLOR_ALLOWED)
    if rule == "raw-keys":
        return rel.startswith(KEYS_ALLOWED)
    if rule == "raw-toml":
        return rel.startswith(TOML_ALLOWED)
    if rule == "raw-size":
        return not rel.startswith(SIZE_SCOPE) or rel.startswith(SIZE_ALLOWED)
    if rule == "raw-font":
        return not rel.startswith(SIZE_SCOPE) or rel.startswith("libs/ui/src/fonts.cc")
    if rule == "raw-tooltip":
        return not rel.startswith(DIALOG_SCOPE)
    if rule == "raw-dialog":
        return not rel.startswith(DIALOG_SCOPE) or rel.startswith(DIALOG_ALLOWED)
    if rule == "raw-menu":
        return rel.startswith(MENU_ALLOWED)
    if rule == "panel-button":
        return not rel.startswith(PANEL_SCOPE)
    if rule == "dialog-frame":
        return not rel.startswith(DIALOG_SCOPE) or rel.startswith(FRAME_ALLOWED)
    return False


def table_cells(line: str) -> list[str]:
    """A Markdown table row's cells, "\\|" kept within one."""
    cells, cur, i = [], "", 0
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|") and not body.endswith("\\|"):
        body = body[:-1]
    while i < len(body):
        if body.startswith("\\|", i):
            cur += "|"
            i += 2
            continue
        if body[i] == "|":
            cells.append(cur.strip())
            cur = ""
        else:
            cur += body[i]
        i += 1
    cells.append(cur.strip())
    return cells


def prompt_problems(rel: str, lines: list[str]) -> list[str]:
    problems = []
    for at, line in enumerate(lines):
        named = PROMPT.search(code_part(line))
        if not named or "prompt-hint" in ALLOW.findall(line):
            continue
        filled = []
        for later in lines[at:at + PROMPT_LINES]:
            filled.append(code_part(later))
            if PROMPT_ASKED.search(filled[-1]):
                break

        def has(field: str) -> bool:
            return any(re.search(rf"\b{named.group(1)}\.{field}\s*=", part) for part in filled)

        if (has("check") or has("live") or "_until_done(" in filled[-1]) and not has("hint"):
            problems.append(f"{rel}:{at + 1}: prompt-hint: a prompt that checks what's typed needs a hint, whose line says why it won't do\n"
                            f"    {line.strip()}")
    return problems


def token_problems(rel: str, lines: list[str], tokens: set[str]) -> list[str]:
    kinds = {t.split(".")[0] for t in tokens}
    problems = []
    for lineno, line in enumerate(lines, 1):
        part = code_part(line)
        asked = TOKEN_ASKED.search(part)
        if not asked or "theme-token" in ALLOW.findall(line):
            continue
        for name in TOKEN.findall(part[asked.start():]):
            if name.split(".")[0] in kinds and name not in tokens:
                problems.append(f"{rel}:{lineno}: theme-token: no theme has a color called {name} (the names are in {TOKENS})\n    {line.strip()}")
    return problems


def action_map_problems(root: pathlib.Path) -> list[str]:
    actions_file = root / "tools/ghidra-compat/data/codebrowser-actions.json"
    doc = root / "docs/action-map.md"
    commands = root / "docs/reference/commands.md"
    if not actions_file.exists():
        return []
    import json
    actions = json.loads(actions_file.read_text(encoding="utf-8"))["actions"]
    ids = set(re.findall(r"^\| `([^`]+)` \|", commands.read_text(encoding="utf-8"), re.M)) if commands.exists() else set()
    if not doc.exists():
        return [f"docs/action-map.md: action-map: missing ({len(actions)} actions to map)"]
    problems = []
    rows: set[tuple[str, str]] = set()
    package = ""
    for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
        heading = re.match(r"^## `([\w.]+)`", line)
        if heading:
            package = heading.group(1)
            continue
        if not line.startswith("| ") or line.startswith("| Ghidra action") or line.startswith("|---"):
            continue
        cells = table_cells(line)
        if len(cells) != 4:
            problems.append(f"docs/action-map.md:{lineno}: action-map: a row has four cells (action, keys, Geryon, note)")
            continue
        name, _, geryon, note = cells
        rows.add((package, name))
        named = re.findall(r"`([^`]+)`", geryon)
        if not named:
            if geryon != "—" or not note or note == "not mapped yet":
                problems.append(f"docs/action-map.md:{lineno}: action-map: {name}: no command, and no note saying why")
        for command in named:
            if command not in ids:
                problems.append(f"docs/action-map.md:{lineno}: action-map: {name}: {command} isn't a command (docs/reference/commands.md)")
    for a in actions:
        if (a["package"], a["name"]) not in rows:
            problems.append(f"docs/action-map.md: action-map: no row for {a['name']} ({a['package']})")
    return problems


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1]).resolve()
    problems = []
    tokens = set(TOKEN.findall((root / TOKENS).read_text(encoding="utf-8")))
    for top in CODE_DIRS:
        for path in sorted((root / top).rglob("*")):
            if path.suffix not in CODE_SUFFIXES or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            lines = path.read_text(encoding="utf-8").splitlines()
            if rel.startswith(DIALOG_SCOPE) and not rel.startswith(PROMPT_ALLOWED):
                problems += prompt_problems(rel, lines)
            if rel.startswith(SIZE_SCOPE):
                problems += token_problems(rel, lines, tokens)
            for lineno, line in enumerate(lines, 1):
                allows = set(ALLOW.findall(line))
                for rule, pattern, message in RULES:
                    if rule in allows or allowed_by_path(rule, rel):
                        continue
                    if pattern.search(code_part(line)):
                        problems.append(f"{rel}:{lineno}: {rule}: {message}\n    {line.strip()}")
    problems += action_map_problems(root)
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} lint problem(s). Fix them, or add "
              f"'// lint:allow(<rule>): <reason>' where a literal is truly required.")
        return 1
    print("lint: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
