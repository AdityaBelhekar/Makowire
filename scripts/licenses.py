"""Print the licence texts of every library that is built into Makowire.

Their licences ask for this when the finished program is passed on.
Usage: python scripts/licenses.py x86_64-pc-windows-msvc > THIRD-PARTY-LICENSES.txt
"""

import json
import pathlib
import re
import subprocess
import sys

NAME = re.compile(r"(licen[cs]e|copying|notice|unlicense|copyright)", re.IGNORECASE)
CODE = {".rs", ".toml", ".json", ".py", ".sh", ".yml"}
HERE = pathlib.Path(__file__).parent
# These come without their text. It is the same as that of another library here, or in a file.
SAME = {"alloc-stdlib": "alloc-no-stdlib", "selectors": "cssparser"}
FILE = {
    "dlopen2": "dlopen2-license.txt",
    "dlopen2_derive": "dlopen2-license.txt",
    "webview2-com": "webview2-licenses.txt",
    "webview2-com-macros": "webview2-licenses.txt",
    "webview2-com-sys": "webview2-licenses.txt",
    "mac-notification-sys": "macos-licenses.txt",
    "block2": "macos-licenses.txt",
    "dispatch2": "macos-licenses.txt",
}

target = sys.argv[1]
sys.stdout.reconfigure(encoding="utf-8", newline="\n")


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout.decode()


def show(title, files):
    print("=" * 80, title, "=" * 80, sep="\n")
    for text in dict.fromkeys(f.read_text("utf-8", "replace").strip() for f in files):
        print(text, end="\n\n")


def licence_files(folder):
    files = [f for f in folder.rglob("*") if f.is_file() and f.suffix.lower() not in CODE]
    return sorted(f for f in files if NAME.match(f.name))


metadata = json.loads(
    output("cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", target)
)
tree = output("cargo", "tree", "--locked", "--target", target, "--edges=normal", "--prefix=none",
              "--format={p}")
used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}

folders = {p["name"]: pathlib.Path(p["manifest_path"]).parent for p in metadata["packages"]}
missing = []
for package in sorted(metadata["packages"], key=lambda p: p["name"]):
    name, version = package["name"], package["version"]
    if package["source"] is None or (name, "v" + version) not in used:
        continue
    files = licence_files(pathlib.Path(package["manifest_path"]).parent)
    if not files and name in SAME:
        files = licence_files(folders[SAME[name]])
    if not files and name.startswith("objc2"):
        files = [HERE / "macos-licenses.txt"]
    if not files and name in FILE:
        files = [HERE / FILE[name]]
    if not files:
        missing.append(f"{name} {version} ({package['license']}) {package['repository']}")
    show(f"{name} {version}  -  {package['license']}", files)

sysroot = pathlib.Path(output("rustc", "--print", "sysroot").strip())
rust = list((sysroot / "share" / "doc" / "rust").glob("COPYRIGHT-library.html"))
if not rust:
    missing.append("the Rust standard library")
show("Rust standard library", rust)

if target.endswith("musl"):  # This C library is built in too. Ubuntu's musl-tools brings its text.
    musl = [f for f in [pathlib.Path("/usr/share/doc/musl/copyright")] if f.is_file()]
    if not musl:
        missing.append("musl")
    show("musl", musl)

if missing:
    sys.exit("No licence text found for:\n  " + "\n  ".join(missing))
