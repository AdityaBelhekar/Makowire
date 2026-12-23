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
TEXT = {"", ".txt", ".md", ".html"}

target = sys.argv[1]
sys.stdout.reconfigure(encoding="utf-8", newline="\n")


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout.decode()


def show(title, files):
    print("=" * 80, title, "=" * 80, sep="\n")
    for text in dict.fromkeys(f.read_text("utf-8", "replace").strip() for f in files):
        print(text, end="\n\n")


def licence_files(folder):
    files = [f for f in folder.rglob("*") if f.is_file() and f.suffix.lower() in TEXT]
    return sorted(f for f in files if NAME.match(f.name))


metadata = json.loads(
    output("cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", target)
)
tree = output("cargo", "tree", "--locked", "--target", target, "--edges=normal", "--prefix=none",
              "--format={p}")
used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}

missing = []
for package in sorted(metadata["packages"], key=lambda p: p["name"]):
    name, version = package["name"], package["version"]
    if package["source"] is None or (name, "v" + version) not in used:
        continue
    files = licence_files(pathlib.Path(package["manifest_path"]).parent)
    if not files:
        missing.append(f"{name} {version} ({package['license']}) {package['repository']}")
    show(f"{name} {version}  -  {package['license']}", files)

sysroot = pathlib.Path(output("rustc", "--print", "sysroot").strip())
rust = list((sysroot / "share" / "doc" / "rust").glob("COPYRIGHT-library.html"))
if not rust:
    missing.append("the Rust standard library")
show("Rust standard library", rust)

if missing:
    sys.exit("No licence text found for:\n  " + "\n  ".join(missing))
