#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

triple="$(rustc -vV | sed -n 's/^host: //p')"
case "$triple" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
  *) echo "Unsupported Linux build target: $triple" >&2; exit 1 ;;
esac

cargo build --release --locked -p querywake-collector
version="$(target/release/querywake --version | awk '{print $2}')"
name="querywake-collector-$version-$triple"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
stage="$work/$name"
mkdir -p "$stage" dist
install -m 0755 target/release/querywake "$stage/querywake"
cp LICENSE NOTICE infrastructure/collector/{collector.example.toml,querywake-collector.service} "$stage/"

cargo metadata --locked --format-version 1 --filter-platform "$triple" > "$work/dependencies.json"
python3 - "$work/dependencies.json" "$stage/third-party" <<'PYTHON'
import json
from pathlib import Path
import shutil
import sys

metadata = json.loads(Path(sys.argv[1]).read_text())
destination = Path(sys.argv[2])
destination.mkdir()
index = []
for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
    if not package["source"]:
        continue
    name, version = package["name"], package["version"]
    directory = Path(package["manifest_path"]).parent
    files = [
        path for path in sorted(directory.iterdir())
        if path.is_file() and path.name.lower().startswith(
            ("license", "licence", "copying", "notice", "copyright", "unlicense")
        )
    ]
    files.extend(path for path in sorted((directory / "LICENSES").rglob("*")) if path.is_file())
    if package["license_file"]:
        files.append(directory / package["license_file"])
    if not files:
        raise SystemExit(f"No license file found for {name} {version}")
    target = destination / f"{name}-{version}"
    target.mkdir()
    for path in files:
        shutil.copyfile(path, target / path.name)
    index.append(f"{name} {version} • {package['license'] or 'See license file'}"
                 f" • https://crates.io/crates/{name}/{version}")

(destination / "INDEX.txt").write_text("\n".join(index) + "\n")
PYTHON
rust_docs="$(rustc --print sysroot)/share/doc/rust"
mkdir "$stage/third-party/rust-standard-library"
cp -R "$rust_docs/COPYRIGHT-library.html" "$rust_docs/licenses" "$stage/third-party/rust-standard-library/"

tar -C "$work" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
