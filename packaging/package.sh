#!/bin/bash
# Passwordlisted - offline password leak checker
# Original project by TECH.TEAM Informatica - Stocco Thomas
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Builds the downloadable packages in dist/: self-contained, nothing else to install.
#   Windows: one .exe   macOS: a .app in a zip   Linux: a tar.gz
# Run on a Mac (the macOS bundle is ad-hoc signed with codesign).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n 's#.*<Version>\(.*\)</Version>.*#\1#p' src/Passwordlisted.App/Passwordlisted.App.csproj)
DIST="$ROOT/dist"
WORK="$DIST/work"
rm -rf "$DIST"; mkdir -p "$WORK"

# Build only committed code: the version shown by the program (+commit) must be the published one.
if [ -n "$(git status --porcelain -- src)" ]; then
  echo "Uncommitted changes in src/: commit them (version bump included) before packaging." >&2
  exit 1
fi

publish() { # rid, project, output
  dotnet publish "$2" -c Release -r "$1" --self-contained true \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:DebugType=none -p:GenerateDocumentationFile=false -o "$3" --nologo -v quiet
}
APP=src/Passwordlisted.App/Passwordlisted.App.csproj
CLI=src/Passwordlisted.Cli/Passwordlisted.Cli.csproj
SEARCH=src/Passwordlisted.Search/Passwordlisted.Search.csproj

# Windows
publish win-x64 "$APP" "$WORK/win-app"
publish win-x64 "$CLI" "$WORK/win-cli"
publish win-x64 "$SEARCH" "$WORK/win-cli"
cp "$WORK/win-app/Passwordlisted.exe" "$DIST/Passwordlisted-Windows.exe"
(cd "$WORK/win-cli" && zip -q "$DIST/passwordlisted-cli-Windows.zip" passwordlisted.exe passwordlisted-search.exe)

# macOS (Apple Silicon and Intel)
ICONSET="$WORK/Passwordlisted.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s src/Passwordlisted.App/Assets/passwordlisted.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); sips -z $d $d src/Passwordlisted.App/Assets/passwordlisted.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$WORK/Passwordlisted.icns"
for arch in arm64 x64; do
  label=$([ $arch = arm64 ] && echo "AppleSilicon" || echo "Intel")
  publish osx-$arch "$APP" "$WORK/osx-$arch"
  BUNDLE="$WORK/mac-$arch/Passwordlisted.app"
  mkdir -p "$BUNDLE/Contents/MacOS" "$BUNDLE/Contents/Resources"
  cp -R "$WORK/osx-$arch/." "$BUNDLE/Contents/MacOS/"
  cp "$WORK/Passwordlisted.icns" "$BUNDLE/Contents/Resources/"
  cat > "$BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Passwordlisted</string>
  <key>CFBundleDisplayName</key><string>Passwordlisted</string>
  <key>CFBundleIdentifier</key><string>it.techteam.passwordlisted</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleExecutable</key><string>Passwordlisted</string>
  <key>CFBundleIconFile</key><string>Passwordlisted</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
  codesign --force --deep -s - "$BUNDLE"
  (cd "$WORK/mac-$arch" && ditto -c -k --keepParent Passwordlisted.app "$DIST/Passwordlisted-macOS-$label.zip")
done

# Linux
# Separate folders: on a case-insensitive disk (macOS) "Passwordlisted" and "passwordlisted" are
# the same file and the second publish would overwrite the first. tar keeps them as two entries.
publish linux-x64 "$APP" "$WORK/linux-app"
publish linux-x64 "$CLI" "$WORK/linux-cli"
publish linux-x64 "$SEARCH" "$WORK/linux-cli"
tar -czf "$DIST/Passwordlisted-Linux.tar.gz" -C "$WORK/linux-app" Passwordlisted -C "$WORK/linux-cli" passwordlisted passwordlisted-search

rm -rf "$WORK"
(cd "$DIST" && shasum -a 256 * > SHA256SUMS.txt)
ls -lh "$DIST"
