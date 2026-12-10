#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DIST_DIR="${REPO_ROOT}/dist"
APP_BUNDLE="${DIST_DIR}/FlowGate.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
ICNS_PATH="${REPO_ROOT}/macos/Resources/AppIcon.icns"

mkdir -p "${DIST_DIR}"

echo "==> [1/6] Generating original geometric prism AppIcon.icns..."
swift "${SCRIPT_DIR}/generate-app-icon.swift" "${ICNS_PATH}"

echo "==> [2/6] Building Release Go binaries (dist/flowgated + dist/flowgate-mcp)..."
(
  cd "${REPO_ROOT}/core"
  go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/flowgated" ./cmd/flowgated
  go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/flowgate-mcp" ./cmd/flowgate-mcp
)

echo "==> [3/6] Building Release SwiftUI desktop app (FlowGateApp)..."
swift build -c release --package-path "${REPO_ROOT}/macos" --product FlowGateApp
SWIFT_BIN_DIR="$(swift build -c release --package-path "${REPO_ROOT}/macos" --show-bin-path)"
SWIFT_APP_BIN="${SWIFT_BIN_DIR}/FlowGateApp"

if [[ ! -x "${SWIFT_APP_BIN}" ]]; then
  echo "error: expected release binary at ${SWIFT_APP_BIN}" >&2
  exit 1
fi

echo "==> [4/6] Assembling dist/FlowGate.app bundle & pinning flowgated SHA-256..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${SWIFT_APP_BIN}" "${MACOS_DIR}/FlowGate"
cp "${DIST_DIR}/flowgated" "${MACOS_DIR}/flowgated"
cp "${DIST_DIR}/flowgate-mcp" "${MACOS_DIR}/flowgate-mcp"
chmod 755 "${MACOS_DIR}/FlowGate" "${MACOS_DIR}/flowgated" "${MACOS_DIR}/flowgate-mcp"
cp "${ICNS_PATH}" "${RESOURCES_DIR}/AppIcon.icns"
cp "${SCRIPT_DIR}/network-emergency-restore.command" "${RESOURCES_DIR}/network-emergency-restore.command"
chmod 755 "${RESOURCES_DIR}/network-emergency-restore.command"

# Sign bundled flowgated first, then pin its exact SHA-256 digest in Info.plist
# so PrivilegedHelperManager can verify binary integrity before any elevated install.
codesign --force --sign - "${MACOS_DIR}/flowgated"
codesign --force --sign - "${MACOS_DIR}/flowgate-mcp"
FLOWGATED_SHA256="$(shasum -a 256 "${MACOS_DIR}/flowgated" | awk '{print $1}')"
echo "    Pinned flowgated SHA-256: ${FLOWGATED_SHA256}"

cat > "${CONTENTS_DIR}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>FlowGate</string>
    <key>CFBundleExecutable</key>
    <string>FlowGate</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>local.flowgate.desktop</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FlowGate</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.2.0</string>
    <key>CFBundleVersion</key>
    <string>2</string>
    <key>FlowGateDaemonSHA256</key>
    <string>${FLOWGATED_SHA256}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSLocalNetworkUsageDescription</key>
    <string>FlowGate 需要访问本地网络接口与本地代理通道，用于规则分流、内网直连检测与连通性诊断。</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

echo "==> [5/6] Validating Info.plist..."
plutil -lint "${CONTENTS_DIR}/Info.plist"

echo "==> [6/6] Ad-hoc code signing and verifying FlowGate.app..."
# Sign the outer app bundle without re-signing nested flowgated so its pinned SHA-256 stays exact.
codesign --force --sign - "${APP_BUNDLE}"
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

# Sanity-check that bundled flowgated still matches Info.plist FlowGateDaemonSHA256.
ACTUAL_SHA256="$(shasum -a 256 "${MACOS_DIR}/flowgated" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256}" != "${FLOWGATED_SHA256}" ]]; then
  echo "error: flowgated SHA-256 drifted after bundle signing (${ACTUAL_SHA256} != ${FLOWGATED_SHA256})" >&2
  exit 1
fi

echo "==> Done! Bundle ready at ${APP_BUNDLE}"
ls -lh "${MACOS_DIR}/FlowGate" "${MACOS_DIR}/flowgated" "${MACOS_DIR}/flowgate-mcp" "${RESOURCES_DIR}/AppIcon.icns" "${RESOURCES_DIR}/network-emergency-restore.command"
