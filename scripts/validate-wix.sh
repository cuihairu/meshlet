#!/usr/bin/env bash
# Offline (Linux) validation of apps/cli/wix/main.wxs via wixl (msitools).
#
# cargo-wix runs only on Windows CI, so this script is the fast pre-merge gate:
# 1. existence-check every non-variable Source/SourceFile in the wxs against
#    the repo root (backslashes normalized to forward slashes);
# 2. dry-run wixl with $(var.Cargo*) defines stubbed out (dummy exe files),
#    producing a real msi whose File/Shortcut tables are then inspected.
#
# wixl is a WiX subset: it does not understand a backslash separator after a
# substituted variable define ($(var.CargoTargetBinDir)\name.exe), so the
# variable is rewritten to a forward-slash stub directory for the dry run.
# The committed wxs keeps the backslash form that the real cargo-wix run
# injects on Windows.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
wxs="$root/apps/cli/wix/main.wxs"
stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT

# --- 1. non-variable Source existence check -------------------------------
python3 - "$root" "$wxs" <<'PY'
import re, sys, os.path

root, wxs = sys.argv[1], sys.argv[2]
text = open(wxs).read()
srcs = re.findall(r'(?:Source|SourceFile)=[\'"]([^"\']+)[\'"]', text)
srcs += re.findall(r'<WixVariable[^>]*Value=[\'"]([^"\']+)[\'"]', text)
scanned = missing = 0
for src in srcs:
    if "$(" in src:
        continue  # variable source: cargo-wix injects it at packaging time
    scanned += 1
    path = os.path.join(root, src.replace("\\", "/"))
    if not os.path.exists(path):
        print(f"MISSING wxs source: {src} -> {path}")
        missing += 1
print(f"wxs sources scanned (non-variable)={scanned} missing={missing}")
if missing:
    sys.exit(1)
if scanned == 0:
    print("no non-variable sources found; check the regex")
    sys.exit(1)

# WiX v3 WixUI bitmaps have fixed dimensions; candle/light reject wrong sizes.
import struct
assets = os.path.join(root, "apps/cli/wix/assets")
for name, (w, h) in {
    "WixUIBannerBmp.bmp": (493, 58),
    "WixUIDialogBmp.bmp": (493, 312),
    "WixUIExclamationIco.ico": (32, 32),
    "WixUIInfoIco.ico": (32, 32),
}.items():
    p = os.path.join(assets, name)
    data = open(p, "rb").read()
    if name.endswith(".bmp"):
        got = (struct.unpack_from("<I", data, 18)[0], struct.unpack_from("<I", data, 22)[0])
    else:
        got = (data[6], data[7])
    if got != (w, h):
        print(f"BAD branding asset dimensions: {name} {got} != {(w, h)}")
        sys.exit(1)
print("wix branding asset dimensions OK")

# MSI runs the agent's own init-config after InstallFiles to generate
# C:\ProgramData\meshlet\agent.toml; guard that contract against regressions.
for must in (
    "Id='MeshletInitConfig'",
    "--init-config",
    "After='InstallFiles'",
    "[MESHLET_SERVER_URL]",
    "[MESHLET_BOOTSTRAP_TOKEN]",
    "Id='MeshletProgramDataFolder'",
    "Id='MeshletStateDir'",
):
    if must not in text:
        print(f"MISSING wxs init-config contract: {must}")
        sys.exit(1)
print("wxs init-config custom action OK")

# wixl skips Environment below. Check CLI priority independently of activation.
import xml.etree.ElementTree as ET
ns = {"w": "http://schemas.microsoft.com/wix/2006/wi"}
agent = ET.fromstring(text).find(".//w:Component[@Id='MeshletAgentExe']", ns)
service = agent.find("w:ServiceInstall[@Name='MeshletAgent']", ns)
if (service is None or service.get("Start") != "auto" or
        agent.find("w:ServiceControl[@Name='MeshletAgent'][@Start='install']", ns) is None or
        service.get("Arguments") != r'--service "[CommonAppDataFolder]meshlet\agent.toml"' or
        agent.find("w:File[@Id='MeshletAgentFile'][@KeyPath='yes']", ns) is None):
    sys.exit("MSI must register MeshletAgent using the installed agent and machine configuration")
entry = ET.fromstring(text).find(".//w:Component[@Id='MeshletCliExe']/w:Environment[@Id='MeshletCliPath']", ns)
if entry is None or any(entry.get(k) != v for k, v in {
    "Name": "PATH", "Action": "set", "Part": "first", "System": "yes",
    "Value": "[ProgramFiles64Folder]Meshlet",
}.items()):
    sys.exit("MSI must put the installed CLI first on the machine PATH")

# WiX v3's standard UI draws black Tahoma Title/Description text over these
# rectangles of the two WixUI bitmaps. If custom artwork makes any pixel there
# dark, both the native title and our branding become unreadable — the exact
# regression this check guards against (see scripts/gen-msi-brand-assets.py).
def min_luma(bmp_path, box):
    data = open(bmp_path, "rb").read()
    w = struct.unpack_from("<I", data, 18)[0]
    h = struct.unpack_from("<I", data, 22)[0]
    row = ((w * 3 + 3) // 4) * 4
    x0, y0, x1, y1 = box
    lowest = 1.0
    for y in range(y0, y1):
        base = (h - 1 - y) * row
        for x in range(x0, x1):
            i = 54 + base + x * 3
            b, g, r = data[i], data[i + 1], data[i + 2]
            luma = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0
            if luma < lowest:
                lowest = luma
    return lowest

title_boxes = {
    "WixUIBannerBmp.bmp": (20, 8, 486, 52),
    "WixUIDialogBmp.bmp": (180, 27, 473, 187),
}
for name, box in title_boxes.items():
    luma = min_luma(os.path.join(assets, name), box)
    print(f"wix title-zone min luma {name}: {luma:.3f}")
    if luma < 0.70:
        print(f"WixUI title zone {name} {box} too dark for native black title text")
        sys.exit(1)
PY

# --- 2. wixl dry run -------------------------------------------------------
mkdir -p "$stub/bin"
for exe in meshlet-server meshlet-agent meshlet-cli meshlet-tray; do
    : > "$stub/bin/$exe.exe"
done
version=$(python3 - <<'PY'
import re
text = open("Cargo.toml").read()
print(re.search(r'\[workspace\.package\][^[]*?version\s*=\s*"([^"]+)"', text, re.S).group(1))
PY
)
sed "s|\$(var.CargoTargetBinDir)\\\\|$stub/bin/|g" "$wxs" > "$stub/main.wxs"
# wixl is a WiX subset without UtilExtension support; util:CloseApplication
# (MSI Restart Manager shutdown of the agent/tray/legacy-tray processes) is
# stripped from the dry run. The real candle/light run on Windows CI
# validates those elements — cargo-wix passes -ext WixUtilExtension always.
sed -i "/util:CloseApplication/d" "$stub/main.wxs"
# wixl also lacks util:PermissionEx and exe CustomActions; strip them from the
# dry run (candle/light on Windows CI validates the real manifest).
# WixVariable carries the WixUI banner/dialog bitmaps. wixl treats it as an
# unknown Product child and aborts (wix.vala: unhandled child Product node
# WixVariable) instead of rejecting it gracefully. Strip it from the dry run;
# the real candle/light run on Windows CI validates it with WixExtension,
# and step 1 above still verifies every bitmap exists at its declared path
# with the exact 493x58 / 493x312 dimensions.
sed -i "/<WixVariable /d" "$stub/main.wxs"
# wixl bundles only WixUI_Minimal (wixl-data ships no WixUI_InstallDir), so the
# WixUI_InstallDir UIRef cannot resolve in the dry run; strip it. The real
# candle run on Windows CI resolves it from the WixExtension package.
sed -i "/<UIRef /d" "$stub/main.wxs"
sed -i "/util:PermissionEx/d; /<Environment /d" "$stub/main.wxs"
sed -i '/<CustomAction /, /\/>/d; /<UI>/, /<\/UI>/d; /<SetDirectory /d' "$stub/main.wxs"
sed -i "/<InstallExecuteSequence>/,/<\/InstallExecuteSequence>/d" "$stub/main.wxs"

# wixl and cargo-wix must agree on the version define: cargo-wix injects
# `-dVersion=` (not `CargoPackageVersion`), so the wxs uses `$(var.Version)`.
wixl -a x64 -D "Version=$version" -o "$stub/out.msi" "$stub/main.wxs"

# --- 3. inspect the produced msi -------------------------------------------
files=$(msiinfo export "$stub/out.msi" File | awk -F '\t' 'NR>2 {print $3}' | sort | tr '\n' ' ')
shortcuts=$(msiinfo export "$stub/out.msi" Shortcut | awk -F '\t' 'NR>2 {print $3}' | sort | tr '\n' ' ')
version_msi=$(msiinfo export "$stub/out.msi" Property | awk -F '\t' '$1=="ProductVersion" {print $2}' | tr -d '\r')
echo "msi File table:   $files"
echo "msi Shortcut tab: $shortcuts"
echo "msi version:      $version_msi (workspace $version)"

for f in meshlet-server.exe meshlet-agent.exe meshlet-cli.exe meshlet-tray.exe \
         wireguard.dll wireguard-nt-LICENSE.txt \
         windows-install-and-permissions.html windows-install-and-permissions.md \
         README.zh.md LICENSE; do
    case " $files " in
        *" $f "*) ;;
        *) echo "msi File table is missing $f"; exit 1 ;;
    esac
done
for sc in "Meshlet CLI" "Meshlet Tray" "Meshlet Documentation" "Uninstall Meshlet"; do
    case " $shortcuts " in
        *" $sc "*) ;;
        *) echo "msi Shortcut table is missing '$sc'"; exit 1 ;;
    esac
done
if [ "$version_msi" != "$version" ]; then
    echo "msi version $version_msi != workspace version $version"
    exit 1
fi
echo "wix validation OK"
