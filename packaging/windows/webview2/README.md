# WebView2 loader (windows-gnu only)

`WebView2Loader.dll` (x64, 160880 bytes) is the runtime loader the WebView2
COM bindings link against. It is vendored here so a **windows-gnu** tray build
can be shipped as a self-contained directory.

## Why it exists

`webview2-com-sys` 0.39.1 picks the link mode from the target ABI
(`webview2-com-sys/src/lib.rs`, `link_webview2!`):

| target env | link attribute | dll needed beside the exe |
|---|---|---|
| `msvc` | `link(name = "WebView2LoaderStatic", kind = "static")` | **no** |
| not `msvc` (i.e. `gnu`) | `link(name = "WebView2Loader.dll")` | **yes** |

The MSI and the nightly zip are built with `x86_64-pc-windows-msvc`, so they
legitimately ship without this dll. A local **gnu** build
(`host: x86_64-pc-windows-gnu`) produces a `meshlet-tray.exe` that imports
`WebView2Loader.dll`, and the process dies before `main` with
`0xC0000135` (`STATUS_DLL_NOT_FOUND`) when the dll is absent — the tray icon
never appears and nothing is logged, because logging starts inside `main`.

Observed 2026-12-09 on this machine: a bare `meshlet-tray.exe` copied into
`%LOCALAPPDATA%\meshlet\` exited with `-1073741515` instantly; adding this dll
beside it made the tray start, open its settings panel and render normally.

## Where it comes from

Copied verbatim from the crate that consumes it, so the version can never
drift from the binding that links it:

```
%USERPROFILE%\.cargo\registry\src\<registry>\webview2-com-sys-0.39.1\x64\WebView2Loader.dll
```

SHA256 `86545b66cdb0603bc26b626fb9ad610cb6e71f28d468f5ea66df23b03dda96d5`,
also recorded in `SHA256SUMS` beside this file (same convention as the vendored
`wireguard.dll`).

When `webview2-com-sys` is upgraded, re-copy from the new version's `x64/`
directory and update this hash — the loader and the bindings are versioned
together.

## How it is consumed

`scripts/package-windows-zip.ps1` and `scripts/install.ps1` copy it into the
package directory **only when the tray binary actually imports it**, so msvc
packages stay free of an unused dll. See `Test-TrayNeedsWebView2Loader` in
`install.ps1`.
