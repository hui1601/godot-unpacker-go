# Godot unpacker written in Golang

Supports standalone and embedded Godot PCK files: format versions 0-1 (Godot 2/3), versions 2-4 (Godot 4.0-4.8), encrypted directories and files, sparse bundles, and delta patches (requires the base file in the export directory).

Also supports:
- Platform-specific embedded PCK sections (`pck` section in ELF/PE executables)
- ZIP and APK containers (direct PCK extraction or Godot ZIP export extraction)
- Derived resource extraction: `.ctex`/`.stex` textures, `.mp3str`/`.oggstr`/`.ogvstr` audio/video, `.sample` to WAV, and Godot 2 `.tex` textures
- PCK packing of an extracted directory, including PCK v0-v4, directory/file encryption, and configurable alignment

```text
Usage:
  godot-unpacker [-key <key>] <pck file>
  godot-unpacker pack [-key <key>] [-version <0-4>] [-engine <major.minor.patch>] [-align <bytes>] [-encrypt-dir] [-encrypt-files] <input dir> <output pck>
```

For encrypted PCK files, pass the 32-byte key as 64 hex characters or base64 with `-key`/`-k`, or set `GODOT_SCRIPT_ENCRYPTION_KEY` (or `GODOT_PCK_KEY`). When no key is supplied, the unpacker attempts to recover it from the executable portion of an embedded PCK or from a sibling executable (for example `game.x86_64` next to `game.pck`). A standalone encrypted PCK without a key cannot be decrypted.

`godot-unpacker pack` stores every regular file under `<input dir>` as `res://...` in the PCK. Unpacker-generated sidecar files (`.ctex_0`, decoded `.mp3`/`.ogg`/`.ogv`/`.wav`, and legacy texture PNG/WebP mipmaps) are skipped when their raw resource is present, so an extraction tree can be repacked without duplicating derived files. Defaults are PCK v2, engine 4.1.0, and 16-byte alignment; use `-version`, `-engine`, and `-align` to override them. Directory and file encryption require `-key` (or the key environment variables). Packing produces a standalone PCK; sparse bundles, delta patches, and embedded executable sections are not generated.
