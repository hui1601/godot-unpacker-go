# Godot unpacker written in Golang

Supports standalone and embedded Godot PCK files: format versions 0-1 (Godot 2/3), versions 2-4 (Godot 4.0-4.8), encrypted directories and files, sparse bundles, and delta patches (requires the base file in the export directory).

Also supports:
- Platform-specific embedded PCK sections (`pck` section in ELF/PE executables)
- ZIP and APK containers (direct PCK extraction or Godot ZIP export extraction)
- Derived resource extraction: `.ctex`/`.stex` textures, `.mp3str`/`.oggstr`/`.ogvstr` audio/video, `.sample` to WAV, and Godot 2 `.tex` textures

```text
Usage: godot-unpacker [-key <key>] <file>
```

For encrypted PCK files, pass the 32-byte key as 64 hex characters or base64 with `-key`/`-k`, or set `GODOT_SCRIPT_ENCRYPTION_KEY` (or `GODOT_PCK_KEY`). When no key is supplied, the unpacker attempts to recover it from the executable portion of an embedded PCK or from a sibling executable (for example `game.x86_64` next to `game.pck`). A standalone encrypted PCK without a key cannot be decrypted.
