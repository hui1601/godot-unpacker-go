package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

func TestMP3PayloadBounds(t *testing.T) {
	payload := []byte("ID3\x04payload")
	withLength := make([]byte, 8+len(payload)+4)
	binary.LittleEndian.PutUint32(withLength[4:8], uint32(len(payload)))
	copy(withLength[8:], payload)

	tests := []struct {
		name      string
		data      []byte
		wantStart int
		wantEnd   int
		wantOK    bool
	}{
		{name: "length prefix", data: withLength, wantStart: 8, wantEnd: 8 + len(payload), wantOK: true},
		{name: "sync at start", data: []byte{0xff, 0xfb, 0x90, 0x64}, wantStart: 0, wantEnd: 4, wantOK: true},
		{name: "no mp3 data", data: []byte("RSRCdata"), wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end, ok := mp3PayloadBounds(tt.data)
			if ok != tt.wantOK || start != tt.wantStart || end != tt.wantEnd {
				t.Fatalf("mp3PayloadBounds() = (%d, %d, %t), want (%d, %d, %t)",
					start, end, ok, tt.wantStart, tt.wantEnd, tt.wantOK)
			}
		})
	}
}

func TestUnpackMP3Resource(t *testing.T) {
	dir := t.TempDir()
	resourcePath := filepath.Join(dir, "sound.mp3str")
	payload := []byte("ID3\x04fake-mp3-data")
	data := make([]byte, 8+len(payload)+4)
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(payload)))
	copy(data[8:], payload)
	copy(data[8+len(payload):], []byte("junk"))

	if err := unpackMP3Resource(resourcePath, data); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "sound.mp3"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("extracted %q, want %q", got, payload)
	}
}

func TestUnpackImageResourceWithMipmaps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "texture.ctex")
	data := make([]byte, gst2HeaderSize)
	copy(data, gst2Magic)
	binary.LittleEndian.PutUint32(data[gst2VersionOffset:], 1)
	binary.LittleEndian.PutUint32(data[gst2WidthOffset:], 4)
	binary.LittleEndian.PutUint32(data[gst2HeightOffset:], 4)
	binary.LittleEndian.PutUint32(data[gst2DataFormatOffset:], dataFormatImage)
	binary.LittleEndian.PutUint32(data[gst2MipmapCountOffset:], 1)

	chunks := [][]byte{[]byte("base"), []byte("small")}
	for _, chunk := range chunks {
		size := make([]byte, 4)
		binary.LittleEndian.PutUint32(size, uint32(len(chunk)))
		data = append(data, size...)
		data = append(data, chunk...)
	}

	if err := unpackImageResource(path, data); err != nil {
		t.Fatal(err)
	}
	for i, want := range chunks {
		got, err := os.ReadFile(fmt.Sprintf("%s_%d", path, i))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("mipmap %d = %q, want %q", i, got, want)
		}
	}
}

func TestParseDecryptionKey(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, decryptionKeySize)
	tests := []struct {
		name string
		text string
		want []byte
	}{
		{name: "hex", text: hex.EncodeToString(key), want: key},
		{name: "empty", text: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDecryptionKey(tt.text)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Fatalf("parseDecryptionKey() = %x, want %x", got, tt.want)
			}
		})
	}
	if _, err := parseDecryptionKey("not-a-key"); err == nil {
		t.Fatal("parseDecryptionKey() accepted an invalid key")
	}
}

func TestUnpackPackVersions(t *testing.T) {
	entries := []fixtureEntry{
		{path: "res://hello.txt", data: []byte("hello latest")},
		{path: "res://nested/world.bin", data: []byte{0, 1, 2, 3}},
	}
	tests := []struct {
		name    string
		version uint32
		flags   uint32
	}{
		{name: "v0", version: packFormatVersionV0},
		{name: "v1", version: packFormatVersionV1},
		{name: "v2", version: packFormatVersionV2},
		{name: "v2 relative filebase", version: packFormatVersionV2, flags: packRelFilebase},
		{name: "v3", version: packFormatVersionV3, flags: packRelFilebase},
		{name: "v4", version: packFormatVersionV4, flags: packRelFilebase},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			pckPath := filepath.Join(dir, "test.pck")
			if err := os.WriteFile(pckPath, buildPCK(t, tt.version, tt.flags, entries), 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(dir, "out")
			if err := unpackPack(pckPath, outDir); err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				checkExportedFile(t, filepath.Join(outDir, strings.TrimPrefix(entry.path, "res://")), entry.data)
			}
		})
	}
}

func TestUnpackEmbeddedPCK(t *testing.T) {
	dir := t.TempDir()
	entries := []fixtureEntry{{path: "res://embedded.txt", data: []byte("embedded data")}}
	pck := buildPCK(t, packFormatVersionV4, packRelFilebase, entries)

	var embedded []byte
	embedded = append(embedded, bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 9)...)
	embedded = append(embedded, pck...)
	embedded = binary.LittleEndian.AppendUint64(embedded, uint64(len(pck)))
	embedded = append(embedded, packMagic...)

	pckPath := filepath.Join(dir, "game.x86_64")
	if err := os.WriteFile(pckPath, embedded, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := unpackPack(pckPath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "embedded.txt"), entries[0].data)
}

func TestUnpackSparseBundle(t *testing.T) {
	dir := t.TempDir()
	entries := []fixtureEntry{{path: "res://assets/note.txt", data: []byte("sparse contents")}}
	flags := uint32(packRelFilebase | packSparseBundle)
	pckPath := filepath.Join(dir, "assets.sparsepck")
	if err := os.WriteFile(pckPath, buildPCK(t, packFormatVersionV4, flags, entries), 0o644); err != nil {
		t.Fatal(err)
	}
	companion := filepath.Join(dir, "assets", "note.txt")
	if err := os.MkdirAll(filepath.Dir(companion), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(companion, entries[0].data, 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := unpackPack(pckPath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "assets", "note.txt"), entries[0].data)
}

func TestUnpackRemovalEntry(t *testing.T) {
	dir := t.TempDir()
	entries := []fixtureEntry{
		{path: "res://keep.txt", data: []byte("kept")},
		{path: "res://obsolete.txt", flags: packFileRemoval},
	}
	pckPath := filepath.Join(dir, "patch.pck")
	if err := os.WriteFile(pckPath, buildPCK(t, packFormatVersionV4, packRelFilebase, entries), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	obsolete := filepath.Join(outDir, "obsolete.txt")
	if err := os.WriteFile(obsolete, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := unpackPack(pckPath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "keep.txt"), []byte("kept"))
	if _, err := os.Stat(obsolete); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete.txt still exists: err=%v", err)
	}
}

func TestUnpackEncryptedFiles(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, decryptionKeySize)
	for _, version := range []uint32{packFormatVersionV2, packFormatVersionV3, packFormatVersionV4} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			entries := []fixtureEntry{
				{path: "res://plain.txt", data: []byte("plain")},
				{path: "res://secret.txt", data: []byte("encrypted payload"), flags: packFileEncrypted},
			}
			dir := t.TempDir()
			pckPath := filepath.Join(dir, "encrypted.pck")
			spec := fixturePack{
				version: version,
				flags:   packRelFilebase,
				entries: entries,
				key:     key,
			}
			if err := os.WriteFile(pckPath, buildPCKWith(t, spec), 0o644); err != nil {
				t.Fatal(err)
			}

			outDir := filepath.Join(dir, "out")
			if err := unpackPackWithKey(pckPath, outDir, key); err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				checkExportedFile(t, filepath.Join(outDir, strings.TrimPrefix(entry.path, "res://")), entry.data)
			}

			if err := unpackPack(pckPath, filepath.Join(dir, "missing-key")); err == nil || !strings.Contains(err.Error(), "decryption key") {
				t.Fatalf("unpackPack() without key error = %v, want decryption key error", err)
			}
			wrongKey := bytes.Repeat([]byte{0x24}, decryptionKeySize)
			if err := unpackPackWithKey(pckPath, filepath.Join(dir, "wrong-key"), wrongKey); err == nil || !strings.Contains(err.Error(), "decryption failed") {
				t.Fatalf("unpackPack() with wrong key error = %v, want decryption failure", err)
			}
		})
	}
}

func TestUnpackEncryptedDirectory(t *testing.T) {
	key := bytes.Repeat([]byte{0x37}, decryptionKeySize)
	for _, version := range []uint32{packFormatVersionV2, packFormatVersionV3, packFormatVersionV4} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			entries := []fixtureEntry{
				{path: "res://dir/first.txt", data: []byte("first")},
				{path: "res://second.txt", data: []byte("second")},
			}
			dir := t.TempDir()
			pckPath := filepath.Join(dir, "encrypted-dir.pck")
			spec := fixturePack{
				version: version,
				flags:   packDirEncrypted | packRelFilebase,
				entries: entries,
				key:     key,
			}
			if err := os.WriteFile(pckPath, buildPCKWith(t, spec), 0o644); err != nil {
				t.Fatal(err)
			}

			outDir := filepath.Join(dir, "out")
			if err := unpackPackWithKey(pckPath, outDir, key); err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				checkExportedFile(t, filepath.Join(outDir, strings.TrimPrefix(entry.path, "res://")), entry.data)
			}

			if err := unpackPack(pckPath, filepath.Join(dir, "missing-key")); err == nil || !strings.Contains(err.Error(), "decryption key") {
				t.Fatalf("unpackPack() without key error = %v, want decryption key error", err)
			}
			wrongKey := bytes.Repeat([]byte{0x73}, decryptionKeySize)
			if err := unpackPackWithKey(pckPath, filepath.Join(dir, "wrong-key"), wrongKey); err == nil || !strings.Contains(err.Error(), "decrypting PCK directory") {
				t.Fatalf("unpackPack() with wrong key error = %v, want directory decryption error", err)
			}
		})
	}
}

func TestUnpackEncryptedSparseBundle(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, decryptionKeySize)
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(200 + i)
	}
	data := []byte("sparse encrypted payload")
	entry := fixtureEntry{path: "res://secret.txt", data: data, flags: packFileEncrypted}
	flags := uint32(packRelFilebase | packSparseBundle | packDirEncrypted)

	dir := t.TempDir()
	pckPath := filepath.Join(dir, "assets.sparsepck")
	spec := fixturePack{
		version: packFormatVersionV4,
		flags:   flags,
		entries: []fixtureEntry{entry},
		key:     key,
		salt:    salt,
	}
	if err := os.WriteFile(pckPath, buildPCKWith(t, spec), 0o644); err != nil {
		t.Fatal(err)
	}

	var hashInput []byte
	hashInput = append(hashInput, "res://secret.txt"...)
	for _, b := range salt {
		hashInput = utf8.AppendRune(hashInput, rune(b))
	}
	sum := sha256.Sum256(hashInput)
	companion := filepath.Join(dir, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(companion, encryptGodotStream(data, key), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := unpackPackWithKey(pckPath, outDir, key); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "secret.txt"), data)
}

func TestAutoRecoverKeyFromEmbeddedPCK(t *testing.T) {
	key := bytes.Repeat([]byte{0x6c}, decryptionKeySize)
	tests := []struct {
		name    string
		flags   uint32
		entries []fixtureEntry
	}{
		{
			name:    "encrypted directory",
			flags:   packDirEncrypted | packRelFilebase,
			entries: []fixtureEntry{{path: "res://secret.txt", data: []byte("recovered directory")}},
		},
		{
			name:  "encrypted files",
			flags: packRelFilebase,
			entries: []fixtureEntry{
				{path: "res://plain.txt", data: []byte("plain")},
				{path: "res://secret.txt", data: []byte("recovered file"), flags: packFileEncrypted},
			},
		},
		{
			name:  "encrypted directory and files",
			flags: packDirEncrypted | packRelFilebase,
			entries: []fixtureEntry{
				{path: "res://a.txt", data: []byte("a")},
				{path: "res://b.txt", data: []byte("b"), flags: packFileEncrypted},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			spec := fixturePack{
				version: packFormatVersionV4,
				flags:   tt.flags,
				entries: tt.entries,
				key:     key,
			}
			pck := buildPCKWith(t, spec)

			// Place the key at an unaligned offset in a fake executable.
			prefix := make([]byte, 37)
			copy(prefix[5:], []byte("fake executable"))
			prefix = append(prefix, key...)
			prefix = append(prefix, make([]byte, 13)...)

			var embedded []byte
			embedded = append(embedded, prefix...)
			embedded = append(embedded, pck...)
			embedded = binary.LittleEndian.AppendUint64(embedded, uint64(len(pck)))
			embedded = append(embedded, packMagic...)

			pckPath := filepath.Join(dir, "game.x86_64")
			if err := os.WriteFile(pckPath, embedded, 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(dir, "out")
			if err := unpackPack(pckPath, outDir); err != nil {
				t.Fatal(err)
			}
			for _, entry := range tt.entries {
				checkExportedFile(t, filepath.Join(outDir, strings.TrimPrefix(entry.path, "res://")), entry.data)
			}
		})
	}
}

func TestAutoRecoverKeyFromSiblingExecutable(t *testing.T) {
	key := bytes.Repeat([]byte{0x3c}, decryptionKeySize)
	entries := []fixtureEntry{{path: "res://hello.txt", data: []byte("sibling recovery")}}
	spec := fixturePack{
		version: packFormatVersionV4,
		flags:   packDirEncrypted | packRelFilebase,
		entries: entries,
		key:     key,
	}
	dir := t.TempDir()
	pckPath := filepath.Join(dir, "game.pck")
	if err := os.WriteFile(pckPath, buildPCKWith(t, spec), 0o644); err != nil {
		t.Fatal(err)
	}
	exe := make([]byte, 23)
	copy(exe[4:], []byte("fake exe"))
	exe = append(exe, key...)
	exe = append(exe, make([]byte, 9)...)
	if err := os.WriteFile(filepath.Join(dir, "game.x86_64"), exe, 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := unpackPack(pckPath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "hello.txt"), entries[0].data)
}

func TestELFDataRanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fake.elf")
	data := make([]byte, 1024)
	copy(data[:4], "\x7fELF")
	data[4] = 2 // 64-bit
	data[5] = 1 // little endian
	binary.LittleEndian.PutUint64(data[0x28:0x30], 128)
	binary.LittleEndian.PutUint16(data[0x3a:0x3c], 64)
	binary.LittleEndian.PutUint16(data[0x3c:0x3e], 3)
	binary.LittleEndian.PutUint16(data[0x3e:0x40], 2)

	shstr := []byte("\x00.data\x00.shstrtab\x00")
	copy(data[448:], shstr)

	dataSection := data[128+64 : 128+128]
	binary.LittleEndian.PutUint32(dataSection[0:4], 1)
	binary.LittleEndian.PutUint32(dataSection[4:8], 1)
	binary.LittleEndian.PutUint64(dataSection[8:16], 3)
	binary.LittleEndian.PutUint64(dataSection[24:32], 512)
	binary.LittleEndian.PutUint64(dataSection[32:40], 64)

	strSection := data[128+128 : 128+192]
	binary.LittleEndian.PutUint32(strSection[0:4], 7)
	binary.LittleEndian.PutUint32(strSection[4:8], 3)
	binary.LittleEndian.PutUint64(strSection[24:32], 448)
	binary.LittleEndian.PutUint64(strSection[32:40], uint64(len(shstr)))

	key := bytes.Repeat([]byte{0x99}, decryptionKeySize)
	copy(data[517:], key)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	ranges := executableDataRanges(file, uint64(len(data)))
	if len(ranges) != 1 || ranges[0].start != 512 || ranges[0].end != 576 {
		t.Fatalf("executableDataRanges() = %#v, want [512,576)", ranges)
	}
	recovered, found, err := recoverKeyFromExecutable(file, uint64(len(data)), func(candidate []byte) bool {
		return bytes.Equal(candidate, key)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found || !bytes.Equal(recovered, key) {
		t.Fatalf("recoverKeyFromExecutable() = (%x, %t), want (%x, true)", recovered, found, key)
	}
}

func TestDeltaPatchApplication(t *testing.T) {
	oldData := []byte("old script content repeated repeated repeated 0123456789")
	newData := []byte("new script content changed changed changed 0123456789 extended")
	patch := encodeGodotDelta(t, oldData, newData)

	dir := t.TempDir()
	pckPath := filepath.Join(dir, "patch.pck")
	entries := []fixtureEntry{{path: "res://script.gd", data: patch, flags: packFileDelta}}
	if err := os.WriteFile(pckPath, buildPCK(t, packFormatVersionV4, packRelFilebase, entries), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "script.gd"), oldData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unpackPack(pckPath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "script.gd"), newData)

	err := unpackPack(pckPath, filepath.Join(dir, "missing-base"))
	if err == nil || !strings.Contains(err.Error(), "requires an existing base file") {
		t.Fatalf("unpackPack() without base error = %v, want missing base error", err)
	}
}

func TestEncryptedDeltaPatch(t *testing.T) {
	key := bytes.Repeat([]byte{0x2b}, decryptionKeySize)
	oldData := []byte("old encrypted delta content repeated repeated")
	newData := []byte("new encrypted delta content repeated modified")
	patch := encodeGodotDelta(t, oldData, newData)

	dir := t.TempDir()
	pckPath := filepath.Join(dir, "patch.pck")
	entries := []fixtureEntry{{path: "res://script.gd", data: patch, flags: packFileDelta | packFileEncrypted}}
	spec := fixturePack{
		version: packFormatVersionV4,
		flags:   packRelFilebase,
		entries: entries,
		key:     key,
	}
	if err := os.WriteFile(pckPath, buildPCKWith(t, spec), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "script.gd"), oldData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unpackPackWithKey(pckPath, outDir, key); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "script.gd"), newData)
}

func TestUnpackOggResource(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("OggS\x00\x02fake-ogg-payload")
	data := make([]byte, 8+len(payload)+4)
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(payload)))
	copy(data[8:], payload)
	copy(data[8+len(payload):], []byte("RSRC"))

	path := filepath.Join(dir, "music.oggstr")
	if err := unpackOggResource(path, ".oggstr", ".ogg", data); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(dir, "music.ogg"), payload)
}

func TestUnpackLegacyStreamTexture(t *testing.T) {
	dir := t.TempDir()

	pngPath := filepath.Join(dir, "packed.stex")
	data := make([]byte, 20)
	copy(data, "GDST")
	binary.LittleEndian.PutUint16(data[4:6], 4)
	binary.LittleEndian.PutUint16(data[8:10], 2)
	binary.LittleEndian.PutUint32(data[16:20], stexFormatBitPng)
	data = binary.LittleEndian.AppendUint32(data, 2)
	chunks := [][]byte{[]byte("png-chunk-0"), []byte("png-chunk-1")}
	for _, chunk := range chunks {
		data = binary.LittleEndian.AppendUint32(data, uint32(len(chunk)))
		data = append(data, chunk...)
	}
	if err := unpackStreamTexture(pngPath, data); err != nil {
		t.Fatal(err)
	}
	for i, chunk := range chunks {
		checkExportedFile(t, fmt.Sprintf("%s_%d.png", pngPath, i), chunk)
	}

	rawPath := filepath.Join(dir, "raw.stex")
	raw := make([]byte, 20)
	copy(raw, "GDST")
	binary.LittleEndian.PutUint16(raw[4:6], 2)
	binary.LittleEndian.PutUint16(raw[8:10], 1)
	binary.LittleEndian.PutUint32(raw[16:20], 5) // RGBA8
	raw = append(raw, 255, 0, 0, 255, 0, 255, 0, 255)
	if err := unpackStreamTexture(rawPath, raw); err != nil {
		t.Fatal(err)
	}
	img := decodePNGFile(t, rawPath+"_0.png")
	if img.Bounds().Dx() != 2 || img.Bounds().Dy() != 1 {
		t.Fatalf("decoded dimensions = %v, want 2x1", img.Bounds())
	}
	if got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA); got != (color.NRGBA{R: 255, A: 255}) {
		t.Fatalf("pixel (0,0) = %#v, want red", got)
	}

	gstfPath := filepath.Join(dir, "streamed.stex")
	gstf := make([]byte, 0, 64)
	gstf = append(gstf, "GSTF"...)
	gstf = binary.LittleEndian.AppendUint32(gstf, 1)
	gstf = binary.LittleEndian.AppendUint32(gstf, 1)
	gstf = binary.LittleEndian.AppendUint32(gstf, 1)
	gstf = binary.LittleEndian.AppendUint32(gstf, 4)
	gstf = binary.LittleEndian.AppendUint32(gstf, 5) // RGBA8
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // mipmaps
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // offset
	gstf = binary.LittleEndian.AppendUint32(gstf, 4) // size
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // flags
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // streaming min
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // streaming max
	gstf = binary.LittleEndian.AppendUint32(gstf, 0) // reserved
	gstf = append(gstf, 0, 0, 255, 255)
	if err := unpackStreamTexture(gstfPath, gstf); err != nil {
		t.Fatal(err)
	}
	img = decodePNGFile(t, gstfPath+"_0.png")
	if img.Bounds().Dx() != 1 || img.Bounds().Dy() != 1 {
		t.Fatalf("decoded GSTF dimensions = %v, want 1x1", img.Bounds())
	}
}

func TestUnpackSampleResource(t *testing.T) {
	dir := t.TempDir()
	pcm16 := []byte{1, 0, 2, 0, 3, 0, 4, 0}
	for _, verMajor := range []uint32{3, 4} {
		raw := buildSampleResourceFixture(verMajor, 1, 8000, true, pcm16)
		path := filepath.Join(dir, fmt.Sprintf("sound-v%d.sample", verMajor))
		if err := unpackSampleResource(path, raw); err != nil {
			t.Fatal(err)
		}
		wav, err := os.ReadFile(strings.TrimSuffix(path, ".sample") + ".wav")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(wav, []byte("RIFF")) || len(wav) < 44+len(pcm16) {
			t.Fatalf("invalid WAV output for v%d", verMajor)
		}
		if channels := binary.LittleEndian.Uint16(wav[22:24]); channels != 2 {
			t.Fatalf("channels = %d, want 2", channels)
		}
		if rate := binary.LittleEndian.Uint32(wav[24:28]); rate != 8000 {
			t.Fatalf("sample rate = %d, want 8000", rate)
		}
		if bits := binary.LittleEndian.Uint16(wav[34:36]); bits != 16 {
			t.Fatalf("bits per sample = %d, want 16", bits)
		}
		if !bytes.Equal(wav[44:], pcm16) {
			t.Fatalf("WAV PCM data = %v, want %v", wav[44:], pcm16)
		}
	}

	raw8 := buildSampleResourceFixture(4, 0, 22050, false, []byte{0x80, 0x7f})
	path8 := filepath.Join(dir, "sound8.sample")
	if err := unpackSampleResource(path8, raw8); err != nil {
		t.Fatal(err)
	}
	wav8, err := os.ReadFile(strings.TrimSuffix(path8, ".sample") + ".wav")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wav8[44:], []byte{0x00, 0xff}) {
		t.Fatalf("8-bit WAV PCM data = %v, want [0 255]", wav8[44:])
	}
}

func buildSampleResourceFixture(verMajor uint32, format, rate int32, stereo bool, pcm []byte) []byte {
	appendUString := func(buf []byte, value string) []byte {
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(value)+1))
		buf = append(buf, value...)
		return append(buf, 0)
	}

	var buf []byte
	buf = append(buf, "RSRC"...)
	buf = binary.LittleEndian.AppendUint32(buf, 0) // big endian
	buf = binary.LittleEndian.AppendUint32(buf, 0) // real64
	buf = binary.LittleEndian.AppendUint32(buf, verMajor)
	buf = binary.LittleEndian.AppendUint32(buf, 8)
	buf = binary.LittleEndian.AppendUint32(buf, 6)
	buf = appendUString(buf, "AudioStreamWAV")
	buf = binary.LittleEndian.AppendUint64(buf, 0) // importmd_ofs
	if verMajor >= 4 {
		buf = binary.LittleEndian.AppendUint32(buf, 0) // flags
		buf = binary.LittleEndian.AppendUint64(buf, 0) // uid
		buf = append(buf, make([]byte, 11*4)...)
	} else {
		buf = append(buf, make([]byte, 14*4)...)
	}

	stringsTable := []string{"data", "format", "mix_rate", "stereo"}
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(stringsTable)))
	for _, name := range stringsTable {
		buf = appendUString(buf, name)
	}
	buf = binary.LittleEndian.AppendUint32(buf, 0) // external resources
	buf = binary.LittleEndian.AppendUint32(buf, 1) // internal resources
	buf = appendUString(buf, "local://AudioStreamWAV_1")
	offsetPos := len(buf)
	buf = binary.LittleEndian.AppendUint64(buf, 0)
	mainOffset := uint64(len(buf))
	binary.LittleEndian.PutUint64(buf[offsetPos:offsetPos+8], mainOffset)

	buf = appendUString(buf, "AudioStreamWAV")
	buf = binary.LittleEndian.AppendUint32(buf, 4)
	buf = binary.LittleEndian.AppendUint32(buf, 0) // data
	buf = binary.LittleEndian.AppendUint32(buf, 31)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(pcm)))
	buf = append(buf, pcm...)
	if pad := (4 - len(pcm)%4) % 4; pad > 0 {
		buf = append(buf, make([]byte, pad)...)
	}
	buf = binary.LittleEndian.AppendUint32(buf, 1) // format
	buf = binary.LittleEndian.AppendUint32(buf, 3)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(format))
	buf = binary.LittleEndian.AppendUint32(buf, 2) // mix_rate
	buf = binary.LittleEndian.AppendUint32(buf, 3)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(rate))
	buf = binary.LittleEndian.AppendUint32(buf, 3) // stereo
	buf = binary.LittleEndian.AppendUint32(buf, 2)
	if stereo {
		buf = binary.LittleEndian.AppendUint32(buf, 1)
	} else {
		buf = binary.LittleEndian.AppendUint32(buf, 0)
	}
	return append(buf, "RSRC"...)
}

func TestUnpackGodot2TextureResource(t *testing.T) {
	dir := t.TempDir()
	var raw []byte
	raw = append(raw, "RSRC"...)
	raw = binary.LittleEndian.AppendUint32(raw, 0)
	raw = binary.LittleEndian.AppendUint32(raw, 0)
	raw = binary.LittleEndian.AppendUint32(raw, 2)
	raw = binary.LittleEndian.AppendUint32(raw, 1)
	raw = binary.LittleEndian.AppendUint32(raw, 1)
	raw = appendTestUString(raw, "ImageTexture")
	raw = binary.LittleEndian.AppendUint64(raw, 0)
	raw = append(raw, make([]byte, 14*4)...)
	raw = binary.LittleEndian.AppendUint32(raw, 2)
	raw = appendTestUString(raw, "flags")
	raw = appendTestUString(raw, "image")
	raw = binary.LittleEndian.AppendUint32(raw, 0) // external resources
	raw = binary.LittleEndian.AppendUint32(raw, 1) // internal resources
	raw = appendTestUString(raw, "local://ImageTexture_1")
	offsetPos := len(raw)
	raw = binary.LittleEndian.AppendUint64(raw, 0)
	mainOffset := uint64(len(raw))
	binary.LittleEndian.PutUint64(raw[offsetPos:offsetPos+8], mainOffset)

	raw = appendTestUString(raw, "ImageTexture")
	raw = binary.LittleEndian.AppendUint32(raw, 2)
	raw = binary.LittleEndian.AppendUint32(raw, 0) // flags
	raw = binary.LittleEndian.AppendUint32(raw, 3)
	raw = binary.LittleEndian.AppendUint32(raw, 0)
	raw = binary.LittleEndian.AppendUint32(raw, 1) // image
	raw = binary.LittleEndian.AppendUint32(raw, 21)
	raw = binary.LittleEndian.AppendUint32(raw, 1) // raw encoding
	raw = binary.LittleEndian.AppendUint32(raw, 2) // width
	raw = binary.LittleEndian.AppendUint32(raw, 1) // height
	raw = binary.LittleEndian.AppendUint32(raw, 0) // mipmaps
	raw = binary.LittleEndian.AppendUint32(raw, 4) // RGBA
	raw = binary.LittleEndian.AppendUint32(raw, 8)
	raw = append(raw, 255, 0, 0, 255, 0, 255, 0, 255)

	path := filepath.Join(dir, "tex.tex")
	if err := unpackTextureResource(path, raw); err != nil {
		t.Fatal(err)
	}
	img := decodePNGFile(t, path+"_0.png")
	if img.Bounds().Dx() != 2 || img.Bounds().Dy() != 1 {
		t.Fatalf("decoded texture dimensions = %v, want 2x1", img.Bounds())
	}
}

func appendTestUString(buf []byte, value string) []byte {
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(value)+1))
	buf = append(buf, value...)
	return append(buf, 0)
}

func TestUnpackZipExport(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "export.zip")
	file, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.Create("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("zip hello")); err != nil {
		t.Fatal(err)
	}
	entry, err = writer.Create("nested/data.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := unpackInput(zipPath, outDir, nil); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "hello.txt"), []byte("zip hello"))
	checkExportedFile(t, filepath.Join(outDir, "nested", "data.bin"), []byte{1, 2, 3})
}

func TestUnpackAPKZipWithSparsePCK(t *testing.T) {
	dir := t.TempDir()
	data := []byte("apk sparse data")
	entries := []fixtureEntry{{path: "res://assets/note.txt", data: data}}
	pck := buildPCK(t, packFormatVersionV4, packRelFilebase|packSparseBundle, entries)

	apkPath := filepath.Join(dir, "game.apk")
	file, err := os.Create(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for name, content := range map[string][]byte{
		"assets/assets.sparsepck": pck,
		"assets/assets/note.txt":  data,
	} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := unpackInput(apkPath, outDir, nil); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "assets", "note.txt"), data)
}

func TestUnpackEmbeddedELFPCKSection(t *testing.T) {
	dir := t.TempDir()
	entries := []fixtureEntry{{path: "res://elf.txt", data: []byte("elf pck data")}}
	pck := buildPCK(t, packFormatVersionV4, packRelFilebase, entries)
	const pckOffset = 512
	data := make([]byte, pckOffset+len(pck))
	copy(data[:4], "\x7fELF")
	data[4] = 2
	data[5] = 1
	binary.LittleEndian.PutUint64(data[0x28:0x30], 128)
	binary.LittleEndian.PutUint16(data[0x3a:0x3c], 64)
	binary.LittleEndian.PutUint16(data[0x3c:0x3e], 3)
	binary.LittleEndian.PutUint16(data[0x3e:0x40], 1)

	shstr := []byte("\x00.shstrtab\x00pck\x00")
	copy(data[448:], shstr)
	dataSection := data[128+64 : 128+128]
	binary.LittleEndian.PutUint32(dataSection[0:4], 1)
	binary.LittleEndian.PutUint32(dataSection[4:8], 3)
	binary.LittleEndian.PutUint64(dataSection[24:32], 448)
	binary.LittleEndian.PutUint64(dataSection[32:40], uint64(len(shstr)))
	pckSection := data[128+128 : 128+192]
	binary.LittleEndian.PutUint32(pckSection[0:4], 11)
	binary.LittleEndian.PutUint32(pckSection[4:8], 1)
	binary.LittleEndian.PutUint64(pckSection[24:32], pckOffset)
	binary.LittleEndian.PutUint64(pckSection[32:40], uint64(len(pck)))
	copy(data[pckOffset:], pck)

	fakePath := filepath.Join(dir, "game.elf")
	if err := os.WriteFile(fakePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := unpackPack(fakePath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "elf.txt"), entries[0].data)
}

func TestUnpackEmbeddedPEPCKSection(t *testing.T) {
	dir := t.TempDir()
	entries := []fixtureEntry{{path: "res://pe.txt", data: []byte("pe pck data")}}
	pck := buildPCK(t, packFormatVersionV4, packRelFilebase, entries)
	const pckOffset = 0x200
	data := make([]byte, pckOffset+len(pck))
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x80)

	const peOffset = 0x80
	copy(data[peOffset:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[peOffset+6:peOffset+8], 1)   // number of sections
	binary.LittleEndian.PutUint16(data[peOffset+20:peOffset+22], 0) // optional header size
	sectionOffset := peOffset + 24
	copy(data[sectionOffset:sectionOffset+3], "pck")
	binary.LittleEndian.PutUint32(data[sectionOffset+16:sectionOffset+20], uint32(len(pck)))
	binary.LittleEndian.PutUint32(data[sectionOffset+20:sectionOffset+24], pckOffset)
	copy(data[pckOffset:], pck)

	fakePath := filepath.Join(dir, "game.exe")
	if err := os.WriteFile(fakePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := unpackPack(fakePath, outDir); err != nil {
		t.Fatal(err)
	}
	checkExportedFile(t, filepath.Join(outDir, "pe.txt"), entries[0].data)
}

func decodePNGFile(t *testing.T, path string) image.Image {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	img, err := png.Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func encodeGodotDelta(t *testing.T, oldData, newData []byte) []byte {
	t.Helper()
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderDictRaw(0, oldData))
	if err != nil {
		t.Fatal(err)
	}
	frame := encoder.EncodeAll(newData, nil)
	encoder.Close()
	out := append([]byte("GDDL"), 1)
	out = append(out, frame...)
	return out
}

func TestUnpackRejectsUnsupportedFlags(t *testing.T) {
	tests := []struct {
		name    string
		flags   uint32
		entries []fixtureEntry
		wantErr string
	}{
		{
			name:    "unknown pack flag",
			flags:   packRelFilebase | (1 << 10),
			entries: []fixtureEntry{{path: "res://a.txt", data: []byte("a")}},
			wantErr: "unsupported pack flags",
		},
		{
			name:    "unknown file flag",
			flags:   packRelFilebase,
			entries: []fixtureEntry{{path: "res://a.txt", data: []byte("a"), flags: 1 << 10}},
			wantErr: "unsupported file flags",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			pckPath := filepath.Join(dir, "test.pck")
			if err := os.WriteFile(pckPath, buildPCK(t, packFormatVersionV4, tt.flags, tt.entries), 0o644); err != nil {
				t.Fatal(err)
			}
			err := unpackPack(pckPath, filepath.Join(dir, "out"))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("unpackPack() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

type fixtureEntry struct {
	path  string
	data  []byte
	flags uint32
}

type fixturePack struct {
	version uint32
	flags   uint32
	entries []fixtureEntry
	key     []byte
	salt    []byte
}

func buildPCK(t *testing.T, version, flags uint32, entries []fixtureEntry) []byte {
	t.Helper()
	return buildPCKWith(t, fixturePack{version: version, flags: flags, entries: entries})
}

func buildPCKWith(t *testing.T, spec fixturePack) []byte {
	t.Helper()

	type builtEntry struct {
		path    string
		offset  uint64
		dataOfs uint64
		size    uint64
		md5     [md5.Size]byte
		flags   uint32
		stored  []byte
	}
	sparse := spec.flags&packSparseBundle != 0
	encryptedDir := spec.flags&packDirEncrypted != 0
	if (encryptedDir || hasEncryptedEntry(spec.entries)) && len(spec.key) != decryptionKeySize {
		t.Fatal("fixture with encryption needs a 32-byte key")
	}

	built := make([]builtEntry, len(spec.entries))
	var dataBuf []byte
	for i, entry := range spec.entries {
		be := builtEntry{path: entry.path, size: uint64(len(entry.data)), flags: entry.flags}
		if entry.flags&packFileRemoval == 0 {
			be.md5 = md5.Sum(entry.data)
			if entry.flags&packFileEncrypted != 0 {
				be.stored = encryptGodotStream(entry.data, spec.key)
			} else {
				be.stored = entry.data
			}
			if !sparse {
				be.dataOfs = uint64(len(dataBuf))
				dataBuf = append(dataBuf, be.stored...)
			}
		}
		built[i] = be
	}

	var headerSize uint64
	var dirBeforeData bool
	switch spec.version {
	case packFormatVersionV0, packFormatVersionV1:
		headerSize = 4 + 4 + 12 + 64
		dirBeforeData = true
	case packFormatVersionV2:
		headerSize = 4 + 4 + 12 + 4 + 8 + 64
		dirBeforeData = true
	case packFormatVersionV3, packFormatVersionV4:
		headerSize = 4 + 4 + 12 + 4 + 8 + 8 + 64
		dirBeforeData = false
	default:
		t.Fatalf("unsupported fixture version %d", spec.version)
	}

	encodeEntries := func() []byte {
		var entriesBytes []byte
		for _, entry := range built {
			if spec.version >= packFormatVersionV2 {
				paddedLen := (len(entry.path) + 3) &^ 3
				entriesBytes = binary.LittleEndian.AppendUint32(entriesBytes, uint32(paddedLen))
				entriesBytes = append(entriesBytes, entry.path...)
				entriesBytes = append(entriesBytes, make([]byte, paddedLen-len(entry.path))...)
			} else {
				entriesBytes = binary.LittleEndian.AppendUint32(entriesBytes, uint32(len(entry.path)))
				entriesBytes = append(entriesBytes, entry.path...)
			}
			entriesBytes = binary.LittleEndian.AppendUint64(entriesBytes, entry.offset)
			entriesBytes = binary.LittleEndian.AppendUint64(entriesBytes, entry.size)
			entriesBytes = append(entriesBytes, entry.md5[:]...)
			if spec.version >= packFormatVersionV2 {
				entriesBytes = binary.LittleEndian.AppendUint32(entriesBytes, entry.flags)
			}
		}
		return entriesBytes
	}

	// Entry record sizes do not depend on the offset values.
	placeholderEntries := encodeEntries()
	dirPayloadLen := uint64(len(placeholderEntries))
	dirCryptLen := dirPayloadLen
	if encryptedDir {
		padded, err := paddedAESLength(dirPayloadLen)
		if err != nil {
			t.Fatal(err)
		}
		dirCryptLen = uint64(godotEncryptedHeaderSize) + padded
	}
	dirBlockLen := 4 + dirCryptLen

	var filesBase, dirOffset uint64
	if dirBeforeData {
		filesBase = headerSize + dirBlockLen
		if spec.version <= packFormatVersionV1 {
			filesBase = 0
		}
	} else {
		filesBase = headerSize
		dirOffset = headerSize + uint64(len(dataBuf))
	}

	for i := range built {
		if spec.version <= packFormatVersionV1 {
			built[i].offset = headerSize + dirBlockLen + built[i].dataOfs
		} else {
			built[i].offset = built[i].dataOfs
		}
	}
	entriesBytes := encodeEntries()
	if encryptedDir {
		entriesBytes = encryptGodotStream(entriesBytes, spec.key)
	}
	var dirBlock []byte
	dirBlock = binary.LittleEndian.AppendUint32(dirBlock, uint32(len(built)))
	dirBlock = append(dirBlock, entriesBytes...)
	if uint64(len(dirBlock)) != dirBlockLen {
		t.Fatalf("directory block size = %d, want %d", len(dirBlock), dirBlockLen)
	}

	header := make([]byte, 0, headerSize)
	header = append(header, packMagic...)
	header = binary.LittleEndian.AppendUint32(header, spec.version)
	header = binary.LittleEndian.AppendUint32(header, 4)
	header = binary.LittleEndian.AppendUint32(header, 8)
	header = binary.LittleEndian.AppendUint32(header, 0)
	if spec.version >= packFormatVersionV2 {
		header = binary.LittleEndian.AppendUint32(header, spec.flags)
		header = binary.LittleEndian.AppendUint64(header, filesBase)
	}
	if spec.version >= packFormatVersionV3 {
		header = binary.LittleEndian.AppendUint64(header, dirOffset)
		if spec.version == packFormatVersionV4 &&
			spec.flags&packSparseBundle != 0 &&
			spec.flags&packDirEncrypted != 0 {
			saltField := make([]byte, 32)
			copy(saltField, spec.salt)
			header = append(header, saltField...)
		} else {
			header = append(header, make([]byte, 32)...)
		}
		header = append(header, make([]byte, 32)...)
	} else {
		header = append(header, make([]byte, 64)...)
	}
	if uint64(len(header)) != headerSize {
		t.Fatalf("header size = %d, want %d", len(header), headerSize)
	}

	out := append([]byte{}, header...)
	if dirBeforeData {
		out = append(out, dirBlock...)
		out = append(out, dataBuf...)
	} else {
		out = append(out, dataBuf...)
		out = append(out, dirBlock...)
	}
	return out
}

func hasEncryptedEntry(entries []fixtureEntry) bool {
	for _, entry := range entries {
		if entry.flags&packFileEncrypted != 0 {
			return true
		}
	}
	return false
}

func encryptGodotStream(plaintext, key []byte) []byte {
	iv := make([]byte, aesBlockSize)
	for i := range iv {
		iv[i] = byte(0x10 + i)
	}
	paddedLen := (len(plaintext) + aesBlockSize - 1) / aesBlockSize * aesBlockSize
	padded := make([]byte, paddedLen)
	copy(padded, plaintext)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	ciphertext := make([]byte, paddedLen)
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(ciphertext, padded)

	out := make([]byte, 0, godotEncryptedHeaderSize+paddedLen)
	sum := md5.Sum(plaintext)
	out = append(out, sum[:]...)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(plaintext)))
	out = append(out, iv...)
	out = append(out, ciphertext...)
	return out
}

func checkExportedFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s = %q, want %q", path, got, want)
	}
}
