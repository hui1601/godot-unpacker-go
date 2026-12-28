package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestPackRoundTripVersions(t *testing.T) {
	entries := map[string][]byte{
		"project.godot":              []byte("config_version=5\n"),
		"nested/data.bin":            {0, 1, 2, 3, 254, 255},
		"empty.txt":                  {},
		"nested/with space name.txt": []byte("space"),
		"unicodé/한글.txt":             []byte("utf-8 path"),
	}
	for _, version := range []uint32{
		packFormatVersionV0,
		packFormatVersionV1,
		packFormatVersionV2,
		packFormatVersionV3,
		packFormatVersionV4,
	} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			inputDir := writePackFixtureDir(t, entries)
			pckPath := filepath.Join(t.TempDir(), "game.pck")
			options := defaultPackOptions()
			options.version = version
			options.engineVersion = defaultEngineVersion(version)
			if err := packDirectory(inputDir, pckPath, options); err != nil {
				t.Fatal(err)
			}

			file, err := os.Open(pckPath)
			if err != nil {
				t.Fatal(err)
			}
			pckStart, err := locatePackStart(file)
			if err != nil {
				file.Close()
				t.Fatal(err)
			}
			header, err := readPackHeader(file, pckStart)
			if err != nil {
				file.Close()
				t.Fatal(err)
			}
			if header.formatVersion != version {
				file.Close()
				t.Fatalf("header version = %d, want %d", header.formatVersion, version)
			}
			if header.engineVersion != options.engineVersion {
				file.Close()
				t.Fatalf("engine version = %v, want %v", header.engineVersion, options.engineVersion)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}

			outputDir := t.TempDir()
			if err := unpackPack(pckPath, outputDir); err != nil {
				t.Fatal(err)
			}
			for relPath, want := range entries {
				checkExportedFile(t, filepath.Join(outputDir, filepath.FromSlash(relPath)), want)
			}
			if got := countFiles(t, outputDir); got != len(entries) {
				t.Fatalf("unpacked %d files, want %d", got, len(entries))
			}
		})
	}
}

func TestPackSkipsDerivedSidecars(t *testing.T) {
	files := map[string][]byte{
		".godot/imported/song.mp3str":       []byte("raw mp3str"),
		".godot/imported/song.mp3":          []byte("derived mp3"),
		".godot/imported/clip.oggstr":       []byte("raw oggstr"),
		".godot/imported/clip.ogg":          []byte("derived ogg"),
		".godot/imported/intro.ogvstr":      []byte("raw ogvstr"),
		".godot/imported/intro.ogv":         []byte("derived ogv"),
		".godot/imported/effect.sample":     []byte("raw sample"),
		".godot/imported/effect.wav":        []byte("derived wav"),
		".godot/imported/icon.ctex":         []byte("raw ctex"),
		".godot/imported/icon.ctex_0":       []byte("derived ctex mipmap"),
		".godot/imported/legacy.stex":       []byte("raw stex"),
		".godot/imported/legacy.stex_0.png": []byte("derived stex png"),
		".godot/imported/old.tex":           []byte("raw tex"),
		".godot/imported/old.tex_0.webp":    []byte("derived tex webp"),
		"music/loose.mp3":                   []byte("no raw mp3str beside this"),
	}
	inputDir := writePackFixtureDir(t, files)
	pckPath := filepath.Join(t.TempDir(), "packed.pck")
	options := defaultPackOptions()
	if err := packDirectory(inputDir, pckPath, options); err != nil {
		t.Fatal(err)
	}

	got := readPackedPaths(t, pckPath, nil)
	want := []string{
		"res://.godot/imported/clip.oggstr",
		"res://.godot/imported/effect.sample",
		"res://.godot/imported/icon.ctex",
		"res://.godot/imported/intro.ogvstr",
		"res://.godot/imported/legacy.stex",
		"res://.godot/imported/old.tex",
		"res://.godot/imported/song.mp3str",
		"res://music/loose.mp3",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("packed paths = %v, want %v", got, want)
	}
}

func TestPackEncryptedDirectoryAndFiles(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, decryptionKeySize)
	wrongKey := bytes.Repeat([]byte{0xa5}, decryptionKeySize)
	entries := map[string][]byte{
		"plain.txt":       []byte("plaintext content"),
		"nested/blob.bin": bytes.Repeat([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, 100),
	}
	cases := []struct {
		name           string
		encryptDir     bool
		encryptFiles   bool
		expectDirFlag  bool
		expectFileFlag bool
	}{
		{name: "directory", encryptDir: true, expectDirFlag: true},
		{name: "files", encryptFiles: true, expectFileFlag: true},
		{name: "directory and files", encryptDir: true, encryptFiles: true, expectDirFlag: true, expectFileFlag: true},
	}
	for _, version := range []uint32{packFormatVersionV2, packFormatVersionV3, packFormatVersionV4} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("v%d/%s", version, tc.name), func(t *testing.T) {
				inputDir := writePackFixtureDir(t, entries)
				pckPath := filepath.Join(t.TempDir(), "encrypted.pck")
				options := defaultPackOptions()
				options.version = version
				options.engineVersion = defaultEngineVersion(version)
				options.key = key
				options.encryptDirectory = tc.encryptDir
				options.encryptFiles = tc.encryptFiles
				if err := packDirectory(inputDir, pckPath, options); err != nil {
					t.Fatal(err)
				}

				paths := readPackedPaths(t, pckPath, key)
				if len(paths) != len(entries) {
					t.Fatalf("packed %d entries, want %d", len(paths), len(entries))
				}
				if tc.encryptDir {
					for _, path := range paths {
						if !strings.HasPrefix(path, "res://") {
							t.Fatalf("unexpected packed path %q", path)
						}
					}
				}
				if tc.expectDirFlag || tc.expectFileFlag {
					file, err := os.Open(pckPath)
					if err != nil {
						t.Fatal(err)
					}
					pckStart, err := locatePackStart(file)
					if err != nil {
						file.Close()
						t.Fatal(err)
					}
					header, err := readPackHeader(file, pckStart)
					if err != nil {
						file.Close()
						t.Fatal(err)
					}
					if tc.expectDirFlag && header.flags&packDirEncrypted == 0 {
						file.Close()
						t.Fatal("PCK directory encryption flag not set")
					}
					entries, _, err := readFileTable(file, pckPath, header, key)
					file.Close()
					if err != nil {
						t.Fatal(err)
					}
					for _, entry := range entries {
						encrypted := entry.flags&packFileEncrypted != 0
						if encrypted != tc.expectFileFlag {
							t.Fatalf("%s encrypted = %v, want %v", entry.path, encrypted, tc.expectFileFlag)
						}
					}
				}

				outputDir := t.TempDir()
				if err := unpackPackWithKey(pckPath, outputDir, key); err != nil {
					t.Fatal(err)
				}
				for relPath, want := range entries {
					checkExportedFile(t, filepath.Join(outputDir, filepath.FromSlash(relPath)), want)
				}

				badOut := t.TempDir()
				if err := unpackPackWithKey(pckPath, badOut, wrongKey); err == nil {
					t.Fatal("unpackPackWithKey accepted the wrong key")
				}
			})
		}
	}
}

func TestGodotStreamEncryptionRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, decryptionKeySize)
	for _, length := range []int{0, 1, 15, 16, 17, 100} {
		plaintext := bytes.Repeat([]byte("abcdefghijklmnop"), (length+15)/16)
		plaintext = plaintext[:length]
		encrypted, err := encryptGodotEncrypted(plaintext, key)
		if err != nil {
			t.Fatal(err)
		}
		header, ciphertext, err := splitGodotEncryptedParts(encrypted, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(ciphertext) != int((length+15)/16*16) {
			t.Fatalf("length %d: ciphertext = %d bytes", length, len(ciphertext))
		}
		decrypted, err := decryptGodotEncrypted(header, ciphertext, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("length %d: roundtrip mismatch", length)
		}
	}
}

func TestPackSkipsOutputInsideInput(t *testing.T) {
	inputDir := writePackFixtureDir(t, map[string][]byte{
		"keep.txt": []byte("kept"),
	})
	pckPath := filepath.Join(inputDir, "output.pck")
	options := defaultPackOptions()
	if err := packDirectory(inputDir, pckPath, options); err != nil {
		t.Fatal(err)
	}
	if err := packDirectory(inputDir, pckPath, options); err != nil {
		t.Fatal(err)
	}
	paths := readPackedPaths(t, pckPath, nil)
	if strings.Join(paths, "\n") != "res://keep.txt" {
		t.Fatalf("packed paths = %v, want only res://keep.txt", paths)
	}
}

func TestPackRejectsInvalidEncryptionOptions(t *testing.T) {
	inputDir := writePackFixtureDir(t, map[string][]byte{"a.txt": []byte("a")})
	tests := []struct {
		name    string
		options packOptions
		wantErr string
	}{
		{
			name:    "missing key",
			options: packOptions{version: packFormatVersionV2, alignment: 16, encryptDirectory: true},
			wantErr: "requires a 32-byte key",
		},
		{
			name:    "legacy version",
			options: packOptions{version: packFormatVersionV1, alignment: 16, key: bytes.Repeat([]byte{1}, 32), encryptFiles: true},
			wantErr: "requires format version 2 or newer",
		},
		{
			name:    "zero alignment",
			options: packOptions{version: packFormatVersionV2, alignment: 0},
			wantErr: "alignment must be greater than zero",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := packDirectory(inputDir, filepath.Join(t.TempDir(), "out.pck"), tt.options)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("packDirectory() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestParsePackCLIOptions(t *testing.T) {
	keyText := strings.Repeat("ab", decryptionKeySize)
	options, err := parseCLIOptions([]string{
		"pack",
		"-version", "3",
		"-engine", "4.5.2",
		"-align", "32",
		"-encrypt-dir",
		"-encrypt-files",
		"-k", keyText,
		"input dir",
		"output file.pck",
	})
	if err != nil {
		t.Fatal(err)
	}
	if options.mode != modePack {
		t.Fatalf("mode = %v, want modePack", options.mode)
	}
	if options.inputPath != "input dir" || options.outputPath != "output file.pck" {
		t.Fatalf("paths = %q, %q", options.inputPath, options.outputPath)
	}
	if options.pack.version != packFormatVersionV3 || options.pack.engineVersion != [3]uint32{4, 5, 2} || options.pack.alignment != 32 {
		t.Fatalf("unexpected pack options: %+v", options.pack)
	}
	if !options.pack.encryptDirectory || !options.pack.encryptFiles {
		t.Fatal("encryption flags were not parsed")
	}
	wantKey, err := hex.DecodeString(keyText)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(options.pack.key, wantKey) {
		t.Fatalf("pack key = %x, want %x", options.pack.key, wantKey)
	}
}

func writePackFixtureDir(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for relPath, data := range files {
		fullPath := filepath.Join(dir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readPackedPaths(t *testing.T, pckPath string, key []byte) []string {
	t.Helper()
	file, err := os.Open(pckPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	pckStart, err := locatePackStart(file)
	if err != nil {
		t.Fatal(err)
	}
	header, err := readPackHeader(file, pckStart)
	if err != nil {
		t.Fatal(err)
	}
	if err := validatePackHeader(header); err != nil {
		t.Fatal(err)
	}
	entries, _, err := readFileTable(file, pckPath, header, key)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		paths = append(paths, entry.path)
	}
	sort.Strings(paths)
	return paths
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	count := 0
	err := filepath.WalkDir(dir, func(_ string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			count++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return count
}
