package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	packMagic           = "GDPC"
	packFormatVersionV0 = 0
	packFormatVersionV1 = 1
	packFormatVersionV2 = 2
	packFormatVersionV3 = 3
	packFormatVersionV4 = 4
	// Embedded PCKs end with a uint64 PCK size followed by the "GDPC" magic.
	packFooterSize = 12
)

const (
	packDirEncrypted = 1 << 0
	packRelFilebase  = 1 << 1
	packSparseBundle = 1 << 2
)

const (
	packFileEncrypted = 1 << 0
	packFileRemoval   = 1 << 1
	packFileDelta     = 1 << 2
)

type packHeader struct {
	formatVersion uint32
	engineVersion [3]uint32
	flags         uint32
	filesBase     uint64
	numFiles      uint32
	pckStart      uint64
	salt          []byte
}

type packEntry struct {
	path   string
	offset uint64
	size   uint64
	md5    []byte
	flags  uint32
}

func unpackPack(pckPath, outputDir string) error {
	return unpackPackWithKey(pckPath, outputDir, nil)
}

func unpackPackWithKey(pckPath, outputDir string, key []byte) error {
	file, err := os.Open(pckPath)
	if err != nil {
		return err
	}
	defer file.Close()

	pckStart, err := locatePackStart(file)
	if err != nil {
		return err
	}
	header, err := readPackHeader(file, pckStart)
	if err != nil {
		return err
	}
	printPackHeader(header)
	if err := validatePackHeader(header); err != nil {
		return err
	}

	entries, key, err := readFileTable(file, pckPath, header, key)
	if err != nil {
		return err
	}
	if len(key) == 0 {
		recovered, found, err := recoverKeyForEntries(file, pckPath, header, entries)
		if err != nil {
			return err
		}
		if found {
			key = recovered
			fmt.Printf("Recovered PCK decryption key: %x\n", key)
		}
	}
	for _, entry := range entries {
		printPackEntry(entry)
	}
	fmt.Printf("Files base: %x\n", header.filesBase)
	return unpackEntries(file, pckPath, outputDir, header, entries, key)
}

// locatePackStart finds the PCK header in a standalone PCK or in an executable
// with an appended PCK footer.
func locatePackStart(file *os.File) (uint64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat pack: %w", err)
	}
	size := uint64(info.Size())

	if ok, err := hasPackMagicAt(file, 0); err == nil && ok {
		return 0, nil
	}
	if sectionOffset, ok := findPlatformPckSection(file, size); ok {
		for delta := uint64(0); delta < 8; delta++ {
			offset := sectionOffset + delta
			if offset >= size {
				break
			}
			if ok, err := hasPackMagicAt(file, offset); err == nil && ok {
				return offset, nil
			}
		}
	}
	if size < packFooterSize {
		return 0, errors.New("invalid file header")
	}

	footerOffset := size - packFooterSize
	if _, err := file.Seek(int64(footerOffset), io.SeekStart); err != nil {
		return 0, fmt.Errorf("seeking pack footer: %w", err)
	}
	pckSize, err := readUint64(file)
	if err != nil {
		return 0, fmt.Errorf("reading pack footer: %w", err)
	}
	footerMagic := make([]byte, len(packMagic))
	if _, err := io.ReadFull(file, footerMagic); err != nil || string(footerMagic) != packMagic {
		return 0, errors.New("invalid file header")
	}
	if pckSize > footerOffset {
		return 0, errors.New("invalid embedded PCK size")
	}

	pckStart := footerOffset - pckSize
	ok, err := hasPackMagicAt(file, pckStart)
	if err != nil || !ok {
		return 0, errors.New("invalid embedded PCK header")
	}
	return pckStart, nil
}

func hasPackMagicAt(file *os.File, offset uint64) (bool, error) {
	if _, err := file.Seek(int64(offset), io.SeekStart); err != nil {
		return false, err
	}
	magic := make([]byte, len(packMagic))
	if _, err := io.ReadFull(file, magic); err != nil {
		return false, err
	}
	return string(magic) == packMagic, nil
}

func readPackHeader(file *os.File, pckStart uint64) (packHeader, error) {
	header := packHeader{pckStart: pckStart}
	if _, err := file.Seek(int64(pckStart), io.SeekStart); err != nil {
		return header, fmt.Errorf("seeking pack start: %w", err)
	}
	magic := make([]byte, len(packMagic))
	if _, err := io.ReadFull(file, magic); err != nil {
		return header, fmt.Errorf("reading header magic: %w", err)
	}
	if string(magic) != packMagic {
		return header, errors.New("invalid file header")
	}

	var err error
	if header.formatVersion, err = readUint32(file); err != nil {
		return header, fmt.Errorf("reading format version: %w", err)
	}
	for i := range header.engineVersion {
		if header.engineVersion[i], err = readUint32(file); err != nil {
			return header, fmt.Errorf("reading engine version: %w", err)
		}
	}

	switch header.formatVersion {
	case packFormatVersionV0, packFormatVersionV1:
		const reservedHeaderBytes = 16 * 4
		if err := discardN(file, reservedHeaderBytes); err != nil {
			return header, fmt.Errorf("skipping reserved header: %w", err)
		}
	case packFormatVersionV2:
		if header.flags, err = readUint32(file); err != nil {
			return header, fmt.Errorf("reading flags: %w", err)
		}
		if header.filesBase, err = readUint64(file); err != nil {
			return header, fmt.Errorf("reading files base: %w", err)
		}
		const reservedHeaderBytes = 16 * 4
		if err := discardN(file, reservedHeaderBytes); err != nil {
			return header, fmt.Errorf("skipping reserved header: %w", err)
		}
		if header.flags&packRelFilebase != 0 {
			header.filesBase += pckStart
		}
	case packFormatVersionV3, packFormatVersionV4:
		if header.flags, err = readUint32(file); err != nil {
			return header, fmt.Errorf("reading flags: %w", err)
		}
		if header.filesBase, err = readUint64(file); err != nil {
			return header, fmt.Errorf("reading files base: %w", err)
		}
		dirOffset, err := readUint64(file)
		if err != nil {
			return header, fmt.Errorf("reading directory offset: %w", err)
		}
		if header.formatVersion == packFormatVersionV4 &&
			header.flags&packSparseBundle != 0 &&
			header.flags&packDirEncrypted != 0 {
			header.salt = make([]byte, 32)
			if _, err := io.ReadFull(file, header.salt); err != nil {
				return header, fmt.Errorf("reading sparse bundle salt: %w", err)
			}
		}
		header.filesBase += pckStart
		if _, err := file.Seek(int64(dirOffset+pckStart), io.SeekStart); err != nil {
			return header, fmt.Errorf("seeking directory: %w", err)
		}
	default:
		return header, fmt.Errorf("unsupported PCK file version: %d", header.formatVersion)
	}

	if header.numFiles, err = readUint32(file); err != nil {
		return header, fmt.Errorf("reading file count: %w", err)
	}
	return header, nil
}

func validatePackHeader(header packHeader) error {
	knownFlags := uint32(packDirEncrypted | packRelFilebase)
	if header.formatVersion >= packFormatVersionV3 {
		knownFlags |= packSparseBundle
	}
	if unknown := header.flags &^ knownFlags; unknown != 0 {
		return fmt.Errorf("unsupported pack flags: %#x", unknown)
	}
	return nil
}

func printPackHeader(header packHeader) {
	fmt.Println("PCK file version:", header.formatVersion)
	fmt.Printf("Engine version: %d.%d.%d\n",
		header.engineVersion[0], header.engineVersion[1], header.engineVersion[2])
	fmt.Println("Flags:", packFlagsName(header.flags))
	fmt.Println("Number of files:", header.numFiles)
	fmt.Println()
}

func packFlagsName(flags uint32) string {
	if flags == 0 {
		return "None"
	}
	var names []string
	if flags&packDirEncrypted != 0 {
		names = append(names, "PACK_DIR_ENCRYPTED")
	}
	if flags&packRelFilebase != 0 {
		names = append(names, "PACK_REL_FILEBASE")
	}
	if flags&packSparseBundle != 0 {
		names = append(names, "PACK_SPARSE_BUNDLE")
	}
	if unknown := flags &^ uint32(packDirEncrypted|packRelFilebase|packSparseBundle); unknown != 0 {
		names = append(names, fmt.Sprintf("%#x", unknown))
	}
	return strings.Join(names, " ")
}

func readFileTable(file *os.File, pckPath string, header packHeader, key []byte) ([]packEntry, []byte, error) {
	var r io.Reader = file
	resolvedKey := key
	if header.flags&packDirEncrypted != 0 {
		position, err := file.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, nil, fmt.Errorf("reading directory position: %w", err)
		}
		info, err := file.Stat()
		if err != nil {
			return nil, nil, fmt.Errorf("stat pack: %w", err)
		}
		var maxPlaintext uint64
		if size := uint64(info.Size()); size > uint64(position) {
			maxPlaintext = size - uint64(position)
		}
		dirHeader, dirCiphertext, err := readGodotEncryptedParts(file, nil, maxPlaintext)
		if err != nil {
			return nil, nil, fmt.Errorf("reading PCK directory: %w", err)
		}
		if len(resolvedKey) == 0 {
			recovered, found, err := recoverKeyForDirectory(file, pckPath, header, dirHeader, dirCiphertext)
			if err != nil {
				return nil, nil, fmt.Errorf("recovering PCK key: %w", err)
			}
			if !found {
				return nil, nil, errors.New("encrypted PCK directory requires a decryption key; automatic key extraction failed; use -key <64 hex characters> or GODOT_SCRIPT_ENCRYPTION_KEY")
			}
			resolvedKey = recovered
			fmt.Printf("Recovered PCK decryption key: %x\n", resolvedKey)
		}
		plaintext, err := decryptGodotEncrypted(dirHeader, dirCiphertext, resolvedKey, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("decrypting PCK directory: %w", err)
		}
		r = bytes.NewReader(plaintext)
	}

	entries := make([]packEntry, 0, int(header.numFiles))
	for i := uint32(0); i < header.numFiles; i++ {
		entry, err := readPackEntry(r, header.formatVersion)
		if err != nil {
			return nil, nil, fmt.Errorf("reading file entry %d/%d: %w", i+1, header.numFiles, err)
		}
		entries = append(entries, entry)
	}
	return entries, resolvedKey, nil
}

func readPackEntry(r io.Reader, version uint32) (packEntry, error) {
	var entry packEntry
	pathLen, err := readUint32(r)
	if err != nil {
		return entry, fmt.Errorf("reading path length: %w", err)
	}
	pathBytes := make([]byte, pathLen)
	if _, err := io.ReadFull(r, pathBytes); err != nil {
		return entry, fmt.Errorf("reading path: %w", err)
	}
	entry.path = strings.Trim(string(pathBytes), "\x00")

	// PCK v0/v1 paths are not padded and their entries have no flags field.
	if version >= packFormatVersionV2 {
		if padding := (4 - pathLen%4) % 4; padding > 0 {
			if err := discardN(r, int64(padding)); err != nil {
				return entry, fmt.Errorf("skipping path padding: %w", err)
			}
		}
	}
	if entry.offset, err = readUint64(r); err != nil {
		return entry, fmt.Errorf("reading offset: %w", err)
	}
	if entry.size, err = readUint64(r); err != nil {
		return entry, fmt.Errorf("reading size: %w", err)
	}
	entry.md5 = make([]byte, md5.Size)
	if _, err := io.ReadFull(r, entry.md5); err != nil {
		return entry, fmt.Errorf("reading md5: %w", err)
	}
	if version >= packFormatVersionV2 {
		if entry.flags, err = readUint32(r); err != nil {
			return entry, fmt.Errorf("reading file flags: %w", err)
		}
	}
	return entry, nil
}

func printPackEntry(entry packEntry) {
	fmt.Println("File path:", entry.path)
	fmt.Println("File offset:", entry.offset)
	fmt.Println("File size:", entry.size)
	fmt.Printf("MD5 hash: %x\n", entry.md5)
	fmt.Println("File flags:", fileFlagsName(entry.flags))
	fmt.Println()
}

func fileFlagsName(flags uint32) string {
	if flags == 0 {
		return "None"
	}
	var names []string
	if flags&packFileEncrypted != 0 {
		names = append(names, "PACK_FILE_ENCRYPTED")
	}
	if flags&packFileRemoval != 0 {
		names = append(names, "PACK_FILE_REMOVAL")
	}
	if flags&packFileDelta != 0 {
		names = append(names, "PACK_FILE_DELTA")
	}
	if unknown := flags &^ uint32(packFileEncrypted|packFileRemoval|packFileDelta); unknown != 0 {
		names = append(names, fmt.Sprintf("%#x", unknown))
	}
	return strings.Join(names, " ")
}

func validatePackEntryFlags(entry packEntry) error {
	if unknown := entry.flags &^ uint32(packFileEncrypted|packFileRemoval|packFileDelta); unknown != 0 {
		return fmt.Errorf("%s: unsupported file flags %#x", entry.path, unknown)
	}
	return nil
}

func unpackEntries(file *os.File, pckPath, outputDir string, header packHeader, entries []packEntry, key []byte) error {
	sparse := header.flags&packSparseBundle != 0
	for i, entry := range entries {
		outputPath := exportPath(outputDir, entry.path)
		if entry.flags&packFileRemoval != 0 {
			if err := removeExportedFile(outputPath); err != nil {
				return err
			}
			fmt.Printf("[%d/%d] Removed: %s\n", i+1, len(entries), entry.path)
			continue
		}
		if err := validatePackEntryFlags(entry); err != nil {
			return err
		}
		if entry.flags&packFileEncrypted != 0 && len(key) == 0 {
			return fmt.Errorf("%s: encrypted PCK file requires a decryption key; automatic key extraction failed; use -key <64 hex characters> or GODOT_SCRIPT_ENCRYPTION_KEY", entry.path)
		}

		fmt.Printf("[%d/%d] File path: %s\n", i+1, len(entries), entry.path)
		storedData, err := readPackEntryData(file, pckPath, header, entry, sparse, key)
		if err != nil {
			return fmt.Errorf("reading %s: %w", entry.path, err)
		}
		sum := md5.Sum(storedData)
		if !bytes.Equal(sum[:], entry.md5) {
			fmt.Printf("Warning: MD5 hash mismatch for file %s\n", outputPath)
		}
		data := storedData
		if entry.flags&packFileDelta != 0 {
			if sparse {
				return fmt.Errorf("%s: delta patches in sparse bundles are not supported", entry.path)
			}
			oldData, err := os.ReadFile(outputPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("%s: delta patch requires an existing base file at %s", entry.path, outputPath)
				}
				return fmt.Errorf("reading base file %s: %w", outputPath, err)
			}
			data, err = decodeGodotDelta(oldData, storedData)
			if err != nil {
				return fmt.Errorf("applying delta patch to %s: %w", entry.path, err)
			}
		}
		if err := writeExportFile(outputPath, data); err != nil {
			return err
		}
		if err := unpackDerivedResource(outputPath, data); err != nil {
			return err
		}
	}
	return nil
}

func readPackEntryData(file *os.File, pckPath string, header packHeader, entry packEntry, sparse bool, key []byte) ([]byte, error) {
	encrypted := entry.flags&packFileEncrypted != 0
	if sparse {
		raw, err := readSparseBundleFile(pckPath, header, entry)
		if err != nil {
			return nil, err
		}
		if !encrypted {
			return raw, nil
		}
		return decryptGodotEncryptedBytes(raw, key, entry.size)
	}

	offset := header.filesBase + entry.offset
	if _, err := file.Seek(int64(offset), io.SeekStart); err != nil {
		return nil, err
	}
	if encrypted {
		expected := entry.size
		return readGodotEncryptedStream(file, key, &expected, entry.size)
	}
	data := make([]byte, entry.size)
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, err
	}
	return data, nil
}

func readSparseBundleFile(pckPath string, header packHeader, entry packEntry) ([]byte, error) {
	companionPath := sparseCompanionPath(pckPath, header, entry)
	data, err := os.ReadFile(companionPath)
	if err != nil {
		return nil, fmt.Errorf("reading sparse bundle companion %s: %w", companionPath, err)
	}
	if entry.flags&packFileEncrypted != 0 {
		return data, nil
	}
	if uint64(len(data)) < entry.size {
		return nil, fmt.Errorf("sparse bundle companion %s is shorter than declared size %d", companionPath, entry.size)
	}
	return data[:int(entry.size)], nil
}

func sparseCompanionPath(pckPath string, header packHeader, entry packEntry) string {
	baseDir := filepath.Dir(pckPath)
	relativePath := strings.TrimPrefix(entry.path, "res://")
	if len(header.salt) == 0 {
		return filepath.Join(baseDir, relativePath)
	}

	var hashInput []byte
	hashInput = append(hashInput, "res://"...)
	hashInput = append(hashInput, relativePath...)
	for _, b := range header.salt {
		hashInput = utf8.AppendRune(hashInput, rune(b))
	}
	sum := sha256.Sum256(hashInput)
	return filepath.Join(baseDir, hex.EncodeToString(sum[:]))
}

func readUint32(r io.Reader) (uint32, error) {
	var buf [4]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(buf[:]), nil
}

func readUint64(r io.Reader) (uint64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func discardN(r io.Reader, n int64) error {
	_, err := io.CopyN(io.Discard, r, n)
	return err
}
