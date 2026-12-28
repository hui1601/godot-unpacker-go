package main

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const keyScanChunkSize = 1 << 20

type byteRange struct {
	start uint64
	end   uint64
}

func recoverKeyForDirectory(file *os.File, pckPath string, header packHeader, dirHeader, dirCiphertext []byte) ([]byte, bool, error) {
	check := func(candidate []byte) bool {
		return encryptedDirectoryMatches(candidate, dirHeader, dirCiphertext)
	}
	return recoverKeyFromSources(file, pckPath, header, check)
}

func recoverKeyForEntries(file *os.File, pckPath string, header packHeader, entries []packEntry) ([]byte, bool, error) {
	target, ok := smallestEncryptedEntry(entries)
	if !ok {
		return nil, false, nil
	}

	expected := target.size
	var headerBytes, ciphertext []byte
	var err error
	if header.flags&packSparseBundle != 0 {
		companionPath := sparseCompanionPath(pckPath, header, target)
		raw, readErr := os.ReadFile(companionPath)
		if readErr != nil {
			return nil, false, fmt.Errorf("reading sparse bundle companion %s: %w", companionPath, readErr)
		}
		headerBytes, ciphertext, err = splitGodotEncryptedParts(raw, &expected)
	} else {
		if _, err = file.Seek(int64(header.filesBase+target.offset), io.SeekStart); err == nil {
			headerBytes, ciphertext, err = readGodotEncryptedParts(file, &expected, expected)
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading encrypted file %s: %w", target.path, err)
	}

	check := func(candidate []byte) bool {
		plaintext, decryptErr := decryptGodotEncrypted(headerBytes, ciphertext, candidate, &expected)
		if decryptErr != nil {
			return false
		}
		sum := md5.Sum(plaintext)
		return bytes.Equal(sum[:], target.md5)
	}
	return recoverKeyFromSources(file, pckPath, header, check)
}

func recoverKeyFromSources(currentFile *os.File, pckPath string, header packHeader, check func([]byte) bool) ([]byte, bool, error) {
	if header.pckStart > 0 {
		return recoverKeyFromExecutable(currentFile, header.pckStart, check)
	}

	siblingPath := findSiblingExecutable(pckPath)
	if siblingPath == "" {
		return nil, false, nil
	}
	sibling, err := os.Open(siblingPath)
	if err != nil {
		return nil, false, nil
	}
	defer sibling.Close()
	info, err := sibling.Stat()
	if err != nil {
		return nil, false, nil
	}
	return recoverKeyFromExecutable(sibling, uint64(info.Size()), check)
}

func findSiblingExecutable(pckPath string) string {
	base := strings.TrimSuffix(pckPath, filepath.Ext(pckPath))
	candidates := []string{
		base,
		base + ".x86_64",
		base + ".x86_32",
		base + ".linux",
		base + ".exe",
		base + ".arm64",
		filepath.Join(base+".app", "Contents", "MacOS", filepath.Base(base)),
	}
	for _, candidate := range candidates {
		if candidate == pckPath {
			continue
		}
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

func smallestEncryptedEntry(entries []packEntry) (packEntry, bool) {
	var smallest packEntry
	found := false
	for _, entry := range entries {
		if entry.flags&packFileEncrypted == 0 || entry.flags&packFileRemoval != 0 || entry.flags&packFileDelta != 0 || entry.size == 0 {
			continue
		}
		if !found || entry.size < smallest.size {
			smallest = entry
			found = true
		}
	}
	return smallest, found
}

func encryptedDirectoryMatches(candidate, headerBytes, ciphertext []byte) bool {
	if len(headerBytes) != godotEncryptedHeaderSize || len(ciphertext) < aesBlockSize {
		return false
	}
	block, err := aes.NewCipher(candidate)
	if err != nil {
		return false
	}
	var keystream, first [aesBlockSize]byte
	block.Encrypt(keystream[:], headerBytes[24:40])
	for i := range first {
		first[i] = keystream[i] ^ ciphertext[i]
	}

	// A decrypted directory starts with a packed path length and path bytes.
	pathLen := binary.LittleEndian.Uint32(first[:4])
	if pathLen < 4 || pathLen%4 != 0 || pathLen > 1<<16 {
		return false
	}
	if first[4] < 0x20 || first[4] == 0x7f {
		return false
	}
	limit := 4 + int(pathLen)
	if limit > len(first) {
		limit = len(first)
	}
	for i := 5; i < limit; i++ {
		b := first[i]
		if b == 0 {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}

	_, err = decryptGodotEncrypted(headerBytes, ciphertext, candidate, nil)
	return err == nil
}

func recoverKeyFromExecutable(file *os.File, sourceSize uint64, check func([]byte) bool) ([]byte, bool, error) {
	if sourceSize < decryptionKeySize {
		return nil, false, nil
	}
	for _, r := range executableDataRanges(file, sourceSize) {
		if key, found, err := scanKeyRange(file, r.start, r.end, 1, check); err != nil || found {
			return key, found, err
		}
	}
	// Fall back to scanning the whole executable, starting with likely
	// compiler alignments before trying every byte.
	for _, step := range []uint64{16, 4, 1} {
		if key, found, err := scanKeyRange(file, 0, sourceSize, step, check); err != nil || found {
			return key, found, err
		}
	}
	return nil, false, nil
}

func scanKeyRange(file *os.File, start, end, step uint64, check func([]byte) bool) ([]byte, bool, error) {
	if step == 0 {
		step = 1
	}
	if end <= start || end-start < decryptionKeySize {
		return nil, false, nil
	}
	buf := make([]byte, keyScanChunkSize+decryptionKeySize-1)
	for base := start; base < end; base += keyScanChunkSize {
		readLen := uint64(len(buf))
		if end-base < readLen {
			readLen = end - base
		}
		n, err := file.ReadAt(buf[:readLen], int64(base))
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		if n < decryptionKeySize {
			break
		}
		first := ((base + step - 1) / step) * step
		windowEnd := base + keyScanChunkSize
		if windowEnd > end {
			windowEnd = end
		}
		for abs := first; abs < windowEnd && abs+decryptionKeySize <= end; abs += step {
			rel := int(abs - base)
			if rel+decryptionKeySize > n {
				break
			}
			if check(buf[rel : rel+decryptionKeySize]) {
				key := append([]byte(nil), buf[rel:rel+decryptionKeySize]...)
				return key, true, nil
			}
		}
	}
	return nil, false, nil
}

func executableDataRanges(file *os.File, size uint64) []byteRange {
	if ranges := elfDataRanges(file, size); len(ranges) > 0 {
		return ranges
	}
	return peDataRanges(file, size)
}

func elfDataRanges(file *os.File, size uint64) []byteRange {
	header, err := readAtExact(file, 0, 64)
	if err != nil || string(header[:4]) != "\x7fELF" || header[5] != 1 {
		return nil
	}

	var shoff, shentsize, shnum, shstrndx uint64
	is64 := false
	switch header[4] {
	case 2:
		is64 = true
		shoff = binary.LittleEndian.Uint64(header[0x28:0x30])
		shentsize = uint64(binary.LittleEndian.Uint16(header[0x3a:0x3c]))
		shnum = uint64(binary.LittleEndian.Uint16(header[0x3c:0x3e]))
		shstrndx = uint64(binary.LittleEndian.Uint16(header[0x3e:0x40]))
		if shentsize < 64 {
			return nil
		}
	case 1:
		shoff = uint64(binary.LittleEndian.Uint32(header[0x20:0x24]))
		shentsize = uint64(binary.LittleEndian.Uint16(header[0x2e:0x30]))
		shnum = uint64(binary.LittleEndian.Uint16(header[0x30:0x32]))
		shstrndx = uint64(binary.LittleEndian.Uint16(header[0x32:0x34]))
		if shentsize < 40 {
			return nil
		}
	default:
		return nil
	}
	if shoff == 0 || shnum == 0 || shnum > 4096 || shentsize > 1024 {
		return nil
	}
	tableLen := shnum * shentsize
	if shoff > size || tableLen > size-shoff {
		return nil
	}
	table, err := readAtExact(file, shoff, tableLen)
	if err != nil {
		return nil
	}

	type elfSection struct {
		name   uint32
		typ    uint32
		flags  uint64
		offset uint64
		size   uint64
	}
	sections := make([]elfSection, shnum)
	for i := range sections {
		base := uint64(i) * shentsize
		s := &sections[i]
		s.name = binary.LittleEndian.Uint32(table[base : base+4])
		s.typ = binary.LittleEndian.Uint32(table[base+4 : base+8])
		if is64 {
			s.flags = binary.LittleEndian.Uint64(table[base+8 : base+16])
			s.offset = binary.LittleEndian.Uint64(table[base+24 : base+32])
			s.size = binary.LittleEndian.Uint64(table[base+32 : base+40])
		} else {
			s.flags = uint64(binary.LittleEndian.Uint32(table[base+8 : base+12]))
			s.offset = uint64(binary.LittleEndian.Uint32(table[base+16 : base+20]))
			s.size = uint64(binary.LittleEndian.Uint32(table[base+20 : base+24]))
		}
	}

	var names []byte
	if shstrndx < uint64(len(sections)) {
		strSection := sections[shstrndx]
		if strSection.typ != 8 && strSection.size > 0 && strSection.size <= 16<<20 &&
			strSection.offset <= size && strSection.size <= size-strSection.offset {
			names, _ = readAtExact(file, strSection.offset, strSection.size)
		}
	}

	var dataSections, rodataSections, otherSections []byteRange
	for _, s := range sections {
		if s.typ == 8 || s.flags&0x4 != 0 || s.flags&0x2 == 0 || s.size < decryptionKeySize ||
			s.offset > size || s.size > size-s.offset {
			continue
		}
		r := byteRange{start: s.offset, end: s.offset + s.size}
		name := ""
		if uint64(s.name) < uint64(len(names)) {
			end := int(s.name)
			for end < len(names) && names[end] != 0 {
				end++
			}
			name = string(names[s.name:end])
		}
		switch {
		case strings.HasPrefix(name, ".data") || strings.HasPrefix(name, ".sdata"):
			dataSections = append(dataSections, r)
		case strings.HasPrefix(name, ".rodata"):
			rodataSections = append(rodataSections, r)
		default:
			otherSections = append(otherSections, r)
		}
	}
	return append(append(dataSections, rodataSections...), otherSections...)
}

func peDataRanges(file *os.File, size uint64) []byteRange {
	dosHeader, err := readAtExact(file, 0, 64)
	if err != nil || string(dosHeader[:2]) != "MZ" {
		return nil
	}
	peOffset := uint64(binary.LittleEndian.Uint32(dosHeader[0x3c:0x40]))
	if peOffset > size || peOffset+24 > size {
		return nil
	}
	coff, err := readAtExact(file, peOffset, 24)
	if err != nil || string(coff[:4]) != "PE\x00\x00" {
		return nil
	}

	numSections := uint64(binary.LittleEndian.Uint16(coff[6:8]))
	optionalHeaderSize := uint64(binary.LittleEndian.Uint16(coff[20:22]))
	if numSections == 0 || numSections > 1024 {
		return nil
	}
	sectionTableOffset := peOffset + 24 + optionalHeaderSize
	tableLen := numSections * 40
	if sectionTableOffset > size || tableLen > size-sectionTableOffset {
		return nil
	}
	table, err := readAtExact(file, sectionTableOffset, tableLen)
	if err != nil {
		return nil
	}

	var dataSections, rodataSections, otherSections []byteRange
	for i := uint64(0); i < numSections; i++ {
		base := i * 40
		name := strings.TrimRight(string(table[base:base+8]), "\x00")
		rawSize := uint64(binary.LittleEndian.Uint32(table[base+16 : base+20]))
		rawPointer := uint64(binary.LittleEndian.Uint32(table[base+20 : base+24]))
		characteristics := binary.LittleEndian.Uint32(table[base+36 : base+40])
		if rawSize < decryptionKeySize || rawPointer > size || rawSize > size-rawPointer {
			continue
		}
		if characteristics&0x20000000 != 0 { // IMAGE_SCN_MEM_EXECUTE
			continue
		}
		r := byteRange{start: rawPointer, end: rawPointer + rawSize}
		switch {
		case strings.HasPrefix(name, ".data"):
			dataSections = append(dataSections, r)
		case strings.HasPrefix(name, ".rdata"):
			rodataSections = append(rodataSections, r)
		default:
			otherSections = append(otherSections, r)
		}
	}
	return append(append(dataSections, rodataSections...), otherSections...)
}

func readAtExact(file *os.File, offset, length uint64) ([]byte, error) {
	if length > 16<<20 {
		return nil, errors.New("binary header too large")
	}
	buf := make([]byte, length)
	n, err := file.ReadAt(buf, int64(offset))
	if n != len(buf) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}
