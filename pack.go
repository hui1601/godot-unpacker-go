package main

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultPackVersion   = packFormatVersionV2
	defaultPackAlignment = uint64(16)

	pckHeaderSizeV0V1 = 4 + 4 + 12 + 16*4
	pckHeaderSizeV2   = 4 + 4 + 12 + 4 + 8 + 16*4
	pckHeaderSizeV3V4 = 4 + 4 + 12 + 4 + 8 + 8 + 16*4
)

type packOptions struct {
	version          uint32
	engineVersion    [3]uint32
	alignment        uint64
	key              []byte
	encryptDirectory bool
	encryptFiles     bool
}

type packSource struct {
	packPath   string
	absPath    string
	size       uint64
	storedSize uint64
	md5        [md5.Size]byte
	flags      uint32
	offset     uint64
}

type packWriter struct {
	w   io.Writer
	pos uint64
}

func (w *packWriter) Write(data []byte) (int, error) {
	n, err := w.w.Write(data)
	w.pos += uint64(n)
	return n, err
}

func defaultPackOptions() packOptions {
	return packOptions{
		version:       defaultPackVersion,
		engineVersion: defaultEngineVersion(defaultPackVersion),
		alignment:     defaultPackAlignment,
	}
}

func defaultEngineVersion(version uint32) [3]uint32 {
	switch version {
	case packFormatVersionV0:
		return [3]uint32{2, 1, 6}
	case packFormatVersionV1:
		return [3]uint32{3, 6, 0}
	case packFormatVersionV2:
		return [3]uint32{4, 1, 0}
	case packFormatVersionV3:
		return [3]uint32{4, 5, 0}
	case packFormatVersionV4:
		return [3]uint32{4, 7, 0}
	default:
		return [3]uint32{4, 1, 0}
	}
}

func validatePackOptions(options packOptions) error {
	if options.version > packFormatVersionV4 {
		return fmt.Errorf("unsupported PCK format version %d", options.version)
	}
	if options.alignment == 0 {
		return errors.New("alignment must be greater than zero")
	}
	if options.version < packFormatVersionV2 && (options.encryptDirectory || options.encryptFiles) {
		return errors.New("PCK encryption requires format version 2 or newer")
	}
	if len(options.key) != 0 && len(options.key) != decryptionKeySize {
		return errors.New("encryption key must be 32 bytes")
	}
	if (options.encryptDirectory || options.encryptFiles) && len(options.key) == 0 {
		return errors.New("PCK encryption requires a 32-byte key")
	}
	return nil
}

func parseEngineVersion(text string) ([3]uint32, error) {
	parts := strings.Split(strings.TrimSpace(text), ".")
	if len(parts) != 2 && len(parts) != 3 {
		return [3]uint32{}, fmt.Errorf("invalid engine version %q: expected major.minor[.patch]", text)
	}
	var version [3]uint32
	for i, part := range parts {
		value, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return [3]uint32{}, fmt.Errorf("invalid engine version %q: expected major.minor[.patch]", text)
		}
		version[i] = uint32(value)
	}
	return version, nil
}

func packDirectory(inputDir, outputPath string, options packOptions) error {
	if err := validatePackOptions(options); err != nil {
		return err
	}
	sources, err := collectPackSources(inputDir, outputPath, options)
	if err != nil {
		return err
	}
	outputDir := filepath.Dir(outputPath)
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return fmt.Errorf("creating output directory: %w", err)
	}
	tempFile, err := os.CreateTemp(outputDir, ".godot-pack-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary pack file: %w", err)
	}
	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := writePack(tempFile, sources, options); err != nil {
		tempFile.Close()
		return err
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("closing temporary pack file: %w", err)
	}
	if err := os.Chmod(tempPath, 0o644); err != nil {
		return fmt.Errorf("setting output permissions: %w", err)
	}
	if err := os.Rename(tempPath, outputPath); err != nil {
		return fmt.Errorf("writing %s: %w", outputPath, err)
	}
	fmt.Printf("Packed %d files into %s (PCK v%d)\n", len(sources), outputPath, options.version)
	return nil
}

func collectPackSources(inputDir, outputPath string, options packOptions) ([]packSource, error) {
	info, err := os.Stat(inputDir)
	if err != nil {
		return nil, fmt.Errorf("reading input directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", inputDir)
	}
	inputAbs, err := filepath.Abs(inputDir)
	if err != nil {
		return nil, err
	}
	outputAbs, err := filepath.Abs(outputPath)
	if err != nil {
		return nil, err
	}
	if inputAbs == outputAbs {
		return nil, errors.New("output path must not be the input directory")
	}

	files := make(map[string]string)
	err = filepath.WalkDir(inputDir, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		absPath, err := filepath.Abs(filePath)
		if err != nil {
			return err
		}
		if absPath == outputAbs {
			return nil
		}
		fileInfo, err := os.Stat(filePath)
		if err != nil {
			return err
		}
		if !fileInfo.Mode().IsRegular() {
			return fmt.Errorf("unsupported file type: %s", filePath)
		}
		relPath, err := filepath.Rel(inputDir, filePath)
		if err != nil {
			return err
		}
		relPath = filepath.ToSlash(relPath)
		if relPath == "" || relPath == "." || !utf8.ValidString(relPath) || strings.ContainsRune(relPath, 0) {
			return fmt.Errorf("invalid file path: %s", filePath)
		}
		files[relPath] = filePath
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("collecting input files: %w", err)
	}

	relPaths := make([]string, 0, len(files))
	for relPath := range files {
		relPaths = append(relPaths, relPath)
	}
	sort.Strings(relPaths)

	sources := make([]packSource, 0, len(relPaths))
	for _, relPath := range relPaths {
		if rawPath, ok := derivedSidecarRawPath(relPath); ok {
			if _, exists := files[rawPath]; exists {
				continue
			}
		}
		absPath := files[relPath]
		digest, size, err := fileMD5AndSize(absPath)
		if err != nil {
			return nil, fmt.Errorf("hashing %s: %w", relPath, err)
		}
		source := packSource{
			packPath:   "res://" + relPath,
			absPath:    absPath,
			size:       size,
			storedSize: size,
			md5:        digest,
		}
		if options.encryptFiles {
			paddedLength, err := paddedAESLength(size)
			if err != nil {
				return nil, err
			}
			source.flags |= packFileEncrypted
			source.storedSize = godotEncryptedHeaderSize + paddedLength
		}
		sources = append(sources, source)
	}
	return sources, nil
}

func fileMD5AndSize(filePath string) ([md5.Size]byte, uint64, error) {
	var digest [md5.Size]byte
	file, err := os.Open(filePath)
	if err != nil {
		return digest, 0, err
	}
	defer file.Close()
	hash := md5.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return digest, 0, err
	}
	copy(digest[:], hash.Sum(nil))
	return digest, uint64(size), nil
}

// derivedSidecarRawPath returns the PCK resource from which an unpacker-generated
// sidecar was decoded, when the path follows one of our extraction conventions.
func derivedSidecarRawPath(relPath string) (string, bool) {
	switch {
	case strings.HasSuffix(relPath, ".mp3"):
		return relPath + "str", true
	case strings.HasSuffix(relPath, ".ogg"):
		return relPath + "str", true
	case strings.HasSuffix(relPath, ".ogv"):
		return relPath + "str", true
	case strings.HasSuffix(relPath, ".wav"):
		return strings.TrimSuffix(relPath, ".wav") + ".sample", true
	}

	ext := path.Ext(relPath)
	if ext == ".png" || ext == ".webp" {
		stem := strings.TrimSuffix(relPath, ext)
		if base, ok := trimNumberedSuffix(stem); ok &&
			(strings.HasSuffix(base, ".stex") || strings.HasSuffix(base, ".tex")) {
			return base, true
		}
	}
	if base, ok := trimNumberedSuffix(relPath); ok && strings.HasSuffix(base, ".ctex") {
		return base, true
	}
	return "", false
}

func trimNumberedSuffix(name string) (string, bool) {
	index := strings.LastIndexByte(name, '_')
	if index <= 0 || index == len(name)-1 {
		return "", false
	}
	for _, char := range name[index+1:] {
		if char < '0' || char > '9' {
			return "", false
		}
	}
	return name[:index], true
}

func writePack(dst io.Writer, sources []packSource, options packOptions) error {
	if uint64(len(sources)) > uint64(^uint32(0)) {
		return errors.New("too many files for a PCK archive")
	}
	writer := &packWriter{w: dst}

	headerSize, err := packHeaderSize(options.version)
	if err != nil {
		return err
	}

	entriesSize, err := packEntriesSize(sources, options.version)
	if err != nil {
		return err
	}
	storedEntriesSize := entriesSize
	if options.encryptDirectory {
		paddedLength, err := paddedAESLength(entriesSize)
		if err != nil {
			return err
		}
		storedEntriesSize = godotEncryptedHeaderSize + paddedLength
	}
	directorySize := 4 + storedEntriesSize

	totalDataSize, offsets, err := layoutPackData(sources, options.alignment)
	if err != nil {
		return err
	}

	var dataStart, directoryOffset uint64
	switch options.version {
	case packFormatVersionV0, packFormatVersionV1, packFormatVersionV2:
		dataStart, err = alignUp(headerSize+directorySize, options.alignment)
		if err != nil {
			return err
		}
	case packFormatVersionV3, packFormatVersionV4:
		dataStart, err = alignUp(headerSize, options.alignment)
		if err != nil {
			return err
		}
		directoryOffset, err = alignUp(dataStart+totalDataSize, options.alignment)
		if err != nil {
			return err
		}
	}

	for i := range sources {
		if options.version <= packFormatVersionV1 {
			sources[i].offset = dataStart + offsets[i]
		} else {
			sources[i].offset = offsets[i]
		}
	}

	entries, err := encodePackEntries(sources, options.version)
	if err != nil {
		return err
	}
	if uint64(len(entries)) != entriesSize {
		return errors.New("pack directory size changed after layout")
	}
	if options.encryptDirectory {
		entries, err = encryptGodotEncrypted(entries, options.key)
		if err != nil {
			return err
		}
		if uint64(len(entries)) != storedEntriesSize {
			return errors.New("encrypted directory size does not match layout")
		}
	}

	header, err := encodePackHeader(options, dataStart, directoryOffset)
	if err != nil {
		return err
	}
	if uint64(len(header)) != headerSize {
		return errors.New("pack header size does not match format")
	}
	if err := writeAll(writer, header); err != nil {
		return err
	}

	writeDirectory := func() error {
		count := make([]byte, 4)
		binary.LittleEndian.PutUint32(count, uint32(len(sources)))
		if err := writeAll(writer, count); err != nil {
			return err
		}
		return writeAll(writer, entries)
	}
	writeData := func() error {
		for i := range sources {
			expectedOffset := dataStart + offsets[i]
			if writer.pos != expectedOffset {
				return fmt.Errorf("internal pack layout mismatch for %s", sources[i].packPath)
			}
			if err := writeStoredFile(writer, sources[i], options); err != nil {
				return err
			}
			if err := writer.align(options.alignment); err != nil {
				return err
			}
		}
		return nil
	}

	switch options.version {
	case packFormatVersionV0, packFormatVersionV1, packFormatVersionV2:
		if err := writeDirectory(); err != nil {
			return err
		}
		if err := writer.align(options.alignment); err != nil {
			return err
		}
		if writer.pos != dataStart {
			return errors.New("internal pack layout mismatch before file data")
		}
		if err := writeData(); err != nil {
			return err
		}
	case packFormatVersionV3, packFormatVersionV4:
		if err := writer.align(options.alignment); err != nil {
			return err
		}
		if writer.pos != dataStart {
			return errors.New("internal pack layout mismatch before file data")
		}
		if err := writeData(); err != nil {
			return err
		}
		if err := writer.align(options.alignment); err != nil {
			return err
		}
		if writer.pos != directoryOffset {
			return errors.New("internal pack layout mismatch before directory")
		}
		if err := writeDirectory(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported PCK format version %d", options.version)
	}
	return nil
}

func packHeaderSize(version uint32) (uint64, error) {
	switch version {
	case packFormatVersionV0, packFormatVersionV1:
		return pckHeaderSizeV0V1, nil
	case packFormatVersionV2:
		return pckHeaderSizeV2, nil
	case packFormatVersionV3, packFormatVersionV4:
		return pckHeaderSizeV3V4, nil
	default:
		return 0, fmt.Errorf("unsupported PCK format version %d", version)
	}
}

func packEntriesSize(sources []packSource, version uint32) (uint64, error) {
	var total uint64
	for _, source := range sources {
		if uint64(len(source.packPath)) > uint64(^uint32(0)) {
			return 0, fmt.Errorf("pack path too long: %s", source.packPath)
		}
		pathLength := uint64(len(source.packPath))
		if version >= packFormatVersionV2 {
			pathLength = (pathLength + 3) &^ 3
			total += 4 + pathLength + 8 + 8 + md5.Size + 4
		} else {
			total += 4 + pathLength + 8 + 8 + md5.Size
		}
	}
	return total, nil
}

func layoutPackData(sources []packSource, alignment uint64) (uint64, []uint64, error) {
	offsets := make([]uint64, len(sources))
	var position uint64
	for i, source := range sources {
		offsets[i] = position
		if source.storedSize > ^uint64(0)-position {
			return 0, nil, errors.New("pack data size overflow")
		}
		position += source.storedSize
		next, err := alignUp(position, alignment)
		if err != nil {
			return 0, nil, err
		}
		position = next
	}
	return position, offsets, nil
}

func encodePackEntries(sources []packSource, version uint32) ([]byte, error) {
	var out []byte
	for _, source := range sources {
		pathBytes := []byte(source.packPath)
		if uint64(len(pathBytes)) > uint64(^uint32(0)) {
			return nil, fmt.Errorf("pack path too long: %s", source.packPath)
		}
		if version >= packFormatVersionV2 {
			paddedLength := (len(pathBytes) + 3) &^ 3
			out = binary.LittleEndian.AppendUint32(out, uint32(paddedLength))
			out = append(out, pathBytes...)
			out = append(out, make([]byte, paddedLength-len(pathBytes))...)
		} else {
			out = binary.LittleEndian.AppendUint32(out, uint32(len(pathBytes)))
			out = append(out, pathBytes...)
		}
		out = binary.LittleEndian.AppendUint64(out, source.offset)
		out = binary.LittleEndian.AppendUint64(out, source.size)
		out = append(out, source.md5[:]...)
		if version >= packFormatVersionV2 {
			out = binary.LittleEndian.AppendUint32(out, source.flags)
		}
	}
	return out, nil
}

func encodePackHeader(options packOptions, filesBase, directoryOffset uint64) ([]byte, error) {
	header := make([]byte, 0, pckHeaderSizeV3V4)
	header = append(header, packMagic...)
	header = binary.LittleEndian.AppendUint32(header, options.version)
	for _, part := range options.engineVersion {
		header = binary.LittleEndian.AppendUint32(header, part)
	}

	switch options.version {
	case packFormatVersionV0, packFormatVersionV1:
		header = append(header, make([]byte, 16*4)...)
	case packFormatVersionV2:
		var flags uint32
		if options.encryptDirectory {
			flags |= packDirEncrypted
		}
		header = binary.LittleEndian.AppendUint32(header, flags)
		header = binary.LittleEndian.AppendUint64(header, filesBase)
		header = append(header, make([]byte, 16*4)...)
	case packFormatVersionV3, packFormatVersionV4:
		flags := uint32(packRelFilebase)
		if options.encryptDirectory {
			flags |= packDirEncrypted
		}
		header = binary.LittleEndian.AppendUint32(header, flags)
		header = binary.LittleEndian.AppendUint64(header, filesBase)
		header = binary.LittleEndian.AppendUint64(header, directoryOffset)
		header = append(header, make([]byte, 16*4)...)
	default:
		return nil, fmt.Errorf("unsupported PCK format version %d", options.version)
	}
	return header, nil
}

func writeStoredFile(writer *packWriter, source packSource, options packOptions) error {
	file, err := os.Open(source.absPath)
	if err != nil {
		return fmt.Errorf("opening %s: %w", source.absPath, err)
	}
	defer file.Close()

	startPos := writer.pos
	if source.flags&packFileEncrypted != 0 {
		if source.size > uint64(^uint64(0)>>1) {
			return fmt.Errorf("%s is too large to encrypt", source.absPath)
		}
		if err := writeGodotEncryptedStream(writer, file, source.size, source.md5[:], options.key); err != nil {
			return fmt.Errorf("encrypting %s: %w", source.absPath, err)
		}
	} else {
		if source.size > uint64(^uint64(0)>>1) {
			return fmt.Errorf("%s is too large to pack", source.absPath)
		}
		copied, err := io.CopyN(writer, file, int64(source.size))
		if err != nil {
			return fmt.Errorf("reading %s: %w", source.absPath, err)
		}
		if uint64(copied) != source.size {
			return fmt.Errorf("reading %s: copied %d bytes, expected %d", source.absPath, copied, source.size)
		}
	}
	if writer.pos-startPos != source.storedSize {
		return fmt.Errorf("internal stored size mismatch for %s", source.packPath)
	}
	return nil
}

func (w *packWriter) align(alignment uint64) error {
	target, err := alignUp(w.pos, alignment)
	if err != nil {
		return err
	}
	return writeZeros(w, target-w.pos)
}

func alignUp(value, alignment uint64) (uint64, error) {
	if alignment == 0 {
		return 0, errors.New("alignment must be greater than zero")
	}
	remainder := value % alignment
	if remainder == 0 {
		return value, nil
	}
	padding := alignment - remainder
	if value > ^uint64(0)-padding {
		return 0, errors.New("alignment overflow")
	}
	return value + padding, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeZeros(w io.Writer, count uint64) error {
	zeros := make([]byte, 4096)
	for count > 0 {
		chunk := uint64(len(zeros))
		if chunk > count {
			chunk = count
		}
		if err := writeAll(w, zeros[:int(chunk)]); err != nil {
			return err
		}
		count -= chunk
	}
	return nil
}
