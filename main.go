package main

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	packMagic         = "GDPC"
	packFormatVersion = 2
	exportDir         = "export"
)

// GST2 header layout (Godot CompressedTexture2D):
//
//	0x00 "GST2"
//	0x04 version
//	0x08 width
//	0x0c height
//	0x24 data format
//	0x2c mipmap count
//	0x34 mipmap chunks: uint32 size + payload, repeated mipmap count + 1 times
const (
	gst2Magic             = "GST2"
	gst2HeaderSize        = 0x34
	gst2VersionOffset     = 0x04
	gst2WidthOffset       = 0x08
	gst2HeightOffset      = 0x0c
	gst2DataFormatOffset  = 0x24
	gst2MipmapCountOffset = 0x2c
)

const (
	dataFormatImage = iota
	dataFormatPng
	dataFormatWebp
	dataFormatBasisUniversal
)

var (
	id3Tag       = []byte("ID3")
	mp3FrameSync = []byte{0xff, 0xfb}
)

type packHeader struct {
	formatVersion uint32
	engineVersion [3]uint32
	flags         uint32
	filesBase     uint64
	numFiles      uint32
}

type packEntry struct {
	path   string
	offset uint64
	size   uint64
	md5    []byte
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: godot-unpacker <pck file>")
		os.Exit(1)
	}
	if err := unpackPack(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func unpackPack(pckPath string) error {
	file, err := os.Open(pckPath)
	if err != nil {
		return err
	}
	defer file.Close()

	header, err := readPackHeader(file)
	if err != nil {
		return err
	}
	printPackHeader(header)
	if err := validatePackHeader(header); err != nil {
		return err
	}

	entries, err := readFileTable(file, header.numFiles)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		printPackEntry(entry)
	}
	fmt.Printf("Files base: %x\n", header.filesBase)
	return unpackEntries(file, header.filesBase, entries)
}

func readPackHeader(r io.Reader) (packHeader, error) {
	var header packHeader
	magic := make([]byte, len(packMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return header, fmt.Errorf("reading header magic: %w", err)
	}
	if string(magic) != packMagic {
		return header, errors.New("invalid file header")
	}

	var err error
	if header.formatVersion, err = readUint32(r); err != nil {
		return header, fmt.Errorf("reading format version: %w", err)
	}
	for i := range header.engineVersion {
		if header.engineVersion[i], err = readUint32(r); err != nil {
			return header, fmt.Errorf("reading engine version: %w", err)
		}
	}
	if header.flags, err = readUint32(r); err != nil {
		return header, fmt.Errorf("reading flags: %w", err)
	}
	if header.filesBase, err = readUint64(r); err != nil {
		return header, fmt.Errorf("reading files base: %w", err)
	}
	const reservedHeaderBytes = 16 * 4
	if err := discardN(r, reservedHeaderBytes); err != nil {
		return header, fmt.Errorf("skipping reserved header: %w", err)
	}
	if header.numFiles, err = readUint32(r); err != nil {
		return header, fmt.Errorf("reading file count: %w", err)
	}
	return header, nil
}

func validatePackHeader(header packHeader) error {
	if header.formatVersion != packFormatVersion {
		return fmt.Errorf("unsupported PCK file version: %d", header.formatVersion)
	}
	if header.flags != 0 {
		return fmt.Errorf("unsupported pack flags: %#x", header.flags)
	}
	return nil
}

func printPackHeader(header packHeader) {
	fmt.Println("PCK file version:", header.formatVersion)
	fmt.Printf("Engine version: %d.%d.%d\n",
		header.engineVersion[0], header.engineVersion[1], header.engineVersion[2])
	if header.flags == 0 {
		fmt.Println("Flags: None")
	} else {
		fmt.Printf("Flags: %#x\n", header.flags)
	}
	fmt.Println("Number of files:", header.numFiles)
	fmt.Println()
}

func readFileTable(r io.Reader, numFiles uint32) ([]packEntry, error) {
	entries := make([]packEntry, 0, int(numFiles))
	for i := uint32(0); i < numFiles; i++ {
		entry, err := readPackEntry(r)
		if err != nil {
			return nil, fmt.Errorf("reading file entry %d/%d: %w", i+1, numFiles, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func readPackEntry(r io.Reader) (packEntry, error) {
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

	if padding := (4 - pathLen%4) % 4; padding > 0 {
		if err := discardN(r, int64(padding)); err != nil {
			return entry, fmt.Errorf("skipping path padding: %w", err)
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
	flags, err := readUint32(r)
	if err != nil {
		return entry, fmt.Errorf("reading file flags: %w", err)
	}
	if flags != 0 {
		return entry, fmt.Errorf("unsupported file flags %#x for %s", flags, entry.path)
	}
	return entry, nil
}

func printPackEntry(entry packEntry) {
	fmt.Println("File path:", entry.path)
	fmt.Println("File offset:", entry.offset)
	fmt.Println("File size:", entry.size)
	fmt.Printf("MD5 hash: %x\n", entry.md5)
	fmt.Println("File flags: None")
	fmt.Println()
}

func unpackEntries(file *os.File, filesBase uint64, entries []packEntry) error {
	for i, entry := range entries {
		fmt.Printf("[%d/%d] File path: %s\n", i+1, len(entries), entry.path)
		data, err := readPackEntryData(file, filesBase, entry)
		if err != nil {
			return fmt.Errorf("reading %s: %w", entry.path, err)
		}
		outputPath := exportPath(entry.path)
		if err := writeExportFile(outputPath, data); err != nil {
			return err
		}
		sum := md5.Sum(data)
		if !bytes.Equal(sum[:], entry.md5) {
			fmt.Printf("Warning: MD5 hash mismatch for file %s\n", outputPath)
		}
		if err := unpackDerivedResource(outputPath, data); err != nil {
			return err
		}
	}
	return nil
}

func readPackEntryData(file *os.File, filesBase uint64, entry packEntry) ([]byte, error) {
	if _, err := file.Seek(int64(filesBase+entry.offset), io.SeekStart); err != nil {
		return nil, err
	}
	data := make([]byte, entry.size)
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, err
	}
	return data, nil
}

func exportPath(packPath string) string {
	return filepath.Join(exportDir, strings.TrimPrefix(packPath, "res://"))
}

func writeExportFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating directory for %s: %w", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

func unpackDerivedResource(path string, data []byte) error {
	switch {
	case strings.HasSuffix(path, ".ctex"):
		return unpackImageResource(path, data)
	case strings.HasSuffix(path, ".mp3str"):
		return unpackMP3Resource(path, data)
	default:
		return nil
	}
}

func unpackImageResource(path string, data []byte) error {
	if len(data) < 4 || string(data[:4]) != gst2Magic {
		return nil
	}
	if len(data) < gst2HeaderSize {
		return fmt.Errorf("%s: truncated GST2 header", path)
	}

	fmt.Println("Unpacking GST2")
	version := uint32At(data, gst2VersionOffset)
	fmt.Println("Version:", version)
	if version != 1 {
		return fmt.Errorf("%s: unsupported GST2 version %d", path, version)
	}
	fmt.Println("Width:", uint32At(data, gst2WidthOffset))
	fmt.Println("Height:", uint32At(data, gst2HeightOffset))
	fmt.Println(dataFormatName(uint32At(data, gst2DataFormatOffset)))
	mipmapCount := uint32At(data, gst2MipmapCountOffset)
	fmt.Println("Mipmaps:", mipmapCount)

	offset := gst2HeaderSize
	for i := 0; i <= int(mipmapCount); i++ {
		if offset+4 > len(data) {
			return fmt.Errorf("%s: missing size for GST2 mipmap %d", path, i)
		}
		size := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		offset += 4
		if size > len(data)-offset {
			return fmt.Errorf("%s: GST2 mipmap %d exceeds file size", path, i)
		}
		fmt.Printf("Mipmap %d size: %d\n", i, size)
		if err := os.WriteFile(fmt.Sprintf("%s_%d", path, i), data[offset:offset+size], 0o644); err != nil {
			return fmt.Errorf("writing GST2 mipmap %d for %s: %w", i, path, err)
		}
		offset += size
	}
	return nil
}

func uint32At(data []byte, offset int) uint32 {
	return binary.LittleEndian.Uint32(data[offset : offset+4])
}

func dataFormatName(format uint32) string {
	switch format {
	case dataFormatImage:
		return "DATA_FORMAT_IMAGE"
	case dataFormatPng:
		return "DATA_FORMAT_PNG"
	case dataFormatWebp:
		return "DATA_FORMAT_WEBP"
	case dataFormatBasisUniversal:
		return "DATA_FORMAT_BASIS_UNIVERSAL"
	default:
		return fmt.Sprintf("DATA_FORMAT_UNKNOWN(%d)", format)
	}
}

func unpackMP3Resource(path string, data []byte) error {
	start, end, ok := mp3PayloadBounds(data)
	if !ok {
		fmt.Println("MP3 data not found")
		return nil
	}
	fmt.Println("Unpacking MP3STR")
	outputPath := strings.TrimSuffix(path, ".mp3str") + ".mp3"
	if err := os.WriteFile(outputPath, data[start:end], 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", outputPath, err)
	}
	return nil
}

func mp3PayloadBounds(data []byte) (start, end int, ok bool) {
	start = -1
	if idx := bytes.Index(data, id3Tag); idx >= 0 {
		start = idx
	}
	if idx := bytes.Index(data, mp3FrameSync); idx >= 0 && (start < 0 || idx < start) {
		start = idx
	}
	if start < 0 {
		return 0, 0, false
	}

	end = len(data)
	// The MP3 stream is a PackedByteArray in the Godot resource, so its
	// 4-byte length precedes the payload.
	if start >= 4 {
		size := uint64(binary.LittleEndian.Uint32(data[start-4 : start]))
		if payloadEnd := uint64(start) + size; size > 0 && payloadEnd <= uint64(len(data)) {
			end = int(payloadEnd)
		}
	}
	return start, end, true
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
