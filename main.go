package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	exportDir              = "export"
	envScriptEncryptionKey = "GODOT_SCRIPT_ENCRYPTION_KEY"
	envPCKKey              = "GODOT_PCK_KEY"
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

type cliOptions struct {
	pckPath string
	key     []byte
}

func main() {
	options, err := parseCLIOptions(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if err := unpackInput(options.pckPath, exportDir, options.key); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func parseCLIOptions(args []string) (cliOptions, error) {
	var keyText string
	flags := flag.NewFlagSet("godot-unpacker", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&keyText, "key", "", "PCK decryption key (64 hex characters or base64)")
	flags.StringVar(&keyText, "k", "", "alias for -key")
	if err := flags.Parse(args); err != nil {
		return cliOptions{}, fmt.Errorf("%w\nusage: godot-unpacker [-key <key>] <pck file>", err)
	}
	if flags.NArg() != 1 {
		return cliOptions{}, errors.New("usage: godot-unpacker [-key <key>] <pck file>")
	}

	if keyText == "" {
		keyText = os.Getenv(envScriptEncryptionKey)
	}
	if keyText == "" {
		keyText = os.Getenv(envPCKKey)
	}
	key, err := parseDecryptionKey(keyText)
	if err != nil {
		return cliOptions{}, err
	}
	return cliOptions{pckPath: flags.Arg(0), key: key}, nil
}

func exportPath(outputDir, packPath string) string {
	return filepath.Join(outputDir, strings.TrimPrefix(packPath, "res://"))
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

func removeExportedFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", path, err)
	}
	return nil
}

func unpackDerivedResource(path string, data []byte) error {
	switch {
	case strings.HasSuffix(path, ".ctex"):
		return unpackImageResource(path, data)
	case strings.HasSuffix(path, ".mp3str"):
		return unpackMP3Resource(path, data)
	case strings.HasSuffix(path, ".oggstr"):
		return unpackOggResource(path, ".oggstr", ".ogg", data)
	case strings.HasSuffix(path, ".ogvstr"):
		return unpackOggResource(path, ".ogvstr", ".ogv", data)
	case strings.HasSuffix(path, ".stex"):
		return unpackStreamTexture(path, data)
	case strings.HasSuffix(path, ".sample"):
		return unpackSampleResource(path, data)
	case strings.HasSuffix(path, ".tex"):
		return unpackTextureResource(path, data)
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
