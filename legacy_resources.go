package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"
	"strings"
)

const (
	stexFormatMask      = (1 << 20) - 1
	stexFormatBitPng    = 1 << 20
	stexFormatBitWebp   = 1 << 21
	stexFormatBitStream = 1 << 22
	stexFormatBitMipmap = 1 << 23
)

var oggPageMagic = []byte("OggS")

func unpackOggResource(path, inputExtension, outputExtension string, data []byte) error {
	start := bytes.Index(data, oggPageMagic)
	if start < 0 {
		fmt.Println("Ogg data not found")
		return nil
	}
	end := len(data)
	if start >= 4 {
		size := uint64(binary.LittleEndian.Uint32(data[start-4 : start]))
		if size > 0 && uint64(start)+size <= uint64(len(data)) {
			end = start + int(size)
		}
	}
	outputPath := strings.TrimSuffix(path, inputExtension) + outputExtension
	if err := os.WriteFile(outputPath, data[start:end], 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", outputPath, err)
	}
	return nil
}

func unpackStreamTexture(path string, data []byte) error {
	if len(data) < 4 {
		return nil
	}
	switch string(data[:4]) {
	case "GDST":
		return unpackGDST(path, data)
	case "GSTF":
		return unpackGSTF(path, data)
	default:
		return nil
	}
}

func unpackGDST(path string, data []byte) error {
	const headerSize = 20
	if len(data) < headerSize {
		return fmt.Errorf("%s: truncated GDST header", path)
	}
	fmt.Println("Unpacking GDST")

	width := uint32(binary.LittleEndian.Uint16(data[4:6]))
	height := uint32(binary.LittleEndian.Uint16(data[8:10]))
	df := binary.LittleEndian.Uint32(data[16:20])
	fmt.Println("Width:", width)
	fmt.Println("Height:", height)

	if df&(stexFormatBitPng|stexFormatBitWebp) != 0 {
		if len(data) < headerSize+4 {
			return fmt.Errorf("%s: truncated GDST mipmap table", path)
		}
		mipmapCount := binary.LittleEndian.Uint32(data[headerSize : headerSize+4])
		offset := headerSize + 4
		ext := ".png"
		if df&stexFormatBitWebp != 0 {
			ext = ".webp"
		}
		for i := uint32(0); i < mipmapCount; i++ {
			if offset+4 > len(data) {
				return fmt.Errorf("%s: missing size for GDST mipmap %d", path, i)
			}
			size := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
			offset += 4
			if size < 0 || size > len(data)-offset {
				return fmt.Errorf("%s: GDST mipmap %d exceeds file size", path, i)
			}
			outputPath := fmt.Sprintf("%s_%d%s", path, i, ext)
			if err := os.WriteFile(outputPath, data[offset:offset+size], 0o644); err != nil {
				return fmt.Errorf("writing GDST mipmap %d for %s: %w", i, path, err)
			}
			offset += size
		}
		return nil
	}

	format := df & stexFormatMask
	if err := writeDecodedImage(path, 0, format, width, height, data[headerSize:]); err != nil {
		fmt.Printf("Skipping unsupported GDST image format %d for %s: %v\n", format, path, err)
	}
	return nil
}

func unpackGSTF(path string, data []byte) error {
	const fixedHeaderSize = 28
	const mipEntrySize = 8
	if len(data) < fixedHeaderSize {
		return fmt.Errorf("%s: truncated GSTF header", path)
	}
	version := binary.LittleEndian.Uint32(data[4:8])
	if version > 1 {
		return fmt.Errorf("%s: unsupported GSTF version %d", path, version)
	}
	fmt.Println("Unpacking GSTF")
	width := binary.LittleEndian.Uint32(data[8:12])
	height := binary.LittleEndian.Uint32(data[12:16])
	format := binary.LittleEndian.Uint32(data[20:24])
	numMipmaps := binary.LittleEndian.Uint32(data[24:28])
	if numMipmaps > 16 {
		return fmt.Errorf("%s: invalid GSTF mipmap count %d", path, numMipmaps)
	}
	fmt.Println("Width:", width)
	fmt.Println("Height:", height)

	mipTableEnd := fixedHeaderSize + int(numMipmaps+1)*mipEntrySize
	headerEnd := mipTableEnd + 16 // flags, streaming min/max, reserved
	if headerEnd > len(data) {
		return fmt.Errorf("%s: truncated GSTF mipmap table", path)
	}
	mipData := data[headerEnd:]
	for i := uint32(0); i <= numMipmaps; i++ {
		entry := fixedHeaderSize + int(i)*mipEntrySize
		mipOffset := binary.LittleEndian.Uint32(data[entry : entry+4])
		mipSize := binary.LittleEndian.Uint32(data[entry+4 : entry+8])
		if uint64(mipOffset)+uint64(mipSize) > uint64(len(mipData)) {
			return fmt.Errorf("%s: GSTF mipmap %d exceeds file size", path, i)
		}
		mipWidth := max(1, width>>i)
		mipHeight := max(1, height>>i)
		if err := writeDecodedImage(path, int(i), format, mipWidth, mipHeight, mipData[mipOffset:mipOffset+mipSize]); err != nil {
			fmt.Printf("Skipping unsupported GSTF image format %d for %s: %v\n", format, path, err)
			break
		}
	}
	return nil
}

func writeDecodedImage(path string, mipmap int, format, width, height uint32, payload []byte) error {
	img, err := decodeUncompressedImage(format, int(width), int(height), payload)
	if err != nil {
		return err
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		return err
	}
	outputPath := fmt.Sprintf("%s_%d.png", path, mipmap)
	if err := os.WriteFile(outputPath, encoded.Bytes(), 0o644); err != nil {
		return fmt.Errorf("writing decoded image %s: %w", outputPath, err)
	}
	return nil
}

func decodeUncompressedImage(format uint32, width, height int, data []byte) (image.Image, error) {
	if width <= 0 || height <= 0 || width > 16384 || height > 16384 {
		return nil, fmt.Errorf("invalid image dimensions %dx%d", width, height)
	}
	pixels := uint64(width) * uint64(height)
	switch format {
	case 0: // L8
		if uint64(len(data)) < pixels {
			return nil, fmt.Errorf("truncated L8 image data")
		}
		img := image.NewGray(image.Rect(0, 0, width, height))
		copy(img.Pix, data[:pixels])
		return img, nil
	case 1: // LA8
		if uint64(len(data)) < pixels*2 {
			return nil, fmt.Errorf("truncated LA8 image data")
		}
		img := image.NewNRGBA(image.Rect(0, 0, width, height))
		for i := range pixels {
			l := data[i*2]
			img.Pix[i*4+0] = l
			img.Pix[i*4+1] = l
			img.Pix[i*4+2] = l
			img.Pix[i*4+3] = data[i*2+1]
		}
		return img, nil
	case 2: // R8
		if uint64(len(data)) < pixels {
			return nil, fmt.Errorf("truncated R8 image data")
		}
		img := image.NewNRGBA(image.Rect(0, 0, width, height))
		for i := range pixels {
			img.Pix[i*4+0] = data[i]
			img.Pix[i*4+3] = 255
		}
		return img, nil
	case 3: // RG8
		if uint64(len(data)) < pixels*2 {
			return nil, fmt.Errorf("truncated RG8 image data")
		}
		img := image.NewNRGBA(image.Rect(0, 0, width, height))
		for i := range pixels {
			img.Pix[i*4+0] = data[i*2]
			img.Pix[i*4+1] = data[i*2+1]
			img.Pix[i*4+3] = 255
		}
		return img, nil
	case 4: // RGB8
		if uint64(len(data)) < pixels*3 {
			return nil, fmt.Errorf("truncated RGB8 image data")
		}
		img := image.NewNRGBA(image.Rect(0, 0, width, height))
		for i := range pixels {
			img.Pix[i*4+0] = data[i*3]
			img.Pix[i*4+1] = data[i*3+1]
			img.Pix[i*4+2] = data[i*3+2]
			img.Pix[i*4+3] = 255
		}
		return img, nil
	case 5: // RGBA8
		if uint64(len(data)) < pixels*4 {
			return nil, fmt.Errorf("truncated RGBA8 image data")
		}
		img := image.NewNRGBA(image.Rect(0, 0, width, height))
		copy(img.Pix, data[:pixels*4])
		return img, nil
	default:
		return nil, fmt.Errorf("unsupported image format %d", format)
	}
}
