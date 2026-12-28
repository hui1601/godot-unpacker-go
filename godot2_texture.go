package main

import (
	"bytes"
	"fmt"
	"os"
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// unpackTextureResource extracts the embedded image from Godot 2 .tex
// ImageTexture binary resources.
func unpackTextureResource(path string, data []byte) error {
	if len(data) < 4 || string(data[:4]) != "RSRC" {
		return nil
	}
	header, err := openBinaryResource(data)
	if err != nil {
		fmt.Printf("Skipping texture resource %s: %v\n", path, err)
		return nil
	}
	r := header.reader
	if _, err := r.ustring(); err != nil { // resource type
		return nil
	}
	propertyCount, err := r.u32()
	if err != nil {
		return nil
	}
	for range propertyCount {
		nameIndex, err := r.u32()
		if err != nil {
			return nil
		}
		if int(nameIndex) >= len(header.stringTable) {
			return nil
		}
		name := header.stringTable[nameIndex]
		variantType, err := r.u32()
		if err != nil {
			return nil
		}
		switch variantType {
		case 1: // NIL
		case 2, 3: // BOOL / INT
			if _, err := r.take(4); err != nil {
				return nil
			}
		case 4: // REAL
			width := 4
			if header.realIsDouble {
				width = 8
			}
			if _, err := r.take(width); err != nil {
				return nil
			}
		case 5: // STRING
			if _, err := r.ustring(); err != nil {
				return nil
			}
		case 10: // VECTOR2
			width := 8
			if header.realIsDouble {
				width = 16
			}
			if _, err := r.take(width); err != nil {
				return nil
			}
		case 21: // IMAGE (Godot 2)
			if name != "image" {
				return nil
			}
			if err := unpackLegacyImageVariant(path, r); err != nil {
				fmt.Printf("Skipping texture resource %s: %v\n", path, err)
			}
			return nil
		case 24: // OBJECT
			objectType, err := r.u32()
			if err != nil {
				return nil
			}
			switch objectType {
			case 0:
			case 1:
				if _, err := r.ustring(); err != nil {
					return nil
				}
				if _, err := r.ustring(); err != nil {
					return nil
				}
			case 2, 3:
				if _, err := r.take(4); err != nil {
					return nil
				}
			default:
				return nil
			}
		case 31: // RAW_ARRAY
			size, err := r.u32()
			if err != nil {
				return nil
			}
			if _, err := r.take(int(size)); err != nil {
				return nil
			}
			padding := (4 - size%4) % 4
			if _, err := r.take(int(padding)); err != nil {
				return nil
			}
		default:
			fmt.Printf("Skipping texture resource %s: unsupported property type %d\n", path, variantType)
			return nil
		}
	}
	return nil
}

func unpackLegacyImageVariant(path string, r *resourceReader) error {
	encoding, err := r.u32()
	if err != nil {
		return err
	}
	switch encoding {
	case 0: // empty
		return nil
	case 1: // raw
		width, err := r.u32()
		if err != nil {
			return err
		}
		height, err := r.u32()
		if err != nil {
			return err
		}
		if _, err := r.u32(); err != nil { // mipmaps
			return err
		}
		format, err := r.u32()
		if err != nil {
			return err
		}
		size, err := r.u32()
		if err != nil {
			return err
		}
		if uint64(size) > uint64(r.remaining()) {
			return fmt.Errorf("invalid image data length %d", size)
		}
		payload, err := r.take(int(size))
		if err != nil {
			return err
		}
		padding := (4 - size%4) % 4
		if _, err := r.take(int(padding)); err != nil {
			return err
		}

		var mappedFormat uint32
		switch format {
		case 0, 1: // grayscale, intensity
			mappedFormat = 0
		case 2: // grayscale alpha
			mappedFormat = 1
		case 3: // RGB
			mappedFormat = 4
		case 4: // RGBA
			mappedFormat = 5
		default:
			return fmt.Errorf("unsupported Godot 2 image format %d", format)
		}
		return writeDecodedImage(path, 0, mappedFormat, width, height, payload)

	case 2, 3: // lossless (PNG/WebP) or lossy (WebP)
		size, err := r.u32()
		if err != nil {
			return err
		}
		if uint64(size) > uint64(r.remaining()) {
			return fmt.Errorf("invalid compressed image length %d", size)
		}
		payload, err := r.take(int(size))
		if err != nil {
			return err
		}
		padding := (4 - size%4) % 4
		if _, err := r.take(int(padding)); err != nil {
			return err
		}
		ext := ".img"
		switch {
		case bytes.HasPrefix(payload, pngSignature):
			ext = ".png"
		case len(payload) >= 12 && string(payload[:4]) == "RIFF" && string(payload[8:12]) == "WEBP":
			ext = ".webp"
		}
		outputPath := fmt.Sprintf("%s_0%s", path, ext)
		if err := os.WriteFile(outputPath, payload, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", outputPath, err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported Godot 2 image encoding %d", encoding)
	}
}
