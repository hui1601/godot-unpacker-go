package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
)

type resourceReader struct {
	data  []byte
	pos   int
	order binary.ByteOrder
}

func (r *resourceReader) remaining() int {
	return len(r.data) - r.pos
}

func (r *resourceReader) take(n int) ([]byte, error) {
	if n < 0 || n > r.remaining() {
		return nil, errors.New("unexpected end of binary resource")
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

func (r *resourceReader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return r.order.Uint32(b), nil
}

func (r *resourceReader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return r.order.Uint64(b), nil
}

func (r *resourceReader) ustring() (string, error) {
	n, err := r.u32()
	if err != nil {
		return "", err
	}
	if uint64(n) > uint64(r.remaining()) {
		return "", errors.New("invalid string length in binary resource")
	}
	b, err := r.take(int(n))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\x00"), nil
}

type binaryResourceHeader struct {
	verMajor        uint32
	realIsDouble    bool
	stringTable     []string
	internalOffsets []uint64
	reader          *resourceReader
}

func openBinaryResource(data []byte) (binaryResourceHeader, error) {
	var header binaryResourceHeader
	r := &resourceReader{data: data, order: binary.LittleEndian}
	magic, err := r.take(4)
	if err != nil {
		return header, err
	}
	switch string(magic) {
	case "RSRC":
	case "RSCC":
		return header, errors.New("compressed binary resources are not supported")
	default:
		return header, errors.New("not a Godot binary resource")
	}

	bigEndian, err := r.u32()
	if err != nil {
		return header, err
	}
	useReal64, err := r.u32()
	if err != nil {
		return header, err
	}
	if bigEndian != 0 {
		r.order = binary.BigEndian
	}
	header.verMajor, err = r.u32()
	if err != nil {
		return header, err
	}
	if _, err := r.u32(); err != nil { // ver_minor
		return header, err
	}
	if _, err := r.u32(); err != nil { // ver_format
		return header, err
	}
	if _, err := r.ustring(); err != nil { // resource type
		return header, err
	}
	if _, err := r.u64(); err != nil { // importmd_ofs
		return header, err
	}

	header.realIsDouble = useReal64 != 0
	if header.verMajor >= 4 {
		flags, err := r.u32()
		if err != nil {
			return header, err
		}
		if _, err := r.take(8); err != nil { // uid
			return header, err
		}
		if flags&8 != 0 {
			if _, err := r.ustring(); err != nil { // script class
				return header, err
			}
		}
		header.realIsDouble = flags&4 != 0
		if _, err := r.take(11 * 4); err != nil { // reserved
			return header, err
		}
		header.stringTable, err = readResourceStringTable(r)
		if err != nil {
			return header, err
		}
		extCount, err := r.u32()
		if err != nil {
			return header, err
		}
		for range extCount {
			if _, err := r.ustring(); err != nil {
				return header, err
			}
			if _, err := r.ustring(); err != nil {
				return header, err
			}
			if flags&2 != 0 {
				if _, err := r.take(8); err != nil {
					return header, err
				}
			}
		}
		header.internalOffsets, err = readInternalResources(r)
		if err != nil {
			return header, err
		}
	} else {
		if _, err := r.take(14 * 4); err != nil { // reserved
			return header, err
		}
		header.stringTable, err = readResourceStringTable(r)
		if err != nil {
			return header, err
		}
		extCount, err := r.u32()
		if err != nil {
			return header, err
		}
		for range extCount {
			if _, err := r.ustring(); err != nil {
				return header, err
			}
			if _, err := r.ustring(); err != nil {
				return header, err
			}
		}
		header.internalOffsets, err = readInternalResources(r)
		if err != nil {
			return header, err
		}
	}

	if len(header.internalOffsets) > 0 {
		offset := header.internalOffsets[0]
		if offset == 0 || offset > uint64(len(data)) {
			return header, errors.New("invalid main resource offset")
		}
		r.pos = int(offset)
	}
	header.reader = r
	return header, nil
}

func readResourceStringTable(r *resourceReader) ([]string, error) {
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	table := make([]string, count)
	for i := range table {
		s, err := r.ustring()
		if err != nil {
			return nil, err
		}
		table[i] = s
	}
	return table, nil
}

func readInternalResources(r *resourceReader) ([]uint64, error) {
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	offsets := make([]uint64, 0, count)
	for range count {
		if _, err := r.ustring(); err != nil {
			return nil, err
		}
		offset, err := r.u64()
		if err != nil {
			return nil, err
		}
		offsets = append(offsets, offset)
	}
	return offsets, nil
}

type sampleResource struct {
	data    []byte
	format  int32
	mixRate int32
	stereo  bool
	hasData bool
	hasRate bool
	hasFmt  bool
}

func unpackSampleResource(path string, raw []byte) error {
	sample, err := parseSampleResource(raw)
	if err != nil {
		fmt.Printf("Skipping sample resource %s: %v\n", path, err)
		return nil
	}
	if !sample.hasData {
		fmt.Printf("Skipping sample resource %s: no audio data\n", path)
		return nil
	}
	wav, err := sample.toWAV()
	if err != nil {
		fmt.Printf("Skipping sample resource %s: %v\n", path, err)
		return nil
	}
	outputPath := strings.TrimSuffix(path, ".sample") + ".wav"
	if err := os.WriteFile(outputPath, wav, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", outputPath, err)
	}
	return nil
}

func parseSampleResource(data []byte) (sampleResource, error) {
	var sample sampleResource
	header, err := openBinaryResource(data)
	if err != nil {
		return sample, err
	}
	r := header.reader
	if _, err := r.ustring(); err != nil { // resource type
		return sample, err
	}
	propertyCount, err := r.u32()
	if err != nil {
		return sample, err
	}
	for range propertyCount {
		nameIndex, err := r.u32()
		if err != nil {
			return sample, err
		}
		if int(nameIndex) >= len(header.stringTable) {
			return sample, errors.New("invalid property name index")
		}
		name := header.stringTable[nameIndex]
		variantType, err := r.u32()
		if err != nil {
			return sample, err
		}
		switch variantType {
		case 1: // NIL
		case 2: // BOOL
			value, err := r.u32()
			if err != nil {
				return sample, err
			}
			if name == "stereo" {
				sample.stereo = value != 0
			}
		case 3: // INT
			value, err := r.u32()
			if err != nil {
				return sample, err
			}
			switch name {
			case "format":
				sample.format = int32(value)
				sample.hasFmt = true
			case "mix_rate":
				sample.mixRate = int32(value)
				sample.hasRate = true
			}
		case 4: // FLOAT/REAL
			width := 4
			if header.realIsDouble {
				width = 8
			}
			if _, err := r.take(width); err != nil {
				return sample, err
			}
		case 5: // STRING
			if _, err := r.ustring(); err != nil {
				return sample, err
			}
		case 31: // PACKED_BYTE_ARRAY / RAW_ARRAY
			size, err := r.u32()
			if err != nil {
				return sample, err
			}
			if uint64(size) > uint64(r.remaining()) {
				return sample, errors.New("invalid byte array length in binary resource")
			}
			payload, err := r.take(int(size))
			if err != nil {
				return sample, err
			}
			padding := (4 - size%4) % 4
			if _, err := r.take(int(padding)); err != nil {
				return sample, err
			}
			if name == "data" {
				sample.data = append([]byte(nil), payload...)
				sample.hasData = true
			}
		case 24: // OBJECT
			objectType, err := r.u32()
			if err != nil {
				return sample, err
			}
			switch objectType {
			case 0: // empty
			case 1: // external resource (legacy)
				if _, err := r.ustring(); err != nil {
					return sample, err
				}
				if _, err := r.ustring(); err != nil {
					return sample, err
				}
			case 2, 3: // internal/external index
				if _, err := r.u32(); err != nil {
					return sample, err
				}
			default:
				return sample, fmt.Errorf("unsupported object encoding %d", objectType)
			}
		case 40, 41: // INT64 / DOUBLE
			if _, err := r.take(8); err != nil {
				return sample, err
			}
		default:
			return sample, fmt.Errorf("unsupported property type %d", variantType)
		}
	}
	if !sample.hasFmt {
		sample.format = 0
	}
	if !sample.hasRate {
		sample.mixRate = 44100
	}
	return sample, nil
}

func (s sampleResource) toWAV() ([]byte, error) {
	var bytesPerSample int
	switch s.format {
	case 0:
		bytesPerSample = 1
	case 1:
		bytesPerSample = 2
	default:
		return nil, fmt.Errorf("unsupported sample format %d", s.format)
	}
	if s.mixRate <= 0 {
		return nil, fmt.Errorf("invalid sample rate %d", s.mixRate)
	}
	channels := 1
	if s.stereo {
		channels = 2
	}
	pcm := s.data
	if s.format == 0 {
		pcm = make([]byte, len(s.data))
		for i, b := range s.data {
			pcm[i] = b + 128
		}
	}

	out := make([]byte, 0, 44+len(pcm))
	out = append(out, "RIFF"...)
	out = binary.LittleEndian.AppendUint32(out, uint32(36+len(pcm)))
	out = append(out, "WAVE"...)
	out = append(out, "fmt "...)
	out = binary.LittleEndian.AppendUint32(out, 16)
	out = binary.LittleEndian.AppendUint16(out, 1) // PCM
	out = binary.LittleEndian.AppendUint16(out, uint16(channels))
	out = binary.LittleEndian.AppendUint32(out, uint32(s.mixRate))
	out = binary.LittleEndian.AppendUint32(out, uint32(int(s.mixRate)*channels*bytesPerSample))
	out = binary.LittleEndian.AppendUint16(out, uint16(channels*bytesPerSample))
	out = binary.LittleEndian.AppendUint16(out, uint16(bytesPerSample*8))
	out = append(out, "data"...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(pcm)))
	out = append(out, pcm...)
	return out, nil
}
