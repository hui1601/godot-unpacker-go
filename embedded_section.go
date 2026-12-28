package main

import (
	"encoding/binary"
	"os"
)

// findPlatformPckSection returns the file offset of the platform-specific
// embedded "pck" section used by Godot's OS::get_embedded_pck_offset().
func findPlatformPckSection(file *os.File, size uint64) (uint64, bool) {
	if offset, ok := elfPckSectionOffset(file, size); ok {
		return offset, true
	}
	if offset, ok := pePckSectionOffset(file, size); ok {
		return offset, true
	}
	return 0, false
}

func elfPckSectionOffset(file *os.File, size uint64) (uint64, bool) {
	header, err := readAtExact(file, 0, 64)
	if err != nil || string(header[:4]) != "\x7fELF" || header[5] != 1 {
		return 0, false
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
			return 0, false
		}
	case 1:
		shoff = uint64(binary.LittleEndian.Uint32(header[0x20:0x24]))
		shentsize = uint64(binary.LittleEndian.Uint16(header[0x2e:0x30]))
		shnum = uint64(binary.LittleEndian.Uint16(header[0x30:0x32]))
		shstrndx = uint64(binary.LittleEndian.Uint16(header[0x32:0x34]))
		if shentsize < 40 {
			return 0, false
		}
	default:
		return 0, false
	}
	if shoff == 0 || shnum == 0 || shnum > 4096 || shentsize > 1024 {
		return 0, false
	}
	tableLen := shnum * shentsize
	if shoff > size || tableLen > size-shoff {
		return 0, false
	}
	table, err := readAtExact(file, shoff, tableLen)
	if err != nil {
		return 0, false
	}

	sectionField := func(index uint64, offset int, width int) uint64 {
		base := index*shentsize + uint64(offset)
		if width == 8 {
			return binary.LittleEndian.Uint64(table[base : base+8])
		}
		return uint64(binary.LittleEndian.Uint32(table[base : base+4]))
	}

	var namesOffset, namesSize uint64
	if shstrndx < shnum {
		if is64 {
			namesOffset = sectionField(shstrndx, 24, 8)
			namesSize = sectionField(shstrndx, 32, 8)
		} else {
			namesOffset = sectionField(shstrndx, 16, 4)
			namesSize = sectionField(shstrndx, 20, 4)
		}
		if namesSize == 0 || namesSize > 16<<20 || namesOffset > size || namesSize > size-namesOffset {
			return 0, false
		}
	}
	var names []byte
	if namesSize > 0 {
		names, err = readAtExact(file, namesOffset, namesSize)
		if err != nil {
			return 0, false
		}
	}

	for i := uint64(0); i < shnum; i++ {
		nameIndex := uint64(binary.LittleEndian.Uint32(table[i*shentsize : i*shentsize+4]))
		if nameIndex >= uint64(len(names)) {
			continue
		}
		end := int(nameIndex)
		for end < len(names) && names[end] != 0 {
			end++
		}
		if string(names[nameIndex:end]) != "pck" {
			continue
		}
		var offset uint64
		if is64 {
			offset = sectionField(i, 24, 8)
		} else {
			offset = sectionField(i, 16, 4)
		}
		return offset, offset < size
	}
	return 0, false
}

func pePckSectionOffset(file *os.File, size uint64) (uint64, bool) {
	dosHeader, err := readAtExact(file, 0, 64)
	if err != nil || string(dosHeader[:2]) != "MZ" {
		return 0, false
	}
	peOffset := uint64(binary.LittleEndian.Uint32(dosHeader[0x3c:0x40]))
	if peOffset > size || peOffset+24 > size {
		return 0, false
	}
	coff, err := readAtExact(file, peOffset, 24)
	if err != nil || string(coff[:4]) != "PE\x00\x00" {
		return 0, false
	}
	numSections := uint64(binary.LittleEndian.Uint16(coff[6:8]))
	optionalHeaderSize := uint64(binary.LittleEndian.Uint16(coff[20:22]))
	if numSections == 0 || numSections > 1024 {
		return 0, false
	}
	tableOffset := peOffset + 24 + optionalHeaderSize
	tableLen := numSections * 40
	if tableOffset > size || tableLen > size-tableOffset {
		return 0, false
	}
	table, err := readAtExact(file, tableOffset, tableLen)
	if err != nil {
		return 0, false
	}
	for i := uint64(0); i < numSections; i++ {
		base := i * 40
		name := string(table[base : base+8])
		for j := 0; j < len(name); j++ {
			if name[j] == 0 {
				name = name[:j]
				break
			}
		}
		if name != "pck" {
			continue
		}
		pointer := uint64(binary.LittleEndian.Uint32(table[base+20 : base+24]))
		return pointer, pointer < size
	}
	return 0, false
}
