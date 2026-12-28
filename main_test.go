package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMP3PayloadBounds(t *testing.T) {
	payload := []byte("ID3\x04payload")
	withLength := make([]byte, 8+len(payload)+4)
	binary.LittleEndian.PutUint32(withLength[4:8], uint32(len(payload)))
	copy(withLength[8:], payload)

	tests := []struct {
		name      string
		data      []byte
		wantStart int
		wantEnd   int
		wantOK    bool
	}{
		{name: "length prefix", data: withLength, wantStart: 8, wantEnd: 8 + len(payload), wantOK: true},
		{name: "sync at start", data: []byte{0xff, 0xfb, 0x90, 0x64}, wantStart: 0, wantEnd: 4, wantOK: true},
		{name: "no mp3 data", data: []byte("RSRCdata"), wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end, ok := mp3PayloadBounds(tt.data)
			if ok != tt.wantOK || start != tt.wantStart || end != tt.wantEnd {
				t.Fatalf("mp3PayloadBounds() = (%d, %d, %t), want (%d, %d, %t)",
					start, end, ok, tt.wantStart, tt.wantEnd, tt.wantOK)
			}
		})
	}
}

func TestUnpackMP3Resource(t *testing.T) {
	dir := t.TempDir()
	resourcePath := filepath.Join(dir, "sound.mp3str")
	payload := []byte("ID3\x04fake-mp3-data")
	data := make([]byte, 8+len(payload)+4)
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(payload)))
	copy(data[8:], payload)
	copy(data[8+len(payload):], []byte("junk"))

	if err := unpackMP3Resource(resourcePath, data); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "sound.mp3"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("extracted %q, want %q", got, payload)
	}
}

func TestUnpackImageResourceWithMipmaps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "texture.ctex")
	data := make([]byte, gst2HeaderSize)
	copy(data, gst2Magic)
	binary.LittleEndian.PutUint32(data[gst2VersionOffset:], 1)
	binary.LittleEndian.PutUint32(data[gst2WidthOffset:], 4)
	binary.LittleEndian.PutUint32(data[gst2HeightOffset:], 4)
	binary.LittleEndian.PutUint32(data[gst2DataFormatOffset:], dataFormatImage)
	binary.LittleEndian.PutUint32(data[gst2MipmapCountOffset:], 1)

	chunks := [][]byte{[]byte("base"), []byte("small")}
	for _, chunk := range chunks {
		size := make([]byte, 4)
		binary.LittleEndian.PutUint32(size, uint32(len(chunk)))
		data = append(data, size...)
		data = append(data, chunk...)
	}

	if err := unpackImageResource(path, data); err != nil {
		t.Fatal(err)
	}
	for i, want := range chunks {
		got, err := os.ReadFile(fmt.Sprintf("%s_%d", path, i))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("mipmap %d = %q, want %q", i, got, want)
		}
	}
}
