package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func unpackInput(inputPath, outputDir string, key []byte) error {
	if isZipFile(inputPath) {
		return unpackZipContainer(inputPath, outputDir, key)
	}
	return unpackPackWithKey(inputPath, outputDir, key)
}

func isZipFile(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()

	var signature [4]byte
	if _, err := io.ReadFull(file, signature[:]); err != nil {
		return false
	}
	return string(signature[:]) == "PK\x03\x04" ||
		string(signature[:]) == "PK\x05\x06" ||
		string(signature[:]) == "PK\x07\x08"
}

func unpackZipContainer(zipPath, outputDir string, key []byte) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("opening zip container: %w", err)
	}
	defer reader.Close()

	if pckEntry := findPackEntry(reader.File); pckEntry != nil {
		return unpackPackFromZip(reader.File, pckEntry, outputDir, key)
	}

	for _, entry := range reader.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		outputPath, err := safeZipPath(outputDir, entry.Name)
		if err != nil {
			return err
		}
		data, err := readZipEntry(entry)
		if err != nil {
			return err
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

func findPackEntry(entries []*zip.File) *zip.File {
	var sparse *zip.File
	for _, entry := range entries {
		if entry.FileInfo().IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name)
		if strings.HasSuffix(name, ".pck") {
			return entry
		}
		if sparse == nil && strings.HasSuffix(name, ".sparsepck") {
			sparse = entry
		}
	}
	return sparse
}

func unpackPackFromZip(entries []*zip.File, pckEntry *zip.File, outputDir string, key []byte) error {
	parentDir := filepath.Dir(filepath.Clean(outputDir))
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("creating output parent directory: %w", err)
	}
	tempDir, err := os.MkdirTemp(parentDir, ".godot-unpacker-*")
	if err != nil {
		return fmt.Errorf("creating temporary directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	for _, entry := range entries {
		if entry.FileInfo().IsDir() {
			continue
		}
		outputPath, err := safeZipPath(tempDir, entry.Name)
		if err != nil {
			return err
		}
		if err := extractZipEntry(entry, outputPath); err != nil {
			return err
		}
	}

	pckPath, err := safeZipPath(tempDir, pckEntry.Name)
	if err != nil {
		return err
	}
	return unpackPackWithKey(pckPath, outputDir, key)
}

func safeZipPath(baseDir, name string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(name))
	if cleaned == "." || filepath.IsAbs(cleaned) || cleaned == ".." ||
		strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid zip entry path %q", name)
	}
	return filepath.Join(baseDir, cleaned), nil
}

func readZipEntry(entry *zip.File) ([]byte, error) {
	reader, err := entry.Open()
	if err != nil {
		return nil, fmt.Errorf("opening zip entry %s: %w", entry.Name, err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("reading zip entry %s: %w", entry.Name, err)
	}
	return data, nil
}

func extractZipEntry(entry *zip.File, outputPath string) error {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return fmt.Errorf("creating directory for %s: %w", outputPath, err)
	}
	reader, err := entry.Open()
	if err != nil {
		return fmt.Errorf("opening zip entry %s: %w", entry.Name, err)
	}
	defer reader.Close()

	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("creating %s: %w", outputPath, err)
	}
	if _, err := io.Copy(output, reader); err != nil {
		output.Close()
		return fmt.Errorf("extracting zip entry %s: %w", entry.Name, err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", outputPath, err)
	}
	return nil
}
