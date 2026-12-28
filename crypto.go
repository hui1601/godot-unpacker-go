package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	decryptionKeySize        = 32
	aesBlockSize             = 16
	godotEncryptedHeaderSize = 16 + 8 + 16 // MD5 + plaintext length + IV
)

// parseDecryptionKey accepts Godot's 64-character hex key or a base64-encoded
// 32-byte key. An empty string means no key.
func parseDecryptionKey(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	hexText := strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
	if len(hexText) == decryptionKeySize*2 {
		if key, err := hex.DecodeString(hexText); err == nil && len(key) == decryptionKeySize {
			return key, nil
		}
	}
	if key, err := base64.StdEncoding.DecodeString(text); err == nil && len(key) == decryptionKeySize {
		return key, nil
	}
	if key, err := base64.RawStdEncoding.DecodeString(text); err == nil && len(key) == decryptionKeySize {
		return key, nil
	}
	return nil, errors.New("decryption key must be 32 bytes (64 hex characters or base64)")
}

func paddedAESLength(length uint64) (uint64, error) {
	if length > math.MaxUint64-(aesBlockSize-1) {
		return 0, errors.New("invalid encrypted data length")
	}
	remainder := length % aesBlockSize
	if remainder == 0 {
		return length, nil
	}
	return length + (aesBlockSize - remainder), nil
}

// decryptGodotEncrypted decrypts a Godot FileAccessEncrypted payload in the
// PCK stream format: MD5 + uint64 plaintext length + IV + AES-256-CFB data.
// The PCK streams omit the optional "GDEC" magic prefix.
func decryptGodotEncrypted(header, ciphertext, key []byte, expectedPlaintextLength *uint64) ([]byte, error) {
	if len(key) != decryptionKeySize {
		return nil, errors.New("decryption key must be 32 bytes")
	}
	if len(header) != godotEncryptedHeaderSize {
		return nil, errors.New("invalid encrypted header size")
	}

	length := binary.LittleEndian.Uint64(header[16:24])
	if expectedPlaintextLength != nil && length != *expectedPlaintextLength {
		return nil, fmt.Errorf("encrypted data length %d does not match packed size %d", length, *expectedPlaintextLength)
	}
	paddedLength, err := paddedAESLength(length)
	if err != nil {
		return nil, err
	}
	if uint64(len(ciphertext)) < paddedLength {
		return nil, errors.New("encrypted data is truncated")
	}

	paddedLen := int(paddedLength)
	plaintext := make([]byte, paddedLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	cipher.NewCFBDecrypter(block, header[24:40]).XORKeyStream(plaintext, ciphertext[:paddedLen])
	plaintext = plaintext[:int(length)]

	sum := md5.Sum(plaintext)
	if !bytes.Equal(sum[:], header[:16]) {
		return nil, errors.New("decryption failed: MD5 mismatch (wrong key or corrupt data)")
	}
	return plaintext, nil
}

func readGodotEncryptedParts(r io.Reader, expectedPlaintextLength *uint64, maxPlaintextLength uint64) (header, ciphertext []byte, err error) {
	header = make([]byte, godotEncryptedHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, nil, fmt.Errorf("reading encrypted header: %w", err)
	}

	length := binary.LittleEndian.Uint64(header[16:24])
	if expectedPlaintextLength != nil && length != *expectedPlaintextLength {
		return nil, nil, fmt.Errorf("encrypted data length %d does not match packed size %d", length, *expectedPlaintextLength)
	}
	if maxPlaintextLength != 0 && length > maxPlaintextLength {
		return nil, nil, errors.New("encrypted data is larger than allowed")
	}
	paddedLength, err := paddedAESLength(length)
	if err != nil {
		return nil, nil, err
	}
	ciphertext = make([]byte, paddedLength)
	if _, err := io.ReadFull(r, ciphertext); err != nil {
		return nil, nil, fmt.Errorf("reading encrypted data: %w", err)
	}
	return header, ciphertext, nil
}

func splitGodotEncryptedParts(data []byte, expectedPlaintextLength *uint64) (header, ciphertext []byte, err error) {
	if len(data) < godotEncryptedHeaderSize {
		return nil, nil, errors.New("encrypted data is truncated")
	}
	header = data[:godotEncryptedHeaderSize]
	length := binary.LittleEndian.Uint64(header[16:24])
	if expectedPlaintextLength != nil && length != *expectedPlaintextLength {
		return nil, nil, fmt.Errorf("encrypted data length %d does not match packed size %d", length, *expectedPlaintextLength)
	}
	paddedLength, err := paddedAESLength(length)
	if err != nil {
		return nil, nil, err
	}
	if paddedLength > uint64(len(data)-godotEncryptedHeaderSize) {
		return nil, nil, errors.New("encrypted data is truncated")
	}
	ciphertext = data[godotEncryptedHeaderSize : godotEncryptedHeaderSize+int(paddedLength)]
	return header, ciphertext, nil
}

func readGodotEncryptedStream(r io.Reader, key []byte, expectedPlaintextLength *uint64, maxPlaintextLength uint64) ([]byte, error) {
	if len(key) != decryptionKeySize {
		return nil, errors.New("decryption key must be 32 bytes")
	}
	header, ciphertext, err := readGodotEncryptedParts(r, expectedPlaintextLength, maxPlaintextLength)
	if err != nil {
		return nil, err
	}
	return decryptGodotEncrypted(header, ciphertext, key, expectedPlaintextLength)
}

func decryptGodotEncryptedBytes(data, key []byte, expectedPlaintextLength uint64) ([]byte, error) {
	header, ciphertext, err := splitGodotEncryptedParts(data, &expectedPlaintextLength)
	if err != nil {
		return nil, err
	}
	return decryptGodotEncrypted(header, ciphertext, key, &expectedPlaintextLength)
}

func encryptGodotEncrypted(plaintext, key []byte) ([]byte, error) {
	if len(key) != decryptionKeySize {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	digest := md5.Sum(plaintext)
	var out bytes.Buffer
	if err := writeGodotEncryptedStream(&out, bytes.NewReader(plaintext), uint64(len(plaintext)), digest[:], key); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// writeGodotEncryptedStream writes the PCK FileAccessEncrypted stream format:
// MD5 + uint64 plaintext length + IV + AES-256-CFB ciphertext padded to 16 bytes.
func writeGodotEncryptedStream(w io.Writer, r io.Reader, plaintextLength uint64, digest, key []byte) error {
	if len(key) != decryptionKeySize {
		return errors.New("encryption key must be 32 bytes")
	}
	if len(digest) != md5.Size {
		return errors.New("invalid plaintext digest")
	}
	paddedLength, err := paddedAESLength(plaintextLength)
	if err != nil {
		return err
	}
	iv := make([]byte, aesBlockSize)
	if _, err := rand.Read(iv); err != nil {
		return fmt.Errorf("generating encryption IV: %w", err)
	}

	header := make([]byte, 0, godotEncryptedHeaderSize)
	header = append(header, digest...)
	header = binary.LittleEndian.AppendUint64(header, plaintextLength)
	header = append(header, iv...)
	if err := writeAll(w, header); err != nil {
		return fmt.Errorf("writing encrypted header: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	stream := cipher.NewCFBEncrypter(block, iv)
	plainBuf := make([]byte, 32*1024)
	cipherBuf := make([]byte, len(plainBuf))
	remaining := plaintextLength
	for remaining > 0 {
		chunk := len(plainBuf)
		if uint64(chunk) > remaining {
			chunk = int(remaining)
		}
		if _, err := io.ReadFull(r, plainBuf[:chunk]); err != nil {
			return fmt.Errorf("reading plaintext for encryption: %w", err)
		}
		stream.XORKeyStream(cipherBuf[:chunk], plainBuf[:chunk])
		if err := writeAll(w, cipherBuf[:chunk]); err != nil {
			return fmt.Errorf("writing encrypted data: %w", err)
		}
		remaining -= uint64(chunk)
	}

	padding := int(paddedLength - plaintextLength)
	if padding > 0 {
		zeros := make([]byte, padding)
		stream.XORKeyStream(cipherBuf[:padding], zeros)
		if err := writeAll(w, cipherBuf[:padding]); err != nil {
			return fmt.Errorf("writing encrypted padding: %w", err)
		}
	}
	return nil
}
