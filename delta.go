package main

import (
	"errors"
	"fmt"

	"github.com/klauspost/compress/zstd"
)

const (
	deltaPatchMagic   = "GDDL"
	deltaPatchHeader  = 5
	deltaPatchVersion = 1
)

// decodeGodotDelta applies a Godot patch delta (GDDL v1) to oldData.
// The payload is a Zstandard frame compressed with oldData as its prefix
// dictionary, as produced by DeltaEncoding::encode_delta in Godot 4.6+.
func decodeGodotDelta(oldData, patch []byte) ([]byte, error) {
	if len(patch) < deltaPatchHeader {
		return nil, errors.New("delta patch is too small")
	}
	if string(patch[:4]) != deltaPatchMagic {
		return nil, errors.New("invalid delta patch header")
	}
	if patch[4] != deltaPatchVersion {
		return nil, fmt.Errorf("unsupported delta patch version %d", patch[4])
	}

	options := []zstd.DOption{zstd.WithDecoderConcurrency(1)}
	if len(oldData) > 0 {
		options = append(options, zstd.WithDecoderDictRaw(0, oldData))
	}
	decoder, err := zstd.NewReader(nil, options...)
	if err != nil {
		return nil, fmt.Errorf("creating delta decoder: %w", err)
	}
	defer decoder.Close()

	newData, err := decoder.DecodeAll(patch[deltaPatchHeader:], nil)
	if err != nil {
		return nil, fmt.Errorf("decoding delta patch: %w", err)
	}
	return newData, nil
}
