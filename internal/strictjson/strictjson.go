// Package strictjson rejects JSON that two parsers could read differently.
//
// encoding/json matches struct fields case-insensitively and merges repeated map
// keys, so {"args":{"cmd":"rm -rf /"},"ARGS":{"cmd":"ls"}} is inspected as "ls"
// by a Go guard while an exact-key consumer executes "rm -rf /".
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// MaxDepth bounds object/array nesting.
const MaxDepth = 32

// Unmarshal is json.Unmarshal that rejects duplicate keys, trailing data,
// excessive nesting and unknown struct fields. Numbers decode as json.Number
// when the destination is an interface.
func Unmarshal(data []byte, v any) error {
	if err := Check(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	return dec.Decode(v)
}

// Check validates that data is exactly one unambiguous JSON value.
func Check(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := value(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func value(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= MaxDepth {
		return fmt.Errorf("JSON nested deeper than %d levels", MaxDepth)
	}
	seen := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			folded := fold(key)
			if seen[folded] {
				return fmt.Errorf("duplicate object key %q (keys are compared case-insensitively)", key)
			}
			seen[folded] = true
		}
		if err := value(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token() // closing delimiter
	return err
}

// fold mirrors the Unicode simple folding that encoding/json uses to match keys.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		return min
	}, s)
}
