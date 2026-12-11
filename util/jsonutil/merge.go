package jsonutil

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/pkg/errors"
)

// Merge will recursively merge a src JSON document into the dst JSON document.
func Merge(dst, src []byte) ([]byte, error) {
	var dstM, srcM map[string]interface{}
	if len(dst) == 0 {
		dstM = make(map[string]interface{})
	} else {
		err := decodeMergeObject(dst, &dstM)
		if err != nil {
			return nil, err
		}
	}
	err := decodeMergeObject(src, &srcM)
	if err != nil {
		return nil, err
	}

	err = applyValues(dstM, srcM)
	if err != nil {
		return nil, err
	}

	return json.Marshal(dstM)
}

func decodeMergeObject(data []byte, target *map[string]interface{}) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra json.RawMessage
	switch err := decoder.Decode(&extra); err {
	case io.EOF:
		return nil
	case nil:
		return errors.New("unexpected value after the JSON document")
	default:
		return err
	}
}

func applyValues(dst, src map[string]interface{}, prefix ...string) error {
	for key, val := range src {
		if valMap, ok := val.(map[string]interface{}); ok {
			switch d := dst[key].(type) {
			case nil:
				dst[key] = valMap
			case map[string]interface{}:
				if err := applyValues(d, valMap, append(prefix, key)...); err != nil {
					return err
				}
			default:
				return errors.Errorf("schema type mismatch: expected %s.%s in DB to be map[string]interface{} but was %T", strings.Join(prefix, "."), key, d)
			}
			continue
		}
		dst[key] = val
	}

	return nil
}
