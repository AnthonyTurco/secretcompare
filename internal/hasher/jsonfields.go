package hasher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Field identifies a string leaf by its RFC 6901 JSON Pointer.
type Field struct {
	Path  string
	Value []byte
}

// JSONFields flattens a JSON object payload into its string leaves.
//
// It returns false when the payload is not JSON or its top level is not an
// object, so callers fall back to whole-value hashing. An object with no
// string leaves returns a nil slice and true. Require exactly one document.
func JSONFields(v []byte) ([]Field, bool) {
	if !json.Valid(v) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var root interface{}
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	obj, ok := root.(map[string]interface{})
	if !ok {
		return nil, false
	}
	var fields []Field
	walk(obj, "", &fields)
	return fields, true
}

func walk(v interface{}, path string, out *[]Field) {
	switch t := v.(type) {
	case string:
		*out = append(*out, Field{Path: path, Value: []byte(t)})
	case map[string]interface{}:
		// Keys are sorted so the flattening is deterministic; callers may
		// rely on it in tests and debug output.
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "/" + strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
			walk(t[k], child, out)
		}
	case []interface{}:
		for i, child := range t {
			walk(child, fmt.Sprintf("%s/%d", path, i), out)
		}
	}
}

// FieldValue returns the string leaf at path, using the same flattening as
// JSONFields, so the verification pass can re-derive exactly what was hashed
// on the first pass.
func FieldValue(v []byte, path string) ([]byte, bool) {
	fields, ok := JSONFields(v)
	if !ok {
		return nil, false
	}
	for _, f := range fields {
		if f.Path == path {
			return f.Value, true
		}
	}
	return nil, false
}
