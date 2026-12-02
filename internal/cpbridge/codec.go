package cpbridge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The console speaks plain JSON. Compared with protojson the bridge renders every field
// (absent messages as null), int64 as JSON numbers, and the many "...JSON" bytes fields as
// the embedded JSON document instead of base64, accepting the same shapes on input.

func isJSONField(fd protoreflect.FieldDescriptor) bool {
	if fd.Kind() != protoreflect.BytesKind {
		return false
	}
	name := string(fd.Name())
	// serverNamesJON is a long-standing misspelling in the protocol.
	return strings.HasSuffix(name, "JSON") || strings.HasSuffix(name, "JON")
}

// visible decides whether a field may be rendered; nil shows everything.
type visible func(protoreflect.FullName) bool

func encodeMessage(m protoreflect.Message, see visible) map[string]any {
	fields := m.Descriptor().Fields()
	out := make(map[string]any, fields.Len())
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if see != nil && !see(fd.FullName()) {
			out[fd.JSONName()] = nil
			continue
		}
		out[fd.JSONName()] = encodeField(m, fd, see)
	}
	return out
}

func encodeField(m protoreflect.Message, fd protoreflect.FieldDescriptor, see visible) any {
	switch {
	case fd.IsList():
		list := m.Get(fd).List()
		arr := make([]any, list.Len())
		for i := range arr {
			arr[i] = encodeValue(fd, list.Get(i), see)
		}
		return arr
	case fd.IsMap():
		obj := map[string]any{}
		m.Get(fd).Map().Range(func(k protoreflect.MapKey, v protoreflect.Value) bool {
			obj[k.String()] = encodeValue(fd.MapValue(), v, see)
			return true
		})
		return obj
	case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
		if !m.Has(fd) {
			return nil
		}
	}
	return encodeValue(fd, m.Get(fd), see)
}

func encodeValue(fd protoreflect.FieldDescriptor, v protoreflect.Value, see visible) any {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return encodeMessage(v.Message(), see)
	case protoreflect.BytesKind:
		b := v.Bytes()
		if !isJSONField(fd) {
			return b // encoding/json renders []byte as base64
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return nil
		}
		if json.Valid(b) {
			return json.RawMessage(b)
		}
		return string(b)
	case protoreflect.EnumKind:
		return int32(v.Enum())
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		f := v.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil
		}
		return f
	default:
		return v.Interface()
	}
}

// decodeMessage fills msg from a console JSON object.
func decodeMessage(raw []byte, msg protoreflect.Message) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("request body must be a JSON object")
	}
	if err := packJSONFields(obj, msg.Descriptor()); err != nil {
		return err
	}
	norm, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	return protojson.Unmarshal(norm, msg.Interface())
}

// packJSONFields rewrites embedded JSON documents into the base64 form protojson expects.
func packJSONFields(obj map[string]any, md protoreflect.MessageDescriptor) error {
	for key, val := range obj {
		fd := md.Fields().ByJSONName(key)
		if fd == nil {
			fd = md.Fields().ByName(protoreflect.Name(key))
		}
		if fd == nil || val == nil {
			continue // protojson rejects unknown fields itself
		}
		switch {
		case fd.IsMap():
			if fd.MapValue().Kind() != protoreflect.MessageKind {
				continue
			}
			entries, _ := val.(map[string]any)
			for _, e := range entries {
				if child, ok := e.(map[string]any); ok {
					if err := packJSONFields(child, fd.MapValue().Message()); err != nil {
						return err
					}
				}
			}
		case fd.Kind() == protoreflect.MessageKind:
			children := []any{val}
			if fd.IsList() {
				children, _ = val.([]any)
			}
			for _, c := range children {
				if child, ok := c.(map[string]any); ok {
					if err := packJSONFields(child, fd.Message()); err != nil {
						return err
					}
				}
			}
		case isJSONField(fd):
			if fd.IsList() {
				items, _ := val.([]any)
				for i, item := range items {
					enc, err := embed(item)
					if err != nil {
						return err
					}
					items[i] = enc
				}
				continue
			}
			enc, err := embed(val)
			if err != nil {
				return err
			}
			obj[key] = enc
		}
	}
	return nil
}

func embed(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
