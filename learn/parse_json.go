package learn

import (
	"encoding/json/jsontext"
	"io"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/pkg/errors"
)

func parseHTTPBodyJSON(stream io.Reader) (*pb.Data, error) {
	decoder := jsontext.NewDecoder(
		newStripControlCharactersReader(stream),
		// Accept the same inputs as encoding/json: invalid UTF-8 becomes U+FFFD,
		// and the last of any duplicate keys wins.
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true),
	)

	data, err := parseJSONValue(decoder)
	if err != nil {
		return nil, errors.Wrapf(err, "couldn't parse JSON")
	}
	return data, nil
}

// Converts the next JSON value in the decoder to protobuf as it is read,
// without first building it in memory as Go values. The decoder limits the
// nesting depth, which bounds the recursion.
func parseJSONValue(decoder *jsontext.Decoder) (*pb.Data, error) {
	tok, err := decoder.ReadToken()
	if err != nil {
		return nil, err
	}

	switch tok.Kind() {
	case jsontext.KindBeginObject:
		dataMap := make(map[string]*pb.Data)
		for decoder.PeekKind() != jsontext.KindEndObject {
			keyTok, err := decoder.ReadToken()
			if err != nil {
				return nil, err
			}
			key := keyTok.String()
			v, err := parseJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			dataMap[key] = v
		}
		// Consume the closing '}'.
		if _, err := decoder.ReadToken(); err != nil {
			return nil, err
		}
		return &pb.Data{Value: &pb.Data_Struct{Struct: &pb.Struct{Fields: dataMap}}}, nil
	case jsontext.KindBeginArray:
		dataList := []*pb.Data{}
		for decoder.PeekKind() != jsontext.KindEndArray {
			v, err := parseJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			dataList = append(dataList, v)
		}
		// Consume the closing ']'.
		if _, err := decoder.ReadToken(); err != nil {
			return nil, err
		}
		return &pb.Data{Value: &pb.Data_List{List: &pb.List{Elems: dataList}}}, nil
	case jsontext.KindString:
		// JSON already distingishes string values from non-string values, so
		// don't interpret strings. The decoder has replaced any invalid UTF-8,
		// so the string can't need the bytes fallback.
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveString(tok.String()))}, nil
	case jsontext.KindNumber:
		raw := tok.String()
		return &pb.Data{Value: newDataPrimitive(spec_util.CategorizeString(raw).ToProto())}, nil
	case jsontext.KindTrue, jsontext.KindFalse:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveBool(tok.Bool()))}, nil
	case jsontext.KindNull:
		return &pb.Data{
			Value: &pb.Data_Optional{
				Optional: &pb.Optional{
					Value: &pb.Optional_None{None: &pb.None{}},
				},
			},
		}, nil
	default:
		// ReadToken never returns a closing delimiter where a value is expected.
		return nil, errors.Errorf("unexpected JSON token %v", tok)
	}
}

type stripControlCharactersReader struct {
	hasPrecedingBackslash bool
	wrapped               io.Reader
}

func newStripControlCharactersReader(wrapped io.Reader) *stripControlCharactersReader {
	return &stripControlCharactersReader{wrapped: wrapped}
}

// Read up to len(p) bytes, removing any control characters found.
// Removed characters do not count toward the total bytes read.
//
// If the control character is preceded by a backslash, it is replaced with a
// backslash rather than removed, e.g. "\<CR>" becomes "\\".  This prevents
// the JSON parser from applying the backslash to escape the next character.
//
// Returns the number of bytes read.
func (r *stripControlCharactersReader) Read(p []byte) (n int, err error) {
	pIdx := 0

	// Read into the unfilled part of p, then discard any control characters by
	// compacting in place.  Continue reading (and discarding control
	// characters) until p is full or there are no more bytes to read.
	for pIdx < len(p) {
		remaining := len(p) - pIdx
		chunk := p[pIdx:]

		var bufN int
		bufN, err = r.wrapped.Read(chunk)

		// Compact the chunk, skipping control characters. Each byte is written
		// at or before the position it was read from, so no unread byte is
		// overwritten.
		for _, c := range chunk[:bufN] {
			toWrite := c

			if c <= 0x1f {
				if r.hasPrecedingBackslash {
					// If the control character is escaped, replace it with a
					// backslash.
					toWrite = '\\'
				} else {
					// Otherwise, just remove it.
					continue
				}
			}

			if c == '\\' {
				r.hasPrecedingBackslash = !r.hasPrecedingBackslash
			} else {
				r.hasPrecedingBackslash = false
			}

			p[pIdx] = toWrite
			pIdx += 1
		}

		// If we hit an error or read fewer bytes than the size of the buffer,
		// don't bother trying to read more from the underlying reader.
		if err != nil || bufN < remaining {
			break
		}

		// Otherwise, we loop to replace CRs we dropped.
	}

	return pIdx, err
}
