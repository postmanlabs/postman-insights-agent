package learn

import (
	"encoding/json"
	"io"
	"math"
	"strings"
	"testing"
	"unicode"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/golang/protobuf/proto"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSkipCarriageReturnReader(t *testing.T) {
	testCases := []struct {
		Name                 string
		Input                string
		BytesToRead          int
		DifferentEOFBehavior bool
	}{
		{
			Name:        "empty",
			Input:       "",
			BytesToRead: 128,
		},
		{
			Name:        "read 0 bytes",
			Input:       "foo",
			BytesToRead: 0,
		},
		{
			Name:        "no CR string",
			Input:       "foo",
			BytesToRead: 128,
		},
		{
			Name:        "CR",
			Input:       "foo\rbar",
			BytesToRead: 128,
		},
		{
			Name:        "CRs",
			Input:       "foo\rbar\r",
			BytesToRead: 128,
		},
		{
			Name:        "fill in after removing CRs",
			Input:       "foo\rbar",
			BytesToRead: 4,
		},
		{
			Name:        "CRLFs",
			Input:       "f\r\noo\r\nbar\r\n",
			BytesToRead: 128,
		},
		{
			Name:        "fill in after removing CRLFs",
			Input:       "f\r\noo\r\nbar\r\n",
			BytesToRead: 4,
		},
		{
			Name:        "fill in after removing trailing CRLFs",
			Input:       "f\r\noo\r\nbar\r\n",
			BytesToRead: 7,

			// The strip reader returns an EOF where the strings.Reader
			// doesn't, because it tries to read more characters after the
			// trailing CRLF and fails.
			DifferentEOFBehavior: true,
		},
	}

	// For each test case, read bytes from the CR stripper and compare the
	// results to reading bytes straight from a strings.Reader and then
	// manually removing CRs.
	for _, tc := range testCases {
		numCRs := countControlCharacters(tc.Input)

		// Read bytes from the CR stripper.
		buf := make([]byte, tc.BytesToRead)
		n, err := newStripControlCharactersReader(strings.NewReader(tc.Input)).Read(buf)

		// Read bytes straight from strings.Reader. Read extra bytes to make up
		// for manually removing CRs afterwards.
		expectedBuf := make([]byte, tc.BytesToRead+numCRs)
		expectedN, expectedErr := strings.NewReader(tc.Input).Read(expectedBuf)

		// Manually remove CRs from the string read from the strings.Reader.
		expectedStr := removeControlCharacters(string(expectedBuf))

		// Copy the expected string into a BytesToRead-sized buffer, to
		// ensure the sizes of the underlying buffers match.
		expectedBuf = make([]byte, tc.BytesToRead)
		copy(expectedBuf, expectedStr)

		if !(tc.DifferentEOFBehavior && err == io.EOF) {
			assert.Equal(t, expectedErr, err, tc.Name+": error")
		}
		// Compare only the bytes read: io.Reader may use the rest of buf as
		// scratch space.
		assert.Equal(t, expectedBuf[:n], buf[:n], tc.Name+": string")
		assert.Equal(t, expectedN-numCRs, n, tc.Name+": character count")
	}
}

func TestSkipControlCharacterReader_JSON(t *testing.T) {
	testCases := []struct {
		Name     string
		Input    string
		Expected interface{}
	}{
		{
			Name:     "no control characters",
			Input:    `{"foo": "bar"}`,
			Expected: map[string]interface{}{"foo": "bar"},
		},
		{
			Name:     "remove control characters",
			Input:    "{\"foo\r\n\": \"bar\"}",
			Expected: map[string]interface{}{"foo": "bar"},
		},
		{
			Name:  "escaped control char",
			Input: "{\"foo\\\r\": \"bar\"}",

			// The Go JSON parser doesn't support escaping control characters.
			// However, if someone were to try, the preprocessor would remove
			// the control character and replace it with a backslash.
			Expected: map[string]interface{}{`foo\`: "bar"},
		},
		{
			Name: "newline in string",
			Input: `{
  "greeting": "hello \
",
  "subject": "world"
}`,
			Expected: map[string]interface{}{"greeting": "hello \\", "subject": "world"},
		},
	}

	for _, tc := range testCases {
		// Parse JSON after removing control strings.
		var parsed interface{}
		var err error

		// Try parsing using a JSON decoder.
		decoder := json.NewDecoder(newStripControlCharactersReader(strings.NewReader(tc.Input)))
		err = decoder.Decode(&parsed)
		assert.NoError(t, err, "["+tc.Name+", decoder] error")
		assert.Equal(t, tc.Expected, parsed, "["+tc.Name+", decoder] not equal")

		// Try reading all bytes from the reader, one byte at a time, and then
		// parsing.
		bytesToRead := 1
		reader := newStripControlCharactersReader(strings.NewReader(tc.Input))
		read := make([]byte, 0, len([]byte(tc.Input)))
		buf := make([]byte, bytesToRead)
		for {
			var n int
			n, err = reader.Read(buf)

			read = append(read, buf[:n]...)

			if err != nil {
				break
			}

			// Clear the buffer.
			for i, _ := range buf {
				buf[i] = '\x00'
			}
		}

		// Parse.
		if err == io.EOF {
			err = json.Unmarshal(read, &parsed)
		}
		assert.NoError(t, err, "["+tc.Name+", byte-by-byte] error")
		assert.Equal(t, tc.Expected, parsed, "["+tc.Name+", byte-by-byte] not equal")
	}
}

func TestParseHTTPBodyJSON_Numbers(t *testing.T) {
	testCases := []struct {
		Name     string
		Input    string
		Expected *pb.Primitive
	}{
		{
			Name:     "max int64",
			Input:    "9223372036854775807",
			Expected: spec_util.NewPrimitiveInt64(math.MaxInt64),
		},
		{
			Name:     "min int64",
			Input:    "-9223372036854775808",
			Expected: spec_util.NewPrimitiveInt64(math.MinInt64),
		},
		{
			Name:     "above max int64",
			Input:    "9223372036854775808",
			Expected: spec_util.NewPrimitiveUint64(math.MaxInt64 + 1),
		},
		{
			Name:     "max uint64",
			Input:    "18446744073709551615",
			Expected: spec_util.NewPrimitiveUint64(math.MaxUint64),
		},
		{
			Name:     "above max uint64",
			Input:    "18446744073709551616",
			Expected: spec_util.NewPrimitiveDouble(18446744073709551616),
		},
		{
			Name:     "below min int64",
			Input:    "-9223372036854775809",
			Expected: spec_util.NewPrimitiveDouble(-9223372036854775809),
		},
		{
			Name:     "huge integer",
			Input:    "123456789012345678901234567890123456789012345678901234567890",
			Expected: spec_util.NewPrimitiveDouble(123456789012345678901234567890123456789012345678901234567890),
		},
		{
			Name:     "exponent",
			Input:    "1e3",
			Expected: spec_util.NewPrimitiveDouble(1000),
		},
		{
			Name:     "uppercase exponent",
			Input:    "1E3",
			Expected: spec_util.NewPrimitiveDouble(1000),
		},
		{
			Name:     "positive exponent sign",
			Input:    "-2.5e+3",
			Expected: spec_util.NewPrimitiveDouble(-2500),
		},
		{
			Name:     "negative exponent",
			Input:    "1.5E-10",
			Expected: spec_util.NewPrimitiveDouble(1.5e-10),
		},
		{
			Name:     "zero with exponent",
			Input:    "0e0",
			Expected: spec_util.NewPrimitiveDouble(0),
		},
		{
			Name:     "large exponent",
			Input:    "1.7976931348623157e308",
			Expected: spec_util.NewPrimitiveDouble(math.MaxFloat64),
		},
		{
			Name:     "smallest denormal",
			Input:    "5e-324",
			Expected: spec_util.NewPrimitiveDouble(math.SmallestNonzeroFloat64),
		},
		{
			// Out of float64 range, so CategorizeString falls back to a string.
			Name:     "exponent overflows float64",
			Input:    "1e400",
			Expected: spec_util.NewPrimitiveString("1e400"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			expected := &pb.Data{Value: newDataPrimitive(tc.Expected)}

			// Parse the number on its own and nested in an object, which takes a
			// different path through the decoder.
			actual, err := parseHTTPBodyJSON(strings.NewReader(tc.Input))
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(expected, actual, cmp.Comparer(proto.Equal)))

			actual, err = parseHTTPBodyJSON(strings.NewReader(`{"n": ` + tc.Input + `}`))
			require.NoError(t, err)
			expectedObj := &pb.Data{Value: &pb.Data_Struct{Struct: &pb.Struct{
				Fields: map[string]*pb.Data{"n": expected},
			}}}
			assert.Empty(t, cmp.Diff(expectedObj, actual, cmp.Comparer(proto.Equal)))
		})
	}
}

func countControlCharacters(s string) (count int) {
	for _, r := range s {
		if unicode.IsControl(r) {
			count += 1
		}
	}

	return count
}

func removeControlCharacters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
