package learn

import (
	"math"
	"strconv"
	"strings"
	"testing"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/golang/protobuf/proto"
	"github.com/google/go-cmp/cmp"
)

// The unfiltered strconv chain that parseNumberOrBool must agree with. The
// first-byte filter in parseNumberOrBool is only an optimization.
func strconvNumberOrBool(str string) *pb.Primitive {
	if v, err := strconv.ParseInt(str, 10, 64); err == nil {
		return spec_util.NewPrimitiveInt64(v)
	} else if v, err := strconv.ParseUint(str, 10, 64); err == nil {
		return spec_util.NewPrimitiveUint64(v)
	} else if v, err := strconv.ParseFloat(str, 64); err == nil {
		return spec_util.NewPrimitiveDouble(v)
	} else if v, err := strconv.ParseBool(str); err == nil {
		return spec_util.NewPrimitiveBool(v)
	}
	return nil
}

func checkParseNumberOrBool(t *testing.T, s string) {
	got, want := parseNumberOrBool(s), strconvNumberOrBool(s)
	if diff := cmp.Diff(want, got, cmp.Comparer(proto.Equal)); diff != "" {
		t.Fatalf("%q: parseNumberOrBool disagrees with strconv:\n%v", s, diff)
	}
}

func TestParseNumberOrBool(t *testing.T) {
	for _, s := range []string{
		// Not numbers or bools.
		"", " ", "abc", "ord_2f8a9c1e7b4d4e2f", "jane.doe@example.com", " 1", "1 ", "1.2.3", "e5", "_1", "0x10", "--1", "tru", "yes",
		// Integers.
		"0", "-0", "+0", "1", "42", "-42", "+5", "007", "9223372036854775807", "-9223372036854775808",
		// Unsigned and out of range integers.
		"9223372036854775808", "18446744073709551615", "18446744073709551616", "-9223372036854775809",
		// Floats.
		"1.5", "-1.5", ".5", "-.5", "+.5", "5.", "1e3", "-1.5e3", "1E-3", "1e400", "1_000", "1_000.5",
		"0x1p-2", "-0x1p-2", "+0X1P4",
		// Infinity and NaN, which start with letters or signs.
		"inf", "Inf", "INF", "+inf", "-Inf", "infinity", "Infinity", "-infinity", "nan", "NaN", "+nan", "-NaN",
		// Bools.
		"t", "T", "true", "TRUE", "True", "f", "F", "false", "FALSE", "False", "tRUE",
	} {
		checkParseNumberOrBool(t, s)
	}
}

func FuzzParseNumberOrBool(f *testing.F) {
	for _, s := range []string{"1", "-1.5e3", ".5", "+Inf", "nan", "true", "F", "0x1p-2", "1_000", "abc"} {
		f.Add(s)
	}
	f.Fuzz(checkParseNumberOrBool)
}

func TestCategorizeString(t *testing.T) {
	testCases := []struct {
		in   string
		want *pb.Primitive
	}{
		{"42", spec_util.NewPrimitiveInt64(42)},
		{"18446744073709551615", spec_util.NewPrimitiveUint64(math.MaxUint64)},
		{"1.5", spec_util.NewPrimitiveDouble(1.5)},
		{"-Inf", spec_util.NewPrimitiveDouble(math.Inf(-1))},
		{"True", spec_util.NewPrimitiveBool(true)},
		{"", spec_util.NewPrimitiveString("")},
		{"hello", spec_util.NewPrimitiveString("hello")},
		{"\xff\xfe", spec_util.NewPrimitiveBytes([]byte("\xff\xfe"))},
	}
	for _, tc := range testCases {
		for name, got := range map[string]*pb.Primitive{
			"categorizeString": categorizeString(tc.in),
			"categorizeBytes":  categorizeBytes([]byte(tc.in)),
		} {
			if diff := cmp.Diff(tc.want, got, cmp.Comparer(proto.Equal)); diff != "" {
				t.Errorf("%s(%q):\n%v", name, tc.in, diff)
			}
		}
	}
}

func TestParseFormURLEncoded(t *testing.T) {
	testCases := []struct {
		name     string
		body     string
		expected *pb.Data
	}{
		{
			name:     "empty body",
			body:     "",
			expected: dataFromStruct(map[string]*pb.Data{}),
		},
		{
			name: "single values are not lists",
			body: "name=Jane&age=42&ratio=0.5&opt_in=true&big=18446744073709551615",
			expected: dataFromStruct(map[string]*pb.Data{
				"name":   dataFromPrimitive(spec_util.NewPrimitiveString("Jane")),
				"age":    dataFromPrimitive(spec_util.NewPrimitiveInt64(42)),
				"ratio":  dataFromPrimitive(spec_util.NewPrimitiveDouble(0.5)),
				"opt_in": dataFromPrimitive(spec_util.NewPrimitiveBool(true)),
				"big":    dataFromPrimitive(spec_util.NewPrimitiveUint64(math.MaxUint64)),
			}),
		},
		{
			name: "repeated keys become lists in order",
			body: "id=3&tag=a&id=1&id=x",
			expected: dataFromStruct(map[string]*pb.Data{
				"id": dataFromList(
					dataFromPrimitive(spec_util.NewPrimitiveInt64(3)),
					dataFromPrimitive(spec_util.NewPrimitiveInt64(1)),
					dataFromPrimitive(spec_util.NewPrimitiveString("x")),
				),
				"tag": dataFromPrimitive(spec_util.NewPrimitiveString("a")),
			}),
		},
		{
			name: "escaped and empty values",
			body: "note=a+b%26c&redirect=https%3A%2F%2Fexample.com%2F%3Fq%3D1&flag&empty=",
			expected: dataFromStruct(map[string]*pb.Data{
				"note":     dataFromPrimitive(spec_util.NewPrimitiveString("a b&c")),
				"redirect": dataFromPrimitive(spec_util.NewPrimitiveString("https://example.com/?q=1")),
				"flag":     dataFromPrimitive(spec_util.NewPrimitiveString("")),
				"empty":    dataFromPrimitive(spec_util.NewPrimitiveString("")),
			}),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := parseFormURLEncoded(strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.expected, actual, cmp.Comparer(proto.Equal)); diff != "" {
				t.Fatalf("Diff failed:\n%v", diff)
			}
		})
	}
}

func TestParseFormURLEncodedInvalid(t *testing.T) {
	if _, err := parseFormURLEncoded(strings.NewReader("a=%zz")); err == nil {
		t.Fatal("expected an error for an invalid escape")
	}
}

func TestParseHTTPBodyYAML(t *testing.T) {
	testCases := []struct {
		name     string
		body     string
		expected *pb.Data
	}{
		{
			name: "scalars",
			body: strings.Join([]string{
				"int: 42",
				"neg: -7",
				"big: 9223372036854775808",
				"max: 18446744073709551615",
				"float: 1.5",
				"inf: .inf",
				"yes_val: yes",
				"off_val: off",
				"str: hello",
				"quoted_int: \"123\"",
				"quoted_bool: 'true'",
				"date: 2026-12-27",
			}, "\n"),
			expected: dataFromStruct(map[string]*pb.Data{
				"int":   dataFromPrimitive(spec_util.NewPrimitiveInt64(42)),
				"neg":   dataFromPrimitive(spec_util.NewPrimitiveInt64(-7)),
				"big":   dataFromPrimitive(spec_util.NewPrimitiveUint64(9223372036854775808)),
				"max":   dataFromPrimitive(spec_util.NewPrimitiveUint64(math.MaxUint64)),
				"float": dataFromPrimitive(spec_util.NewPrimitiveDouble(1.5)),
				"inf":   dataFromPrimitive(spec_util.NewPrimitiveDouble(math.Inf(1))),
				// YAML 1.1 bools, decoded by yaml.v2.
				"yes_val": dataFromPrimitive(spec_util.NewPrimitiveBool(true)),
				"off_val": dataFromPrimitive(spec_util.NewPrimitiveBool(false)),
				"str":     dataFromPrimitive(spec_util.NewPrimitiveString("hello")),
				// Strings are re-interpreted, even when quoted.
				"quoted_int":  dataFromPrimitive(spec_util.NewPrimitiveInt64(123)),
				"quoted_bool": dataFromPrimitive(spec_util.NewPrimitiveBool(true)),
				// yaml.v2 leaves timestamps as strings when decoding into interface{}.
				"date": dataFromPrimitive(spec_util.NewPrimitiveString("2026-12-27")),
			}),
		},
		{
			name: "nulls",
			body: "tilde: ~\nword: null\nempty:\n",
			expected: dataFromStruct(map[string]*pb.Data{
				"tilde": newDataNone(),
				"word":  newDataNone(),
				"empty": newDataNone(),
			}),
		},
		{
			name: "non-string keys are stringified",
			body: "1: one\ntrue: yes\n1.5: x\n",
			expected: dataFromStruct(map[string]*pb.Data{
				"1":    dataFromPrimitive(spec_util.NewPrimitiveString("one")),
				"true": dataFromPrimitive(spec_util.NewPrimitiveBool(true)),
				"1.5":  dataFromPrimitive(spec_util.NewPrimitiveString("x")),
			}),
		},
		{
			name: "nested lists and maps",
			body: "items:\n  - sku: A1\n    qty: 2\n  - sku: B2\n    qty: ~\ntags: [a, 1, false]\n",
			expected: dataFromStruct(map[string]*pb.Data{
				"items": dataFromList(
					dataFromStruct(map[string]*pb.Data{
						"sku": dataFromPrimitive(spec_util.NewPrimitiveString("A1")),
						"qty": dataFromPrimitive(spec_util.NewPrimitiveInt64(2)),
					}),
					dataFromStruct(map[string]*pb.Data{
						"sku": dataFromPrimitive(spec_util.NewPrimitiveString("B2")),
						"qty": newDataNone(),
					}),
				),
				"tags": dataFromList(
					dataFromPrimitive(spec_util.NewPrimitiveString("a")),
					dataFromPrimitive(spec_util.NewPrimitiveInt64(1)),
					dataFromPrimitive(spec_util.NewPrimitiveBool(false)),
				),
			}),
		},
		{
			name:     "top-level scalar",
			body:     "18446744073709551615",
			expected: dataFromPrimitive(spec_util.NewPrimitiveUint64(math.MaxUint64)),
		},
		{
			name:     "top-level null",
			body:     "~",
			expected: newDataNone(),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := parseHTTPBodyYAML(strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.expected, actual, cmp.Comparer(proto.Equal)); diff != "" {
				t.Fatalf("Diff failed:\n%v", diff)
			}
		})
	}
}

func TestParseHTTPBodyYAMLInvalid(t *testing.T) {
	for _, body := range []string{"", "a: [1, 2"} {
		if _, err := parseHTTPBodyYAML(strings.NewReader(body)); err == nil {
			t.Errorf("%q: expected an error", body)
		}
	}
}
