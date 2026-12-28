package learn

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	as "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/akitasoftware/go-utils/optionals"
	"github.com/spf13/viper"
)

const (
	validLuhn    = "378734493671000"
	fakePassword = "akitaSecretPassword"
)

var deflatedBody bytes.Buffer
var deflatedInvalidJSONBody bytes.Buffer

func init() {
	dw, err := flate.NewWriter(&deflatedBody, flate.BestCompression)
	if err != nil {
		panic(err)
	}
	dw.Write([]byte(`{"34302ecf": "this is prince"}`))
	dw.Close()

	dw, err = flate.NewWriter(&deflatedInvalidJSONBody, flate.BestCompression)
	if err != nil {
		panic(err)
	}

	dw.Write([]byte(`{"key": invalid JSON}`))
	dw.Close()
}

var testBodyDict = `
{
  "name": "prince",
  "name_with_escaped_CRLF": "prince\r\n",
  "number_teeth": 9000,
  "dog": true,
  "canadian_social_insurance_number": "378734493671000",
  "homes": ["burbank, ca", "jeuno, ak", "versailles"],
  "jobs" : {
    "statistician" : "senior director",
    "plumber" : "emeritus lecturer",
    "oyster farmer" : "embarrassment"
  }
}
`

var testMultipartFormData = strings.Join([]string{
	"--b9580db\r\n",
	"Content-Disposition: form-data; name=\"field1\"\r\n",
	"\r\n",
	"value1\r\n",
	"--b9580db\r\n",
	"Content-Disposition: form-data; name=\"field2\"\r\n",
	"Content-Type: application/json\r\n",
	"\r\n",
	`{"foo": "bar", "baz": 123}` + "\r\n",
	"--b9580db--",
}, "")

func newTestBodySpec(statusCode int) *as.Data {
	return newTestBodySpecContentType("application/json", statusCode)
}

func newTestBodySpecContentType(contentType string, statusCode int) *as.Data {
	return newTestBodySpecFromStruct(statusCode, as.HTTPBody_JSON, contentType, map[string]*as.Data{
		"name":                             dataFromPrimitive(spec_util.NewPrimitiveString("prince")),
		"name_with_escaped_CRLF":           dataFromPrimitive(spec_util.NewPrimitiveString("prince\r\n")),
		"number_teeth":                     dataFromPrimitive(spec_util.NewPrimitiveInt64(9000)),
		"dog":                              dataFromPrimitive(spec_util.NewPrimitiveBool(true)),
		"canadian_social_insurance_number": dataFromPrimitive(annotateIfSensitiveForTest(true, spec_util.NewPrimitiveString("378734493671000"))),
		"homes": dataFromList(
			dataFromPrimitive(spec_util.NewPrimitiveString("burbank, ca")),
			dataFromPrimitive(spec_util.NewPrimitiveString("jeuno, ak")),
			dataFromPrimitive(spec_util.NewPrimitiveString("versailles")),
		),
		"jobs": dataFromStruct(map[string]*as.Data{
			"statistician":  dataFromPrimitive(spec_util.NewPrimitiveString("senior director")),
			"plumber":       dataFromPrimitive(spec_util.NewPrimitiveString("emeritus lecturer")),
			"oyster farmer": dataFromPrimitive(spec_util.NewPrimitiveString("embarrassment")),
		}),
	})
}

func newTestBodySpecFromStruct(statusCode int, contentType as.HTTPBody_ContentType, originalContentType string, s map[string]*as.Data) *as.Data {
	return newTestBodySpecFromData(statusCode, contentType, originalContentType, dataFromStruct(s), optionals.None[as.HTTPBody_Errors]())
}

func newTestBodySpecFromData(
	statusCode int,
	contentType as.HTTPBody_ContentType,
	originalContentType string,
	d *as.Data,
	bodyError optionals.Optional[as.HTTPBody_Errors],
) *as.Data {
	d.Meta = newBodyDataMeta(statusCode, contentType, originalContentType, bodyError)
	return d
}

func newTestMultipartFormData(statusCode int) *as.Data {
	f1 := dataFromPrimitive(spec_util.NewPrimitiveString("value1"))

	return &as.Data{
		Value: &as.Data_Struct{
			Struct: &as.Struct{
				Fields: map[string]*as.Data{
					"field1": newTestBodySpecFromData(statusCode, as.HTTPBody_TEXT_PLAIN, "text/plain", f1, optionals.None[as.HTTPBody_Errors]()),
					"field2": newTestBodySpecFromStruct(statusCode, as.HTTPBody_JSON, "application/json", map[string]*as.Data{
						"foo": dataFromPrimitive(spec_util.NewPrimitiveString("bar")),
						"baz": dataFromPrimitive(spec_util.NewPrimitiveInt64(123)),
					}),
				},
			},
		},

		Meta: &as.DataMeta{
			Meta: &as.DataMeta_Http{
				Http: &as.HTTPMeta{
					Location: &as.HTTPMeta_Multipart{
						Multipart: &as.HTTPMultipart{Type: "form-data"},
					},
				},
			},
		},
	}
}

type parseTest struct {
	name           string
	expectedMethod *as.Method
	expectedMeta   *as.MethodMeta
	testContent    akinet.ParsedNetworkContent
}

func TestParseHTTPRequest(t *testing.T) {
	standardMethodMeta := &as.MethodMeta{
		Meta: &as.MethodMeta_Http{
			Http: &as.HTTPMethodMeta{
				Method:       "GET",
				PathTemplate: "",
				Host:         "www.akitasoftware.com",
			},
		},
	}
	standardMethodPostMeta := &as.MethodMeta{
		Meta: &as.MethodMeta_Http{
			Http: &as.HTTPMethodMeta{
				Method:       "POST",
				PathTemplate: "",
				Host:         "www.akitasoftware.com",
			},
		},
	}

	tests := []*parseTest{
		&parseTest{
			name: "body test 1",
			testContent: newTestHTTPRequest(
				"GET",
				"https://www.akitasoftware.com",
				[]byte(testBodyDict),
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod([]*as.Data{newTestBodySpec(0)}, nil, standardMethodMeta),
		},
		&parseTest{
			name: "custom JSON-encoded content type test 1",
			testContent: newTestHTTPRequest(
				"POST",
				"https://www.akitasoftware.com",
				[]byte(testBodyDict),
				"application/custom+json",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod([]*as.Data{newTestBodySpecContentType("application/custom+json", 0)}, nil, standardMethodPostMeta),
		},
		&parseTest{
			name: "query test 1",
			testContent: newTestHTTPRequest(
				"GET",
				// We should only record the multi-value lemurs query param once.
				"https://www.akitasoftware.com?weeble=grommit&wozzle=42&qux=-72.3&lemurs=378734493671000&lemurs=938245723",
				nil,
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				[]*as.Data{
					newDataQuery("lemurs", annotateIfSensitiveForTest(true, spec_util.NewPrimitiveInt64(378734493671000))),
					newDataQuery("qux", spec_util.NewPrimitiveDouble(-72.3)),
					newDataQuery("weeble", spec_util.NewPrimitiveString("grommit")),
					newDataQuery("wozzle", spec_util.NewPrimitiveInt64(42)),
				},
				nil,
				standardMethodMeta,
			),
		},
		&parseTest{
			name: "headers test 1",
			testContent: newTestHTTPRequest(
				"GET",
				"https://www.akitasoftware.com",
				nil,
				applicationJSON,
				map[string][]string{
					"X-Clandestine": []string{"Sneaky"},
					// We should only record the multi-value X-Top-Secret-Level header
					// once.
					"X-Top-Secret-Level":  []string{"super ultra mega", "marginal"},
					"X-Secret-Handshakes": []string{validLuhn},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				[]*as.Data{
					newDataHeader("X-Clandestine", 0, spec_util.NewPrimitiveString("Sneaky"), false),
					newDataHeader("X-Secret-Handshakes", 0, spec_util.NewPrimitiveInt64(378734493671000), true),
					newDataHeader("X-Top-Secret-Level", 0, spec_util.NewPrimitiveString("super ultra mega"), false),
				},
				nil,
				standardMethodMeta,
			),
		},
		&parseTest{
			name: "cookies test 1",
			testContent: newTestHTTPRequest(
				"GET",
				"https://www.akitasoftware.com",
				nil,
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{
					&http.Cookie{Name: "furniture", Value: "rococo"},
					&http.Cookie{Name: "art", Value: "baroque"},
					&http.Cookie{Name: "music", Value: "harpischord"},
					&http.Cookie{Name: "heraldry", Value: fakePassword},
				},
			),
			expectedMethod: newMethod(
				[]*as.Data{
					newDataCookie("furniture", 0, false, "rococo"),
					newDataCookie("art", 0, false, "baroque"),
					newDataCookie("music", 0, false, "harpischord"),
					newDataCookie("heraldry", 0, true, fakePassword),
				},
				nil,
				standardMethodMeta,
			),
		},
		&parseTest{
			name: "resp body test 1",
			testContent: newTestHTTPResponse(
				200,
				[]byte(testBodyDict),
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{newTestBodySpec(200)},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "resp header test 1",
			testContent: newTestHTTPResponse(
				500,
				nil,
				applicationJSON,
				map[string][]string{
					// We should only record the multi-value X-Codename once.
					"X-Codename":       []string{"Operation Paperclip", "Operation Ivy"},
					"X-FullOfLampreys": []string{fakePassword},
					"X-Charming-Level": []string{"extreme"},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataHeader("X-Charming-Level", 500, spec_util.NewPrimitiveString("extreme"), false),
					newDataHeader("X-Codename", 500, spec_util.NewPrimitiveString("Operation Paperclip"), false),
					newDataHeader("X-FullOfLampreys", 500, spec_util.NewPrimitiveString(fakePassword), true),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "resp cookies test 1",
			testContent: newTestHTTPResponse(
				404,
				nil,
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{
					&http.Cookie{Name: "furniture", Value: "mid-century modern"},
					&http.Cookie{Name: "origin", Value: "scandinavian"},
					&http.Cookie{Name: "manufacture", Value: "high pressure extrusion"},
					&http.Cookie{Name: "concave", Value: fakePassword},
				},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataCookie("furniture", 404, false, "mid-century modern"),
					newDataCookie("origin", 404, false, "scandinavian"),
					newDataCookie("manufacture", 404, false, "high pressure extrusion"),
					newDataCookie("concave", 404, true, fakePassword),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "URL encoded body",
			testContent: newTestHTTPResponse(
				200,
				[]byte("prince=a+good+doggo&pineapple=0&pineapple=1"),
				"application/x-www-form-urlencoded",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newTestBodySpecFromStruct(
						200,
						as.HTTPBody_FORM_URL_ENCODED,
						"application/x-www-form-urlencoded",
						map[string]*as.Data{
							"prince": dataFromPrimitive(spec_util.NewPrimitiveString("a good doggo")),
							"pineapple": dataFromList(
								dataFromPrimitive(spec_util.NewPrimitiveInt64(0)),
								dataFromPrimitive(spec_util.NewPrimitiveInt64(1)),
							),
						},
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "octet-stream body",
			testContent: newTestHTTPResponse(
				200,
				[]byte("prince is a good boy"),
				"application/octet-stream",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newTestBodySpecFromData(
						200,
						as.HTTPBody_OCTET_STREAM,
						"application/octet-stream",
						dataFromPrimitive(spec_util.NewPrimitiveBytes([]byte("prince is a good boy"))),
						optionals.None[as.HTTPBody_Errors](),
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "yaml body",
			testContent: newTestHTTPResponse(
				200,
				[]byte(`
prince:
  - bread
  - eat
`),
				"application/x-yaml",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newTestBodySpecFromStruct(
						200,
						as.HTTPBody_YAML,
						"application/x-yaml",
						map[string]*as.Data{
							"prince": dataFromList(
								dataFromPrimitive(spec_util.NewPrimitiveString("bread")),
								dataFromPrimitive(spec_util.NewPrimitiveString("eat")),
							),
						},
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "body charset - latin1",
			testContent: newTestHTTPResponse(
				200,
				[]byte("{\"\x66\xFC\x72\": \"\x66\xFC\x72\"}"), // {"für": "für"}
				"application/json; charset=latin1",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newTestBodySpecFromStruct(
						200,
						as.HTTPBody_JSON,
						"application/json",
						map[string]*as.Data{
							"für": dataFromPrimitive(spec_util.NewPrimitiveString("für")),
						},
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "deflated body with content-encoding header",
			testContent: newTestHTTPResponse(
				200,
				deflatedBody.Bytes(),
				"application/json",
				map[string][]string{"Content-Encoding": {"deflate"}},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataHeader("Content-Encoding", 200, spec_util.NewPrimitiveString("deflate"), false),
					newTestBodySpecFromStruct(
						200,
						as.HTTPBody_JSON,
						"application/json",
						map[string]*as.Data{
							"34302ecf": dataFromPrimitive(spec_util.NewPrimitiveString("this is prince")),
						},
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			// Capture the unparsable body and indicate a parsing error in body metadata
			name: "compressed body with invalid JSON should capture stringified body",
			testContent: newTestHTTPResponse(
				200,
				deflatedInvalidJSONBody.Bytes(),
				"application/json",
				map[string][]string{"Content-Encoding": {"deflate"}},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataHeader("Content-Encoding", 200, spec_util.NewPrimitiveString("deflate"), false),
					newTestBodySpecFromData(
						200,
						as.HTTPBody_JSON,
						"application/json",

						dataFromPrimitive(spec_util.NewPrimitiveString("{\"key\": invalid JSON}")),
						optionals.Some(as.HTTPBody_PARSING_ERROR),
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			// Test our fallback mechanism for auto-detecting compressed bodies.
			// https://app.clubhouse.io/akita-software/story/1656
			name: "deflated body without content-encoding header",
			testContent: newTestHTTPResponse(
				200,
				deflatedBody.Bytes(),
				"application/json",
				map[string][]string{},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newTestBodySpecFromStruct(
						200,
						as.HTTPBody_JSON,
						"application/json",
						map[string]*as.Data{
							"34302ecf": dataFromPrimitive(spec_util.NewPrimitiveString("this is prince")),
						},
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			// Capture the unparsable body and indicate a parsing error in body metadata
			name: "uncompressed body with invalid JSON should capture stringified body",
			testContent: newTestHTTPResponse(
				200,
				[]byte("I am not JSON"),
				"application/json",
				map[string][]string{
					"X-Charming-Level": []string{"extreme"},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataHeader("X-Charming-Level", 200, spec_util.NewPrimitiveString("extreme"), false),
					newTestBodySpecFromData(
						200,
						as.HTTPBody_JSON,
						"application/json",
						dataFromPrimitive(spec_util.NewPrimitiveString("I am not JSON")),
						optionals.Some(as.HTTPBody_PARSING_ERROR),
					),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "auth header in request",
			testContent: newTestHTTPRequest(
				"GET",
				"https://www.akitasoftware.com",
				nil,
				applicationJSON,
				map[string][]string{
					"Authorization": []string{"basic 38aa49900bbe50228ad9b56b5549dcce3c36912a"},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod([]*as.Data{
				newAuth(as.HTTPAuth_BASIC, "38aa49900bbe50228ad9b56b5549dcce3c36912a"),
			}, nil, standardMethodMeta),
		},
		{
			name: "auth header in response",
			testContent: newTestHTTPResponse(
				200,
				nil,
				applicationJSON,
				map[string][]string{
					"Authorization": {"basic 38aa49900bbe50228ad9b56b5549dcce3c36912a"},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod(
				nil,
				[]*as.Data{
					newDataHeader("Authorization", 200, spec_util.NewPrimitiveString("basic 38aa49900bbe50228ad9b56b5549dcce3c36912a"), false),
				},
				UnknownHTTPMethodMeta(),
			),
		},
		&parseTest{
			name: "multipart/form-data",
			testContent: newTestHTTPRequest(
				"POST",
				"https://www.akitasoftware.com",
				[]byte(testMultipartFormData),
				applicationJSON,
				map[string][]string{
					"Content-Type": []string{"multipart/form-data;boundary=b9580db"},
				},
				[]*http.Cookie{},
			),
			expectedMethod: newMethod([]*as.Data{
				newTestMultipartFormData(0),
			}, nil, standardMethodPostMeta),
		},
		&parseTest{
			name: "duplicate cookies",
			testContent: newTestHTTPRequest(
				"GET",
				"https://www.akitasoftware.com",
				nil,
				applicationJSON,
				map[string][]string{},
				[]*http.Cookie{
					&http.Cookie{Name: "furniture", Value: "rococo"},
					&http.Cookie{Name: "furniture", Value: "rococo"},
				},
			),
			expectedMethod: newMethod(
				[]*as.Data{
					newDataCookie("furniture", 0, false, "rococo"),
				},
				nil,
				standardMethodMeta,
			),
		},
	}

	for _, pt := range tests {
		err := runComp(pt)
		if err != nil {
			t.Fatalf("error in test: %s \\ %v ", pt.name, err)
		}
	}
}

// Make sure the fallbackDecompression list is supported by the decompress
// method.
func TestFallbackDecompressionList(t *testing.T) {
	junk := []byte("abcdefghijklmnopqrstuvwxyz")
	for _, fc := range fallbackDecompressions {
		_, err := decompress(fc, bytes.NewReader(junk))
		if err != nil && err.Error() == "unsupported compression type" {
			t.Errorf("%s is not supported by decompress", fc)
		}
	}
}

func TestFailingParse(t *testing.T) {
	// Look at the debug messages
	// TODO: is there any way to grab them programatically?  Install a new Stderr, maybe?
	viper.Set("debug", true)

	testCases := []struct {
		Name        string
		TestContent akinet.ParsedNetworkContent
	}{
		{
			Name: "deflate error",
			TestContent: newTestHTTPResponse(
				200,
				[]byte("xxxyzzy"),
				"application/json",
				map[string][]string{"Content-Encoding": {"deflate"}},
				[]*http.Cookie{},
			),
		},
		{
			Name: "json error",
			TestContent: newTestHTTPResponse(
				200,
				[]byte("{oops_no_quotes: 3}"),
				"application/json",
				map[string][]string{},
				[]*http.Cookie{},
			),
		},
		{
			Name: "json error: invalid '\t\r\n' in string literal",
			TestContent: newTestHTTPResponse(
				200,
				[]byte("{\"field\t\r\n\": 3}"),
				"application/json",
				map[string][]string{},
				[]*http.Cookie{},
			),
		},
		{
			Name: "json error: invalid '\t\r\r' not in string literal",
			TestContent: newTestHTTPResponse(
				200,
				[]byte("{\"field\": 3\t\r\n}"),
				"application/json",
				map[string][]string{},
				[]*http.Cookie{},
			),
		},
	}
	for _, tc := range testCases {
		_, err := ParseHTTP(tc.TestContent)
		// The recognizable portions of the response are returned anyway
		if err != nil {
			t.Errorf("%q returned an error %q", tc.Name, err)
		}
	}

	viper.Set("debug", false)
}

// newBenchmarkOrderBody returns a JSON body resembling a large e-commerce
// order submission: nested customer and address objects, a list of line items
// with their own nested attributes, and assorted metadata.
func newBenchmarkOrderBody(numItems int) []byte {
	items := make([]map[string]any, 0, numItems)
	for i := 0; i < numItems; i++ {
		items = append(items, map[string]any{
			"line_id":     fmt.Sprintf("li_%08d", i),
			"sku":         fmt.Sprintf("SKU-%05d-%s", i*7, []string{"RED", "BLU", "GRN"}[i%3]),
			"product_id":  fmt.Sprintf("4f1c%04x-9b2e-4c1a-8f3d-2a6b%08x", i, i*31),
			"name":        fmt.Sprintf("Ergonomic Widget Model %d", i),
			"quantity":    1 + i%5,
			"unit_price":  19.99 + float64(i)*0.25,
			"currency":    "USD",
			"discounted":  i%4 == 0,
			"categories":  []string{"home", "office", "accessories"},
			"tags":        []string{"bestseller", "eco-friendly", fmt.Sprintf("batch-%d", i/10)},
			"created_at":  "2026-12-18T10:15:30.123Z",
			"description": "A durable, lightweight widget made from recycled materials, suitable for everyday use at home or in the office.",
			"attributes": map[string]any{
				"color":     []string{"red", "blue", "green"}[i%3],
				"size":      []string{"S", "M", "L", "XL"}[i%4],
				"weight_kg": 0.5 + float64(i%10)*0.1,
				"dimensions": map[string]any{
					"length_cm": 10 + i%7,
					"width_cm":  5 + i%3,
					"height_cm": 2 + i%2,
				},
			},
			"fulfillment": map[string]any{
				"warehouse":      fmt.Sprintf("WH-%02d", i%12),
				"ship_by":        "2026-12-20",
				"gift_wrap":      i%9 == 0,
				"tracking_email": fmt.Sprintf("customer%d@example.com", i),
			},
		})
	}

	address := func(line1 string) map[string]any {
		return map[string]any{
			"line1":       line1,
			"line2":       "Suite 400",
			"city":        "San Francisco",
			"state":       "CA",
			"postal_code": "94107",
			"country":     "US",
			"phone":       "+1-415-555-0134",
		}
	}

	body := map[string]any{
		"order_id":        "ord_2f8a9c1e7b4d4e2f",
		"idempotency_key": "6b1d4e1a-77f2-4a6c-9c3e-0b5f8f9d2a71",
		"status":          "pending",
		"customer": map[string]any{
			"id":               "cus_9a7b6c5d4e3f",
			"email":            "jane.doe@example.com",
			"first_name":       "Jane",
			"last_name":        "Doe",
			"loyalty_tier":     "gold",
			"marketing_opt_in": true,
		},
		"billing_address":  address("123 Market Street"),
		"shipping_address": address("500 Howard Street"),
		"payment": map[string]any{
			"method":      "card",
			"card_brand":  "amex",
			"card_number": validLuhn,
			"exp_month":   12,
			"exp_year":    2029,
		},
		"items": items,
		"totals": map[string]any{
			"subtotal": 4321.50,
			"tax":      367.33,
			"shipping": 12.00,
			"discount": -50.00,
			"total":    4650.83,
		},
		"metadata": map[string]any{
			"source":         "web",
			"campaign":       "holiday-2026",
			"client_version": "5.12.3",
			"experiment_ids": []int{101, 205, 317},
		},
	}

	b, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return b
}

func BenchmarkParseHTTP(b *testing.B) {
	benchmarkParseHTTP(b, newBenchmarkOrderBody(2), applicationJSON)
}

func BenchmarkParseHTTPFormURLEncoded(b *testing.B) {
	benchmarkParseHTTP(b, newBenchmarkFormBody(10), "application/x-www-form-urlencoded")
}

// benchmarkParseHTTP parses a browser-like checkout request with the given
// body.
func benchmarkParseHTTP(b *testing.B, body []byte, contentType string) {
	req := newTestHTTPRequest(
		"POST",
		"https://api.example.com/v2/stores/store_8c1f/orders?expand=items&expand=customer&locale=en-US&dry_run=false&page_size=50",
		body,
		contentType,
		map[string][]string{
			"Accept":            {"application/json"},
			"Accept-Encoding":   {"gzip, deflate, br"},
			"Accept-Language":   {"en-US,en;q=0.9"},
			"Cache-Control":     {"no-cache"},
			"Origin":            {"https://shop.example.com"},
			"Referer":           {"https://shop.example.com/checkout"},
			"User-Agent":        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
			"X-Request-Id":      {"9f2c1d3e-4b5a-6789-abcd-ef0123456789"},
			"X-Correlation-Id":  {"corr-77f2a6c9"},
			"X-Forwarded-For":   {"203.0.113.7, 10.0.0.12"},
			"X-Forwarded-Proto": {"https"},
			"X-Client-Version":  {"5.12.3"},
		},
		[]*http.Cookie{
			{Name: "session_id", Value: "s%3A9f8e7d6c5b4a.abcdef0123456789"},
			{Name: "csrf_token", Value: "c7a1f9e2b3d4"},
			{Name: "locale", Value: "en-US"},
			{Name: "ab_bucket", Value: "checkout-v3"},
		},
	)

	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseHTTP(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseHTTPBodyJSON(b *testing.B) {
	for _, numItems := range []int{1, 10, 100} {
		body := newBenchmarkOrderBody(numItems)
		b.Run(fmt.Sprintf("items=%d", numItems), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := parseHTTPBodyJSON(bytes.NewReader(body)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// newBenchmarkFormBody returns a URL-encoded body resembling a checkout form
// submission: a mix of string, integer, float and boolean fields, values that
// need escaping, and repeated keys for each of numItems line items.
func newBenchmarkFormBody(numItems int) []byte {
	values := url.Values{
		"order_id":         {"ord_2f8a9c1e7b4d4e2f"},
		"email":            {"jane.doe+orders@example.com"},
		"first_name":       {"Jane"},
		"last_name":        {"Doe"},
		"address_line1":    {"123 Market Street, Suite 400"},
		"city":             {"San Francisco"},
		"state":            {"CA"},
		"postal_code":      {"94107"},
		"phone":            {"+1-415-555-0134"},
		"card_number":      {validLuhn},
		"exp_month":        {"12"},
		"exp_year":         {"2029"},
		"marketing_opt_in": {"true"},
		"subtotal":         {"4321.50"},
		"total":            {"4650.83"},
		"note":             {"Please leave the package at the front desk & ring the bell (twice)."},
		"redirect_uri":     {"https://shop.example.com/checkout/complete?step=3&ref=email"},
	}
	for i := 0; i < numItems; i++ {
		values.Add("sku", fmt.Sprintf("SKU-%05d-%s", i*7, []string{"RED", "BLU", "GRN"}[i%3]))
		values.Add("quantity", fmt.Sprintf("%d", 1+i%5))
		values.Add("unit_price", fmt.Sprintf("%.2f", 19.99+float64(i)*0.25))
		values.Add("gift_wrap", fmt.Sprintf("%t", i%9 == 0))
	}
	return []byte(values.Encode())
}

func BenchmarkParseFormURLEncoded(b *testing.B) {
	for _, numItems := range []int{1, 10, 100} {
		body := newBenchmarkFormBody(numItems)
		b.Run(fmt.Sprintf("items=%d", numItems), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := parseFormURLEncoded(bytes.NewReader(body)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkBodyAsCategorized(b *testing.B) {
	cases := []struct {
		name string
		body string
	}{
		{"int", "1234567890"},
		{"uint", "18446744073709551615"},
		{"float", "4650.83"},
		{"bool", "true"},
		{"string", "ord_2f8a9c1e7b4d4e2f"},
		{"text", strings.Repeat("A durable, lightweight widget made from recycled materials. ", 20)},
	}
	for _, c := range cases {
		body := []byte(c.body)
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := parseCategorized(bytes.NewReader(body)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
