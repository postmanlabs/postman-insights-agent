package data_masks

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/akitasoftware/akita-libs/akinet"
	kgxapi "github.com/akitasoftware/akita-libs/api_schema"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/golang/mock/gomock"
	"github.com/golang/protobuf/proto"
	"github.com/postmanlabs/postman-insights-agent/learn"
	mockrest "github.com/postmanlabs/postman-insights-agent/rest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeFieldName(t *testing.T) {
	for _, name := range []string{
		"access_token", "access-token", "accessToken", "ACCESS_TOKEN", "Access-Token", "accesstoken",
		"access.token", "access token", "access[token]", "ａｃｃｅｓｓ＿ｔｏｋｅｎ", "ＡＣＣＥＳＳ－ＴＯＫＥＮ",
	} {
		assert.Equal(t, "accesstoken", normalizeFieldName(name), name)
	}

	// Letters and digits outside ASCII are kept, with case folded.
	assert.Equal(t, normalizeFieldName("пароль"), normalizeFieldName("ПАРОЛЬ"))
	assert.Equal(t, "пароль2", normalizeFieldName("Пароль_2"))
	assert.Equal(t, "strasse", normalizeFieldName("Straße"))

	// A name without letters or digits normalizes to "".
	assert.Equal(t, "", normalizeFieldName("-_[]."))
}

func TestFieldNameForms(t *testing.T) {
	testCases := []struct {
		name  string
		whole string
		last  string
	}{
		{"password", "password", ""},
		{"user[password]", "userpassword", "password"},
		{"user%5Bpassword%5D", "userpassword", "password"},
		{"user.password", "userpassword", "password"},
		{"user[profile][new_password]", "userprofilenewpassword", "newpassword"},
		{"user[password][]", "userpassword", "password"},
		{"tokens[]", "tokens", ""},
		{"password[0]", "password0", "password"},
		{"user[password][0]", "userpassword0", "password"},
		{"users[0][password]", "users0password", "password"},
		{"user[0]", "user0", "user"},
		{"items[0][1]", "items01", "items"},
		{"100%", "100", ""}, // not valid percent-encoding: kept as captured
	}
	for _, tc := range testCases {
		assert.Equal(t, fieldNameForms{whole: tc.whole, last: tc.last}, newFieldNameForms(tc.name), tc.name)
	}
}

// newKeyMatchingRedactor returns a redactor with the default rules and the
// given field names from the user's redaction settings.
func newKeyMatchingRedactor(t *testing.T, userFieldNames []string) *Redactor {
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	agentConfig := kgxapi.NewServiceAgentConfig()
	agentConfig.FieldsToRedact.FieldNames = userFieldNames

	mockClient := mockrest.NewMockLearnClient(ctrl)
	mockClient.
		EXPECT().
		GetDynamicAgentConfigForService(gomock.Any(), gomock.Any()).
		AnyTimes().
		Return(agentConfig, nil)

	redactor, err := NewRedactor(akid.GenerateServiceID(), mockClient)
	require.NoError(t, err)
	t.Cleanup(redactor.StopPeriodicUpdates)
	return redactor
}

// redactedText parses the given HTTP request or response the way the agent
// does, redacts it, and returns the result as text.
func redactedText(t *testing.T, redactor *Redactor, content akinet.ParsedNetworkContent) string {
	partial, err := learn.ParseHTTP(content)
	require.NoError(t, err)
	redactor.RedactSensitiveData(partial.Witness.Method)
	return proto.MarshalTextString(partial.Witness.Method)
}

func errorResponse(contentType, body string) akinet.HTTPResponse {
	return akinet.HTTPResponse{
		Seq:        1,
		StatusCode: 500,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Content-Type": {contentType}},
		Body:       memview.New([]byte(body)),
	}
}

func TestKeyMatching_ResponseBodies(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, nil)

	testCases := []struct {
		name        string
		contentType string
		body        string
		secret      string
		redacted    bool
	}{
		{"JSON snake case", "application/json", `{"access_token":"opq-AT-1111"}`, "opq-AT-1111", true},
		{"JSON camel case", "application/json", `{"accessToken":"opq-AT-3333"}`, "opq-AT-3333", true},
		{"JSON upper case", "application/json", `{"ACCESS-TOKEN":"opq-AT-4444"}`, "opq-AT-4444", true},
		{"JSON separator inside a default key", "application/json", `{"pass_word":"opq-PW-1111"}`, "opq-PW-1111", true},
		{"JSON refresh token", "application/json", `{"refreshToken":"opq-RT-1111"}`, "opq-RT-1111", true},
		{"form", "application/x-www-form-urlencoded", "grant_type=client_credentials&client_secret=opq-CS-4444", "opq-CS-4444", true},
		{"YAML", "application/x-yaml", "client_secret: opq-CS-5555\n", "opq-CS-5555", true},
		{"JSON name that differs in more than separators", "application/json", `{"tokens":"opq-TK-1111"}`, "opq-TK-1111", false},

		// Credential names that are not spelled like an older default key.
		{"JSON id_token", "application/json", `{"id_token":"opq-IT-1111"}`, "opq-IT-1111", true},
		{"JSON new_password", "application/json", `{"new_password":"opq-PW-2222"}`, "opq-PW-2222", true},
		{"JSON passwd", "application/json", `{"passwd":"opq-PW-3333"}`, "opq-PW-3333", true},
		{"JSON secret", "application/json", `{"secret":"opq-SC-1111"}`, "opq-SC-1111", true},
		{"JSON private_key", "application/json", `{"private_key":"opq-PK-1111"}`, "opq-PK-1111", true},
		{"JSON full-width key", "application/json", `{"ｐａｓｓｗｏｒｄ":"opq-PW-4444"}`, "opq-PW-4444", true},
		{"JSON name containing apikey", "application/json", `{"algoliaApiKey":"opq-AK-1111"}`, "opq-AK-1111", true},
		{"JSON name containing privatekey", "application/json", `{"rsa_private_key_pem":"opq-PK-2222"}`, "opq-PK-2222", true},

		// Composite names, as Rails, PHP and Laravel forms and JavaScript
		// clients send them.
		{"form user[password]", "application/x-www-form-urlencoded", "user%5Bemail%5D=bob&user%5Bpassword%5D=opq-PW-5555", "opq-PW-5555", true},
		{"form user[password] unencoded", "application/x-www-form-urlencoded", "user[email]=bob&user[password]=opq-PW-6666", "opq-PW-6666", true},
		{"form password change", "application/x-www-form-urlencoded", "user[current_password]=opq-PW-7777", "opq-PW-7777", true},
		{"form password confirmation", "application/x-www-form-urlencoded", "user[password_confirmation]=opq-PW-8888", "opq-PW-8888", true},
		{"form indexed array", "application/x-www-form-urlencoded", "password%5B0%5D=opq-PW-1313&user%5Bpassword%5D%5B0%5D=opq-PW-1414", "opq-PW-1", true},
		{"JSON user.password", "application/json", `{"user.password":"opq-PW-9999"}`, "opq-PW-9999", true},
		{"JSON percent-encoded key", "application/json", `{"user%5Bpassword%5D":"opq-PW-0000"}`, "opq-PW-0000", true},
		{"JSON nested object", "application/json", `{"user":{"password":"opq-PW-1212"}}`, "opq-PW-1212", true},

		// Names that only look like a default key are not redacted.
		{"JSON tokenId", "application/json", `{"tokenId":"opq-OK-1111"}`, "opq-OK-1111", false},
		{"JSON keyword", "application/json", `{"keyword":"opq-OK-2222"}`, "opq-OK-2222", false},
		{"JSON monkey", "application/json", `{"monkey":"opq-OK-3333"}`, "opq-OK-3333", false},
		{"JSON author", "application/json", `{"author":"opq-OK-4444"}`, "opq-OK-4444", false},
		{"JSON authority", "application/json", `{"authority":"opq-OK-5555"}`, "opq-OK-5555", false},
		{"JSON error code", "application/json", `{"error":{"code":"opq-OK-6666"}}`, "opq-OK-6666", false},
		{"JSON user.name", "application/json", `{"user.name":"opq-OK-7777"}`, "opq-OK-7777", false},

		// Known limitation: a plain-text or truncated body is one string, so no
		// field name applies to it; only the value patterns do.
		{"plain text", "text/plain", "login failed for user bob password=opq-PW-6666", "opq-PW-6666", false},
		{"truncated JSON", "application/json", `{"user":"bob","password":"opq-PW-7777","note":"cut he`, "opq-PW-7777", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			text := redactedText(t, redactor, errorResponse(tc.contentType, tc.body))
			assert.Equal(t, !tc.redacted, strings.Contains(text, tc.secret), text)
		})
	}
}

// The request's Authorization header is always redacted as auth data; in a
// response it is an ordinary header, and an echoed request can carry it in the
// body. The default key covers both.
func TestKeyMatching_AuthorizationInResponse(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, nil)

	response := errorResponse("application/json", `{"error":"bad request","authorization":"Token opq-AUTH-2222"}`)
	response.Header.Set("Authorization", "Token opq-AUTH-1111")

	text := redactedText(t, redactor, response)
	assert.NotContains(t, text, "opq-AUTH-1111")
	assert.NotContains(t, text, "opq-AUTH-2222")
	assert.Contains(t, text, "bad request")
}

func TestKeyMatching_HeadersAndQueryParameters(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, nil)

	testURL, err := url.Parse("https://example.com/v1/items?apikey=opq-Q-1111&api_key=opq-Q-2222&Session_Token=opq-Q-3333&page=opq-Q-4444")
	require.NoError(t, err)

	request := akinet.HTTPRequest{
		Seq:        1,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Method:     "GET",
		URL:        testURL,
		Host:       "example.com",
		Header: http.Header{
			"X-Api-Key":  {"opq-H-1111"},
			"X_api_key":  {"opq-H-2222"},
			"X-Trace-Id": {"opq-H-3333"},
		},
		Body: memview.New(nil),
	}

	text := redactedText(t, redactor, request)
	for _, secret := range []string{"opq-Q-1111", "opq-Q-2222", "opq-Q-3333", "opq-H-1111", "opq-H-2222"} {
		assert.NotContains(t, text, secret)
	}
	for _, kept := range []string{"opq-Q-4444", "opq-H-3333"} {
		assert.Contains(t, text, kept)
	}
}

func TestKeyMatching_CredentialHeaders(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, nil)

	headers := []string{
		"X-Vault-Token", "Private-Token", "X-Goog-Api-Key", "Ocp-Apim-Subscription-Key",
		"X-Session-Token", "X-Shopify-Access-Token", "X-Refresh-Token", "X-Client-Secret",
		"X-Algolia-API-Key",
	}
	response := errorResponse("application/json", `{"error":"bad request"}`)
	for i, h := range headers {
		response.Header.Set(h, fmt.Sprintf("opq-H-%04d", i))
	}
	response.Header.Set("X-Request-Id", "opq-H-kept")

	text := redactedText(t, redactor, response)
	for i, h := range headers {
		assert.NotContains(t, text, fmt.Sprintf("opq-H-%04d", i), h)
	}
	assert.Contains(t, text, "opq-H-kept")
}

func TestKeyMatching_CompositeAndCredentialQueryParameters(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, nil)

	testURL, err := url.Parse("https://example.com/v1/files?X-Amz-Signature=opq-Q-1111&id_token=opq-Q-2222" +
		"&user%5Bpassword%5D=opq-Q-3333&user.password=opq-Q-4444&user%5Bname%5D=opq-Q-5555")
	require.NoError(t, err)

	request := akinet.HTTPRequest{
		Seq:        1,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Method:     "GET",
		URL:        testURL,
		Host:       "example.com",
		Header:     http.Header{},
		Body:       memview.New(nil),
	}

	text := redactedText(t, redactor, request)
	for _, secret := range []string{"opq-Q-1111", "opq-Q-2222", "opq-Q-3333", "opq-Q-4444"} {
		assert.NotContains(t, text, secret)
	}
	assert.Contains(t, text, "opq-Q-5555")
}

func TestKeyMatching_UserFieldNames(t *testing.T) {
	// The user's settings name the field one way; the traffic spells it others.
	redactor := newKeyMatchingRedactor(t, []string{"Customer-Ref"})

	for _, body := range []string{
		`{"customer_ref":"opq-CR-1111"}`,
		`{"customerRef":"opq-CR-1111"}`,
		`{"CUSTOMER-REF":"opq-CR-1111"}`,
	} {
		text := redactedText(t, redactor, errorResponse("application/json", body))
		assert.NotContains(t, text, "opq-CR-1111", body)
	}

	text := redactedText(t, redactor, errorResponse("application/json", `{"customer_refs":"opq-CR-2222"}`))
	assert.Contains(t, text, "opq-CR-2222")
}

// Field names in the user's settings match across separators, but only as the
// whole name: unlike the default keys, not as the last part of a composite
// name, since a user's name can be as general as "id".
func TestKeyMatching_CompositeUserFieldNames(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, []string{"user.ssn", "id"})

	for _, body := range []string{
		`{"user_ssn":"opq-SSN-1111"}`,
		`{"userSsn":"opq-SSN-1111"}`,
		`{"user.ssn":"opq-SSN-1111"}`,
		`{"id":"opq-SSN-1111"}`,
	} {
		text := redactedText(t, redactor, errorResponse("application/json", body))
		assert.NotContains(t, text, "opq-SSN-1111", body)
	}

	text := redactedText(t, redactor, errorResponse("application/x-www-form-urlencoded",
		"user%5Bssn%5D=opq-SSN-2222&user%5Bid%5D=opq-SSN-3333&order.id=opq-SSN-4444"))
	assert.NotContains(t, text, "opq-SSN-2222")
	assert.Contains(t, text, "opq-SSN-3333")
	assert.Contains(t, text, "opq-SSN-4444")
}

// A name in the user's settings that is percent-encoded matches the same name
// captured encoded or decoded.
func TestKeyMatching_PercentEncodedUserFieldName(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, []string{"customer%2Dref"})

	for _, body := range []string{
		`{"customer%2Dref":"opq-CR-1111"}`,
		`{"customer-ref":"opq-CR-1111"}`,
	} {
		text := redactedText(t, redactor, errorResponse("application/json", body))
		assert.NotContains(t, text, "opq-CR-1111", body)
	}
}

// A name in the user's settings that has no letters or digits normalizes to ""
// and must not match the names that normalize to "" too.
func TestKeyMatching_UserFieldNameWithoutLettersOrDigits(t *testing.T) {
	redactor := newKeyMatchingRedactor(t, []string{"--"})

	text := redactedText(t, redactor, errorResponse("application/json", `{"__":"opq-E-1111","ok":"opq-E-2222"}`))
	assert.Contains(t, text, "opq-E-1111")
	assert.Contains(t, text, "opq-E-2222")
}
