package data_masks

import (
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
	for _, name := range []string{"access_token", "access-token", "accessToken", "ACCESS_TOKEN", "Access-Token", "accesstoken"} {
		assert.Equal(t, "accesstoken", normalizeFieldName(name), name)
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
