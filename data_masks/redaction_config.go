package data_masks

import (
	"embed"
	"net/url"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/akitasoftware/go-utils/sets"
	"github.com/pkg/errors"
	"golang.org/x/text/cases"
	"golang.org/x/text/width"
	"gopkg.in/yaml.v2"
)

var (
	//go:embed redaction_config.yaml
	redactionFileFS embed.FS

	onceConfigLoad sync.Once
	config         redactionConfig
	configErr      error = nil
)

type redactionConfig struct {
	SensitiveKeys         []string `yaml:"sensitive_keys"`
	SensitiveValueRegexes []string `yaml:"sensitive_value_regexes"`
}

// sensitiveKeySubstrings are the normalized words that make a field name
// sensitive wherever they appear in it, as in "X-Algolia-API-Key" or
// "rsaPrivateKey". Keep this list short and specific: every other default key
// is an exact name in redaction_config.yaml, so that common names such as
// "tokenId" are not redacted.
var sensitiveKeySubstrings = []string{
	"apikey",
	"privatekey",
}

// normalizeFieldName returns the form in which field names are compared: case
// and width folded, with only letters and digits kept. So "access_token",
// "access-token", "accessToken", "ACCESS_TOKEN" and the full-width
// "ａｃｃｅｓｓ＿ｔｏｋｅｎ" are one name, and so are "user.ssn" and "user_ssn",
// whether they come from the default list, the user's redaction settings or
// the captured traffic. A name that is still percent-encoded is decoded first,
// so "customer%2Dref" and "customer-ref" are one name too. A name with no
// letters or digits normalizes to "".
func normalizeFieldName(name string) string {
	return foldFieldName(decodeFieldName(name))
}

// decodeFieldName percent-decodes the given name, as in "user%5Bpassword%5D".
// A name that is not valid percent-encoding, such as "100%", is returned as it
// is.
func decodeFieldName(name string) string {
	if !strings.Contains(name, "%") {
		return name
	}
	if decoded, err := url.QueryUnescape(name); err == nil {
		return decoded
	}
	return name
}

// foldFieldName is normalizeFieldName without the percent-decoding.
func foldFieldName(name string) string {
	if isASCII(name) {
		var b strings.Builder
		b.Grow(len(name))
		for i := 0; i < len(name); i++ {
			c := name[i]
			switch {
			case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
				b.WriteByte(c)
			case 'A' <= c && c <= 'Z':
				b.WriteByte(c + ('a' - 'A'))
			}
		}
		return b.String()
	}

	// A Caser keeps state, so it cannot be shared between goroutines.
	folded := cases.Fold().String(width.Fold.String(name))
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, folded)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// fieldNameForms holds the normalized forms of a captured field name.
type fieldNameForms struct {
	// The whole name, normalized.
	whole string

	// For a composite name such as "user[password]", "user[][password]" or
	// "user.password", as Rails, PHP and JavaScript clients send them, its last
	// part, normalized: "password". Array indices at the end are skipped, so
	// the last part of "user[password][0]" is "password" too. Empty when the
	// name is not composite.
	last string
}

// newFieldNameForms returns the forms of the given captured field name. A name
// that is still percent-encoded, such as "user%5Bpassword%5D", is decoded
// first.
func newFieldNameForms(name string) fieldNameForms {
	name = decodeFieldName(name)

	forms := fieldNameForms{whole: foldFieldName(name)}
	parts := strings.FieldsFunc(name, func(r rune) bool {
		return r == '[' || r == ']' || r == '.'
	})
	if len(parts) > 1 {
		for i := len(parts) - 1; i >= 0; i-- {
			if !isArrayIndex(parts[i]) {
				forms.last = foldFieldName(parts[i])
				break
			}
		}
	}
	return forms
}

// isArrayIndex reports whether the given part of a composite name is a number,
// as in "password[0]".
func isArrayIndex(part string) bool {
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			return false
		}
	}
	return part != ""
}

// matchesAny reports whether either form of the name is in the given set of
// normalized names. An empty form never matches. Only the default keys match
// this way; see userRedactionConfig.redactFieldsNamed.
func (f fieldNameForms) matchesAny(names sets.Set[string]) bool {
	return (f.whole != "" && names.Contains(f.whole)) ||
		(f.last != "" && names.Contains(f.last))
}

// containsSensitiveSubstring reports whether the whole name contains one of
// sensitiveKeySubstrings.
func (f fieldNameForms) containsSensitiveSubstring() bool {
	for _, word := range sensitiveKeySubstrings {
		if strings.Contains(f.whole, word) {
			return true
		}
	}
	return false
}

// normalizedFieldNames returns the set of the given names, normalized. Names
// that normalize to "" are left out, so that they cannot match anything.
func normalizedFieldNames(names []string) sets.Set[string] {
	result := sets.NewSet[string]()
	for _, name := range names {
		if normalized := normalizeFieldName(name); normalized != "" {
			result.Insert(normalized)
		}
	}
	return result
}

func (c *redactionConfig) sanitizeConfigData() bool {
	// Normalize the keys, which also removes duplicates.
	c.SensitiveKeys = normalizedFieldNames(c.SensitiveKeys).AsSlice()

	return false
}

func loadConfigFromFile() (*redactionConfig, error) {
	onceConfigLoad.Do(func() {
		data, err := redactionFileFS.Open("redaction_config.yaml")
		if err != nil {
			configErr = errors.Wrap(err, "failed to open config file")
		}

		dec := yaml.NewDecoder(data)
		if err := dec.Decode(&config); err != nil {
			configErr = errors.Wrap(err, "failed to parse YAML")
		}

		config.sanitizeConfigData()
	})

	return &config, configErr
}
