package data_masks

import (
	"embed"
	"strings"
	"sync"

	"github.com/akitasoftware/go-utils/sets"
	"github.com/pkg/errors"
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

// fieldNameSeparators deletes the characters that field-name matching ignores.
// NewReplacer takes (old, new) pairs: each separator is replaced with "".
var fieldNameSeparators = strings.NewReplacer(
	"-", "",
	"_", "",
)

// normalizeFieldName returns the form in which field names are compared: lower
// case, without '-' or '_'. So "access_token", "access-token", "accessToken"
// and "ACCESS_TOKEN" are one name, whether they come from the default list, the
// user's redaction settings or the captured traffic.
func normalizeFieldName(name string) string {
	return fieldNameSeparators.Replace(strings.ToLower(name))
}

// normalizedFieldNames returns the set of the given names, normalized.
func normalizedFieldNames(names []string) sets.Set[string] {
	result := sets.NewSet[string]()
	for _, name := range names {
		result.Insert(normalizeFieldName(name))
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
