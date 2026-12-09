package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRedactCommandLine(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "no proxy",
			args: []string{"postman-insights-agent", "kube", "run", "--enable-https-capture"},
			want: []string{"postman-insights-agent", "kube", "run", "--enable-https-capture"},
		},
		{
			name: "separate value",
			args: []string{"postman-insights-agent", "--proxy", "http://alice:s3cr3t@proxy:3128", "kube", "run"},
			want: []string{"postman-insights-agent", "--proxy", "http://xxxxx@proxy:3128", "kube", "run"},
		},
		{
			name: "equals value",
			args: []string{"postman-insights-agent", "kube", "run", "--proxy=alice:s3cr3t@proxy:3128"},
			want: []string{"postman-insights-agent", "kube", "run", "--proxy=http://xxxxx@proxy:3128"},
		},
		{
			name: "no credentials",
			args: []string{"postman-insights-agent", "--proxy", "http://proxy:3128"},
			want: []string{"postman-insights-agent", "--proxy", "http://proxy:3128"},
		},
		{
			name: "flag without value",
			args: []string{"postman-insights-agent", "--proxy"},
			want: []string{"postman-insights-agent", "--proxy"},
		},
		{
			name: "after --",
			args: []string{"postman-insights-agent", "apidump", "--", "--proxy", "alice:s3cr3t@proxy"},
			want: []string{"postman-insights-agent", "apidump", "--", "--proxy", "http://xxxxx@proxy"},
		},
		{
			// A string flag can take "--proxy" as its value.
			name: "--proxy as a flag value",
			args: []string{"postman-insights-agent", "--log-format", "--proxy", "--proxy", "http://alice:s3cr3t@proxy:3128", "apidump"},
			want: []string{"postman-insights-agent", "--log-format", "--proxy", "--proxy", "http://xxxxx@proxy:3128", "apidump"},
		},
		{
			name: "--proxy as a flag value, then --proxy=",
			args: []string{"postman-insights-agent", "--log-format", "--proxy", "--proxy=http://alice:s3cr3t@proxy:3128"},
			want: []string{"postman-insights-agent", "--log-format", "--proxy", "--proxy=http://xxxxx@proxy:3128"},
		},
		{
			// A string flag can take "--" as its value; --proxy still applies.
			name: "-- as a flag value",
			args: []string{"postman-insights-agent", "--log-format", "--", "--proxy=http://alice:s3cr3t@proxy:3128"},
			want: []string{"postman-insights-agent", "--log-format", "--", "--proxy=http://xxxxx@proxy:3128"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			original := append([]string(nil), tc.args...)
			assert.Equal(t, tc.want, redactCommandLine(tc.args))
			assert.Equal(t, original, tc.args, "input must not change")
		})
	}
}
