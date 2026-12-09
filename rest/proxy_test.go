package rest

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProxyAddress(t *testing.T) {
	tests := []struct {
		address    string
		wantScheme string
		wantHost   string
		wantUser   string
	}{
		{"proxy.example.com", "http", "proxy.example.com", ""},
		{"proxy.example.com:3128", "http", "proxy.example.com:3128", ""},
		{"10.0.0.1:3128", "http", "10.0.0.1:3128", ""},
		{"[::1]:3128", "http", "[::1]:3128", ""},
		{"http://proxy.example.com:3128", "http", "proxy.example.com:3128", ""},
		{"https://proxy.example.com", "https", "proxy.example.com", ""},
		{"socks5://proxy.example.com:1080", "socks5", "proxy.example.com:1080", ""},
		{"http://alice:s3cr3t@proxy.example.com:3128", "http", "proxy.example.com:3128", "alice:s3cr3t"},
		{"alice:s3cr3t@proxy.example.com:3128", "http", "proxy.example.com:3128", "alice:s3cr3t"},
		{"//proxy.example.com:3128", "http", "proxy.example.com:3128", ""},
		{"http://alice:s3%2Fcr3t@proxy.example.com:3128", "http", "proxy.example.com:3128", "alice:s3%2Fcr3t"},
	}
	for _, tc := range tests {
		t.Run(tc.address, func(t *testing.T) {
			u, err := parseProxyAddress(tc.address)
			require.NoError(t, err)
			assert.Equal(t, tc.wantScheme, u.Scheme)
			assert.Equal(t, tc.wantHost, u.Host)
			if tc.wantUser == "" {
				assert.Nil(t, u.User)
			} else {
				assert.Equal(t, tc.wantUser, u.User.String())
			}
		})
	}
}

func TestParseProxyAddressErrorsDoNotQuoteInput(t *testing.T) {
	for _, address := range []string{
		"http://alice:s3cr3t@[::1",
		"http://",
		// An unescaped '/', '?' or '#' in the password.
		"http://alice:12/s3cr3t@proxy.example.com:3128",
		"http://alice:12?s3cr3t@proxy.example.com:3128",
		"http://alice:12#s3cr3t@proxy.example.com:3128",
	} {
		_, err := parseProxyAddress(address)
		require.Error(t, err, address)
		assert.NotContains(t, err.Error(), "s3cr3t", address)
	}
}

func TestRedactProxyAddress(t *testing.T) {
	tests := []struct {
		address string
		want    string
	}{
		{"proxy.example.com:3128", "http://proxy.example.com:3128"},
		{"http://proxy.example.com:3128", "http://proxy.example.com:3128"},
		{"http://alice:s3cr3t@proxy.example.com:3128", "http://xxxxx@proxy.example.com:3128"},
		{"alice:s3cr3t@proxy.example.com:3128", "http://xxxxx@proxy.example.com:3128"},
		// A token used as the user name is redacted too.
		{"http://t0ken@proxy.example.com", "http://xxxxx@proxy.example.com"},
		// Unparsable: replaced whole when it may hold credentials.
		{"http://alice:s3cr3t@[::1", "xxxxx"},
		{"http://", "http://"},
		{"http://alice:12/s3cr3t@proxy.example.com:3128", "xxxxx"},
		{"alice:12?s3cr3t@proxy.example.com:3128", "xxxxx"},
		{"//alice:s3cr3t@proxy.example.com:3128", "http://xxxxx@proxy.example.com:3128"},
	}
	for _, tc := range tests {
		t.Run(tc.address, func(t *testing.T) {
			got := RedactProxyAddress(tc.address)
			assert.Equal(t, tc.want, got)
			assert.False(t, strings.Contains(got, "s3cr3t") || strings.Contains(got, "t0ken"), got)
		})
	}
}
