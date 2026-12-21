package rest

import (
	"errors"
	"net/url"
	"strings"
)

// Shown in place of a proxy URL's user information, and of a whole --proxy
// value that cannot be parsed but may hold credentials.
const redactedProxyUserinfo = "xxxxx"

// parseProxyAddress turns a --proxy value into the proxy URL. The flag takes
// a domain name, an IP address or a URL, each with an optional port; a value
// without a scheme is an HTTP proxy, so "proxy.example.com:3128" means
// "http://proxy.example.com:3128".
//
// The scheme has to be added before parsing: url.Parse reads
// "proxy.example.com:3128" as the scheme "proxy.example.com", and
// "proxy.example.com" as a path, both with no host to dial.
func parseProxyAddress(address string) (*url.URL, error) {
	raw := address
	switch {
	case strings.HasPrefix(raw, "//"):
		// A URL without a scheme, "//proxy.example.com:3128".
		raw = "http:" + raw
	case !strings.Contains(raw, "://"):
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse errors quote their input, which may hold a password, so
		// the error is not returned to callers that might log it.
		return nil, errors.New("not a valid domain name, IP address or URL")
	}
	if u.Host == "" {
		return nil, errors.New("no proxy host")
	}
	// An unescaped '/', '?' or '#' in a password ends the host early, as in
	// "http://alice:12/3@proxy:3128", so the password lands in the path and
	// would be logged as is. Rejected, so callers redact the whole value.
	if strings.Contains(u.Path+u.RawQuery+u.Fragment, "@") {
		return nil, errors.New("user name or password not percent-encoded")
	}
	return u, nil
}

// RedactProxyAddress returns a --proxy value that is safe to log or send in
// telemetry: the user information (user name and password) is replaced, and
// a value that cannot be parsed is replaced whole if it may hold credentials.
func RedactProxyAddress(address string) string {
	u, err := parseProxyAddress(address)
	if err != nil {
		if strings.Contains(address, "@") {
			return redactedProxyUserinfo
		}
		return address
	}
	return redactProxyURL(u)
}

// Some proxies take a token as the user name, so the whole user information
// is replaced, not only the password as url.URL.Redacted does.
func redactProxyURL(u *url.URL) string {
	if u.User == nil {
		return u.String()
	}
	redacted := *u
	redacted.User = url.User(redactedProxyUserinfo)
	return redacted.String()
}
