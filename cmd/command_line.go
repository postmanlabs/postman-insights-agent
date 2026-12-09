package cmd

import (
	"slices"
	"strings"

	"github.com/postmanlabs/postman-insights-agent/rest"
)

// redactCommandLine returns a copy of the command line that is safe to send
// in telemetry: the --proxy value, which may carry the proxy's user name and
// password, is redacted. It covers both "--proxy value" and "--proxy=value".
func redactCommandLine(args []string) []string {
	const proxyFlag = "--proxy"

	redacted := slices.Clone(args)
	for i := 0; i < len(redacted); i++ {
		arg := redacted[i]
		// No stop at "--": a string flag can take "--" as its value, as in
		// "--log-format -- --proxy=...", and redacting a positional argument
		// that looks like the flag only changes telemetry.
		switch {
		case arg == proxyFlag && i+1 < len(redacted):
			redacted[i+1] = rest.RedactProxyAddress(redacted[i+1])
			i++
		case strings.HasPrefix(arg, proxyFlag+"="):
			redacted[i] = proxyFlag + "=" + rest.RedactProxyAddress(strings.TrimPrefix(arg, proxyFlag+"="))
		}
	}
	return redacted
}
