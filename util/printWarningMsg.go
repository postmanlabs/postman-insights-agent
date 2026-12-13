package util

import (
	"fmt"

	"github.com/postmanlabs/postman-insights-agent/printer"
)

const warningMessage = `
██     ██  █████  ██████  ███    ██ ██ ███    ██  ██████  
██     ██ ██   ██ ██   ██ ████   ██ ██ ████   ██ ██       
██  █  ██ ███████ ██████  ██ ██  ██ ██ ██ ██  ██ ██   ███ 
██ ███ ██ ██   ██ ██   ██ ██  ██ ██ ██ ██  ██ ██ ██    ██ 
 ███ ███  ██   ██ ██   ██ ██   ████ ██ ██   ████  ██████  
                                                          
 ______   ______   ______   ______   ______   ______ 
/_____/  /_____/  /_____/  /_____/  /_____/  /_____/ 
																										
YOU ARE USING UNDOCUMENTED FLAGS ONLY FOR DEBUGGING AND
TESTING. THESE FLAGS ARE NOT MEANT TO BY USED BY END USERS
UNLESS THEY ARE DIRECTED TO DO SO BY POSTMAN SUPPORT!!!
 ______   ______   ______   ______   ______   ______ 
/_____/  /_____/  /_____/  /_____/  /_____/  /_____/ 
																										
See below for flags and their warning:`

func PrintFlagsWarning(warningFlags map[string]string) {
	// Print banner
	printer.Warningf("%s\n", warningMessage)

	// Print flags and their warnings
	for flag, warning := range warningFlags {
		fmt.Printf("Flag: %s\tWarning: %s\n", flag, warning)
	}

	// Print new line
	fmt.Printf("\n")
}

// ReproModeDocsURL is the Learning Center page on what repro mode sends and how
// it is redacted.
const ReproModeDocsURL = "https://learning.postman.com/docs/insights/data/repro-mode-security"

const reproModeMessage = `With the %s flag, the Postman Insights Agent sends the request and response payloads of error (4xx and 5xx) responses to the Postman cloud.

Before sending them, the agent redacts authorization and cookie headers, values that match known secret patterns, and fields named in its default list or in your project's redaction settings.
Field names match ignoring case, '-' and '_'.
Plain-text and truncated bodies are not redacted by field name, only by secret pattern.
It is your responsibility to ensure that any additional sensitive fields are appropriately redacted.
For more information, please see: %s.

By enabling this flag you acknowledge that you have read this message and accompanying documentation, and that you both understand the risks and have appropriate permission to proceed.
`

func PrintReproModeWarning(flag string) {
	printer.Warningf(reproModeMessage,
		printer.Color.Yellow(flag),
		printer.Color.Blue(ReproModeDocsURL))
}
