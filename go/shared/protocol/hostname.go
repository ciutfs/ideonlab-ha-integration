package protocol

import "strings"

const (
	// LegacyLabelLength is the hostname label of controllers created before
	// short names. Those names stay valid and are not rewritten.
	LegacyLabelLength = 32
	// ShortLabelLength is the label assigned to a new controller.
	ShortLabelLength = 8
)

// shortAlphabet omits characters that are easy to confuse when read aloud.
const shortAlphabet = "abcdefghijkmnpqrstuvwxyz23456789"

// ValidControllerLabel accepts the historical 32-hex label and the short label.
func ValidControllerLabel(label string) bool {
	switch len(label) {
	case LegacyLabelLength:
		return strings.Trim(label, "0123456789abcdef") == ""
	case ShortLabelLength:
		return strings.Trim(label, shortAlphabet) == ""
	default:
		return false
	}
}

// ReservedLabel is a name that must not be issued to a new controller.
func ReservedLabel(label string) bool {
	switch strings.ToLower(label) {
	case "api", "ha", "www", "mail", "ns1", "ns2", "tunnel", "health",
		"test1", "secure", "localhost", "gateway", "admin", "root", "null",
		"ide", "ideonlab", "obgon":
		return true
	default:
		return false
	}
}
