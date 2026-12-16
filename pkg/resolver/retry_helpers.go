package resolver

import "strings"

var retryableErrorSnippets = []string{
	"connection refused",
	"no such host",
	"timeout",
	"network is unreachable",
	"connection reset",
	"dial tcp",
	"couldn't connect to server",
	"connection timed out",
	"network unreachable",
	"host unreachable",
	"temporary failure",
	"server misbehaving",
	"name resolution failure",
}

func errorLooksRetryable(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	for _, snip := range retryableErrorSnippets {
		if strings.Contains(errStr, snip) {
			return true
		}
	}
	return false
}
