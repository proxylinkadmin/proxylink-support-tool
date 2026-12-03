// Which build this is, and what the server may say about it.
//
// Deliberately NOT behind the windows build tag, like server.go and trust.go: what a server
// answer is allowed to mean is a pure function `go test` can reach. See version_test.go.
//
// Up to v10 a copy of this tool had no number and never asked whether it was current. A
// copy kept in Downloads and opened again months later ran its old code against the
// customer's PC, and nobody, the server included, could tell. From v11 every request says
// which build is asking, and the first answer says whether that build may go on.
//
// WHAT THIS DOES NOT DO: it downloads nothing, replaces nothing and starts nothing. An
// out-of-date copy says so and names the page the technician sent; the customer fetches the
// new file with their own browser, where Windows checks its signature as for any download.

package main

import (
	"errors"
	"net/http"
	"regexp"
)

// toolVersion is this build's number. build.sh sets it from the VERSION file
// (-ldflags "-X main.toolVersion=11"); a build made any other way says "dev".
var toolVersion = "dev"

// versionHeader carries toolVersion on every request to ProxyLink's server, and to no
// other host: the installers are fetched with downloadClient, which does not send it.
const versionHeader = "X-ProxyLink-Support-Version"

// The server's two words about this build. Anything else, a missing field included, means
// nothing: the answer may choose between meanings compiled in here, it cannot add one.
const (
	updateAvailable = "available" // works, a newer one exists
	updateRequired  = "required"  // too old to be used
)

func updateState(raw string) string {
	switch raw {
	case updateAvailable, updateRequired:
		return raw
	}
	return ""
}

// errOutdated: the server refused this build as too old (HTTP 426, or the word "required"
// in an answer). Nothing on the machine has been touched when it is returned.
var errOutdated = errors.New("this copy of ProxyLink Support is out of date")

// versionTransport adds the build's number to a request.
type versionTransport struct{ base http.RoundTripper }

func (t versionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	out.Header.Set(versionHeader, toolVersion)
	return t.base.RoundTrip(out)
}

// CloseIdleConnections passes the call on. http.Client only forwards it to a Transport
// that has this method, so without it apiClient.CloseIdleConnections() did nothing, and the
// retry of the ready notice went out again on the same dead connection (review).
func (t versionTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

var codeShape = regexp.MustCompile(`\A[A-Z0-9]{6,8}\z`)

// downloadPage is where a newer copy is fetched: the session's own page, the one the
// technician sent, on the server compiled into this build. Built here from a checked code;
// never an address taken from an answer. "" when the code is not shaped like a code.
func downloadPage(server, code string) string {
	host, ok := allowedServer(server)
	if !ok || !codeShape.MatchString(code) {
		return ""
	}
	return host + "/support/" + code
}
