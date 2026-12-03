package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpdateStateKnowsTwoWordsOnly(t *testing.T) {
	for raw, want := range map[string]string{
		"available": "available", "required": "required",
		"": "", "none": "", "Required": "", "required ": "", "https://evil.example/x.exe": "", "yes": "",
	} {
		if got := updateState(raw); got != want {
			t.Errorf("updateState(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestEveryRequestSaysWhichBuildAsks(t *testing.T) {
	old := toolVersion
	toolVersion = "11"
	defer func() { toolVersion = old }()

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(versionHeader)
	}))
	defer srv.Close()

	c := &http.Client{Transport: versionTransport{http.DefaultTransport}}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set(versionHeader, "999") // a caller cannot say otherwise
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got != "11" {
		t.Errorf("server saw %q, want 11", got)
	}
	if req.Header.Get(versionHeader) != "999" {
		t.Error("the caller's own request was changed; RoundTrip must work on a copy")
	}
}

type countingBase struct{ closed int }

func (c *countingBase) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrUseLastResponse
}
func (c *countingBase) CloseIdleConnections() { c.closed++ }

// The retry of the ready notice depends on this: a client only forwards the call to a
// transport that has the method.
func TestClosingIdleConnectionsReachesTheRealTransport(t *testing.T) {
	base := &countingBase{}
	(&http.Client{Transport: versionTransport{base}}).CloseIdleConnections()
	if base.closed != 1 {
		t.Errorf("the real transport was told %d times, want 1", base.closed)
	}
}

func TestTheDownloadPageIsOursAndNothingElse(t *testing.T) {
	const s = "https://app.proxylink.dev"
	if got := downloadPage(s, "AB12CD"); got != s+"/support/AB12CD" {
		t.Errorf("got %q", got)
	}
	for _, c := range []struct{ server, code string }{
		{s, ""}, {s, "ab12cd"}, {s, "AB12C"}, {s, "AB12CD34X"}, {s, "AB12/../"}, {s, "AB12CD\n"}, {s, "AB 2CD"}, {s, "AB12CD?x"},
		{"https://evil.example", "AB12CD"}, {"http://app.proxylink.dev", "AB12CD"}, {s + "/x", "AB12CD"}, {"", "AB12CD"},
	} {
		if got := downloadPage(c.server, c.code); got != "" {
			t.Errorf("downloadPage(%q, %q) = %q, want nothing", c.server, c.code, got)
		}
	}
}

func TestCleaningAnAnswerKeepsOnlyAKnownWord(t *testing.T) {
	if got := cleanWho(&whoResponse{Technician: "A", Update: "required"}).Update; got != "required" {
		t.Errorf("got %q", got)
	}
	if got := cleanWho(&whoResponse{Technician: "A", Update: "run this"}).Update; got != "" {
		t.Errorf("an unknown word survived: %q", got)
	}
}
