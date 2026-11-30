package http

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultUserAgent(t *testing.T) {
	var mu sync.Mutex
	got := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Get("User-Agent")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	res := map[string]interface{}{}
	if _, httpErr, err := Get(srv.URL, nil, &res); err != nil {
		t.Fatalf("Get failed: %v", err)
	} else if httpErr != nil {
		t.Fatalf("Get returned http error: %+v", httpErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if got != "go-oidfed" {
		t.Fatalf("default User-Agent = %q, want %q", got, "go-oidfed")
	}
}

func TestSetUserAgent(t *testing.T) {
	cases := []string{"LightHouse 1.2.3", "custom/2.0 (https://example.org)"}
	for _, ua := range cases {
		SetUserAgent(ua)
		var mu sync.Mutex
		got := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got = r.Header.Get("User-Agent")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))

		res := map[string]interface{}{}
		if _, httpErr, err := Get(srv.URL, nil, &res); err != nil {
			srv.Close()
			t.Fatalf("Get failed: %v", err)
		} else if httpErr != nil {
			srv.Close()
			t.Fatalf("Get returned http error: %+v", httpErr)
		}
		srv.Close()

		mu.Lock()
		if got != ua {
			t.Fatalf("User-Agent = %q, want %q", got, ua)
		}
		mu.Unlock()
	}
	// restore default so other tests are unaffected
	SetUserAgent("go-oidfed")
}

// A server that never answers the response headers must fail after the
// header timeout and must not be retried (a timeout retry would just burn
// the per-attempt budget again for a dead remote).
func TestHeaderTimeoutNotRetried(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		time.Sleep(7 * time.Second) // longer than the 5s response header timeout
	}))
	defer srv.Close()

	start := time.Now()
	_, _, err := Get(srv.URL, nil, nil)
	require.Error(t, err)
	assert.Equal(t, int32(1), attempts.Load(), "a timeout must not be retried")
	elapsed := time.Since(start)
	assert.True(t, elapsed >= 4*time.Second, "expected the header timeout to fire at ~5s, got %v", elapsed)
	assert.True(t, elapsed < 7*time.Second, "the header timeout must preempt the sleeping handler, got %v", elapsed)
}

// A connection that is dropped without a response (network-level error, no
// timeout) must be retried: it already failed fast and a fresh attempt may
// succeed.
func TestFastNetworkErrorRetried(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	res := map[string]interface{}{}
	_, httpErr, err := Get(srv.URL, nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(2), attempts.Load(), "a fast network error must be retried")
}

func init() {
	// guard against a leftover non-default UA, dial control or limit from an
	// earlier test in the run
	SetUserAgent("go-oidfed")
	SetDialControl(nil)
	SetMaxRedirects(10)
	SetResponseBodyLimit(defaultResponseBodyLimit)
}

// redirectingServers returns a server that answers every request with a
// redirect of the given status to a second server, along with the number of
// requests the redirector received and the number of requests the second
// server received. The redirect names a different host:port, which the
// shared client must refuse (see TestGetRefusesDifferentPortRedirect).
func redirectingServers(t *testing.T, status int) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(target.Close)
	var redirects atomic.Int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirects.Add(1)
		http.Redirect(w, r, target.URL+"/elsewhere", status)
	}))
	t.Cleanup(redirector.Close)
	return redirector, &redirects, &reached
}

// sameServerRedirector returns a server that answers GET / with a redirect
// of the given status to /target on the same origin, and a counter of
// requests to /target.
func sameServerRedirector(t *testing.T, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var reached atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/target", status)
			return
		}
		reached.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &reached
}

// A POST may carry a client assertion in its body; following a 307/308
// redirect would resend it to whatever the redirect names.
func TestPostDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		redirector, _, reached := redirectingServers(t, status)
		form := map[string]string{"client_assertion": "assertion"}
		res := map[string]interface{}{}
		_, _, err := Post(redirector.URL, form, &res, nil)
		assert.Error(t, err, "%d: Post followed the redirect", status)
		_, err = Do().R().SetFormData(form).Post(redirector.URL)
		assert.Error(t, err, "%d: a client POST followed the redirect", status)
		assert.Equal(t, int32(0), reached.Load(), "%d: the redirect target was reached", status)
	}
}

func TestGetFollowsRedirects(t *testing.T) {
	// A same-origin redirect is followed; a redirect to a different host or
	// port would be refused (TestGetRefusesDifferentPortRedirect).
	redirector, reached := sameServerRedirector(t, http.StatusTemporaryRedirect)
	res := map[string]interface{}{}
	_, httpErr, err := Get(redirector.URL, nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(1), reached.Load())

	// The /target path responds directly (and 200s) without a redirect.
	reached.Store(0)
	_, httpErr, err = Get(redirector.URL+"/target", nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(1), reached.Load())
}

// A POST may carry a single-use client assertion (jti); a retry would resend
// it, and the endpoint must refuse a replayed jti. A dropped connection,
// which is retried for a GET (TestFastNetworkErrorRetried), is not retried
// for a POST.
func TestPostNetworkErrorNotRetried(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()

	res := map[string]interface{}{}
	_, _, err := Post(srv.URL, map[string]string{"a": "b"}, &res, nil)
	require.Error(t, err)
	assert.Equal(t, int32(1), attempts.Load(), "Post must not be retried")

	attempts.Store(0)
	_, err = Do().R().SetFormData(map[string]string{"a": "b"}).Post(srv.URL)
	require.Error(t, err)
	assert.Equal(t, int32(1), attempts.Load(), "a client POST must not be retried")
}

// TestGetRefusesCrossOriginRedirect drives redirectPolicy directly with
// crafted requests (no network) so every rule is exercised deterministically.
func TestGetRefusesCrossOriginRedirect(t *testing.T) {
	mustParse := func(s string) *url.URL {
		t.Helper()
		u, err := url.Parse(s)
		require.NoError(t, err)
		return u
	}
	cases := []struct {
		name    string
		orig    string
		next    string
		post    bool
		wantErr bool
	}{
		{"same host and port", "http://op.example.org/", "http://op.example.org/path", false, false},
		{"http to https upgrade", "http://op.example.org:80/", "https://op.example.org:443/", false, false},
		{"https to http downgrade", "https://op.example.org/", "http://op.example.org/", false, true},
		{"host change", "https://op.example.org/", "https://other.example.org/", false, true},
		{"port change", "https://op.example.org/", "https://op.example.org:8443/", false, true},
		{"POST redirect", "https://op.example.org/", "https://op.example.org/path", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodGet
			if tc.post {
				method = http.MethodPost
			}
			via := []*http.Request{{Method: method, URL: mustParse(tc.orig)}}
			err := redirectPolicy(&http.Request{URL: mustParse(tc.next)}, via)
			if tc.wantErr {
				require.Error(t, err)
				require.True(t, errors.Is(err, errRedirectRefused), "want errRedirectRefused, got %v", err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// A GET must refuse a redirect to a different port (same host); the target
// must never be dialed and the refusal must not be retried.
func TestGetRefusesDifferentPortRedirect(t *testing.T) {
	redirector, redirects, reached := redirectingServers(t, http.StatusTemporaryRedirect)
	res := map[string]interface{}{}
	_, _, err := Get(redirector.URL, nil, &res)
	require.Error(t, err)
	require.True(t, errors.Is(err, errRedirectRefused), "want errRedirectRefused, got %v", err)
	assert.Equal(t, int32(1), redirects.Load(), "the refused redirect must not be retried")
	assert.Equal(t, int32(0), reached.Load(), "the redirect target must never be dialed")
}

// A GET must refuse a redirect to a different host on the same port; the
// refusal happens before the new host is dialed and is not retried.
func TestGetRefusesDifferentHostRedirect(t *testing.T) {
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		u, _ := url.Parse(srv.URL)
		http.Redirect(w, r, "http://localhost:"+u.Port()+"/target", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	res := map[string]interface{}{}
	_, _, err := Get(srv.URL, nil, &res)
	require.Error(t, err)
	require.True(t, errors.Is(err, errRedirectRefused), "want errRedirectRefused, got %v", err)
	assert.Equal(t, int32(1), hits.Load(), "the refused redirect must not be retried")
}

// The installed dial control must see the resolved address of every
// outbound connection, a control error refuses the connection without a
// retry, and SetDialControl(nil) restores unrestricted dialing.
func TestDialControlRefusesConnection(t *testing.T) {
	t.Cleanup(func() { SetDialControl(nil) })

	var innerAddr atomic.Value
	var refuses atomic.Int32
	SetDialControl(func(network, address string, c syscall.RawConn) error {
		refuses.Add(1)
		innerAddr.Store(address)
		return errors.New("refused")
	})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	_, _, err := Get(srv.URL, nil, nil)
	require.Error(t, err)
	assert.Equal(t, int32(1), refuses.Load(), "a refused connection must not be retried")
	assert.Equal(t, int32(0), hits.Load(), "the server must never be reached")
	got := innerAddr.Load()
	require.NotNil(t, got, "the dial control must observe the resolved address")
	assert.Equal(t, srv.Listener.Addr().String(), got.(string))

	// nil restores unrestricted dialing.
	SetDialControl(nil)
	_, httpErr, err := Get(srv.URL, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
}

// A response body larger than the limit fails with
// resty.ErrResponseBodyTooLarge, is not retried, and small bodies are
// unaffected.
func TestResponseBodyLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/big" {
			_, _ = w.Write(make([]byte, 5<<20)) // 5 MiB > 4 MiB limit
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	res := map[string]interface{}{}
	_, _, err := Get(srv.URL+"/big", nil, &res)
	require.Error(t, err)
	require.ErrorIs(t, err, resty.ErrResponseBodyTooLarge)
	assert.Equal(t, int32(1), hits.Load(), "an oversized body must not be retried")

	_, httpErr, err := Get(srv.URL, nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(2), hits.Load())
}

// SetMaxRedirects must cap how many hops a GET follows; a refused hop (over
// the limit) is not retried, and raising the limit restores following.
func TestSetMaxRedirects(t *testing.T) {
	orig := maxRedirects
	t.Cleanup(func() { SetMaxRedirects(orig) })

	SetMaxRedirects(1)
	redirector, reached := sameServerRedirector(t, http.StatusTemporaryRedirect)
	res := map[string]interface{}{}
	_, _, err := Get(redirector.URL, nil, &res)
	require.Error(t, err)
	require.True(t, errors.Is(err, errRedirectRefused), "want errRedirectRefused, got %v", err)
	assert.Equal(t, int32(0), reached.Load(), "a redirect over the hop limit must not be followed")

	// raising the limit follows the same redirect.
	SetMaxRedirects(10)
	_, httpErr, err := Get(redirector.URL, nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(1), reached.Load())
}

// SetResponseBodyLimit must cap response bodies read into memory; an
// oversized body fails with resty.ErrResponseBodyTooLarge without a retry,
// and a non-positive limit disables the cap (resty semantics).
func TestSetResponseBodyLimit(t *testing.T) {
	t.Cleanup(func() { SetResponseBodyLimit(defaultResponseBodyLimit) })

	body := []byte(`{"data":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	SetResponseBodyLimit(32)
	res := map[string]interface{}{}
	_, _, err := Get(srv.URL, nil, &res)
	require.Error(t, err)
	require.ErrorIs(t, err, resty.ErrResponseBodyTooLarge)
	assert.Equal(t, int32(1), hits.Load(), "an oversized body must not be retried")

	SetResponseBodyLimit(0)
	_, httpErr, err := Get(srv.URL, nil, &res)
	require.NoError(t, err)
	assert.Nil(t, httpErr)
	assert.Equal(t, int32(2), hits.Load())
}
