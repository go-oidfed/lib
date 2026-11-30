package http

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/pkg/errors"
)

// defaultResponseBodyLimit bounds every response body read into memory. A
// larger body fails with resty.ErrResponseBodyTooLarge; SetResponseBodyLimit
// can change it at runtime.
const defaultResponseBodyLimit = 4 << 20 // 4 MiB

// maxRedirects is the maximum number of redirect hops a request may follow;
// SetMaxRedirects can change it at runtime.
var maxRedirects = 10

var (
	client      *resty.Client
	transport   *http.Transport
	dialControl func(network, address string, c syscall.RawConn) error
)

func init() {
	client = resty.New()
	client.SetCookieJar(nil)
	// client.SetDisableWarn(true)
	client.SetRetryCount(2)
	client.SetResponseBodyLimit(defaultResponseBodyLimit)
	client.SetRedirectPolicy(resty.RedirectPolicyFunc(redirectPolicy))
	// Fail fast on dead or unresponsive remotes. The per-attempt budget
	// covers the whole request, but a server that never answers the response
	// headers is abandoned after 5s, an unreachable host after 3s (dial) or
	// 5s (TLS handshake). A resolve endpoint that takes this long is better
	// skipped in favor of the next endpoint or the fallback resolver.
	client.SetTimeout(15 * time.Second)
	transport = http.DefaultTransport.(*http.Transport).Clone()
	// dialControlApply reads the dialControl package var per dial, so
	// SetDialControl only swaps the var — no transport rebuild needed. The
	// control sees the resolved address of every outbound connection.
	transport.DialContext = (&net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   dialControlApply,
	}).DialContext
	transport.TLSHandshakeTimeout = 5 * time.Second
	transport.ResponseHeaderTimeout = 5 * time.Second
	client.SetTransport(transport)
	// Resty's bare default retries on any operation error — including
	// timeouts, which would repeat the full 15s per-attempt budget (3x15s)
	// for a single dead endpoint. Retry only network-level errors that did
	// not time out (connection refused/reset, DNS): those already failed
	// fast and a fresh attempt may succeed. Configuring a retry condition
	// replaces the default, so a timeout is never retried.
	client.AddRetryCondition(retryCondition)
	client.SetHeader("User-Agent", "go-oidfed")
}

// errRedirectRefused marks a deliberately refused redirect; refused
// redirects are never retried (see retryCondition).
var errRedirectRefused = errors.New("redirect refused")

// errPostRedirect is returned for a POST request that was answered with a
// redirect.
var errPostRedirect = fmt.Errorf("%w: not following a redirect of a POST request", errRedirectRefused)

// redirectPolicy refuses every redirect of a POST request (a 307/308 would
// resend the client assertion to whatever host the redirect names) and
// otherwise follows a redirect only while it stays on the original host and
// port — except an http to https upgrade may change the port — never from
// https to http, and only up to maxRedirects hops. Resty calls it with the
// followed-up request req and the requests so far via (via[0] is the
// original); returning an error aborts the redirect.
func redirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && via[0].Method == http.MethodPost {
		return errPostRedirect
	}
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: stopped after %d redirects", errRedirectRefused, maxRedirects)
	}
	orig := via[0].URL
	if orig.Scheme == "https" && req.URL.Scheme == "http" {
		return fmt.Errorf("%w: https to http downgrade", errRedirectRefused)
	}
	if !strings.EqualFold(req.URL.Hostname(), orig.Hostname()) {
		return fmt.Errorf("%w: host changed to %q", errRedirectRefused, req.URL.Hostname())
	}
	upgrade := orig.Scheme == "http" && req.URL.Scheme == "https"
	if !upgrade && req.URL.Port() != orig.Port() {
		return fmt.Errorf("%w: port changed to %q", errRedirectRefused, req.URL.Port())
	}
	return nil
}

// retryCondition reports whether an operation error should be retried: only
// network-level errors that did not time out qualify, and never for a POST
// request. Timeouts are not
// retried (the remote is slow or unreachable and a retry would just burn the
// budget again; fallback and parallel resolution take over instead), and
// non-network errors (e.g. response parsing) are never retried.
func retryCondition(resp *resty.Response, err error) bool {
	if err == nil {
		return false
	}
	// A deliberately refused redirect or refused connection (dial control)
	// must not be retried; without this guard resty retries (the request
	// error surfaces as a non-timeout net.Error). Decided before the
	// net.Error branch, which would otherwise say "retry".
	if errors.Is(err, errRedirectRefused) || errors.Is(err, errDialControlRefused) {
		return false
	}
	// A POST may carry a single-use client assertion (its jti), which a
	// retry would resend; the endpoint must refuse it as a replay. Resty
	// retries when any condition returns true, so this must be decided
	// here rather than with a per-request condition.
	if resp != nil && resp.Request != nil && resp.Request.Method == http.MethodPost {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return !netErr.Timeout()
	}
	return false
}

// SetUserAgent sets the default User-Agent header sent by all requests.
// It can be called more than once; the last value wins.
func SetUserAgent(ua string) {
	client.SetHeader("User-Agent", ua)
}

// errDialControlRefused marks an error returned by the configured dial
// control; a refused connection is never retried (see retryCondition).
var errDialControlRefused = errors.New("connection refused by dial control")

// dialControlApply runs the configured dial control, if any, and marks its
// error as a refusal. It is the net.Dialer.Control hook, so it sees the
// resolved address of every outbound connection (DNS rebinding included).
func dialControlApply(network, address string, c syscall.RawConn) error {
	if dialControl == nil {
		return nil
	}
	if err := dialControl(network, address, c); err != nil {
		return fmt.Errorf("%w: %v", errDialControlRefused, err)
	}
	return nil
}

// SetDialControl installs a function invoked for every outbound connection,
// after DNS resolution, with the network, the address about to be dialed and
// the raw connection. Returning an error refuses the connection; a refused
// connection is not retried. nil, the default, applies no restriction and
// changes nothing. It must be called before requests are made; a service
// that walks a federation it does not control can refuse loopback, private
// and link-local addresses with it.
func SetDialControl(control func(network, address string, c syscall.RawConn) error) {
	dialControl = control
}

// SetMaxRedirects sets the maximum number of redirect hops a GET request may
// follow. Default 10; a value below 1 refuses every redirect. It must be
// called before requests are made.
func SetMaxRedirects(n int) {
	maxRedirects = n
}

// SetResponseBodyLimit caps the size of every response body read into memory.
// Default 4 MiB (defaultResponseBodyLimit); a larger body fails with
// resty.ErrResponseBodyTooLarge. A non-positive value disables the limit. It
// must be called before requests are made.
func SetResponseBodyLimit(limit int) {
	client.SetResponseBodyLimit(limit)
}

// HttpError is a type for returning the server's error response including its status code
type HttpError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	Status           int
}

// Err returns an error including the server's error response
func (e *HttpError) Err() error {
	errStr := fmt.Sprintf("http error response: %d: %s", e.Status, e.Error)
	if e.ErrorDescription != "" {
		errStr += ": " + e.ErrorDescription
	}
	return errors.New(errStr)

}

// Do returns the client, so it can be used to do requests
func Do() *resty.Client {
	return client
}

// Get performs a http GET request and parses the response into the given interface{}
func Get(url string, params url.Values, res interface{}) (*resty.Response, *HttpError, error) {
	return GetCtx(context.Background(), url, params, res)
}

// GetCtx is Get with a context; canceling the context aborts the request
// (and, for a timed-out or canceled operation, stops Resty from retrying). It
// supersedes Get for callers that need cancellation.
func GetCtx(ctx context.Context, url string, params url.Values, res interface{}) (*resty.Response, *HttpError, error) {
	resp, err := client.R().SetContext(ctx).SetQueryParamsFromValues(params).SetError(&HttpError{}).SetResult(res).Get(url)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	if errRes, ok := resp.Error().(*HttpError); ok && errRes != nil && errRes.Error != "" {
		errRes.Status = resp.RawResponse.StatusCode
		return nil, errRes, nil
	}
	return resp, nil, nil
}

// Post performs an http POST request and parses the response into the given
// interface{}
func Post(url string, req interface{}, res interface{}, headers map[string]string) (
	*resty.Response, *HttpError, error,
) {
	return PostCtx(context.Background(), url, req, res, headers)
}

// PostCtx is Post with a context; canceling the context aborts the request
// (including any Resty retry) for callers that need cancellation.
func PostCtx(
	ctx context.Context, url string, req interface{}, res interface{}, headers map[string]string,
) (*resty.Response, *HttpError, error) {
	resp, err := client.R().SetContext(ctx).SetBody(req).SetHeaders(headers).SetError(&HttpError{}).SetResult(
		res,
	).Post(url)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	if errRes, ok := resp.Error().(*HttpError); ok && errRes != nil && errRes.Error != "" {
		errRes.Status = resp.RawResponse.StatusCode
		return nil, errRes, nil
	}
	return resp, nil, nil
}
