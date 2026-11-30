package oidfed

import (
	"github.com/go-oidfed/lib/internal/http"
)

// SetMaxRedirects sets the maximum number of redirect hops a GET request may
// follow. Default 10; a value below 1 refuses every redirect. There is no
// other restriction (see SetDialControl for dial-time controls). It must be
// called before requests are made.
func SetMaxRedirects(n int) {
	http.SetMaxRedirects(n)
}

// SetResponseBodyLimit caps the size of every response body read into memory.
// Default 4 MiB; a larger body fails with resty.ErrResponseBodyTooLarge. A
// non-positive value disables the limit. It must be called before requests
// are made.
func SetResponseBodyLimit(limit int) {
	http.SetResponseBodyLimit(limit)
}
