package oidfed

import (
	"syscall"

	"github.com/go-oidfed/lib/internal/http"
)

// SetDialControl installs a function invoked for every outbound connection,
// after DNS resolution, with the network, the resolved address and the raw
// connection. Returning an error refuses the connection; a refused
// connection is not retried. nil, the default, applies no restriction. It
// must be called before requests are made; a service that walks a federation
// it does not control can refuse loopback, private and link-local addresses
// with it.
func SetDialControl(control func(network, address string, c syscall.RawConn) error) {
	http.SetDialControl(control)
}
