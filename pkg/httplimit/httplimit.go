// Package httplimit holds the size limits applied to HTTP response bodies
// read from other services.
package httplimit

// MaxResponseBodyBytes is the maximum size of a response body read from
// another service (10 MiB).
const MaxResponseBodyBytes = 10 << 20
