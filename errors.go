package impersonate

import "net/http"

// Error is an impersonation that can't start or end. Handlers that fail with
// one respond with its status, and its message is shown to the user.
type Error struct {
	// Status is the HTTP status of the response.
	Status int
	// Message explains what went wrong.
	Message string
}

// Error returns the message.
func (e *Error) Error() string { return e.Message }

// StatusCode returns the HTTP status of the response.
func (e *Error) StatusCode() int { return e.Status }

var (
	// ErrDisabled is returned by Take when IMPERSONATE_ENABLED is off.
	ErrDisabled error = &Error{Status: http.StatusNotFound, Message: "Impersonation is turned off."}
	// ErrSelf is returned by Take when a user tries to impersonate themselves.
	ErrSelf error = &Error{Status: http.StatusForbidden, Message: "You can't impersonate yourself."}
	// ErrNested is returned by Take while the session is already
	// impersonating someone: leave first, then impersonate the next user.
	ErrNested error = &Error{Status: http.StatusForbidden, Message: "Leave the current impersonation before impersonating someone else."}
	// ErrNotImpersonating is returned by Leave when the session isn't
	// impersonating anyone.
	ErrNotImpersonating error = &Error{Status: http.StatusConflict, Message: "You aren't impersonating anyone."}
	// ErrProtected is the error that ProtectFromImpersonation fails with by
	// default, on routes an impersonator may not use.
	ErrProtected error = &Error{Status: http.StatusForbidden, Message: "This action isn't available while impersonating a user."}
)
