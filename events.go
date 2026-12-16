package impersonate

// ImpersonationStarted is dispatched once Take has logged Impersonator in as
// Impersonated. Listeners receive the request's context, in which
// Impersonated is the logged-in user.
type ImpersonationStarted[U any] struct {
	// Impersonator is the user who started impersonating.
	Impersonator U
	// Impersonated is the user being impersonated.
	Impersonated U
}

// ImpersonationEnded is dispatched once Leave (or Middleware, when the
// impersonation expired) has logged Impersonator back in, or once Logout has
// logged the impersonated session out.
type ImpersonationEnded[U any] struct {
	// Impersonator is the user who was impersonating. It is the zero U when
	// the impersonator's account no longer exists.
	Impersonator U
	// Impersonated is the user who was impersonated.
	Impersonated U
	// Expired reports whether the impersonation ended because its TTL
	// passed or the package was turned off, rather than by Leave or Logout.
	Expired bool
}
