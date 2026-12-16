package impersonate

import (
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/log"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// Middleware follows the session's impersonation on every web request. Append
// it to the web group right after auth.Session, in bootstrap/app.go:
//
//	m.Web.Append(auth.Session[models.User]{}, impersonate.Middleware[models.User]{})
//
// While the session impersonates someone, it adds the impersonator's ID to
// the request's log values (under Config.LogKey) and as a hidden value
// ([HiddenKey]), so log lines and the jobs the request dispatches record who
// is really acting. Once the impersonation's TTL has passed, or the package
// is turned off, it ends the impersonation like [Leave] and redirects the
// browser to the page the impersonation started from, so a form that was
// open as the impersonated user can't be submitted as the impersonator.
type Middleware[U auth.Authenticatable] struct{}

// Handle follows the impersonation, then calls next.
func (Middleware[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if !r.HasSession() {
		return next(r)
	}
	s := r.Session()
	id, _ := s.Value[string](byKey)
	if id == "" {
		return next(r)
	}
	// auth.Session clears the session when its user is gone, so a user ID
	// without a logged-in user means auth.Session hasn't run yet.
	if s.Has(session.UserIDKey) && auth.ID(r) == "" {
		return web.Fail(errBeforeSession)
	}

	p := From[U](r)
	expires, _ := s.Value[int64](expiresAtKey)
	if !p.cfg.Enabled || (expires > 0 && date.Now(r).Unix() >= expires) {
		to, err := p.leave(r, true)
		if err != nil {
			return web.Fail(err)
		}
		res := web.Redirect(to)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			res = res.WithStatus(http.StatusSeeOther)
		}

		return res
	}

	ctx := log.WithHidden(r, HiddenKey, id)
	if p.cfg.LogKey != "" {
		ctx = log.With(ctx, p.cfg.LogKey, id)
	}

	return next(r.WithContext(ctx))
}

var errBeforeSession = errors.New("impersonate: Middleware runs before auth.Session: append it to the web group after auth.Session, as in m.Web.Append(auth.Session[models.User]{}, impersonate.Middleware[models.User]{})")

// ProtectFromImpersonation keeps impersonators away from routes that only the
// account's owner should use, such as changing the password, the email
// address, or billing details:
//
//	route.Middleware(impersonate.ProtectFromImpersonation{}).Group(func(route *routing.Router) {
//		route.Put("/settings/password", settings.UpdatePassword)
//	})
//
// While the session is impersonating, it fails the request with Err, or with
// [ErrProtected] (403) when Err is nil. With Redirect set, it redirects there
// instead.
type ProtectFromImpersonation struct {
	// Err is the error the request fails with. It is ErrProtected unless set.
	Err error
	// Redirect, when set, is a path the browser is redirected to instead.
	Redirect string
}

// Handle refuses impersonated requests, then calls next.
func (m ProtectFromImpersonation) Handle(r *web.Request, next web.Next) *web.Response {
	if !IsImpersonating(r) {
		return next(r)
	}
	if m.Redirect != "" {
		return web.Redirect(m.Redirect)
	}
	if m.Err != nil {
		return web.Fail(m.Err)
	}

	return web.Fail(ErrProtected)
}
