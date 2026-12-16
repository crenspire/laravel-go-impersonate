package impersonate

import (
	"errors"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Take logs the request's user in as target, so the rest of the session acts
// as target until [Leave]. The logged-in user must pass Config.CanImpersonate,
// and Config.CanBeImpersonated for target:
//
//	func Impersonate(r *web.Request) *web.Response {
//		user, err := model.FromRoute[models.User](r)
//		if err != nil {
//			return web.Fail(err)
//		}
//		if err := impersonate.Take(r, &user); err != nil {
//			return web.Fail(err)
//		}
//
//		return web.Redirect("/dashboard")
//	}
//
// Take stores the impersonator's ID and the page to return to in the session,
// then logs target in with auth.Login without remembering them, which gives the
// session a new ID and leaves the impersonator's remember cookie alone. It
// dispatches [ImpersonationStarted]; a listener's error is reported rather
// than returned, since target is logged in by then.
//
// Take returns [ErrDisabled], auth.ErrUnauthenticated for a guest, [ErrNested]
// while already impersonating, [ErrSelf] when target is the logged-in user,
// or the abilities' *auth.Denial.
func Take[U auth.Authenticatable](r *web.Request, target *U) error {
	p := From[U](r)
	impersonator, err := p.authorize(r, target)
	if err != nil {
		return err
	}

	now := date.Now(r)
	var expires int64
	if p.cfg.TTL > 0 {
		expires = now.Add(p.cfg.TTL).Unix()
	}
	s := r.Session()
	s.Put(byKey, (*impersonator).AuthIdentifier())
	s.Put(returnToKey, returnURL(r))
	s.Put(startedAtKey, now.Unix())
	s.Put(expiresAtKey, expires)

	if err := auth.Login(r, target, false); err != nil {
		s.Forget(SessionKey)

		return err
	}

	dispatch(r, ImpersonationStarted[U]{Impersonator: *impersonator, Impersonated: *target})

	return nil
}

// CanTake reports whether the request's user may impersonate target now, for
// showing an "Impersonate" button only to those who may press it. It returns
// a non-nil error only when an ability fails with something other than a
// denial.
func CanTake[U auth.Authenticatable](r *web.Request, target *U) (bool, error) {
	_, err := From[U](r).authorize(r, target)
	if err == nil {
		return true, nil
	}
	var denial *auth.Denial
	var refused *Error
	if errors.As(err, &denial) || errors.As(err, &refused) || errors.Is(err, auth.ErrUnauthenticated) {
		return false, nil
	}

	return false, err
}

// authorize returns the logged-in user when they may impersonate target.
func (p *Impersonate[U]) authorize(r *web.Request, target *U) (*U, error) {
	if !p.cfg.Enabled {
		return nil, ErrDisabled
	}
	if target == nil {
		return nil, errors.New("impersonate: Take needs a user to impersonate, but target is nil")
	}
	if !r.HasSession() {
		return nil, errNoSession
	}
	impersonator := auth.User[U](r)
	if impersonator == nil {
		return nil, auth.ErrUnauthenticated
	}
	if IsImpersonating(r) {
		return nil, ErrNested
	}
	if (*impersonator).AuthIdentifier() == (*target).AuthIdentifier() {
		return nil, ErrSelf
	}
	if err := auth.AuthorizeFor(r, impersonator, p.cfg.CanImpersonate); err != nil {
		return nil, err
	}
	if p.cfg.CanBeImpersonated != nil {
		if err := auth.AuthorizeFor(r, impersonator, p.cfg.CanBeImpersonated(target)); err != nil {
			return nil, err
		}
	}

	return impersonator, nil
}

// Leave ends the session's impersonation: it logs the impersonator back in
// (with auth.Login, again without touching remember cookies, and with a new
// session ID), removes the impersonation from the session, dispatches
// [ImpersonationEnded], and returns the page the impersonation started from.
//
// If the impersonator's account no longer exists, Leave logs the session out
// of this device instead and returns "/". It returns [ErrNotImpersonating]
// when the session isn't impersonating anyone.
func Leave[U auth.Authenticatable](r *web.Request) (string, error) {
	return From[U](r).leave(r, false)
}

func (p *Impersonate[U]) leave(r *web.Request, expired bool) (string, error) {
	if !r.HasSession() {
		return "", errNoSession
	}
	id := ImpersonatorID(r)
	if id == "" {
		return "", ErrNotImpersonating
	}
	s := r.Session()
	returnTo, _ := s.Value[string](returnToKey)
	if !localPath(returnTo) && !strings.HasPrefix(returnTo, r.Root()+"/") {
		returnTo = "/"
	}

	var impersonated U
	if user := auth.User[U](r); user != nil {
		impersonated = *user
	}
	impersonator, err := p.cfg.Find(r, id)
	if err != nil {
		return "", err
	}

	s.Forget(SessionKey)
	if impersonator == nil {
		if err := logoutThisDevice(r); err != nil {
			return "", err
		}
		dispatch(r, ImpersonationEnded[U]{Impersonated: impersonated, Expired: expired})

		return "/", nil
	}
	if err := auth.Login(r, impersonator, false); err != nil {
		return "", err
	}
	dispatch(r, ImpersonationEnded[U]{Impersonator: *impersonator, Impersonated: impersonated, Expired: expired})

	return returnTo, nil
}

// Logout logs the session out. While impersonating, it logs out only this
// device, so the impersonated user's remember
// cookies on their own devices keep working, and dispatches
// [ImpersonationEnded]; otherwise it calls auth.Logout. Call it from your
// logout handler in place of auth.Logout.
func Logout[U auth.Authenticatable](r *web.Request) error {
	id := ImpersonatorID(r)
	if id == "" {
		return auth.Logout(r)
	}

	var impersonated U
	if user := auth.User[U](r); user != nil {
		impersonated = *user
	}
	impersonator, err := From[U](r).cfg.Find(r, id)
	if err != nil {
		return err
	}
	if err := logoutThisDevice(r); err != nil {
		return err
	}
	ended := ImpersonationEnded[U]{Impersonated: impersonated}
	if impersonator != nil {
		ended.Impersonator = *impersonator
	}
	dispatch(r, ended)

	return nil
}

var errNoSession = errors.New("impersonate: impersonating needs a session: use it on routes in the web group, after StartSession and auth.Session")

// dispatch sends an event to its listeners, reporting rather than returning
// their errors, as Laravel does for its own authentication events.
func dispatch(r *web.Request, e any) {
	if err := event.Dispatch(r, e); err != nil {
		laravel.Report(r, err)
	}
}

// returnURL returns the page the request came from: its Referer when that is
// on this application, else the session's previous URL, else "/".
func returnURL(r *web.Request) string {
	if referer := r.Header.Get("Referer"); localPath(referer) || strings.HasPrefix(referer, r.Root()+"/") {
		return referer
	}
	if previous := r.Session().PreviousURL(); previous != "" {
		return previous
	}

	return "/"
}

// logoutThisDevice ends the session on this device only. Unlike auth.Logout,
// it doesn't rotate the user's remember token, so the impersonated user's
// remember cookies on their own devices keep working. Laravel Go v0.3 has no
// public logout for one device, so it invalidates the session, which drops the
// login from the next request on.
func logoutThisDevice(r *web.Request) error {
	r.Session().Invalidate()

	return nil
}
