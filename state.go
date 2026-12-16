package impersonate

import (
	"context"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/inertia"
	"go.laravel.com/log"
	"go.laravel.com/session"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// SessionKey is the session key under which the package keeps the
// impersonation: the impersonator's ID (SessionKey+".by"), the page to
// return to (".return_to"), and when it started and expires (".started_at"
// and ".expires_at", Unix seconds, 0 for never).
const SessionKey = "_impersonate"

const (
	byKey        = SessionKey + ".by"
	returnToKey  = SessionKey + ".return_to"
	startedAtKey = SessionKey + ".started_at"
	expiresAtKey = SessionKey + ".expires_at"
)

// HiddenKey is the hidden log value (see log.WithHidden) that carries the
// impersonator's ID into the jobs that an impersonated request dispatches.
const HiddenKey = "impersonator"

// IsImpersonating reports whether ctx belongs to an impersonated session, or
// to a job that an impersonated request dispatched.
func IsImpersonating(ctx context.Context) bool {
	return ImpersonatorID(ctx) != ""
}

// ImpersonatorID returns the ID (as AuthIdentifier returns it) of the user
// who is impersonating in ctx, or "" when no one is. During a request it
// reads the session; in a queued job it reads the hidden log value that
// Middleware added to the request that dispatched the job.
func ImpersonatorID(ctx context.Context) string {
	if r, ok := ctx.(*web.Request); ok && r.HasSession() {
		id, _ := r.Session().Value[string](byKey)

		return id
	}
	id, _ := log.Hidden[string](ctx, HiddenKey)

	return id
}

// Impersonator loads the user who is impersonating in ctx, or returns nil
// when no one is (or their account no longer exists). It finds the user with
// Config.Find, so it works in jobs too.
func Impersonator[U auth.Authenticatable](ctx context.Context) (*U, error) {
	id := ImpersonatorID(ctx)
	if id == "" {
		return nil, nil
	}

	return From[U](ctx).cfg.Find(ctx, id)
}

// State describes the impersonation of a request, for views and Inertia
// pages.
type State struct {
	// Active reports whether the request is impersonating a user.
	Active bool `json:"active"`
	// ImpersonatorID is the impersonator's ID, or "".
	ImpersonatorID string `json:"impersonator_id,omitempty"`
	// StartedAt is when the impersonation started.
	StartedAt *time.Time `json:"started_at,omitempty"`
	// ExpiresAt is when Middleware ends the impersonation, or nil when it
	// has no TTL.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// LeaveURL is the impersonate.leave route's URL, or "" when the
	// application didn't turn the package's routes on.
	LeaveURL string `json:"leave_url,omitempty"`
}

// Current returns the impersonation state of ctx. Outside a request with a
// session (in a job, for example) only Active and ImpersonatorID are set.
func Current(ctx context.Context) State {
	state := State{ImpersonatorID: ImpersonatorID(ctx)}
	state.Active = state.ImpersonatorID != ""
	if !state.Active {
		return state
	}
	if r, ok := ctx.(*web.Request); ok && r.HasSession() {
		state.StartedAt = unixTime(r.Session(), startedAtKey)
		state.ExpiresAt = unixTime(r.Session(), expiresAtKey)
	}
	if urls.Has(ctx, "impersonate.leave") {
		if leave, err := urls.Route(ctx, "impersonate.leave"); err == nil {
			state.LeaveURL = leave
		}
	}

	return state
}

// InertiaProp returns the request's impersonation State as a lazy Inertia
// prop, evaluated when the page renders. Share it with every page from the
// share function in bootstrap/app.go:
//
//	"impersonation": impersonate.InertiaProp(r),
func InertiaProp(r *web.Request) *inertia.Prop {
	return inertia.Lazy(func(context.Context) (State, error) {
		return Current(r), nil
	})
}

func unixTime(s *session.Session, key string) *time.Time {
	seconds, ok := s.Value[int64](key)
	if !ok || seconds <= 0 {
		return nil
	}
	t := time.Unix(seconds, 0).UTC()

	return &t
}
