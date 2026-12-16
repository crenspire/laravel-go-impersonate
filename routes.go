package impersonate

import (
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// routes registers the package's routes, which IMPERSONATE_ROUTES turns on.
func (p *Impersonate[U]) routes(route *routing.Router, _ *config.Config) {
	route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
		route.Post("/impersonate/leave", p.LeaveHandler).Name("impersonate.leave")
		route.Post("/impersonate/{id}", p.TakeHandler).Name("impersonate.take")
	})
}

// TakeHandler answers POST /impersonate/{id}: it impersonates the user whose
// ID is {id} with [Take], then redirects to Config.TakeRedirect. It answers
// 404 when no user has that ID. Applications that don't turn the routes on
// may mount it on a route of their own, with an {id} parameter.
func (p *Impersonate[U]) TakeHandler(r *web.Request) *web.Response {
	target, err := p.cfg.Find(r, r.PathValue("id"))
	if err != nil {
		return web.Fail(err)
	}
	if target == nil {
		return web.Abort(http.StatusNotFound)
	}
	if err := Take(r, target); err != nil {
		return web.Fail(err)
	}

	return web.Redirect(p.cfg.TakeRedirect)
}

// LeaveHandler answers POST /impersonate/leave: it ends the impersonation with
// [Leave], then redirects to Config.LeaveRedirect, or else to the page the
// impersonation started from.
func (p *Impersonate[U]) LeaveHandler(r *web.Request) *web.Response {
	to, err := Leave[U](r)
	if err != nil {
		return web.Fail(err)
	}
	if p.cfg.LeaveRedirect != "" {
		to = p.cfg.LeaveRedirect
	}

	return web.Redirect(to)
}
