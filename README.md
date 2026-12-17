# Impersonate for Laravel Go

<!-- crenspire:header -->
[![Go Reference](https://pkg.go.dev/badge/github.com/crenspire/laravel-go-impersonate.svg)](https://pkg.go.dev/github.com/crenspire/laravel-go-impersonate) ![Laravel Go 0.4](https://img.shields.io/badge/Laravel%20Go-0.4-ff2d20) ![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00add8) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Rust: [crenspire/laravel-rust-impersonate](https://github.com/crenspire/laravel-rust-impersonate).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-go-impersonate](https://crenspire.github.io/laravel-go-impersonate/)

`github.com/crenspire/laravel-go-impersonate` lets trusted users, such as your support staff, log in as another user of a [Laravel Go](https://go.laravel.com) application and return to their own account afterwards. It is the Laravel Go counterpart of `lab404/laravel-impersonate`.

> [!NOTE]
> This package targets Laravel Go **0.3** (beta). The framework may change between releases, so pin a version and check the changelog when you upgrade.

- [Installation](#installation)
- [Configuration](#configuration)
- [Deciding who may impersonate](#deciding-who-may-impersonate)
- [Starting and leaving](#starting-and-leaving)
- [Reading the impersonation](#reading-the-impersonation)
- [Protecting routes](#protecting-routes)
- [The banner and Inertia](#the-banner-and-inertia)
- [Events, logs, and jobs](#events-logs-and-jobs)
- [Testing](#testing)
- [Roadmap](#roadmap)

## Installation

```shell
go get github.com/crenspire/laravel-go-impersonate
```

Run `go mod tidy` afterwards. List the package in `bootstrap/app.go` with your user type, and append its middleware to the `web` group **right after** `auth.Session`:

```go
import (
	"context"

	"github.com/crenspire/laravel-go-impersonate"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"

	"app/models"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			impersonate.New[models.User](func(cfg *impersonate.Config[models.User]) {
				cfg.CanImpersonate = func(_ context.Context, user *models.User) error {
					return auth.Allow(user.IsAdmin)
				}
			}),
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(auth.Session[models.User]{}, impersonate.Middleware[models.User]{})
		},
		// ...
	}
}
```

A package can't place middleware after the application's own, which is why you append `impersonate.Middleware` yourself. If it runs before `auth.Session`, it fails the request with an error that says so.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `IMPERSONATE_ENABLED` | `true` | Turns impersonation on. When off, `Take` fails with a `404`, the routes aren't registered, and any impersonation still in a session ends on its next request. |
| `IMPERSONATE_TTL` | `0` | Minutes an impersonation lasts. Once they pass, the next request ends it. `0` means no limit. |
| `IMPERSONATE_ROUTES` | `false` | Registers `POST /impersonate/{id}` (`impersonate.take`) and `POST /impersonate/leave` (`impersonate.leave`). |
| `IMPERSONATE_TAKE_REDIRECT` | `/` | Where the take route sends the browser. |
| `IMPERSONATE_LEAVE_REDIRECT` | (the page impersonation started from) | Where the leave route sends the browser. |
| `IMPERSONATE_LOG_KEY` | `impersonator` | The log attribute that carries the impersonator's ID. |

In code, `Config` also has `LogKey` (set it to `""` to keep the ID out of log lines), `Find` (how users are loaded by ID; `auth.ModelUsers[U].Find` by default, so set it to your own `auth.Users` if you filter users), `CanImpersonate`, and `CanBeImpersonated`.

## Deciding who may impersonate

`CanImpersonate` is an `auth.Ability` that receives the logged-in user. No one may impersonate until you set it, and the application refuses to start while the package is enabled without it.

`CanBeImpersonated` returns an ability for a target, which receives the impersonator, in the same shape as your other [policies](https://go.laravel.com/docs/authorization):

```go
cfg.CanBeImpersonated = func(target *models.User) auth.Ability[models.User] {
	return func(_ context.Context, admin *models.User) error {
		if target.IsAdmin {
			return auth.Deny("Admins can't be impersonated.")
		}

		return nil
	}
}
```

Regardless of your abilities, nobody can impersonate themselves (`ErrSelf`) or impersonate while already impersonating (`ErrNested`).

## Starting and leaving

With `IMPERSONATE_ROUTES=true`, post to the package's routes:

```html
<form method="POST" action="{{route "impersonate.take" "id" .ID}}">
	{{csrfField}}
	<button>Impersonate</button>
</form>
```

Or call `Take` and `Leave` from handlers of your own:

```go
func Impersonate(r *web.Request) *web.Response {
	user, err := model.FromRoute[models.User](r)
	if err != nil {
		return web.Fail(err)
	}
	if err := impersonate.Take(r, &user); err != nil {
		return web.Fail(err)
	}

	return web.Redirect("/dashboard")
}

func StopImpersonating(r *web.Request) *web.Response {
	back, err := impersonate.Leave[models.User](r)
	if err != nil {
		return web.Fail(err)
	}

	return web.Redirect(back)
}
```

`Take` stores the impersonator's ID and the page to return to (the `Referer`, or the session's previous URL) in the session, then logs the target in with `auth.Login(r, target, false)`. That gives the session a new ID and never issues, rotates, or forgets a remember cookie, so the impersonator's own "remember me" keeps working. `Leave` logs the impersonator back in the same way and returns the page to go back to. If the impersonator's account was deleted meanwhile, `Leave` logs the session out of this device instead.

To show an "Impersonate" button only to those who may press it, call `impersonate.CanTake(r, &user)`.

In your logout handler, call `impersonate.Logout[models.User](r)` instead of `auth.Logout(r)`. While impersonating, it logs out only this device, so the impersonated user's remember cookies on their own devices keep working.

## Reading the impersonation

```go
impersonate.IsImpersonating(ctx)                // bool
impersonate.ImpersonatorID(ctx)                 // "" when no one is impersonating
impersonate.Impersonator[models.User](ctx)      // (*models.User, error)
impersonate.Current(ctx)                        // impersonate.State, for pages
```

All of them work in handlers, listeners, and in jobs that an impersonated request dispatched.

## Protecting routes

Some actions belong to the account's owner only. `ProtectFromImpersonation` fails impersonated requests with a `403`:

```go
route.Middleware(impersonate.ProtectFromImpersonation{}).Group(func(route *routing.Router) {
	route.Put("/settings/password", settings.UpdatePassword)
	route.Post("/billing/payment-method", billing.UpdatePaymentMethod)
})
```

Set `Err` to fail with an error of your own, or `Redirect` to send the browser somewhere instead.

## The banner and Inertia

Include the banner in your layout. It renders nothing unless the session is impersonating, and shows a **Leave impersonation** button when the routes are on:

```html
{{template "impersonate::banner"}}
```

Override it with `laravel vendor:publish impersonate banner`, which copies it to `resources/views/vendor/impersonate/banner.html`. Views may also call `impersonating` (a `bool`) and `impersonation` (an `impersonate.State`).

With Inertia, share the state from `bootstrap/app.go`:

```go
func share(r *web.Request) (inertia.Props, error) {
	return inertia.Props{
		"auth.user":     models.CurrentUser(r),
		"impersonation": impersonate.InertiaProp(r),
	}, nil
}
```

Pages receive `{"active": true, "impersonator_id": "1", "started_at": "...", "expires_at": "...", "leave_url": "..."}`, or `{"active": false}`.

## Events, logs, and jobs

`Take` dispatches `impersonate.ImpersonationStarted[U]`, and `Leave`, `Logout`, and an expired impersonation dispatch `impersonate.ImpersonationEnded[U]` (with `Expired` set for the latter). Listener errors are reported rather than returned, as Laravel does for its own authentication events. Note that `Take` and `Leave` use `auth.Login`, so `auth.LoggedIn` and `auth.UserAuthenticated` fire too.

While a session impersonates someone, `impersonate.Middleware` adds the impersonator's ID to the request's log values (`impersonator=1` on each line) and as the hidden value `impersonator` (see `log.WithHidden`), so jobs that the request dispatches carry it and `impersonate.ImpersonatorID(ctx)` returns it inside the job.

## Testing

```shell
go mod tidy
go test ./...
```

The tests use SQLite in memory. In your own application's tests, log a user in through a route and post to `impersonate.take`, then assert with `AssertAuthenticatedAs` and `AssertSessionHas("_impersonate.by", adminID)`.

## Roadmap

- An option to keep `auth.LoggedIn` from firing on take and leave, once Laravel Go has a quiet login.
- A console command that lists active impersonations, for session stores that can be scanned.
- Per-route TTL extension ("still here") for long support sessions.

## More packages

This package is one of crenspire's community packages for Laravel Go. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
