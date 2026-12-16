// Package impersonate lets trusted users, such as support staff, log in as
// another user of a Laravel Go application and return to their own account
// afterwards.
//
// Install it in bootstrap/app.go with your user type, decide who may
// impersonate, and append its middleware after auth.Session:
//
//	Packages: []laravel.Package{
//		impersonate.New[models.User](func(cfg *impersonate.Config[models.User]) {
//			cfg.CanImpersonate = func(_ context.Context, user *models.User) error {
//				return auth.Allow(user.IsAdmin)
//			}
//		}),
//	},
//	Middleware: func(m *laravel.Middleware, cfg *config.Config) {
//		m.Web.Append(auth.Session[models.User]{}, impersonate.Middleware[models.User]{})
//	},
//
// A handler then starts and stops impersonating with [Take] and [Leave], and
// any code reads the state with [IsImpersonating] and [ImpersonatorID].
package impersonate

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
)

//go:embed views
var views embed.FS

// Config is the package's settings. U is your user type.
type Config[U auth.Authenticatable] struct {
	// Enabled turns impersonation on. IMPERSONATE_ENABLED sets it, and it is
	// on unless set. When it is off, Take fails with ErrDisabled, the routes
	// aren't registered, and Middleware ends any impersonation still stored
	// in a session.
	Enabled bool
	// TTL is how long an impersonation lasts before Middleware ends it on
	// the next request. IMPERSONATE_TTL sets it in minutes, and 0 (the
	// default) means it lasts until the user leaves or the session ends.
	TTL time.Duration
	// Routes registers POST /impersonate/{id} (impersonate.take) and POST
	// /impersonate/leave (impersonate.leave) in the web group.
	// IMPERSONATE_ROUTES sets it, and it is off unless set.
	Routes bool
	// TakeRedirect is where the take route sends the browser once it is
	// logged in as the other user. IMPERSONATE_TAKE_REDIRECT sets it, and it
	// is / unless set.
	TakeRedirect string
	// LeaveRedirect is where the leave route sends the browser once the
	// impersonator is back. IMPERSONATE_LEAVE_REDIRECT sets it, and unless
	// set the browser returns to the page it impersonated from.
	LeaveRedirect string
	// LogKey is the log attribute that carries the impersonator's ID on
	// every log line of an impersonated request and of the jobs it
	// dispatches. IMPERSONATE_LOG_KEY sets it, and it is "impersonator"
	// unless set; set it to "" in code to keep the ID out of log lines (jobs
	// still receive it as the hidden value HiddenKey).
	LogKey string

	// CanImpersonate decides who may impersonate others. It receives the
	// logged-in user. The application must set it while Enabled is on: no
	// one may impersonate by default.
	CanImpersonate auth.Ability[U]
	// CanBeImpersonated decides whom a user may impersonate: it returns an
	// ability that receives the impersonator. When nil, every user other
	// than the impersonator may be impersonated.
	CanBeImpersonated func(target *U) auth.Ability[U]
	// Find loads a user by the ID their AuthIdentifier returns, or nil, nil
	// when none matches. The take route and Leave use it. It is
	// auth.ModelUsers[U].Find unless set; set it to your own auth.Users'
	// Find to apply the same filters as logins.
	Find func(ctx context.Context, id string) (*U, error)
}

// Impersonate is the package. Install it with laravel.Options.Packages.
type Impersonate[U auth.Authenticatable] struct {
	configure []func(cfg *Config[U])
	cfg       Config[U]
}

// New returns the package for user type U. Each configure function changes
// the settings that the package read from the environment:
//
//	impersonate.New[models.User](func(cfg *impersonate.Config[models.User]) {
//		cfg.CanImpersonate = policies.Impersonate
//		cfg.CanBeImpersonated = policies.BeImpersonated
//	})
func New[U auth.Authenticatable](configure ...func(cfg *Config[U])) *Impersonate[U] {
	return &Impersonate[U]{configure: configure}
}

// Register installs the package in an application.
func (p *Impersonate[U]) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config[U]{
		Enabled:       env.Bool("IMPERSONATE_ENABLED", true),
		TTL:           time.Duration(env.Int("IMPERSONATE_TTL", 0)) * time.Minute,
		Routes:        env.Bool("IMPERSONATE_ROUTES", false),
		TakeRedirect:  env.String("IMPERSONATE_TAKE_REDIRECT", "/"),
		LeaveRedirect: env.String("IMPERSONATE_LEAVE_REDIRECT", ""),
		LogKey:        env.String("IMPERSONATE_LOG_KEY", "impersonator"),
	}
	for _, change := range p.configure {
		change(&cfg)
	}

	if cfg.TTL < 0 {
		return fmt.Errorf("impersonate: the TTL %s is negative: set IMPERSONATE_TTL to a number of minutes, or 0 for no limit", cfg.TTL)
	}
	if cfg.Enabled && cfg.CanImpersonate == nil {
		return errors.New("impersonate: no one may impersonate: set Config.CanImpersonate in impersonate.New, or turn the package off with IMPERSONATE_ENABLED=false")
	}
	for _, setting := range [][2]string{
		{"IMPERSONATE_TAKE_REDIRECT", cfg.TakeRedirect},
		{"IMPERSONATE_LEAVE_REDIRECT", cfg.LeaveRedirect},
	} {
		if setting[1] != "" && !localPath(setting[1]) {
			return fmt.Errorf("impersonate: %s is %q: set it to a path on this application, like /dashboard", setting[0], setting[1])
		}
	}
	if cfg.Find == nil {
		cfg.Find = auth.ModelUsers[U]{}.Find
	}
	if strings.TrimSpace(cfg.TakeRedirect) == "" {
		cfg.TakeRedirect = "/"
	}
	p.cfg = cfg

	files, err := fs.Sub(views, "views")
	if err != nil {
		return err
	}

	app.Services(p)
	app.Views("impersonate", files)
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"impersonating": func() bool { return IsImpersonating(ctx) },
			"impersonation": func() State { return Current(ctx) },
		}
	})
	if cfg.Enabled && cfg.Routes {
		app.Web(p.routes)
	}

	return nil
}

// Config returns the settings the package registered with.
func (p *Impersonate[U]) Config() Config[U] {
	return p.cfg
}

// From returns the Impersonate that ctx's application installed for user type
// U. It panics if the application didn't list the package in
// laravel.Options.Packages with that user type.
func From[U auth.Authenticatable](ctx context.Context) *Impersonate[U] {
	return laravel.ServicesOf[*Impersonate[U]](ctx)
}

// localPath reports whether browsers read path as a path on this host. They
// read "//evil.example" and "/\evil.example" as another host.
func localPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") &&
		!strings.HasPrefix(path, `/\`) && !strings.ContainsAny(path, "\t\r\n")
}
