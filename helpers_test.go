package impersonate_test

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/queue"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/crenspire/laravel-go-impersonate"
)

// User is the test application's user model.
type User struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	IsAdmin       bool      `json:"is_admin"`
	Password      string    `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AuthIdentifier implements auth.Authenticatable.
func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

// AuthPassword implements auth.Authenticatable.
func (u User) AuthPassword() string { return u.Password }

// AuthRememberToken implements auth.Authenticatable.
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.Boolean("is_admin").Default(false)
		table.String("password").Default("")
		table.RememberToken()
		table.Timestamps()
	})
}

// canImpersonate lets admins impersonate.
func canImpersonate(_ context.Context, user *User) error {
	return auth.Allow(user.IsAdmin)
}

// canBeImpersonated keeps admins from being impersonated.
func canBeImpersonated(target *User) auth.Ability[User] {
	return func(_ context.Context, _ *User) error {
		if target.IsAdmin {
			return auth.Deny("Admins can't be impersonated.")
		}

		return nil
	}
}

// jobSeen records what the last recordImpersonator job saw.
var jobSeen struct {
	sync.Mutex
	impersonator string
}

// recordImpersonator is a job that records the impersonator it runs for.
type recordImpersonator struct{}

func (recordImpersonator) Handle(ctx context.Context) error {
	jobSeen.Lock()
	defer jobSeen.Unlock()
	jobSeen.impersonator = impersonate.ImpersonatorID(ctx)

	return nil
}

func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{
			"DATABASE_URL":       "sqlite::memory:",
			"IMPERSONATE_ROUTES": "true",
		}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			impersonate.New[User](func(cfg *impersonate.Config[User]) {
				cfg.CanImpersonate = canImpersonate
				cfg.CanBeImpersonated = canBeImpersonated
			}),
		},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
		Jobs: []any{recordImpersonator{}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{}, impersonate.Middleware[User]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/login/{id}", func(r *web.Request) *web.Response {
					user, err := model.Find[User](r, r.PathValue("id"))
					if err != nil {
						return web.Fail(err)
					}
					if err := auth.Login(r, &user, false); err != nil {
						return web.Fail(err)
					}

					return web.Text("ok")
				})
				route.Post("/logout", func(r *web.Request) *web.Response {
					if err := impersonate.Logout[User](r); err != nil {
						return web.Fail(err)
					}

					return web.Redirect("/")
				})
				route.Get("/whoami", func(r *web.Request) *web.Response {
					return web.Text(auth.ID(r) + "|" + impersonate.ImpersonatorID(r))
				})
				route.Get("/banner", func(r *web.Request) *web.Response {
					return web.View("impersonate::banner", nil)
				})
				route.Post("/dispatch", func(r *web.Request) *web.Response {
					if _, err := queue.Dispatch(r, recordImpersonator{}); err != nil {
						return web.Fail(err)
					}

					return web.Text("ok")
				})
				route.Put("/settings/password", func(r *web.Request) *web.Response {
					return web.Text("changed")
				}).Middleware(impersonate.ProtectFromImpersonation{})
			},
		},
	}, with...)
}

func createUser(t testing.TB, ctx context.Context, name string, admin bool) User {
	t.Helper()

	user := User{Name: name, IsAdmin: admin}
	if err := model.Create(ctx, &user); err != nil {
		t.Fatal(err)
	}

	return user
}

// loginAs logs the client's browser in as user through the session.
func loginAs(t testing.TB, client *laraveltest.Client, user User) {
	t.Helper()

	client.Post("/login/"+user.AuthIdentifier(), nil).AssertOK().AssertAuthenticatedAs(&user)
}

func id(user User) string { return user.AuthIdentifier() }
