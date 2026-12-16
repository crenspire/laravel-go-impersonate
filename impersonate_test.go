package impersonate_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	"github.com/crenspire/laravel-go-impersonate"
)

func TestAdminsCanImpersonateAndLeave(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)
	events := eventtest.New(client, eventtest.Only(
		impersonate.ImpersonationStarted[User]{},
		impersonate.ImpersonationEnded[User]{},
	))

	loginAs(t, client, admin)
	browser := client.WithoutRedirects()

	browser.From("/admin/users").Post("/impersonate/"+id(user), nil).
		AssertRedirect("/").
		AssertAuthenticatedAs(&user).
		AssertSessionHas("_impersonate.by", id(admin)).
		AssertSessionHas("_impersonate.return_to", "/admin/users")
	browser.Get("/whoami").AssertOK().AssertSee(id(user) + "|" + id(admin))
	events.AssertDispatched(func(e impersonate.ImpersonationStarted[User]) bool {
		return e.Impersonator.ID == admin.ID && e.Impersonated.ID == user.ID
	})

	browser.Post("/impersonate/leave", nil).
		AssertRedirect("/admin/users").
		AssertAuthenticatedAs(&admin).
		AssertSessionMissing("_impersonate")
	browser.Get("/whoami").AssertOK().AssertSee(id(admin) + "|")
	events.AssertDispatched(func(e impersonate.ImpersonationEnded[User]) bool {
		return e.Impersonator.ID == admin.ID && e.Impersonated.ID == user.ID && !e.Expired
	})
}

func TestTakingDoesNotSetARememberCookie(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)

	loginAs(t, client, admin)
	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).
		AssertRedirect("/").
		AssertCookieMissing("remember_web")
}

func TestOnlyAllowedUsersCanImpersonate(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	otherAdmin := createUser(t, ctx, "Other admin", true)
	user := createUser(t, ctx, "Taylor", false)
	other := createUser(t, ctx, "Abigail", false)

	// Guests are sent away by auth.Authenticate.
	client.WithoutRedirects().PostJSON("/impersonate/"+id(user), nil).AssertUnauthorized()

	// Users who fail CanImpersonate.
	loginAs(t, client, user)
	client.Post("/impersonate/"+id(other), nil).AssertForbidden()
	client.Get("/whoami").AssertSee(id(user) + "|")

	// Targets who fail CanBeImpersonated, yourself, and unknown users.
	loginAs(t, client, admin)
	client.Post("/impersonate/"+id(otherAdmin), nil).AssertForbidden()
	client.Post("/impersonate/"+id(admin), nil).AssertForbidden()
	client.Post("/impersonate/999999", nil).AssertNotFound()
	client.Get("/whoami").AssertSee(id(admin) + "|")
}

func TestImpersonationCannotBeNested(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)
	other := createUser(t, ctx, "Abigail", false)

	loginAs(t, client, admin)
	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).AssertRedirect("/")
	client.Post("/impersonate/"+id(other), nil).AssertForbidden()
	client.Get("/whoami").AssertSee(id(user) + "|" + id(admin))
}

func TestLeavingWithoutImpersonatingIsAConflict(t *testing.T) {
	client := newApp(t)
	admin := createUser(t, client.Context(), "Admin", true)

	loginAs(t, client, admin)
	client.Post("/impersonate/leave", nil).AssertConflict()
}

func TestProtectedRoutesRefuseImpersonators(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)

	loginAs(t, client, admin)
	client.Put("/settings/password", nil).AssertOK().AssertSee("changed")

	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).AssertRedirect("/")
	client.Put("/settings/password", nil).AssertForbidden()
}

func TestImpersonationExpiresAfterTheTTL(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"IMPERSONATE_TTL": "30"}))
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)
	events := eventtest.New(client, eventtest.Only(impersonate.ImpersonationEnded[User]{}))
	browser := client.WithoutRedirects()

	loginAs(t, client, admin)
	browser.From("/admin/users").Post("/impersonate/"+id(user), nil).AssertRedirect("/")

	client.Travel(29 * time.Minute)
	browser.Get("/whoami").AssertOK().AssertSee(id(user) + "|" + id(admin))

	client.Travel(2 * time.Minute)
	browser.Get("/whoami").AssertRedirect("/admin/users").AssertAuthenticatedAs(&admin)
	browser.Get("/whoami").AssertOK().AssertSee(id(admin) + "|")
	events.AssertDispatched(func(e impersonate.ImpersonationEnded[User]) bool { return e.Expired })
}

func TestQueuedJobsKnowTheImpersonator(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)

	loginAs(t, client, admin)
	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).AssertRedirect("/")
	client.Post("/dispatch", nil).AssertOK()

	jobSeen.Lock()
	defer jobSeen.Unlock()
	if jobSeen.impersonator != id(admin) {
		t.Fatalf("the job saw impersonator %q, want %q", jobSeen.impersonator, id(admin))
	}
}

func TestLogoutWhileImpersonatingEndsTheImpersonation(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)

	loginAs(t, client, admin)
	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).AssertRedirect("/")
	client.WithoutRedirects().Post("/logout", nil).AssertRedirect("/").AssertGuest().AssertSessionMissing("_impersonate")
}

func TestTheBannerShowsOnlyWhileImpersonating(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	admin := createUser(t, ctx, "Admin", true)
	user := createUser(t, ctx, "Taylor", false)

	loginAs(t, client, admin)
	client.Get("/banner").AssertOK().AssertDontSee("You are impersonating")

	client.WithoutRedirects().Post("/impersonate/"+id(user), nil).AssertRedirect("/")
	client.Get("/banner").AssertOK().
		AssertSee("You are impersonating another user").
		AssertSee("/impersonate/leave")
}

func TestAnApplicationWithoutCanImpersonateDoesNotStart(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{}),
		Packages: []laravel.Package{impersonate.New[User]()},
	})
	if err == nil || !strings.Contains(err.Error(), "CanImpersonate") {
		t.Fatalf("got %v, want an error about Config.CanImpersonate", err)
	}

	_, err = laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{"IMPERSONATE_ENABLED": "false"}),
		Packages: []laravel.Package{impersonate.New[User]()},
	})
	if err != nil {
		t.Fatalf("a disabled package stopped the application: %v", err)
	}
}

func TestANegativeTTLStopsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(map[string]string{"IMPERSONATE_TTL": "-5"}),
		Packages: []laravel.Package{impersonate.New[User](func(cfg *impersonate.Config[User]) {
			cfg.CanImpersonate = canImpersonate
		})},
	})
	if err == nil || !strings.Contains(err.Error(), "IMPERSONATE_TTL") {
		t.Fatalf("got %v, want an error about IMPERSONATE_TTL", err)
	}
}
