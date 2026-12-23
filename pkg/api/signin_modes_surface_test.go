// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// signInGroup is one group of tests of the HTTP surface. It runs against a register that is shared
// by all the groups of a sign-in mode (building one takes about a second: it issues certificates),
// so a group must not leave the register changed and must use client addresses that no other group
// uses (freshRemote, or an address of its own).
type signInGroup struct {
	name  string
	modes []string // nil: both modes
	run   func(t *testing.T, reg *signInRegister)
}

// signInGroups are the groups run by TestHTTPSurface, in this order. To add a group, append a row
// (a function of (t, reg)); a test that needs a register of its own calls newSignInRegister.
var signInGroups = []signInGroup{
	{name: "AuthorisationMatrix", run: groupAuthorisationMatrix_EveryRouteEveryCaller},
	{name: "PageWalk", run: groupPageWalk_EveryPageAndItsFilesAnswer200},
	{name: "ResponseHeaders", run: groupResponseHeaders_EveryRouteEveryCaller},
	{name: "HeadAnswersLikeGet", run: groupResponseHeaders_HeadAnswersLikeGet},
	{name: "AnonymousBodyNotRead", run: groupLimits_AnonymousBodyIsNotReadOnAnyStateChangingRoute},
	{name: "SignedInPagesNeverRefused", run: groupLimits_SignedInPagesAreNeverRefusedByTheLimits},
	{name: "PublicLimit", run: groupLimits_PublicLimitAnswers429PastItsBoundAndNotBefore},
	{name: "RefusedCredentialsLimit", run: groupLimits_RefusedCredentialsAreLimitedPerAddress},
	{name: "SignedInWalkWithFiles", run: groupLimits_SignedInWalkWithFilesFromOneAddressIsNeverRefused},
	{name: "LimitPageForBrowsers", run: groupLimits_ABrowserThatIsRefusedByALimitGetsThePage},
	{name: "UploadSlots", run: groupLimits_UploadSlotsAreNotTakenByRequestsRefusedAnyway},
	{name: "JunkDoesNotLockColleagues", run: groupLimits_JunkCredentialsDoNotLockOutSignedInColleagues},
	{name: "JunkBearerLimit", run: groupLimits_JunkBearerTokensAreLimitedPerAddress},
	{name: "SignInRoutesLimit", run: groupLimits_SignInRoutesHaveTheirOwnLimit},
	{name: "ForwardedAuthorizationHeader", run: groupLimits_ForwardedAuthorizationHeaderLocksNobodyOut},
	{name: "AnonymousBehindAGate", run: groupLimits_AnonymousVisitorBehindAGateCanBrowseAndSignIn},
	{name: "JunkBearerAndKeyEveryRoute", run: groupLimits_JunkBearerAndKeyAreBoundedOnEveryKindOfRoute},
	{name: "AcceptedKeyNotLockedOut", run: groupLimits_AcceptedKeyIsNotLockedOutByJunkFromTheSameAddress},
	{name: "ForwardedHeaderKeepsSession", run: groupLimits_ForwardedHeaderDoesNotMakeTheLimiterForgetASession},
	{name: "ForwardedHeaderAtALockedAddress", run: groupLimits_ForwardedHeaderIsNotACredentialAtALockedAddress},
	{name: "OIDCRefusesMockCredentials", modes: []string{"oidc"}, run: groupOIDCRefusesMockCredentialsOnEveryRoute},
	{name: "OIDCMockTokenOpensNothing", modes: []string{"oidc"}, run: groupOIDCMockTokenOpensNothingForStaff},
	{name: "MockModeAcceptsStoredSession", modes: []string{"mock"}, run: groupMockModeAlsoAcceptsAStoredSessionCookie},
	{name: "LoginForm", run: groupLoginForm},
	{name: "ErrorPages", run: groupErrorPages_BrowserGetsTheThemedPageApiCallerKeepsPlainText},
	{name: "ErrorPageLanguageAndEscaping", run: groupErrorPages_LanguageAndEscaping},
	// Last: what the groups above did to the register.
	{name: "RegisterUnchanged", run: groupRegisterIsUnchanged},
}

// TestHTTPSurface runs every group of the HTTP surface in both sign-in modes:
// TestHTTPSurface/<mode>/<group>.
func TestHTTPSurface(t *testing.T) {
	for _, mode := range signInModes {
		t.Run(mode, func(t *testing.T) {
			reg := newSignInRegister(t, mode)
			for _, g := range signInGroups {
				if g.modes != nil && !containsString(g.modes, mode) {
					continue
				}
				t.Run(g.name, func(t *testing.T) {
					reg.T = t
					g.run(t, reg)
				})
			}
		})
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// The groups above call state-changing routes with empty or deliberately invalid fields: none of
// them may have changed the register.
func groupRegisterIsUnchanged(t *testing.T, reg *signInRegister) {
	after := reg.snapshot()
	for id, was := range reg.baseline {
		if after[id] != was {
			t.Errorf("organisation %s changed during the HTTP tests:\n  was %s\n  now %s\na call that must be refused (or that only reads) changed the register", id, was, after[id])
		}
	}
	if len(after) != len(reg.baseline) {
		t.Errorf("%d organisations after the HTTP tests, %d before: a call created or removed one", len(after), len(reg.baseline))
	}
	for _, id := range []string{reg.IDs.OwnRequest, reg.IDs.OtherRequest} {
		req, err := reg.Repo.GetRequest(id)
		if err != nil {
			t.Fatalf("reading request %s: %v", id, err)
		}
		if req.Status != model.ReqStatusUnderReview || req.Decision != nil {
			t.Errorf("request %s is %s (decision %v) after the HTTP tests, want it still under review", id, req.Status, req.Decision)
		}
	}
	users, err := reg.Repo.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 4 {
		t.Errorf("%d accounts after the HTTP tests, want the 4 of the seed: a refused call created one", len(users))
	}
	for _, u := range users {
		if u.EffectiveStatus() != model.UserStatusActive {
			t.Errorf("account %s is %s after the HTTP tests, want active", u.Username, u.EffectiveStatus())
		}
	}
}
