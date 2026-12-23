// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// What the layout of the portal offers a signed-in user: a menu and a sign-out button on every
// screen width, and only links the user's role may follow.

import (
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// internalGETLinks lists, without duplicates, the same-origin destinations of the links of a page
// that a browser would follow with a GET (no sign-out, no anchor, no other host).
func internalGETLinks(doc *html.Node) []string {
	seen := map[string]bool{}
	for _, h := range hrefsIn(doc) {
		h = strings.TrimSpace(h)
		if h == "" || strings.HasPrefix(h, "#") || strings.HasPrefix(h, "//") || !strings.HasPrefix(h, "/") {
			continue
		}
		if i := strings.Index(h, "#"); i >= 0 {
			h = h[:i]
		}
		if strings.HasPrefix(h, "/logout") || strings.HasPrefix(h, "/static/") {
			continue
		}
		seen[h] = true
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// pagesOfRole are the pages each role is walked through.
func pagesOfRole(reg *signInRegister, role string) []string {
	svc := ""
	if w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP); err == nil && len(w.Services) > 0 {
		svc = w.Services[0].ServiceIdentifier
	}
	pages := []string{"/declarant", "/declarant/certificates?wrp=" + reg.IDs.OwnWRP, "/services/" + reg.IDs.OwnWRP + "/" + svc, "/services"}
	switch role {
	case "operator":
		pages = append(pages, "/operator", "/operator/surveillance", "/admin/audit", "/operator/wrp/"+reg.IDs.OwnWRP)
	case "admin":
		pages = append(pages, "/operator", "/operator/surveillance", "/admin/audit", "/admin/accounts", "/admin/oidc", "/operator/wrp/"+reg.IDs.OwnWRP)
	}
	return pages
}

// The pages never offer a link that the role will be refused: an operator or an administrator is
// not offered the declarant's "new request" or "edit domains", whatever page they are on.
func TestPortalNavigation_NoLinkLeadsToARefusal(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, role := range []string{"declarant", "operator", "admin"} {
			checked := map[string]bool{}
			for _, page := range pagesOfRole(reg, role) {
				rec, doc := pageOf(t, reg, role, page)
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s as %s: HTTP %d", page, role, rec.Code)
					continue
				}
				for _, link := range internalGETLinks(doc) {
					if checked[link] {
						continue
					}
					checked[link] = true
					got, _ := pageOf(t, reg, role, link)
					if got.Code == http.StatusForbidden || got.Code == http.StatusUnauthorized {
						t.Errorf("%s as %s links to %s, which answers HTTP %d", page, role, link, got.Code)
					}
				}
			}
		}
	})
}

// Below the width at which the side bar is hidden the page still has a menu with the same
// destinations and the sign-out button: a details element in the top bar, which needs no script.
func TestPortalNavigation_MenuAndSignOutOnSmallScreens(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		landing := map[string]string{"declarant": "/declarant", "operator": "/operator", "admin": "/admin/accounts"}
		for _, role := range []string{"declarant", "operator", "admin"} {
			rec, doc := pageOf(t, reg, role, landing[role])
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s as %s: HTTP %d", landing[role], role, rec.Code)
			}
			menus := findAll(doc, func(n *html.Node) bool { return n.Data == "details" && hasClass(n, "idk-mobile-menu") })
			if len(menus) != 1 {
				t.Errorf("%s: %d mobile menus, want 1", role, len(menus))
				continue
			}
			menu := menus[0]
			var signOut bool
			for _, f := range findAll(menu, byTag("form")) {
				if strings.HasPrefix(attrOf(f, "action"), "/logout") && strings.EqualFold(attrOf(f, "method"), "post") && len(findAll(f, func(n *html.Node) bool {
					return n.Data == "input" && attrOf(n, "name") == "csrf_token" && attrOf(n, "value") != ""
				})) == 1 {
					signOut = true
				}
			}
			if !signOut {
				t.Errorf("%s: the mobile menu has no sign-out form with a token", role)
			}
			sidebar := findAll(doc, byClass("idk-sidebar__nav"))
			if len(sidebar) != 1 {
				t.Fatalf("%s: %d side bars", role, len(sidebar))
			}
			want, got := map[string]bool{}, map[string]bool{}
			for _, h := range hrefsIn(sidebar[0]) {
				want[h] = true
			}
			for _, h := range hrefsIn(menu) {
				got[h] = true
			}
			for h := range want {
				if !got[h] {
					t.Errorf("%s: the mobile menu lacks %s, which the side bar offers", role, h)
				}
			}
		}
	})
}

// The style sheet shows that menu exactly where it hides the side bar.
func TestPortalNavigation_StyleSheetShowsTheMenuWhereTheSideBarIsHidden(t *testing.T) {
	b, err := os.ReadFile("../ui/static/idakto/idakto.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	media := regexp.MustCompile(`(?s)@media \(max-width: 768px\) \{(.*?)\n\}\n`).FindStringSubmatch(css)
	if media == nil {
		t.Fatal("no @media (max-width: 768px) block in the style sheet")
	}
	if !regexp.MustCompile(`\.idk-sidebar\s*\{[^}]*display:\s*none`).MatchString(media[1]) {
		t.Skip("the side bar is no longer hidden on small screens")
	}
	if !regexp.MustCompile(`\.idk-mobile-menu\s*\{[^}]*display:\s*block`).MatchString(media[1]) {
		t.Error("the side bar is hidden at 768 px and below, and nothing shows the mobile menu there")
	}
	if !regexp.MustCompile(`(?s)\.idk-mobile-menu\s*\{[^}]*display:\s*none`).MatchString(strings.Replace(css, media[0], "", 1)) {
		t.Error("the mobile menu is not hidden above 768 px")
	}
}
