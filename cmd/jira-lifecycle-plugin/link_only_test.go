package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/andygrunwald/go-jira"
	"github.com/sirupsen/logrus"

	"sigs.k8s.io/prow/pkg/github"
	"sigs.k8s.io/prow/pkg/github/fakegithub"
	"sigs.k8s.io/prow/pkg/jira/fakejira"
)

// linkOnlyConfig builds a Config with link_only set for org/repo.
func linkOnlyConfig(org, repo string, opts *JiraLinkOnlyOptions) *Config {
	return &Config{
		Orgs: map[string]JiraOrgOptions{
			org: {Repos: map[string]JiraRepoOptions{
				repo: {LinkOnly: opts},
			}},
		},
	}
}

// acmOpts returns a standard JiraLinkOnlyOptions allowing the ACM project.
func acmOpts() *JiraLinkOnlyOptions {
	return &JiraLinkOnlyOptions{AllowedProjects: []string{"ACM"}}
}

// acmIssue returns a fake Jira issue for ACM-<num>.
func acmIssue(id, num string) *jira.Issue {
	return &jira.Issue{
		ID:  id,
		Key: "ACM-" + num,
		Fields: &jira.IssueFields{
			Project: jira.Project{Key: "ACM"},
			Status:  &jira.Status{Name: "NEW"},
		},
	}
}

func newFakes(issues ...*jira.Issue) (*fakegithub.FakeClient, *fakejira.FakeClient) {
	return &fakegithub.FakeClient{
			IssueComments:    map[int][]github.IssueComment{},
			IssueLabelsAdded: []string{},
		}, &fakejira.FakeClient{
			Issues:        issues,
			ExistingLinks: map[string][]jira.RemoteLink{},
			NewLinks:      []jira.RemoteLink{},
		}
}

// newFakesWithWritePermission creates fakes where the given sender has write
// permission on org/repo.
func newFakesWithWritePermission(org, repo, sender string, issues ...*jira.Issue) (*fakegithub.FakeClient, *fakejira.FakeClient) {
	fghc, fjc := newFakes(issues...)
	fghc.CollaboratorPermissions = map[string]map[string]github.RepoPermissionLevel{
		fmt.Sprintf("%s/%s", org, repo): {sender: github.Write},
	}
	return fghc, fjc
}

func assertNoGitHubMutations(t *testing.T, fghc *fakegithub.FakeClient) {
	t.Helper()
	total := 0
	for _, c := range fghc.IssueComments {
		total += len(c)
	}
	if total != 0 {
		t.Errorf("expected no GitHub comments, got %d", total)
	}
	if len(fghc.IssueLabelsAdded) != 0 {
		t.Errorf("expected no GitHub labels, got %v", fghc.IssueLabelsAdded)
	}
}

func assertNoJiraCalls(t *testing.T, fjc *fakejira.FakeClient) {
	t.Helper()
	if len(fjc.NewLinks) != 0 {
		t.Errorf("expected no Jira links, got %d", len(fjc.NewLinks))
	}
}

// makePREvent builds a PullRequestEvent for link-only tests.
func makePREvent(action github.PullRequestEventAction, title, oldTitle, sender string) github.PullRequestEvent {
	pre := github.PullRequestEvent{
		Action: action,
		Sender: github.User{Login: sender},
		PullRequest: github.PullRequest{
			Number: 42, Title: title,
			HTMLURL: "https://github.com/o/r/pull/42",
			Base: github.PullRequestBranch{
				Ref:  "main",
				Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
			},
			User: github.User{Login: "author"},
		},
	}
	if oldTitle != "" {
		c := struct {
			Title struct {
				From string `json:"from"`
			} `json:"title"`
		}{}
		c.Title.From = oldTitle
		b, _ := json.Marshal(c)
		pre.Changes = b
	}
	return pre
}

// --- Config accessor tests ---

func TestLinkOnlyOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		config   Config
		org, rep string
		want     bool
	}{
		{"absent org", Config{}, "o", "r", false},
		{"absent repo", Config{Orgs: map[string]JiraOrgOptions{"o": {}}}, "o", "r", false},
		{"no link_only", *linkOnlyConfig("o", "r", nil), "o", "r", false},
		{"empty allowlist fails closed", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{}), "o", "r", false},
		{"valid allowlist active", *linkOnlyConfig("o", "r", acmOpts()), "o", "r", true},
		{"other repo not affected", *linkOnlyConfig("o", "r", acmOpts()), "o", "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.config.LinkOnlyOptions(tc.org, tc.rep) != nil; got != tc.want {
				t.Errorf("LinkOnlyOptions = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsLinkOnlyConfigured(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		config   Config
		org, rep string
		want     bool
	}{
		{"nil LinkOnly is false", *linkOnlyConfig("o", "r", nil), "o", "r", false},
		{"empty allowlist is true", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{}), "o", "r", true},
		{"valid is true", *linkOnlyConfig("o", "r", acmOpts()), "o", "r", true},
		{"other repo is false", *linkOnlyConfig("o", "r", acmOpts()), "o", "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.config.isLinkOnlyConfigured(tc.org, tc.rep); got != tc.want {
				t.Errorf("isLinkOnlyConfigured = %v, want %v", got, tc.want)
			}
		})
	}
}

// --- Handler tests with authorization ---

func TestHandlePullRequestLinkOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		action     github.PullRequestEventAction
		title      string
		oldTitle   string
		sender     string
		opts       *JiraLinkOnlyOptions
		issues     []*jira.Issue
		wantLinked bool
	}{
		{"opened with allowed project and write permission",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, true},
		{"edited with title change and write permission",
			github.PullRequestActionEdited, "ACM-5678: New", "OLD-1: Old", "maintainer",
			acmOpts(), []*jira.Issue{acmIssue("10002", "5678")}, true},
		{"edited without title change skipped",
			github.PullRequestActionEdited, "ACM-1234: Fix", "", "maintainer",
			acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, false},
		{"closed skipped",
			github.PullRequestActionClosed, "ACM-1234: Fix", "", "maintainer",
			acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, false},
		{"synchronize skipped",
			github.PullRequestActionSynchronize, "ACM-1234: Fix", "", "maintainer",
			acmOpts(), nil, false},
		{"disallowed project skipped",
			github.PullRequestActionOpened, "OCPBUGS-999: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "1", Key: "OCPBUGS-999", Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}}}}, false},
		{"canonical project differs skipped",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "1", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "NOTALLOWED"}}}}, false},
		{"case-insensitive allowlist",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			&JiraLinkOnlyOptions{AllowedProjects: []string{"acm"}},
			[]*jira.Issue{acmIssue("10001", "1234")}, true},
		{"issue not found is silent skip",
			github.PullRequestActionOpened, "ACM-9999: Fix", "", "maintainer",
			acmOpts(), nil, false},
		{"NO-JIRA title skipped",
			github.PullRequestActionOpened, "NO-JIRA: Fix", "", "maintainer",
			acmOpts(), nil, false},
		{"missing key skipped",
			github.PullRequestActionOpened, "Fix without key", "", "maintainer",
			acmOpts(), nil, false},
		{"nil Fields fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "10001", Key: "ACM-1234", Fields: nil}}, false},
		{"empty issue ID fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
		{"non-numeric issue ID fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "abc", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
		{"zero issue ID fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "0", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
		{"negative issue ID fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "-1", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
		{"returned key mismatch fails closed",
			github.PullRequestActionOpened, "ACM-1234: Fix", "", "maintainer",
			acmOpts(),
			[]*jira.Issue{{ID: "10001", Key: "ACM-9999", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
		{"same title edit skipped",
			github.PullRequestActionEdited, "ACM-1234: Fix", "ACM-1234: Fix", "maintainer",
			acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fghc, fjc := newFakesWithWritePermission("o", "r", tc.sender, tc.issues...)
			s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
			pre := makePREvent(tc.action, tc.title, tc.oldTitle, tc.sender)
			s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, tc.opts)
			assertNoGitHubMutations(t, fghc)

			if tc.wantLinked {
				if len(fjc.NewLinks) == 0 {
					t.Fatal("expected remote link, got none")
				}
				if fjc.NewLinks[0].Object.URL != "https://github.com/o/r/pull/42" {
					t.Errorf("unexpected link URL: %s", fjc.NewLinks[0].Object.URL)
				}
			} else if len(fjc.NewLinks) != 0 {
				t.Errorf("expected no links, got %d", len(fjc.NewLinks))
			}
		})
	}
}

// --- Authorization tests ---

func TestLinkOnlyAuthorizationDenied(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		sender string
		perm   github.RepoPermissionLevel
		hasErr bool // simulate GetUserPermission error
	}{
		{"missing sender identity", "", "", false},
		{"read-only permission denied", "reader", github.Read, false},
		{"triage permission denied", "triager", github.Triage, false},
		{"none permission denied", "outsider", github.None, false},
		{"permission check error", "broken-user", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fghc, fjc := newFakes(acmIssue("10001", "1234"))
			fghc.IssueComments = map[int][]github.IssueComment{}
			fghc.IssueLabelsAdded = []string{}

			if tc.perm != "" {
				fghc.CollaboratorPermissions = map[string]map[string]github.RepoPermissionLevel{
					"o/r": {tc.sender: tc.perm},
				}
			}
			// hasErr: leave CollaboratorPermissions nil so GetUserPermission returns error

			s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
			pre := makePREvent(github.PullRequestActionOpened, "ACM-1234: Fix", "", tc.sender)
			s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, acmOpts())
			assertNoGitHubMutations(t, fghc)
			assertNoJiraCalls(t, fjc)
		})
	}
}

func TestLinkOnlyAuthorizationGranted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		sender string
		perm   github.RepoPermissionLevel
	}{
		{"write permission granted", "writer", github.Write},
		{"maintain permission granted", "maintainer", github.Maintain},
		{"admin permission granted", "admin-user", github.Admin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fghc, fjc := newFakes(acmIssue("10001", "1234"))
			fghc.IssueComments = map[int][]github.IssueComment{}
			fghc.IssueLabelsAdded = []string{}
			fghc.CollaboratorPermissions = map[string]map[string]github.RepoPermissionLevel{
				"o/r": {tc.sender: tc.perm},
			}

			s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
			pre := makePREvent(github.PullRequestActionOpened, "ACM-1234: Fix", "", tc.sender)
			s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, acmOpts())
			assertNoGitHubMutations(t, fghc)
			if len(fjc.NewLinks) == 0 {
				t.Fatal("expected remote link for authorized sender, got none")
			}
		})
	}
}

func TestLinkOnlyNoJiraCallsOnDeniedSender(t *testing.T) {
	t.Parallel()
	// Verify that no Jira API calls happen when sender is denied.
	// The fake Jira client would create links; none should appear.
	fghc, fjc := newFakes(acmIssue("10001", "1234"))
	fghc.IssueComments = map[int][]github.IssueComment{}
	fghc.IssueLabelsAdded = []string{}
	fghc.CollaboratorPermissions = map[string]map[string]github.RepoPermissionLevel{
		"o/r": {"reader": github.Read},
	}

	s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
	pre := makePREvent(github.PullRequestActionOpened, "ACM-1234: Fix", "", "reader")
	s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, acmOpts())
	assertNoGitHubMutations(t, fghc)
	assertNoJiraCalls(t, fjc)
}

func TestLinkOnlyDisallowedTitleNoPermissionCheck(t *testing.T) {
	t.Parallel()
	// When no parsed project key is in the allowlist, we should return
	// before even checking permissions (no network calls at all).
	fghc, fjc := newFakes()
	fghc.IssueComments = map[int][]github.IssueComment{}
	fghc.IssueLabelsAdded = []string{}
	// Intentionally no CollaboratorPermissions set; GetUserPermission
	// would error if called.

	s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
	pre := makePREvent(github.PullRequestActionOpened, "OCPBUGS-999: Fix", "", "anyone")
	s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, acmOpts())
	assertNoGitHubMutations(t, fghc)
	assertNoJiraCalls(t, fjc)
}

// --- Routing and fallback tests ---

func TestLinkOnlyRoutingAndFallback(t *testing.T) {
	t.Parallel()

	t.Run("valid config routes to link-only", func(t *testing.T) {
		t.Parallel()
		fghc, fjc := newFakesWithWritePermission("o", "r", "sender", acmIssue("10001", "1234"))
		s := &server{
			config: func() *Config { return linkOnlyConfig("o", "r", acmOpts()) },
			ghc:    fakeGHClient{fghc}, jc: fjc,
		}
		s.handlePullRequest(logrus.NewEntry(logrus.StandardLogger()), github.PullRequestEvent{
			Action: github.PullRequestActionOpened,
			Sender: github.User{Login: "sender"},
			PullRequest: github.PullRequest{
				Number: 42, Title: "ACM-1234: Fix",
				HTMLURL: "https://github.com/o/r/pull/42",
				Base: github.PullRequestBranch{
					Ref: "main", Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
				},
				User: github.User{Login: "a"},
			},
		})
		if len(fjc.NewLinks) == 0 {
			t.Error("expected link from valid link-only routing")
		}
		assertNoGitHubMutations(t, fghc)
	})

	t.Run("invalid config fails closed - no legacy fallback", func(t *testing.T) {
		t.Parallel()
		fghc, fjc := newFakes(acmIssue("10001", "1234"))
		// link_only present but empty allowlist - invalid
		cfg := linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{AllowedProjects: []string{}})
		s := &server{
			config: func() *Config { return cfg },
			ghc:    fakeGHClient{fghc}, jc: fjc,
		}
		s.handlePullRequest(logrus.NewEntry(logrus.StandardLogger()), github.PullRequestEvent{
			Action: github.PullRequestActionOpened,
			Sender: github.User{Login: "a"},
			PullRequest: github.PullRequest{
				Number: 42, Title: "ACM-1234: Fix",
				HTMLURL: "https://github.com/o/r/pull/42",
				Base: github.PullRequestBranch{
					Ref: "main", Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
				},
				User: github.User{Login: "a"},
			},
		})
		// No link (invalid config) and no legacy (no labels/comments)
		if len(fjc.NewLinks) != 0 {
			t.Error("expected no links from invalid config")
		}
		assertNoGitHubMutations(t, fghc)
	})
}

// --- Bypass handler tests ---

func TestLinkOnlyBypassHandlers(t *testing.T) {
	t.Parallel()
	cfg := linkOnlyConfig("o", "r", acmOpts())

	t.Run("issue comment bypassed", func(t *testing.T) {
		t.Parallel()
		fghc, fjc := newFakes(acmIssue("10001", "1234"))
		fghc.PullRequests = map[int]*github.PullRequest{
			42: {Number: 42, Title: "ACM-1234: Fix",
				Base: github.PullRequestBranch{Ref: "main",
					Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"}}},
		}
		s := &server{config: func() *Config { return cfg }, ghc: fakeGHClient{fghc}, jc: fjc}
		s.handleIssueComments(logrus.NewEntry(logrus.StandardLogger()), github.IssueCommentEvent{
			Action: github.IssueCommentActionCreated,
			Issue:  github.Issue{Number: 42, Title: "ACM-1234: Fix", PullRequest: &struct{}{}},
			Comment: github.IssueComment{Body: "/jira refresh",
				User: github.User{Login: "u"}, HTMLURL: "https://github.com/o/r/pull/42#c"},
			Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
		})
		assertNoGitHubMutations(t, fghc)
		assertNoJiraCalls(t, fjc)
	})

	t.Run("review event bypassed", func(t *testing.T) {
		t.Parallel()
		fghc, fjc := newFakes(acmIssue("10001", "1234"))
		s := &server{config: func() *Config { return cfg }, ghc: fakeGHClient{fghc}, jc: fjc}
		s.handleReviewEvent(logrus.NewEntry(logrus.StandardLogger()), github.ReviewEvent{
			Action: github.ReviewActionSubmitted,
			PullRequest: github.PullRequest{Number: 42, Title: "ACM-1234: Fix",
				Base: github.PullRequestBranch{Ref: "main",
					Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"}}},
			Review: github.Review{Body: "/jira refresh",
				User: github.User{Login: "u"}, HTMLURL: "https://github.com/o/r/pull/42#r"},
			Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
		})
		assertNoGitHubMutations(t, fghc)
		assertNoJiraCalls(t, fjc)
	})
}

// --- Partial match test ---

func TestLinkOnlyMultipleIssuesPartialMatch(t *testing.T) {
	t.Parallel()
	fghc, fjc := newFakesWithWritePermission("o", "r", "sender",
		acmIssue("10001", "1234"),
		&jira.Issue{ID: "10002", Key: "OCPBUGS-999",
			Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}, Status: &jira.Status{Name: "NEW"}}},
	)
	s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
	s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()),
		makePREvent(github.PullRequestActionOpened, "ACM-1234, OCPBUGS-999: Fix", "", "sender"),
		acmOpts())
	if len(fjc.NewLinks) != 1 {
		t.Fatalf("expected 1 link (ACM only), got %d", len(fjc.NewLinks))
	}
	assertNoGitHubMutations(t, fghc)
}

// --- Key grammar and invariant tests ---

func TestLinkOnlyKeyGrammar(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		title      string
		issues     []*jira.Issue
		wantLinked bool
	}{
		{"valid key with multi-char project",
			"OCPBUGS-1234: Fix",
			[]*jira.Issue{{ID: "10001", Key: "OCPBUGS-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}}}},
			true},
		{"leading zero in numeric ID rejected",
			"ACM-0123: Fix",
			[]*jira.Issue{{ID: "10001", Key: "ACM-0123", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}},
			false},
		{"zero-only numeric ID rejected",
			"ACM-0: Fix",
			[]*jira.Issue{{ID: "10001", Key: "ACM-0", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}},
			false},
		{"returned project differs but also allowlisted rejected",
			"ACM-1234: Fix",
			[]*jira.Issue{{ID: "10001", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}}}},
			false},
		{"issue ID with trailing space rejected",
			"ACM-1234: Fix",
			[]*jira.Issue{{ID: "10001 ", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}},
			false},
		{"issue ID with sign prefix rejected",
			"ACM-1234: Fix",
			[]*jira.Issue{{ID: "+10001", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}},
			false},
		{"issue ID with hex digits rejected",
			"ACM-1234: Fix",
			[]*jira.Issue{{ID: "0x2711", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}},
			false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &JiraLinkOnlyOptions{AllowedProjects: []string{"ACM", "OCPBUGS"}}
			fghc, fjc := newFakesWithWritePermission("o", "r", "sender", tc.issues...)
			s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
			pre := makePREvent(github.PullRequestActionOpened, tc.title, "", "sender")
			s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), pre, opts)
			assertNoGitHubMutations(t, fghc)
			if tc.wantLinked && len(fjc.NewLinks) == 0 {
				t.Fatal("expected remote link, got none")
			}
			if !tc.wantLinked && len(fjc.NewLinks) != 0 {
				t.Errorf("expected no links, got %d", len(fjc.NewLinks))
			}
		})
	}
}

// --- Validation tests ---

func TestValidateLinkOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		config  Config
		wantErr bool
	}{
		{"valid config", *linkOnlyConfig("o", "r", acmOpts()), false},
		{"empty allowlist invalid", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{}), true},
		{"nil link_only valid", *linkOnlyConfig("o", "r", nil), false},
		{"invalid project key", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{AllowedProjects: []string{"123"}}), true},
		{"single-char key invalid", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{AllowedProjects: []string{"A"}}), true},
		{"lowercase normalized", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{AllowedProjects: []string{"acm"}}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			errs := validateLinkOnly(&tc.config)
			if tc.wantErr && len(errs) == 0 {
				t.Error("expected error")
			}
			if !tc.wantErr && len(errs) > 0 {
				t.Errorf("unexpected errors: %v", errs)
			}
		})
	}
}

func TestValidateConfigYAMLLinkOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{"empty allowlist rejected", `orgs:
  o:
    repos:
      r:
        link_only:
          allowed_projects: []`, true},
		{"valid allowlist accepted", `orgs:
  o:
    repos:
      r:
        link_only:
          allowed_projects:
            - ACM`, false},
		{"invalid key rejected", `orgs:
  o:
    repos:
      r:
        link_only:
          allowed_projects:
            - "123"`, true},
		{"explicit null rejected", `orgs:
  o:
    repos:
      r:
        link_only: null`, true},
		{"omitted link_only accepted", `orgs:
  o:
    repos:
      r:
        branches:
          "*":
            is_open: true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateConfig([]byte(tc.yaml))
			if tc.wantErr && err == nil {
				t.Error("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateLinkOnlyRaw(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{"omitted is fine", `orgs:
  o:
    repos:
      r: {}`, false},
		{"explicit null rejected", `orgs:
  o:
    repos:
      r:
        link_only: null`, true},
		{"valid config passes", `orgs:
  o:
    repos:
      r:
        link_only:
          allowed_projects:
            - ACM`, false},
		{"empty object passes raw check", `orgs:
  o:
    repos:
      r:
        link_only: {}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			errs := validateLinkOnlyRaw([]byte(tc.yaml))
			if tc.wantErr && len(errs) == 0 {
				t.Error("expected error")
			}
			if !tc.wantErr && len(errs) > 0 {
				t.Errorf("unexpected errors: %v", errs)
			}
		})
	}
}
