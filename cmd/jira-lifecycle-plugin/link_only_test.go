package main

import (
	"encoding/json"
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
		{"nil LinkOnly → false", *linkOnlyConfig("o", "r", nil), "o", "r", false},
		{"empty allowlist → true", *linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{}), "o", "r", true},
		{"valid → true", *linkOnlyConfig("o", "r", acmOpts()), "o", "r", true},
		{"other repo → false", *linkOnlyConfig("o", "r", acmOpts()), "o", "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.config.isLinkOnlyConfigured(tc.org, tc.rep); got != tc.want {
				t.Errorf("isLinkOnlyConfigured = %v, want %v", got, tc.want)
			}
		})
	}
}

// --- Handler tests ---

func TestHandlePullRequestLinkOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		action     github.PullRequestEventAction
		title      string
		oldTitle   string
		opts       *JiraLinkOnlyOptions
		issues     []*jira.Issue
		wantLinked bool
	}{
		{"opened with allowed project → linked", github.PullRequestActionOpened,
			"ACM-1234: Fix", "", acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, true},
		{"edited with title change → linked", github.PullRequestActionEdited,
			"ACM-5678: New", "OLD-1: Old", acmOpts(), []*jira.Issue{acmIssue("10002", "5678")}, true},
		{"edited without title change → skipped", github.PullRequestActionEdited,
			"ACM-1234: Fix", "", acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, false},
		{"closed → skipped", github.PullRequestActionClosed,
			"ACM-1234: Fix", "", acmOpts(), []*jira.Issue{acmIssue("10001", "1234")}, false},
		{"synchronize → skipped", github.PullRequestActionSynchronize,
			"ACM-1234: Fix", "", acmOpts(), nil, false},
		{"disallowed project → skipped", github.PullRequestActionOpened,
			"OCPBUGS-999: Fix", "", acmOpts(),
			[]*jira.Issue{{ID: "1", Key: "OCPBUGS-999", Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}}}}, false},
		{"canonical project differs → skipped", github.PullRequestActionOpened,
			"ACM-1234: Fix", "", acmOpts(),
			[]*jira.Issue{{ID: "1", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "NOTALLOWED"}}}}, false},
		{"case-insensitive allowlist", github.PullRequestActionOpened,
			"ACM-1234: Fix", "", &JiraLinkOnlyOptions{AllowedProjects: []string{"acm"}},
			[]*jira.Issue{acmIssue("10001", "1234")}, true},
		{"issue not found → silent skip", github.PullRequestActionOpened,
			"ACM-9999: Fix", "", acmOpts(), nil, false},
		{"NO-JIRA title → skipped", github.PullRequestActionOpened,
			"NO-JIRA: Fix", "", acmOpts(), nil, false},
		{"missing key → skipped", github.PullRequestActionOpened,
			"Fix without key", "", acmOpts(), nil, false},
		{"nil Fields → fails closed", github.PullRequestActionOpened,
			"ACM-1234: Fix", "", acmOpts(),
			[]*jira.Issue{{ID: "10001", Key: "ACM-1234", Fields: nil}}, false},
		{"empty issue ID → fails closed", github.PullRequestActionOpened,
			"ACM-1234: Fix", "", acmOpts(),
			[]*jira.Issue{{ID: "", Key: "ACM-1234", Fields: &jira.IssueFields{Project: jira.Project{Key: "ACM"}}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fghc, fjc := newFakes(tc.issues...)
			s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}

			pre := github.PullRequestEvent{
				Action: tc.action,
				PullRequest: github.PullRequest{
					Number: 42, Title: tc.title,
					HTMLURL: "https://github.com/o/r/pull/42",
					Base: github.PullRequestBranch{
						Ref:  "main",
						Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
					},
					User: github.User{Login: "author"},
				},
			}
			if tc.oldTitle != "" {
				c := struct {
					Title struct {
						From string `json:"from"`
					} `json:"title"`
				}{}
				c.Title.From = tc.oldTitle
				b, _ := json.Marshal(c)
				pre.Changes = b
			}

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

func TestLinkOnlyRoutingAndFallback(t *testing.T) {
	t.Parallel()

	t.Run("valid config routes to link-only", func(t *testing.T) {
		t.Parallel()
		fghc, fjc := newFakes(acmIssue("10001", "1234"))
		s := &server{
			config: func() *Config { return linkOnlyConfig("o", "r", acmOpts()) },
			ghc:    fakeGHClient{fghc}, jc: fjc,
		}
		s.handlePullRequest(logrus.NewEntry(logrus.StandardLogger()), github.PullRequestEvent{
			Action: github.PullRequestActionOpened,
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
		// link_only present but empty allowlist → invalid
		cfg := linkOnlyConfig("o", "r", &JiraLinkOnlyOptions{AllowedProjects: []string{}})
		s := &server{
			config: func() *Config { return cfg },
			ghc:    fakeGHClient{fghc}, jc: fjc,
		}
		s.handlePullRequest(logrus.NewEntry(logrus.StandardLogger()), github.PullRequestEvent{
			Action: github.PullRequestActionOpened,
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
		if len(fjc.NewLinks) != 0 {
			t.Error("comment handler should not create links")
		}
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
		if len(fjc.NewLinks) != 0 {
			t.Error("review handler should not create links")
		}
	})
}

func TestLinkOnlyMultipleIssuesPartialMatch(t *testing.T) {
	t.Parallel()
	fghc, fjc := newFakes(
		acmIssue("10001", "1234"),
		&jira.Issue{ID: "10002", Key: "OCPBUGS-999",
			Fields: &jira.IssueFields{Project: jira.Project{Key: "OCPBUGS"}, Status: &jira.Status{Name: "NEW"}}},
	)
	s := &server{config: func() *Config { return &Config{} }, ghc: fakeGHClient{fghc}, jc: fjc}
	s.handlePullRequestLinkOnly(logrus.NewEntry(logrus.StandardLogger()), github.PullRequestEvent{
		Action: github.PullRequestActionOpened,
		PullRequest: github.PullRequest{
			Number: 42, Title: "ACM-1234, OCPBUGS-999: Fix",
			HTMLURL: "https://github.com/o/r/pull/42",
			Base: github.PullRequestBranch{
				Ref: "main", Repo: github.Repo{Owner: github.User{Login: "o"}, Name: "r"},
			},
			User: github.User{Login: "a"},
		},
	}, acmOpts())
	if len(fjc.NewLinks) != 1 {
		t.Fatalf("expected 1 link (ACM only), got %d", len(fjc.NewLinks))
	}
	assertNoGitHubMutations(t, fghc)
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
