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

func TestLinkOnlyOptions(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name     string
		config   Config
		org      string
		repo     string
		expected bool
	}{
		{
			name:     "no orgs configured",
			config:   Config{},
			org:      "my-org",
			repo:     "my-repo",
			expected: false,
		},
		{
			name: "org exists but repo not configured",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {},
				},
			},
			org:      "my-org",
			repo:     "my-repo",
			expected: false,
		},
		{
			name: "repo exists but no link_only",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								Branches: map[string]JiraBranchOptions{
									"*": {},
								},
							},
						},
					},
				},
			},
			org:      "my-org",
			repo:     "my-repo",
			expected: false,
		},
		{
			name: "link_only with empty allowed_projects fails closed",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								LinkOnly: &JiraLinkOnlyOptions{
									AllowedProjects: []string{},
								},
							},
						},
					},
				},
			},
			org:      "my-org",
			repo:     "my-repo",
			expected: false,
		},
		{
			name: "link_only with allowed_projects is active",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								LinkOnly: &JiraLinkOnlyOptions{
									AllowedProjects: []string{"ACM"},
								},
							},
						},
					},
				},
			},
			org:      "my-org",
			repo:     "my-repo",
			expected: true,
		},
		{
			name: "different repo in same org is not affected",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								LinkOnly: &JiraLinkOnlyOptions{
									AllowedProjects: []string{"ACM"},
								},
							},
						},
					},
				},
			},
			org:      "my-org",
			repo:     "other-repo",
			expected: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result := tc.config.LinkOnlyOptions(tc.org, tc.repo)
			got := result != nil
			if got != tc.expected {
				t.Errorf("expected LinkOnlyOptions to return %v, got %v", tc.expected, got)
			}
		})
	}
}

func TestHandlePullRequestLinkOnly(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name string

		// inputs
		action      github.PullRequestEventAction
		title       string
		oldTitle    string // non-empty means title was changed
		opts        *JiraLinkOnlyOptions
		existIssues []*jira.Issue

		// expectations
		expectRemoteLinkCreated bool
		expectNoGitHubComments  bool
		expectNoGitHubLabels    bool
		remoteLinkIssueKey      string
	}{
		{
			name:   "opened PR with allowed project creates remote link",
			action: github.PullRequestActionOpened,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10001",
					Key: "ACM-1234",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "ACM"},
						Status:  &jira.Status{Name: "NEW"},
					},
				},
			},
			expectRemoteLinkCreated: true,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
			remoteLinkIssueKey:      "ACM-1234",
		},
		{
			name:     "edited PR with title change creates remote link",
			action:   github.PullRequestActionEdited,
			title:    "ACM-5678: New title",
			oldTitle: "OLD-123: Old title",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10002",
					Key: "ACM-5678",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "ACM"},
						Status:  &jira.Status{Name: "NEW"},
					},
				},
			},
			expectRemoteLinkCreated: true,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
			remoteLinkIssueKey:      "ACM-5678",
		},
		{
			name:   "edited PR without title change is ignored",
			action: github.PullRequestActionEdited,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10001",
					Key: "ACM-1234",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "ACM"},
					},
				},
			},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "closed action is not handled",
			action: github.PullRequestActionClosed,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10001",
					Key: "ACM-1234",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "ACM"},
					},
				},
			},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "synchronize action is not handled",
			action: github.PullRequestActionSynchronize,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues:             []*jira.Issue{},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "disallowed project key is skipped",
			action: github.PullRequestActionOpened,
			title:  "OCPBUGS-999: Fix a bug",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10003",
					Key: "OCPBUGS-999",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "OCPBUGS"},
					},
				},
			},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "canonical project key differs from parsed key - disallowed",
			action: github.PullRequestActionOpened,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10001",
					Key: "ACM-1234",
					Fields: &jira.IssueFields{
						// Canonical project key differs from parsed key
						Project: jira.Project{Key: "NOTALLOWED"},
					},
				},
			},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "case-insensitive project matching in allowlist",
			action: github.PullRequestActionOpened,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				// Allowlist uses lowercase - should still match uppercase parsed project
				AllowedProjects: []string{"acm"},
			},
			existIssues: []*jira.Issue{
				{
					ID:  "10001",
					Key: "ACM-1234",
					Fields: &jira.IssueFields{
						Project: jira.Project{Key: "ACM"},
					},
				},
			},
			expectRemoteLinkCreated: true,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
			remoteLinkIssueKey:      "ACM-1234",
		},
		{
			name:   "Jira lookup failure is silent - no GitHub mutations",
			action: github.PullRequestActionOpened,
			title:  "ACM-9999: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues:             []*jira.Issue{}, // issue does not exist
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "NO-JIRA title is ignored",
			action: github.PullRequestActionOpened,
			title:  "NO-JIRA: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues:             []*jira.Issue{},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "title without Jira key is ignored",
			action: github.PullRequestActionOpened,
			title:  "Fix something without a key",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues:             []*jira.Issue{},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
		{
			name:   "issue with nil Fields fails closed",
			action: github.PullRequestActionOpened,
			title:  "ACM-1234: Fix something",
			opts: &JiraLinkOnlyOptions{
				AllowedProjects: []string{"ACM"},
			},
			existIssues: []*jira.Issue{
				{
					ID:     "10001",
					Key:    "ACM-1234",
					Fields: nil,
				},
			},
			expectRemoteLinkCreated: false,
			expectNoGitHubComments:  true,
			expectNoGitHubLabels:    true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fghc := &fakegithub.FakeClient{
				IssueComments:    map[int][]github.IssueComment{},
				IssueLabelsAdded: []string{},
			}
			fjc := &fakejira.FakeClient{
				Issues:        tc.existIssues,
				ExistingLinks: map[string][]jira.RemoteLink{},
				NewLinks:      []jira.RemoteLink{},
			}

			s := &server{
				config: func() *Config { return &Config{} },
				ghc:    fakeGHClient{fghc},
				jc:     fjc,
			}

			pre := github.PullRequestEvent{
				Action: tc.action,
				PullRequest: github.PullRequest{
					Number:  42,
					Title:   tc.title,
					HTMLURL: "https://github.com/my-org/my-repo/pull/42",
					Base: github.PullRequestBranch{
						Ref: "main",
						Repo: github.Repo{
							Owner: github.User{Login: "my-org"},
							Name:  "my-repo",
						},
					},
					User: github.User{Login: "test-author"},
				},
			}

			if tc.oldTitle != "" {
				changes := struct {
					Title struct {
						From string `json:"from"`
					} `json:"title"`
				}{}
				changes.Title.From = tc.oldTitle
				changesJSON, _ := json.Marshal(changes)
				pre.Changes = changesJSON
			}

			l := logrus.NewEntry(logrus.StandardLogger())
			s.handlePullRequestLinkOnly(l, pre, tc.opts)

			// Verify no GitHub comments were created
			if tc.expectNoGitHubComments {
				totalComments := 0
				for _, comments := range fghc.IssueComments {
					totalComments += len(comments)
				}
				if totalComments != 0 {
					t.Errorf("expected no GitHub comments, but got %d", totalComments)
				}
			}

			// Verify no GitHub labels were added
			if tc.expectNoGitHubLabels {
				if len(fghc.IssueLabelsAdded) != 0 {
					t.Errorf("expected no GitHub labels, but got %v", fghc.IssueLabelsAdded)
				}
			}

			// Verify remote link creation
			if tc.expectRemoteLinkCreated {
				if len(fjc.NewLinks) == 0 {
					t.Error("expected remote link to be created, but NewLinks is empty")
				} else {
					found := false
					expectedURL := "https://github.com/my-org/my-repo/pull/42"
					for _, link := range fjc.NewLinks {
						if link.Object.URL == expectedURL {
							found = true
							break
						}
					}
					if !found {
						t.Errorf("expected remote link with URL %s, but not found in %+v", expectedURL, fjc.NewLinks)
					}
				}
			} else {
				// Verify no remote links were created
				if len(fjc.NewLinks) != 0 {
					t.Errorf("expected no remote links, but got %d", len(fjc.NewLinks))
				}
			}
		})
	}
}

func TestLinkOnlyRoutingInHandlePullRequest(t *testing.T) {
	t.Parallel()
	// Test that handlePullRequest routes link-only repos correctly
	// and does not enter legacy lifecycle logic.

	fghc := &fakegithub.FakeClient{
		IssueComments:    map[int][]github.IssueComment{},
		IssueLabelsAdded: []string{},
	}

	issueID := "10001"
	fjc := &fakejira.FakeClient{
		Issues: []*jira.Issue{
			{
				ID:  issueID,
				Key: "ACM-1234",
				Fields: &jira.IssueFields{
					Project: jira.Project{Key: "ACM"},
					Status:  &jira.Status{Name: "NEW"},
				},
			},
		},
		ExistingLinks: map[string][]jira.RemoteLink{},
		NewLinks:      []jira.RemoteLink{},
	}

	cfg := &Config{
		Orgs: map[string]JiraOrgOptions{
			"my-org": {
				Repos: map[string]JiraRepoOptions{
					"opted-in-repo": {
						LinkOnly: &JiraLinkOnlyOptions{
							AllowedProjects: []string{"ACM"},
						},
					},
					"legacy-repo": {
						Branches: map[string]JiraBranchOptions{
							"*": {},
						},
					},
				},
			},
		},
	}

	s := &server{
		config: func() *Config { return cfg },
		ghc:    fakeGHClient{fghc},
		jc:     fjc,
	}

	pre := github.PullRequestEvent{
		Action: github.PullRequestActionOpened,
		PullRequest: github.PullRequest{
			Number:  42,
			Title:   "ACM-1234: Fix something",
			HTMLURL: "https://github.com/my-org/opted-in-repo/pull/42",
			Base: github.PullRequestBranch{
				Ref: "main",
				Repo: github.Repo{
					Owner: github.User{Login: "my-org"},
					Name:  "opted-in-repo",
				},
			},
			User: github.User{Login: "test-author"},
		},
	}

	l := logrus.NewEntry(logrus.StandardLogger())
	s.handlePullRequest(l, pre)

	// Should have created a remote link (link-only path)
	if len(fjc.NewLinks) == 0 {
		t.Error("expected remote link to be created via link-only routing, but none found")
	}

	// Should NOT have created any GitHub comments (link-only produces no GitHub output)
	totalComments := 0
	for _, comments := range fghc.IssueComments {
		totalComments += len(comments)
	}
	if totalComments != 0 {
		t.Errorf("expected no GitHub comments from link-only path, but got %d", totalComments)
	}

	// Should NOT have added any labels
	if len(fghc.IssueLabelsAdded) != 0 {
		t.Errorf("expected no GitHub labels from link-only path, but got %v", fghc.IssueLabelsAdded)
	}
}

func TestLinkOnlyIssueCommentBypass(t *testing.T) {
	t.Parallel()
	// Test that issue comments on link-only repos are ignored.

	fghc := &fakegithub.FakeClient{
		IssueComments: map[int][]github.IssueComment{},
		PullRequests: map[int]*github.PullRequest{
			42: {
				Number: 42,
				Title:  "ACM-1234: Fix something",
				Base: github.PullRequestBranch{
					Ref: "main",
					Repo: github.Repo{
						Owner: github.User{Login: "my-org"},
						Name:  "opted-in-repo",
					},
				},
			},
		},
	}
	fjc := &fakejira.FakeClient{
		Issues: []*jira.Issue{
			{
				ID:  "10001",
				Key: "ACM-1234",
				Fields: &jira.IssueFields{
					Project: jira.Project{Key: "ACM"},
					Status:  &jira.Status{Name: "NEW"},
				},
			},
		},
		ExistingLinks: map[string][]jira.RemoteLink{},
		NewLinks:      []jira.RemoteLink{},
	}

	cfg := &Config{
		Orgs: map[string]JiraOrgOptions{
			"my-org": {
				Repos: map[string]JiraRepoOptions{
					"opted-in-repo": {
						LinkOnly: &JiraLinkOnlyOptions{
							AllowedProjects: []string{"ACM"},
						},
					},
				},
			},
		},
	}

	s := &server{
		config: func() *Config { return cfg },
		ghc:    fakeGHClient{fghc},
		jc:     fjc,
	}

	ice := github.IssueCommentEvent{
		Action: github.IssueCommentActionCreated,
		Issue: github.Issue{
			Number:      42,
			Title:       "ACM-1234: Fix something",
			PullRequest: &struct{}{},
		},
		Comment: github.IssueComment{
			Body:    "/jira refresh",
			User:    github.User{Login: "test-user"},
			HTMLURL: "https://github.com/my-org/opted-in-repo/pull/42#comment",
		},
		Repo: github.Repo{
			Owner: github.User{Login: "my-org"},
			Name:  "opted-in-repo",
		},
	}

	l := logrus.NewEntry(logrus.StandardLogger())
	s.handleIssueComments(l, ice)

	// Should NOT have created any GitHub comments
	totalComments := 0
	for _, comments := range fghc.IssueComments {
		totalComments += len(comments)
	}
	if totalComments != 0 {
		t.Errorf("expected no GitHub comments on link-only repo comment event, but got %d", totalComments)
	}

	// Should NOT have created any remote links (comment handler should exit early)
	if len(fjc.NewLinks) != 0 {
		t.Errorf("expected no remote links from comment handler on link-only repo, but got %d", len(fjc.NewLinks))
	}
}

func TestLinkOnlyReviewEventBypass(t *testing.T) {
	t.Parallel()

	fghc := &fakegithub.FakeClient{
		IssueComments: map[int][]github.IssueComment{},
	}
	fjc := &fakejira.FakeClient{
		Issues: []*jira.Issue{
			{
				ID:  "10001",
				Key: "ACM-1234",
				Fields: &jira.IssueFields{
					Project: jira.Project{Key: "ACM"},
				},
			},
		},
		ExistingLinks: map[string][]jira.RemoteLink{},
		NewLinks:      []jira.RemoteLink{},
	}

	cfg := &Config{
		Orgs: map[string]JiraOrgOptions{
			"my-org": {
				Repos: map[string]JiraRepoOptions{
					"opted-in-repo": {
						LinkOnly: &JiraLinkOnlyOptions{
							AllowedProjects: []string{"ACM"},
						},
					},
				},
			},
		},
	}

	s := &server{
		config: func() *Config { return cfg },
		ghc:    fakeGHClient{fghc},
		jc:     fjc,
	}

	re := github.ReviewEvent{
		Action: github.ReviewActionSubmitted,
		PullRequest: github.PullRequest{
			Number: 42,
			Title:  "ACM-1234: Fix something",
			Base: github.PullRequestBranch{
				Ref: "main",
				Repo: github.Repo{
					Owner: github.User{Login: "my-org"},
					Name:  "opted-in-repo",
				},
			},
		},
		Review: github.Review{
			Body:    "/jira refresh",
			User:    github.User{Login: "test-user"},
			HTMLURL: "https://github.com/my-org/opted-in-repo/pull/42#review",
		},
		Repo: github.Repo{
			Owner: github.User{Login: "my-org"},
			Name:  "opted-in-repo",
		},
	}

	l := logrus.NewEntry(logrus.StandardLogger())
	s.handleReviewEvent(l, re)

	// Should NOT have created any GitHub comments
	totalComments := 0
	for _, comments := range fghc.IssueComments {
		totalComments += len(comments)
	}
	if totalComments != 0 {
		t.Errorf("expected no GitHub comments on link-only repo review event, but got %d", totalComments)
	}
}

func TestValidateLinkOnly(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name        string
		config      Config
		expectError bool
	}{
		{
			name: "valid link_only config",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								LinkOnly: &JiraLinkOnlyOptions{
									AllowedProjects: []string{"ACM"},
								},
							},
						},
					},
				},
			},
			expectError: false,
		},
		{
			name: "empty allowed_projects is invalid",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								LinkOnly: &JiraLinkOnlyOptions{
									AllowedProjects: []string{},
								},
							},
						},
					},
				},
			},
			expectError: true,
		},
		{
			name: "nil link_only is fine",
			config: Config{
				Orgs: map[string]JiraOrgOptions{
					"my-org": {
						Repos: map[string]JiraRepoOptions{
							"my-repo": {
								Branches: map[string]JiraBranchOptions{
									"*": {},
								},
							},
						},
					},
				},
			},
			expectError: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			errs := validateLinkOnly(&tc.config)
			if tc.expectError && len(errs) == 0 {
				t.Error("expected validation error, got none")
			}
			if !tc.expectError && len(errs) > 0 {
				t.Errorf("expected no validation errors, got: %v", errs)
			}
		})
	}
}

func TestValidateConfigWithLinkOnly(t *testing.T) {
	t.Parallel()
	// Ensure validateConfig catches invalid link_only via YAML
	config := `orgs:
  my-org:
    repos:
      my-repo:
        link_only:
          allowed_projects: []`

	err := validateConfig([]byte(config))
	if err == nil {
		t.Error("expected validateConfig to reject empty allowed_projects, but got no error")
	}
}

func TestValidateConfigWithValidLinkOnly(t *testing.T) {
	t.Parallel()
	config := `orgs:
  my-org:
    repos:
      my-repo:
        link_only:
          allowed_projects:
            - ACM`

	err := validateConfig([]byte(config))
	if err != nil {
		t.Errorf("expected validateConfig to accept valid link_only config, but got: %v", err)
	}
}

func TestLinkOnlyMultipleIssuesPartialMatch(t *testing.T) {
	t.Parallel()
	// Test that only allowed project keys get linked, others are silently skipped

	fghc := &fakegithub.FakeClient{
		IssueComments:    map[int][]github.IssueComment{},
		IssueLabelsAdded: []string{},
	}
	fjc := &fakejira.FakeClient{
		Issues: []*jira.Issue{
			{
				ID:  "10001",
				Key: "ACM-1234",
				Fields: &jira.IssueFields{
					Project: jira.Project{Key: "ACM"},
					Status:  &jira.Status{Name: "NEW"},
				},
			},
			{
				ID:  "10002",
				Key: "OCPBUGS-999",
				Fields: &jira.IssueFields{
					Project: jira.Project{Key: "OCPBUGS"},
					Status:  &jira.Status{Name: "NEW"},
				},
			},
		},
		ExistingLinks: map[string][]jira.RemoteLink{},
		NewLinks:      []jira.RemoteLink{},
	}

	opts := &JiraLinkOnlyOptions{
		AllowedProjects: []string{"ACM"},
	}

	s := &server{
		config: func() *Config { return &Config{} },
		ghc:    fakeGHClient{fghc},
		jc:     fjc,
	}

	pre := github.PullRequestEvent{
		Action: github.PullRequestActionOpened,
		PullRequest: github.PullRequest{
			Number:  42,
			Title:   "ACM-1234, OCPBUGS-999: Fix multiple issues",
			HTMLURL: "https://github.com/my-org/my-repo/pull/42",
			Base: github.PullRequestBranch{
				Ref: "main",
				Repo: github.Repo{
					Owner: github.User{Login: "my-org"},
					Name:  "my-repo",
				},
			},
			User: github.User{Login: "test-author"},
		},
	}

	l := logrus.NewEntry(logrus.StandardLogger())
	s.handlePullRequestLinkOnly(l, pre, opts)

	// Should have created exactly one remote link (for ACM-1234, not OCPBUGS-999)
	if len(fjc.NewLinks) != 1 {
		t.Errorf("expected exactly 1 remote link (for ACM-1234), but got %d", len(fjc.NewLinks))
	} else {
		expectedURL := "https://github.com/my-org/my-repo/pull/42"
		if fjc.NewLinks[0].Object.URL != expectedURL {
			t.Errorf("expected remote link URL %s, got %s", expectedURL, fjc.NewLinks[0].Object.URL)
		}
	}

	// No GitHub mutations
	if len(fghc.IssueLabelsAdded) != 0 {
		t.Errorf("expected no GitHub labels, got %v", fghc.IssueLabelsAdded)
	}
	totalComments := 0
	for _, comments := range fghc.IssueComments {
		totalComments += len(comments)
	}
	if totalComments != 0 {
		t.Errorf("expected no GitHub comments, got %d", totalComments)
	}
}
