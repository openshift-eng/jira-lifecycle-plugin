package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/openshift-eng/jira-lifecycle-plugin/pkg/status"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/yaml"
)

// jiraProjectKeyPattern matches valid Jira project keys: 2+ uppercase
// alphanumeric characters starting with a letter (e.g. "ACM", "OCPBUGS").
var jiraProjectKeyPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]+$`)

func validateConfig(rawConfig []byte) error {
	var config Config
	if err := yaml.UnmarshalStrict(rawConfig, &config); err != nil {
		return fmt.Errorf("failed to read config: %v", err)
	}
	errors := []error{}
	errors = append(errors, validateStatuses(&config)...)
	errors = append(errors, validateLinkOnly(&config)...)
	errors = append(errors, validateLinkOnlyRaw(rawConfig)...)
	return utilerrors.NewAggregate(errors)
}

func validateLinkOnly(c *Config) []error {
	var errs []error
	for orgName, orgOptions := range c.Orgs {
		for repoName, repoOptions := range orgOptions.Repos {
			if repoOptions.LinkOnly == nil {
				continue
			}
			if len(repoOptions.LinkOnly.AllowedProjects) == 0 {
				errs = append(errs, fmt.Errorf("link_only for %s/%s has empty allowed_projects; at least one Jira project key must be specified", orgName, repoName))
				continue
			}
			for _, project := range repoOptions.LinkOnly.AllowedProjects {
				if !jiraProjectKeyPattern.MatchString(strings.ToUpper(project)) {
					errs = append(errs, fmt.Errorf("link_only for %s/%s has invalid project key %q; must be 2+ alphanumeric characters starting with a letter", orgName, repoName, project))
				}
			}
		}
	}
	return errs
}

// validateLinkOnlyRaw detects explicit YAML "link_only: null" or
// "link_only: {}" (empty mapping with no allowed_projects) in the raw
// config bytes. These deserialize to a nil Go pointer, which is
// indistinguishable from an omitted field after Unmarshal. An operator
// who writes the key explicitly likely intends link-only mode; silently
// falling back to legacy lifecycle would be wrong. This catches the
// problem before the config is accepted.
//
// The check uses yaml.YAMLToJSON + partial JSON map decode, which does
// not lose the strict unknown-field validation already performed by the
// caller (validateConfig uses UnmarshalStrict separately).
func validateLinkOnlyRaw(rawConfig []byte) []error {
	jsonBytes, err := yaml.YAMLToJSON(rawConfig)
	if err != nil {
		// YAML parse errors are caught by the main Unmarshal; skip here.
		return nil
	}
	var raw struct {
		Orgs map[string]struct {
			Repos map[string]map[string]any `json:"repos"`
		} `json:"orgs"`
	}
	if err := json.Unmarshal(jsonBytes, &raw); err != nil {
		return nil
	}
	var errs []error
	for orgName, org := range raw.Orgs {
		for repoName, repo := range org.Repos {
			val, hasKey := repo["link_only"]
			if !hasKey {
				continue
			}
			// link_only: null → val is nil
			if val == nil {
				errs = append(errs, fmt.Errorf(
					"link_only for %s/%s is explicitly null; "+
						"remove the key to use lifecycle mode, or set "+
						"allowed_projects to enable link-only mode", orgName, repoName))
			}
		}
	}
	return errs
}

func validateStatuses(c *Config) []error {
	errors := []error{}
	for branchName, options := range c.Default {
		newErrs := checkBranchStatuses(branchName, options)
		if len(newErrs) == 0 {
			continue
		}
		errors = append(errors, fmt.Errorf("invalid statuses in `default`: %v", utilerrors.NewAggregate(newErrs)))
	}
	for orgName, orgOptions := range c.Orgs {
		for orgBranchName, orgBranchOptions := range orgOptions.Default {
			newErrs := checkBranchStatuses(orgBranchName, orgBranchOptions)
			if len(newErrs) == 0 {
				continue
			}
			errors = append(errors, fmt.Errorf("invalid statuses in `%s/default`: %v", orgName, utilerrors.NewAggregate(newErrs)))
		}
		for repoName, repoOptions := range orgOptions.Repos {
			for branchName, branchOptions := range repoOptions.Branches {
				newErrs := checkBranchStatuses(branchName, branchOptions)
				if len(newErrs) == 0 {
					continue
				}
				errors = append(errors, fmt.Errorf("invalid statuses in `%s/%s`: %v", orgName, repoName, utilerrors.NewAggregate(newErrs)))
			}
		}
	}
	return errors
}

func checkBranchStatuses(name string, options JiraBranchOptions) []error {
	errors := []error{}
	if options.StateAfterClose != nil && !validStatusSet.Has(options.StateAfterClose.Status) {
		errors = append(errors, fmt.Errorf("%s has invalid status for `state_after_close`: `%s`", name, options.StateAfterClose.Status))
	}
	if options.StateAfterMerge != nil && !validStatusSet.Has(options.StateAfterMerge.Status) {
		errors = append(errors, fmt.Errorf("%s has invalid status for `state_after_merge`: `%s`", name, options.StateAfterMerge.Status))
	}
	if options.StateAfterValidation != nil && !validStatusSet.Has(options.StateAfterValidation.Status) {
		errors = append(errors, fmt.Errorf("%s has invalid status for `state_after_validation`: `%s`", name, options.StateAfterValidation.Status))
	}
	if options.ValidStates != nil {
		for _, state := range *options.ValidStates {
			if !validStatusSet.Has(state.Status) {
				errors = append(errors, fmt.Errorf("%s has invalid status in `valid_states`: `%s`", name, state.Status))
			}
		}
	}
	if options.DependentBugStates != nil {
		for _, state := range *options.DependentBugStates {
			if !validStatusSet.Has(state.Status) {
				errors = append(errors, fmt.Errorf("%s has invalid status in `dependent_bug_states`: `%s`", name, state.Status))
			}
		}
	}
	return errors
}

var validStatusSet = sets.NewString(status.Assigned,
	status.Closed,
	status.Modified,
	status.New,
	status.OnQA,
	status.Post,
	status.ReleasePending,
	status.Verified,
	status.Refinement,
	status.InProgress)
