//go:build unit || ALL

package vcd

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vmware/go-vcloud-director/v2/govcd"
	"github.com/vmware/go-vcloud-director/v2/types/v56"
)

// fakeDfwRuleApi is an in-memory dfwRuleApi. afterCreate runs right after each write, before the rule
// list is read back, to simulate another writer changing the list at the same time.
type fakeDfwRuleApi struct {
	rules       []*types.DistributedFirewallRule
	nextId      int
	afterCreate func(api *fakeDfwRuleApi, attempt int)
	createErr   error
	deleteErr   error
	// listErrs holds the result of successive listRules calls; once it is empty, listRules succeeds
	listErrs []error

	creates   int
	deletedId []string
}

func (api *fakeDfwRuleApi) listRules() ([]*types.DistributedFirewallRule, error) {
	if len(api.listErrs) > 0 {
		err := api.listErrs[0]
		api.listErrs = api.listErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	return slices.Clone(api.rules), nil
}

func (api *fakeDfwRuleApi) createRule(aboveRuleId string, rule *types.DistributedFirewallRule) error {
	if api.createErr != nil {
		return api.createErr
	}
	api.creates++
	api.nextId++
	newRule := *rule
	newRule.ID = fmt.Sprintf("new-%d", api.nextId)
	position := len(api.rules)
	if aboveRuleId != "" {
		position = api.index(aboveRuleId)
		if position == -1 {
			return fmt.Errorf("specified above rule ID '%s' does not exist", aboveRuleId)
		}
	}
	api.rules = slices.Insert(api.rules, position, &newRule)
	if api.afterCreate != nil {
		api.afterCreate(api, api.creates)
	}
	return nil
}

func (api *fakeDfwRuleApi) deleteRule(id string) error {
	if api.deleteErr != nil {
		return api.deleteErr
	}
	index := api.index(id)
	if index == -1 {
		return fmt.Errorf("rule %s: %s", id, govcd.ErrorEntityNotFound)
	}
	api.deletedId = append(api.deletedId, id)
	api.rules = slices.Delete(api.rules, index, index+1)
	return nil
}

func (api *fakeDfwRuleApi) index(id string) int {
	return slices.IndexFunc(api.rules, func(rule *types.DistributedFirewallRule) bool { return rule.ID == id })
}

func (api *fakeDfwRuleApi) ids() []string {
	var ids []string
	for _, rule := range api.rules {
		ids = append(ids, rule.ID)
	}
	return ids
}

func dfwRules(ids ...string) []*types.DistributedFirewallRule {
	var rules []*types.DistributedFirewallRule
	for _, id := range ids {
		rules = append(rules, &types.DistributedFirewallRule{ID: id, Name: "rule " + id})
	}
	return rules
}

// lostUpdate simulates another writer that read the list before our write and wrote it back after,
// replacing our rule with a rule of its own
func lostUpdate(api *fakeDfwRuleApi, _ int) {
	for index, rule := range api.rules {
		if strings.HasPrefix(rule.ID, "new-") {
			api.rules[index] = &types.DistributedFirewallRule{ID: "other-" + rule.ID, Name: "other team rule"}
		}
	}
}

// moveBelowAnchor simulates another writer that moved our first rule to the bottom of the list, below
// the rule it was created above
func moveBelowAnchor(api *fakeDfwRuleApi, attempt int) {
	if attempt != 1 {
		return
	}
	index := api.index("new-1")
	rule := api.rules[index]
	api.rules = append(slices.Delete(api.rules, index, index+1), rule)
}

// Test_createDistributedFirewallRuleWithVerification checks how a Distributed Firewall Rule create
// recovers from concurrent writers to the same VDC Group rule list
func Test_createDistributedFirewallRuleWithVerification(t *testing.T) {
	someError := fmt.Errorf("HTTP 503 Service Unavailable")

	tests := []struct {
		name        string
		api         *fakeDfwRuleApi
		aboveRuleId string
		// cancelled runs the create with a context that is already cancelled
		cancelled bool

		wantId      string
		wantErr     string
		wantCreates int
		wantDeleted []string
		wantIds     []string
	}{
		{
			name:        "created at the bottom",
			api:         &fakeDfwRuleApi{rules: dfwRules("a", "b")},
			wantId:      "new-1",
			wantCreates: 1,
			wantIds:     []string{"a", "b", "new-1"},
		},
		{
			name:        "created above rule",
			api:         &fakeDfwRuleApi{rules: dfwRules("a", "deny-all")},
			aboveRuleId: "deny-all",
			wantId:      "new-1",
			wantCreates: 1,
			wantIds:     []string{"a", "new-1", "deny-all"},
		},
		{
			name: "lost update is retried and the other writer's rule is kept",
			api: &fakeDfwRuleApi{
				rules: dfwRules("a", "deny-all"),
				afterCreate: func(api *fakeDfwRuleApi, attempt int) {
					if attempt == 1 {
						lostUpdate(api, attempt)
					}
				},
			},
			aboveRuleId: "deny-all",
			wantId:      "new-2",
			wantCreates: 2,
			wantIds:     []string{"a", "other-new-1", "new-2", "deny-all"},
		},
		{
			name:        "misplaced rule is removed and retried",
			api:         &fakeDfwRuleApi{rules: dfwRules("a", "deny-all"), afterCreate: moveBelowAnchor},
			aboveRuleId: "deny-all",
			wantId:      "new-2",
			wantCreates: 2,
			wantDeleted: []string{"new-1"},
			wantIds:     []string{"a", "new-2", "deny-all"},
		},
		{
			name: "misplaced rule that is already gone is not an error",
			api: &fakeDfwRuleApi{
				rules:       dfwRules("a", "deny-all"),
				afterCreate: moveBelowAnchor,
				deleteErr:   fmt.Errorf("rule new-1: %s", govcd.ErrorEntityNotFound),
			},
			aboveRuleId: "deny-all",
			wantId:      "new-2",
			wantCreates: 2,
			// the fake does not remove the rule when it reports it as not found
			wantIds: []string{"a", "new-2", "deny-all", "new-1"},
		},
		{
			name: "rule that cannot be removed is returned with an error",
			api: &fakeDfwRuleApi{
				rules:       dfwRules("a", "deny-all"),
				afterCreate: moveBelowAnchor,
				deleteErr:   someError,
			},
			aboveRuleId: "deny-all",
			wantId:      "new-1",
			wantErr:     "was not above rule 'deny-all' after create and could not be removed: HTTP 503",
			wantCreates: 1,
			wantIds:     []string{"a", "deny-all", "new-1"},
		},
		{
			name: "several new rules with the same name are not removed",
			api: &fakeDfwRuleApi{
				rules: dfwRules("a"),
				afterCreate: func(api *fakeDfwRuleApi, _ int) {
					api.rules = append(api.rules, &types.DistributedFirewallRule{ID: "other", Name: "my rule"})
				},
			},
			wantErr:     "found 2 new rules named 'my rule' (new-1, other)",
			wantCreates: 1,
			wantIds:     []string{"a", "new-1", "other"},
		},
		{
			name: "verification read is retried",
			api: &fakeDfwRuleApi{
				rules:    dfwRules("a"),
				listErrs: []error{nil, someError, someError},
			},
			wantId:      "new-1",
			wantCreates: 1,
			wantIds:     []string{"a", "new-1"},
		},
		{
			name: "verification read keeps failing",
			api: &fakeDfwRuleApi{
				rules:    dfwRules("a"),
				listErrs: []error{nil, someError, someError, someError},
			},
			wantErr:     "rule 'my rule' was written but could not be verified",
			wantCreates: 1,
			wantIds:     []string{"a", "new-1"},
		},
		{
			name: "gives up after all attempts",
			api: &fakeDfwRuleApi{
				rules:       dfwRules("a"),
				afterCreate: lostUpdate,
			},
			wantErr:     fmt.Sprintf("gave up after %d attempts: rule 'my rule' was not found after create", dfwRuleCreateAttempts),
			wantCreates: dfwRuleCreateAttempts,
			wantIds:     []string{"a", "other-new-1", "other-new-2", "other-new-3", "other-new-4", "other-new-5"},
		},
		{
			name: "cancelled context stops retrying",
			api: &fakeDfwRuleApi{
				rules:       dfwRules("a"),
				afterCreate: lostUpdate,
			},
			cancelled:   true,
			wantErr:     "stopped retrying after 1 attempts (rule 'my rule' was not found after create): context canceled",
			wantCreates: 1,
			wantIds:     []string{"a", "other-new-1"},
		},
		{
			name:        "create error is returned",
			api:         &fakeDfwRuleApi{rules: dfwRules("a"), createErr: someError},
			wantErr:     "HTTP 503",
			wantCreates: 0,
			wantIds:     []string{"a"},
		},
		{
			name:        "list error before create is returned",
			api:         &fakeDfwRuleApi{rules: dfwRules("a"), listErrs: []error{someError}},
			wantErr:     "error retrieving Distributed Firewall Rules: HTTP 503",
			wantCreates: 0,
			wantIds:     []string{"a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			retryDelay := time.Duration(0)
			if tt.cancelled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				// a delay that would make the test hang if the cancelled context were not honoured
				retryDelay = time.Hour
			}

			gotId, err := createDistributedFirewallRuleWithVerification(ctx, tt.api, tt.aboveRuleId,
				&types.DistributedFirewallRule{Name: "my rule"}, retryDelay)

			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want error containing %q", err, tt.wantErr)
			}
			if gotId != tt.wantId {
				t.Errorf("ID = %q, want %q", gotId, tt.wantId)
			}
			if tt.api.creates != tt.wantCreates {
				t.Errorf("creates = %d, want %d", tt.api.creates, tt.wantCreates)
			}
			if !slices.Equal(tt.api.deletedId, tt.wantDeleted) {
				t.Errorf("deleted = %v, want %v", tt.api.deletedId, tt.wantDeleted)
			}
			if !slices.Equal(tt.api.ids(), tt.wantIds) {
				t.Errorf("rules = %v, want %v", tt.api.ids(), tt.wantIds)
			}
		})
	}
}

// Test_dfwRuleIsAbove checks the position check of a newly created Distributed Firewall Rule
func Test_dfwRuleIsAbove(t *testing.T) {
	rules := dfwRules("a", "b", "c")
	tests := []struct {
		name        string
		ruleId      string
		aboveRuleId string
		want        bool
	}{
		{name: "present without anchor", ruleId: "c", want: true},
		{name: "missing without anchor", ruleId: "x", want: false},
		{name: "above anchor", ruleId: "a", aboveRuleId: "c", want: true},
		{name: "directly above anchor", ruleId: "b", aboveRuleId: "c", want: true},
		{name: "below anchor", ruleId: "c", aboveRuleId: "a", want: false},
		{name: "is the anchor", ruleId: "b", aboveRuleId: "b", want: false},
		{name: "anchor missing", ruleId: "a", aboveRuleId: "x", want: false},
		{name: "rule missing", ruleId: "x", aboveRuleId: "c", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dfwRuleIsAbove(rules, tt.ruleId, tt.aboveRuleId); got != tt.want {
				t.Errorf("dfwRuleIsAbove() = %v, want %v", got, tt.want)
			}
		})
	}
}
