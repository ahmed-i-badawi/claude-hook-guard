package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// PolicyAction defines the action taken when a custom policy rule matches.
type PolicyAction string

const (
	ActionDeny  PolicyAction = "deny"
	ActionAllow PolicyAction = "allow"
	ActionWarn  PolicyAction = "warn"
)

// PolicyRule defines a single regex-based policy rule loaded from JSON.
type PolicyRule struct {
	ID      string       `json:"id"`
	Action  PolicyAction `json:"action"`
	Pattern string       `json:"pattern"`
	Message string       `json:"message"`

	re *regexp.Regexp
}

// Policy holds custom deny, allow, and warn rules.
type Policy struct {
	Rules []PolicyRule `json:"rules"`
}

// LoadPolicyFile reads, parses, and validates a JSON policy file.
func LoadPolicyFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	policy, err := ParsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("policy file %q: %w", path, err)
	}
	return policy, nil
}

// ParsePolicy parses and compiles a JSON policy document (either {"rules":[...]} or [...]).
func ParsePolicy(data []byte) (*Policy, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty policy JSON")
	}

	var policy Policy
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &policy.Rules); err != nil {
			return nil, fmt.Errorf("invalid policy JSON: %w", err)
		}
	} else {
		if err := json.Unmarshal(trimmed, &policy); err != nil {
			return nil, fmt.Errorf("invalid policy JSON: %w", err)
		}
	}

	seenIDs := make(map[string]struct{}, len(policy.Rules))
	for i := range policy.Rules {
		r := &policy.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			return nil, fmt.Errorf("rule[%d]: missing rule id", i)
		}
		if _, exists := seenIDs[r.ID]; exists {
			return nil, fmt.Errorf("rule[%d]: duplicate rule id %q", i, r.ID)
		}
		seenIDs[r.ID] = struct{}{}

		action := PolicyAction(strings.ToLower(strings.TrimSpace(string(r.Action))))
		switch action {
		case ActionDeny, ActionAllow, ActionWarn:
			r.Action = action
		default:
			return nil, fmt.Errorf("rule %q: invalid action %q (must be deny, allow, or warn)", r.ID, r.Action)
		}

		if strings.TrimSpace(r.Pattern) == "" {
			return nil, fmt.Errorf("rule %q: missing regex pattern", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q: invalid regex %q: %w", r.ID, r.Pattern, err)
		}
		r.re = re

		r.Message = strings.TrimSpace(r.Message)
		if r.Message == "" {
			r.Message = fmt.Sprintf("Matched policy rule %q (%s).", r.ID, r.Action)
		}
	}

	return &policy, nil
}

func (p *Policy) matchAction(command string, action PolicyAction) (PolicyRule, bool) {
	if p == nil {
		return PolicyRule{}, false
	}
	for _, r := range p.Rules {
		if r.Action != action || r.re == nil {
			continue
		}
		if r.re.MatchString(command) {
			return r, true
		}
	}
	return PolicyRule{}, false
}
