package db

import "testing"

func TestBuiltinDomainRulesMatchOnlyTheEndOfAName(t *testing.T) {
	builtin := func(pattern string) []AssetInterceptRule {
		return []AssetInterceptRule{{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: pattern}}
	}
	for _, c := range []struct {
		pattern, host string
		want          bool
	}{
		{".int", "www.nato.int", true}, {".int", "www.nato.int.", true}, {".mil", "www.army.mil", true}, {".mil", "www.eb.mil.br", true},
		{".gov", "www.nasa.gov", true}, {".gov", "www.service.gov.uk", true}, {".gov.cn", "www.beijing.gov.cn", true},
		{".gov", "www.gov.scot", true}, {".gov", "www.gov.wales", true}, {".edu", "portal.edu.example", true}, {".int", "www.nato.int:8443", true},
		{".int", "db.internal", false}, {".int", "www.intel.com", false}, {".int", "portal.int.example.com", false}, {".mil", "www.milan.it", false},
	} {
		if _, _, got := MatchAssetInterceptRules(builtin(c.pattern), []string{c.host}, nil, nil); got != c.want {
			t.Errorf("%s on %s = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
	// A rule the user wrote still matches anywhere in the name.
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".int", true)}, []string{"db.internal"}, nil, nil); !ok {
		t.Error("a user rule no longer matches inside a name")
	}
}

func TestExactRulesMatchOtherSpellingsOfTheSameHost(t *testing.T) {
	rules := []AssetInterceptRule{rule("exact_domain", "blocked.example.test", true), rule("exact_ip", "10.0.0.1", true)}
	if _, _, ok := MatchAssetInterceptRules(rules, []string{"blocked.example.test."}, nil, nil); !ok {
		t.Error("a trailing dot avoids a domain rule")
	}
	if _, _, ok := MatchAssetInterceptRules(rules, nil, []string{"::ffff:10.0.0.1"}, nil); !ok {
		t.Error("the IPv6 form avoids an IP rule")
	}
}
