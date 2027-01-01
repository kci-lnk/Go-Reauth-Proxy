package admin

import (
	"go-reauth-proxy/pkg/models"
	"slices"
	"testing"
)

func TestP2PHostRulesRoundTrip(t *testing.T) {
	for _, urls := range [][]string{nil, {"stun:example.com:3478", "stun:[2001:db8::2]:3478"}} {
		rules := protoToHostRules(hostRulesToProto([]models.HostRule{
			{Host: "app.example", UseAuth: true, P2PEnabled: true, P2PStunURLs: urls},
			{Host: "legacy.example", UseAuth: true},
		}))
		if !rules[0].P2PEnabled || !slices.Equal(rules[0].P2PStunURLs, urls) || rules[1].P2PEnabled {
			t.Fatal("lost P2P settings")
		}
	}
}
