package iptables

import (
	"errors"
	"strings"
	"testing"
)

type inspectionErrorRunner struct {
	recordingIptablesRunner
	output string
}

func (r *inspectionErrorRunner) CombinedOutput(command string, args ...string) ([]byte, error) {
	return []byte(r.output), errors.New("inspection failed")
}

func TestChainInspectionDistinguishesMissingChainFromMissingExtension(t *testing.T) {
	for _, tc := range []struct {
		output  string
		missing bool
	}{
		{"No chain/target/match by that name", true},
		{"chain FNK-WL-MARK does not exist", true},
		{"Couldn't load match `mark':No such file or directory", false},
		{"Permission denied", false},
		{"No chain/target/match by that name\nOperation not permitted", false},
	} {
		m := newClassifierTestManager(&inspectionErrorRunner{output: tc.output})
		_, exists, err := m.chainRulesIfExists("iptables", whitelistMarkChainName)
		if exists || (err == nil) != tc.missing {
			t.Errorf("inspection %q: exists=%v, err=%v", tc.output, exists, err)
		}
	}
}

func TestClassifierCleanupIgnoresQuotedJumps(t *testing.T) {
	for _, rule := range []string{
		`-A INPUT -m comment --comment "text -j FNK-WL-MARK text" -j ACCEPT`,
		`-A INPUT -m comment --comment "escaped \"quote\" -j FNK-WL-MARK text" -j ACCEPT`,
		`-A INPUT -m comment --comment "-j" -j ACCEPT`,
		`-A INPUT -m comment --comment -j -j ACCEPT`,
	} {
		if firewallRuleJumpsTo(rule, "INPUT", whitelistMarkChainName) {
			t.Errorf("comment mistaken for jump: %s", rule)
		}
	}
	rule := `-A INPUT -m comment --comment "keep  spacing and \"quotes\"" -j FNK-WL-MARK`
	r := &classifierTestRunner{recordingIptablesRunner: recordingIptablesRunner{outputs: map[string]string{
		"iptables\x00-S\x00INPUT": rule + "\n",
	}}}
	m := newClassifierTestManager(r)
	if err := m.deleteParentJumpsToChain("iptables", "INPUT", whitelistMarkChainName); err != nil {
		t.Fatal(err)
	}
	if len(r.restores) != 1 || r.restores[0].Input != "*filter\n-D"+rule[2:]+"\nCOMMIT\n" {
		t.Fatalf("comment was changed during deletion: %#v", r.restores)
	}
}

func TestUnusedChainRemovalIsAtomic(t *testing.T) {
	r := &classifierTestRunner{restoreFail: true}
	m := newClassifierTestManager(r)
	if err := m.removeUnusedChain("iptables", sshBlockActionChain); err == nil {
		t.Fatal("failed removal reported success")
	}
	if callContains(r.calls, "-F", sshBlockActionChain) {
		t.Fatal("live chain flushed outside deletion transaction")
	}
	if len(r.restores) != 1 || r.restores[0].Input != "*filter\n-F FNK-SSH-BLOCK\n-X FNK-SSH-BLOCK\nCOMMIT\n" {
		t.Fatalf("non-atomic chain removal: %#v", r.restores)
	}
}

func TestFallbackRemovesStaleConsumersInReplacementTransaction(t *testing.T) {
	r := &classifierTestRunner{failTable: "iptables", markError: issue63MarkError}
	m := newClassifierTestManager(r)
	r.outputs = map[string]string{}
	for _, table := range m.tables {
		r.outputs[strings.Join([]string{table, "-S", m.Chain}, "\x00")] = "-N REAUTH_FW\n" +
			"-A REAUTH_FW -i lo -j ACCEPT\n" +
			"-A REAUTH_FW -m mark --mark 0x40000000/0x40000000 -j FNK-WL-MARK\n" +
			"-A REAUTH_FW -j FNK-WHITELIST\n" +
			"-A REAUTH_FW -m mark --mark 0x40000000/0x40000000 -j FNK-WL-MARK\n" +
			"-A REAUTH_FW -j DROP\n"
	}
	if err := m.SyncWhitelistIPSet([]string{"192.0.2.1", "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	for _, restore := range r.restores {
		for _, want := range []string{"-D REAUTH_FW 4\n-D REAUTH_FW 2\n", "-F FNK-WL-MARK\n-X FNK-WL-MARK\n", "-F FNK-WHITELIST\n"} {
			if !strings.Contains(restore.Input, want) {
				t.Fatalf("missing %q in migration: %s", want, restore.Input)
			}
		}
		if strings.Contains(restore.Input, "-F REAUTH_FW") || strings.Contains(restore.Input, "-m mark") || strings.Contains(restore.Input, "-D REAUTH_FW 3") {
			t.Fatalf("migration changes unrelated rules or needs mark support: %s", restore.Input)
		}
	}
	last := r.events[len(r.events)-1]
	if last != "nft delete table inet fnknock_whitelist" {
		t.Fatalf("classifier removed before both consumers: %#v", r.events)
	}
}

func TestFallbackRestoreFailureKeepsOldClassifier(t *testing.T) {
	r := &classifierTestRunner{failTable: "iptables", markError: issue63MarkError, restoreFail: true}
	m := newClassifierTestManager(r)
	if err := m.SyncWhitelistIPSet([]string{"192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "restore rejected") {
		t.Fatalf("restore failure lost: %v", err)
	}
	for _, event := range r.events {
		if strings.Contains(event, "nft delete") {
			t.Fatalf("classifier deleted after failed replacement: %s", event)
		}
	}
	if callContains(r.calls, "-F", whitelistChainName) {
		t.Fatal("failed replacement flushed the live whitelist")
	}
}

func TestClassifierCleanupFailuresPropagate(t *testing.T) {
	for _, operation := range []string{"sync", "clear-whitelist", "init", "flush", "clear-ssh", "destroy"} {
		for _, failure := range []string{"inspect", "delete"} {
			t.Run(operation+"/"+failure, func(t *testing.T) {
				r := &classifierTestRunner{failTable: "iptables", markError: issue63MarkError}
				r.inspectFail = failure == "inspect"
				r.deleteFail = failure == "delete"
				m := newClassifierTestManager(r)
				var err error
				switch operation {
				case "sync":
					err = m.SyncWhitelistIPSet(nil)
				case "clear-whitelist":
					err = m.ClearWhitelistIPSet()
				case "init":
					err = m.Init()
				case "flush":
					err = m.Flush()
				case "clear-ssh":
					err = m.ClearTCPPortAccessPolicy("", nil)
				case "destroy":
					err = m.Destroy()
				}
				if err == nil {
					t.Fatal("cleanup failure was swallowed")
				}
			})
		}
	}
}

func TestSmallSSHPolicyRemovesOldActionsBeforeClassifier(t *testing.T) {
	r := &classifierTestRunner{}
	m := newClassifierTestManager(r)
	if err := m.SyncTCPPortAccessPolicy(TCPPortAccessPolicy{Ports: []int{22}, DefaultAction: "DROP"}); err != nil {
		t.Fatal(err)
	}
	for _, table := range m.tables {
		replaced, removed := -1, -1
		for i, event := range r.events {
			if strings.HasPrefix(event, restoreCommandForTable(table)+"\n*filter\n-F "+DefaultSSHFirewallChain) {
				replaced = i
			}
			if strings.HasPrefix(event, restoreCommandForTable(table)+"\n") && strings.Contains(event, "\n-X "+sshDefaultActionChain+"\n") {
				removed = i
			}
		}
		if replaced < 0 || removed <= replaced {
			t.Fatalf("old actions removed before policy replacement: %#v", r.events)
		}
	}
	if r.events[len(r.events)-1] != "nft delete table inet fnknock_ssh" {
		t.Fatalf("classifier removed before all consumers: %#v", r.events)
	}
}

type incompatibleChainRunner struct {
	recordingIptablesRunner
	listing, diagnostic, version string
	versionErr                   error
	nftErr                       error
	nftCalls                     int
}

func (r *incompatibleChainRunner) CombinedOutput(command string, args ...string) ([]byte, error) {
	if len(args) == 1 && args[0] == "--version" {
		return []byte(r.version), r.versionErr
	}
	if len(args) == 1 && args[0] == "-S" {
		return []byte(r.listing), r.nftErr
	}
	if command == "nft" {
		r.nftCalls++
		if strings.Join(args, " ") != "-j list chains ip" && strings.Join(args, " ") != "-j list chains ip6" {
			return nil, errors.New("unexpected nft command")
		}
		return []byte(r.listing), r.nftErr
	}
	return []byte(r.diagnostic), errors.New("exit status 1")
}

func TestIncompatibleChainRequiresConfirmedAbsence(t *testing.T) {
	for _, table := range []string{"iptables", "ip6tables"} {
		family := "ip"
		if table == "ip6tables" {
			family = "ip6"
		}
		for _, tc := range []struct {
			name, listing, diagnostic string
			nftErr                    error
			noNft, missing            bool
		}{
			{name: "absent", listing: `{"nftables":[]}`, missing: true},
			{name: "present", listing: `{"nftables":[{"chain":{"family":"` + family + `","table":"filter","name":"FN-KNOCK-SSH"}}]}`},
			{name: "different-table", listing: `{"nftables":[{"chain":{"family":"` + family + `","table":"nat","name":"FN-KNOCK-SSH"}}]}`, missing: true},
			{name: "different-family", listing: `{"nftables":[{"chain":{"family":"inet","table":"filter","name":"FN-KNOCK-SSH"}}]}`, missing: true},
			{name: "no-nft", noNft: true},
			{name: "nft-permission", listing: "Operation not permitted", nftErr: errors.New("exit status 1")},
			{name: "nft-missing-object", listing: "No such file or directory", nftErr: errors.New("exit status 1")},
			{name: "invalid-json", listing: "{"},
			{name: "missing-array", listing: "{}"},
			{name: "null-array", listing: `{"nftables":null}`},
			{name: "permission", diagnostic: "Permission denied", listing: `{"nftables":[]}`},
			{name: "lock", diagnostic: "xtables lock", listing: `{"nftables":[]}`},
		} {
			t.Run(table+"/"+tc.name, func(t *testing.T) {
				r := &incompatibleChainRunner{listing: tc.listing, nftErr: tc.nftErr,
					diagnostic: table + " v1.8.9 (nf_tables): chain `FN-KNOCK-SSH' in table `filter' is incompatible, use 'nft' tool.\n" + tc.diagnostic}
				m := newClassifierTestManager(r)
				if tc.noNft {
					m.nftCommand = ""
				}
				_, exists, err := m.chainRulesIfExists(table, DefaultSSHFirewallChain)
				if exists || (err == nil) != tc.missing {
					t.Fatalf("exists=%v, err=%v, want missing=%v", exists, err, tc.missing)
				}
				if err != nil && !strings.Contains(err.Error(), "incompatible") {
					t.Fatalf("original diagnostic lost: %v", err)
				}
				if (tc.noNft || tc.diagnostic != "") && r.nftCalls != 0 {
					t.Fatal("unexpected fallback inspection")
				}
			})
		}
	}
}

func TestUnsupportedChainInspectionRequiresNftBackendAndConfirmedAbsence(t *testing.T) {
	const empty = `{"nftables":[]}`
	for _, table := range []string{"iptables", "ip6tables"} {
		family := "ip"
		if table == "ip6tables" {
			family = "ip6"
		}
		version := table + " v1.8.10 (nf_tables)\n"
		present := `{"nftables":[{"chain":{"family":"` + family + `","table":"filter","name":"DOCKER-USER"}}]}`
		for _, tc := range []struct {
			name, version, listing string
			versionErr             error
			nftCalls               int
			missing                bool
		}{
			{"absent", version, empty, nil, 1, true},
			{"present", version, present, nil, 1, false},
			{"bad listing", version, "{", nil, 1, false},
			{"legacy", table + " v1.8.10 (legacy)", empty, nil, 0, false},
			{"unknown backend", "", empty, nil, 0, false},
			{"version failure", version, empty, errors.New("exit status 1"), 0, false},
		} {
			t.Run(table+"/"+tc.name, func(t *testing.T) {
				r := &incompatibleChainRunner{
					diagnostic: table + ": Operation not supported.\n",
					version:    tc.version, versionErr: tc.versionErr, listing: tc.listing,
				}
				m := newClassifierTestManager(r)
				err := m.deleteParentJumpsToChain(table, "DOCKER-USER", m.Chain)
				if (err == nil) != tc.missing || r.nftCalls != tc.nftCalls || len(r.restores) != 0 {
					t.Fatalf("err=%v, nft calls=%d, restores=%v", err, r.nftCalls, r.restores)
				}
				if err != nil && !strings.Contains(err.Error(), "Operation not supported") {
					t.Fatalf("original error lost: %v", err)
				}
			})
		}
	}
}

func TestIncompatibleChainWithoutNftRequiresCompleteListing(t *testing.T) {
	const policies = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
	for _, tc := range []struct {
		name, listing string
		err           error
		missing       bool
	}{
		{"absent", policies + "-N OTHER\n-A INPUT -j OTHER\n", nil, true},
		{"present", policies + "-N FN-KNOCK-SSH\n", nil, false},
		{"partial", "-P INPUT ACCEPT\n", nil, false},
		{"warning", "# Table contains incompatible base-chains\n" + policies, nil, false},
		{"failed", policies, errors.New("exit status 1"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &incompatibleChainRunner{diagnostic: "iptables v1.8.9 (nf_tables): chain `FN-KNOCK-SSH' in table `filter' is incompatible, use 'nft' tool.", listing: tc.listing, nftErr: tc.err}
			m := newClassifierTestManager(r)
			m.nftCommand = ""
			_, exists, err := m.chainRulesIfExists("iptables", DefaultSSHFirewallChain)
			if exists || (err == nil) != tc.missing || r.nftCalls != 0 {
				t.Fatalf("exists=%v, err=%v, nft calls=%d", exists, err, r.nftCalls)
			}
		})
	}
}
