package iptables

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Query the requested chain first. Missing chains are expected on a first
// installation; permission and other inspection failures must propagate.
func (m *Manager) chainRulesIfExists(table, chain string) (string, bool, error) {
	output, err := m.runTableOutput(table, "-S", chain)
	if err == nil {
		return output, true, nil
	}
	message := strings.ToLower(strings.TrimSpace(output))
	for _, fatal := range []string{"permission denied", "operation not permitted", "resource temporarily unavailable", "xtables lock"} {
		if strings.Contains(message, fatal) {
			return "", false, err
		}
	}
	// An unrelated native chain can make iptables-nft reject -S for an
	// absent chain. Never infer absence from this diagnostic alone.
	if m.nftChainQueryUnsupported(table, chain, message) {
		if m.nftCommand == "" {
			if m.filterListingConfirmsAbsence(table, chain) {
				return "", false, nil
			}
			return "", false, err
		}
		exists, inspectErr := m.nftFilterChainExists(table, chain)
		if inspectErr != nil {
			return "", false, fmt.Errorf("%w; verifying chain with nft: %v", err, inspectErr)
		}
		if exists {
			return "", false, err
		}
		return "", false, nil
	}
	if strings.Contains(message, "no chain/target/match by that name") ||
		(strings.Contains(message, "chain") && strings.Contains(message, "does not exist")) {
		return "", false, nil
	}
	return "", false, err
}

func (m *Manager) nftChainQueryUnsupported(table, chain, message string) bool {
	if strings.Contains(message, "(nf_tables)") &&
		strings.Contains(message, "chain `"+strings.ToLower(chain)+"' in table `filter' is incompatible, use 'nft' tool") {
		return true
	}
	// The generic diagnostic does not identify the backend. A legacy chain
	// cannot be ruled out by inspecting nftables, even if nft is installed.
	if m.nftCommand == "" || message != table+": operation not supported." {
		return false
	}
	version, err := m.runTableOutput(table, "--version")
	return err == nil && strings.HasSuffix(strings.TrimSpace(version), "(nf_tables)")
}

// Without the nft CLI, iptables-nft 1.8.9 can still list a compatible
// filter table even when -S <missing chain> reports incompatibility. Reject
// partial listings: skipped native chains produce warnings even on exit 0.
func (m *Manager) filterListingConfirmsAbsence(table, chain string) bool {
	output, err := m.runner.CombinedOutput(table, "-S")
	if err != nil {
		return false
	}
	policies := map[string]bool{"INPUT": false, "FORWARD": false, "OUTPUT": false}
	for line := range strings.SplitSeq(strings.TrimSpace(string(output)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] == chain {
			return false
		}
		switch fields[0] {
		case "-P":
			seen, known := policies[fields[1]]
			if !known || seen || len(fields) != 3 || (fields[2] != "ACCEPT" && fields[2] != "DROP") {
				return false
			}
			policies[fields[1]] = true
		case "-N":
			if len(fields) != 2 {
				return false
			}
		case "-A":
		default:
			return false
		}
	}
	return policies["INPUT"] && policies["FORWARD"] && policies["OUTPUT"]
}

func (m *Manager) nftFilterChainExists(table, chain string) (bool, error) {
	var family string
	switch table {
	case "iptables":
		family = "ip"
	case "ip6tables":
		family = "ip6"
	default:
		return false, fmt.Errorf("unknown iptables command %q", table)
	}
	// Enumerate chain metadata only, avoiding translation of native rules and
	// ambiguity between a missing object and a failed nft inspection.
	output, err := m.runner.CombinedOutput(m.nftCommand, "-j", "list", "chains", family)
	if err != nil {
		return false, fmt.Errorf("%s list chains %s: %w, output: %s", m.nftCommand, family, err, output)
	}
	var listing struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(output, &listing); err != nil {
		return false, fmt.Errorf("decode nft chain listing: %w", err)
	}
	if listing.Nftables == nil {
		return false, fmt.Errorf("nft chain listing is missing the nftables array")
	}
	for _, object := range listing.Nftables {
		if c := object.Chain; c != nil && c.Family == family && c.Table == "filter" && c.Name == chain {
			return true, nil
		}
	}
	return false, nil
}

// Use descending rule numbers to avoid parsing the unavailable mark extension
// during deletion, while preserving every unrelated rule and its order.
func writeJumpRemovals(builder *strings.Builder, rules, parent, target string) {
	var indexes []int
	index := 0
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "-A" || fields[1] != parent {
			continue
		}
		index++
		if firewallRuleJumpsTo(line, parent, target) {
			indexes = append(indexes, index)
		}
	}
	for i := len(indexes) - 1; i >= 0; i-- {
		fmt.Fprintf(builder, "-D %s %d\n", parent, indexes[i])
	}
}

// iptables -S quotes comments and escapes their contents. Only tokens outside
// those quotes can be options: a comment containing "-j FNK-WL-MARK" must not
// make an unrelated rule look like one of our classifier consumers.
func firewallRuleJumpsTo(line, parent, target string) bool {
	first, rest, ok := nextQuotedRuleField(line)
	if !ok || first != "-A" {
		return false
	}
	second, rest, ok := nextQuotedRuleField(rest)
	if !ok || second != parent {
		return false
	}
	for {
		field, remaining, ok := nextQuotedRuleField(rest)
		if !ok {
			return false
		}
		rest = remaining
		if field == "--comment" {
			_, rest, _ = nextQuotedRuleField(rest)
			continue
		}
		if field == "-j" {
			jump, _, ok := nextQuotedRuleField(rest)
			return ok && jump == target
		}
	}
}

// Keep tokens verbatim, including quotes, so a quoted option name is never
// interpreted as syntax. Deletion reuses the original rule text as well.
func nextQuotedRuleField(line string) (field, rest string, ok bool) {
	line = strings.TrimLeft(line, " \t\r\n")
	if line == "" {
		return "", "", false
	}
	var quote byte
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\':
			i++
		case quote != 0:
			if line[i] == quote {
				quote = 0
			}
		case line[i] == '"' || line[i] == '\'':
			quote = line[i]
		case isASCIISpace(line[i]):
			return line[:i], line[i:], true
		}
	}
	if quote != 0 {
		return "", "", false
	}
	return line, "", true
}

func (m *Manager) writeWhitelistClassifierRemoval(table string, builder *strings.Builder) error {
	rules, _, err := m.chainRulesIfExists(table, m.Chain)
	if err != nil {
		return err
	}
	writeJumpRemovals(builder, rules, m.Chain, whitelistMarkChainName)
	_, exists, err := m.chainRulesIfExists(table, whitelistMarkChainName)
	if err != nil {
		return err
	}
	if exists {
		fmt.Fprintf(builder, "-F %s\n-X %s\n", whitelistMarkChainName, whitelistMarkChainName)
	}
	return nil
}

// Init/Flush replace the base rules themselves. Clean up classifiers only after
// those consumers are gone; preserve an already synchronized direct whitelist.
func (m *Manager) cleanupLegacyWhitelistClassifier() error {
	classified, err := m.nftClassificationEnabled()
	if err != nil || classified {
		return err
	}
	m.whitelistPolicyMu.Lock()
	defer m.whitelistPolicyMu.Unlock()
	for _, table := range m.tables {
		var builder strings.Builder
		builder.WriteString("*filter\n")
		if err := m.writeWhitelistClassifierRemoval(table, &builder); err != nil {
			return err
		}
		if builder.Len() > len("*filter\n") {
			builder.WriteString("COMMIT\n")
			if err := m.runTableRestore(table, builder.String()); err != nil {
				return err
			}
		}
	}
	m.whitelistNftReady = false
	return m.clearNftTable(whitelistNftTableName)
}

func (m *Manager) removeUnusedChain(table, chain string) error {
	_, exists, err := m.chainRulesIfExists(table, chain)
	if err != nil || !exists {
		return err
	}
	// If a remaining reference prevents deletion, roll back the flush too.
	// Otherwise a failed cleanup could empty a still-live enforcement chain.
	return m.runTableRestore(table, fmt.Sprintf("*filter\n-F %s\n-X %s\nCOMMIT\n", chain, chain))
}
