package proxy

import "os"

// PublicListenHosts leaves loopback communication and outbound traffic unchanged.
func PublicListenHosts() []string {
	if os.Getenv("FN_KNOCK_RUNTIME_TARGET") == "fpk-lite" && os.Getenv("FN_KNOCK_LISTEN_IPV6") != "1" {
		return []string{"0.0.0.0"}
	}
	return []string{"0.0.0.0", "::"}
}
