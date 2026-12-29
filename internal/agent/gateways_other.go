//go:build !windows

package agent

// adapterGateways is Windows' way of asking; the others read their routes.
func adapterGateways() []gatewayRoute { return nil }
