package proto

// Wake-on-LAN relaying. The server cannot usually broadcast into an
// endpoint's subnet, so it asks endpoints that are online on the same
// subnet to send the magic packet for it ("wake_on_lan"). See
// docs/guides/wake-on-lan.md.

// WakeMaxTargets bounds one wake_on_lan command. The server splits larger
// relays into several commands; an agent refuses a command over it.
const WakeMaxTargets = 64

// The values of NetworkInterfaceInfo.WakeOnLAN.
const (
	WakeArmed        = "yes"
	WakeNotArmed     = "no"
	WakeArmedUnknown = "unknown"
)

// WakeJob is the payload of the "wake_on_lan" command.
type WakeJob struct {
	Targets []WakeTarget `json:"targets"`
}

// WakeTarget is one machine to wake, as the server last knew it.
type WakeTarget struct {
	// MAC is the sleeping machine's network card, as its network sensor
	// last reported it.
	MAC string `json:"mac"`
	// Subnet is the network (CIDR) the card was on. The relay sends only if
	// it has an address in exactly this network, and only out of that
	// interface: to the broadcast address and 255.255.255.255 on IPv4, to
	// all nodes on the link (ff02::1) on IPv6. A relay never puts a packet
	// anywhere the server could aim it. IPv6 goes only to agents that
	// report NetworkInterfaceInfo.WakeRelayIPv6.
	Subnet string `json:"subnet"`
	// SecureOn is an optional six-byte password some cards require,
	// written like a MAC.
	SecureOn string `json:"secure_on,omitempty"`
}

// WakeResult is the reply to "wake_on_lan", one entry per target in order.
type WakeResult struct {
	Targets []WakeTargetResult `json:"targets"`
}

// WakeTargetResult is what a relay did for one target.
type WakeTargetResult struct {
	MAC    string `json:"mac"`
	Subnet string `json:"subnet"`
	// Interface and From are the relay's own interface and address the
	// packets left from.
	Interface string `json:"interface,omitempty"`
	From      string `json:"from,omitempty"`
	// Sent counts UDP datagrams that left (destinations x ports x repeats).
	Sent int `json:"sent"`
	// Error is why nothing, or not everything, was sent.
	Error string `json:"error,omitempty"`
}
