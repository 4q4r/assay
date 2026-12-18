package rotate

const (
	// InternalHTTPPort is the fixed loopback HTTP inbound port for rotation.
	InternalHTTPPort = 10812
	// InternalUDPPort is the fixed loopback UDP inbound port for rotation.
	InternalUDPPort = 10813
	maxConns        = 1024
	maxDatagram     = 8192
)
