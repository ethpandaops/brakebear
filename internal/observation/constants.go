package observation

// Wire vocabulary is fixed by the infrastructure schema.
const (
	wireAll               = "all"
	wireAvailable         = "available"
	wireBacklogBytes      = "backlog_bytes"
	wireClass             = "class"
	wireComplete          = "complete"
	wireDrops             = "drops"
	wireGzip              = "gzip"
	wireHtb               = "htb"
	wireIfb               = "ifb"
	wireIngress           = "ingress"
	wireKind              = "kind"
	wireLink              = "link"
	wireNone              = "none"
	wireNotApplicable     = "not_applicable"
	wireNotExposed        = "not_exposed"
	wireOther             = "other"
	wirePartial           = "partial"
	wireQdisc             = "qdisc"
	wireReadError         = "read_error"
	wireSamplerLate       = "sampler_late"
	wireSharedNamespace   = "shared_namespace"
	wireSourceUnavailable = "source_unavailable"
	wireUnavailable       = "unavailable"
	wireUnknown           = "unknown"
	wireUnsupported       = "unsupported"
)

const (
	wireBeacon            = "beacon"
	wireBrakebearObserver = "brakebear-observer"
	wireHost              = "host"
	wireObserved          = "observed"
	wireOverlimits        = "overlimits"
	wireQlenPackets       = "qlen_packets"
)

const (
	wireExecution = "execution"
	wirePackets   = "packets"
)

const wireShutdown = "shutdown"

const (
	wireRXBytes = "rx_bytes"
	wireCounter = "counter"
	wirePFIFO   = "pfifo"
	wireBFIFO   = "bfifo"
)
