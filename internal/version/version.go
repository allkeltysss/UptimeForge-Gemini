package version

// Version is set at build time: -ldflags "-X github.com/wh3r3ar3you/uptimeforge/internal/version.Version=v0.1.0"
var Version = "dev"

// AgentImage is the agent image the hub's install commands run, with its
// tag, e.g. ghcr.io/owner/uptimeforge-agent:latest: set at build time
// (-X ...version.AgentImage=...) by an image built from a fork, so its hub
// installs the fork's agents. Empty: the upstream image of the hub's
// version. UF_AGENT_IMAGE overrides it.
var AgentImage = ""

// ReleaseKey is the public half of the key a fork signs its agents with
// (base64; several are separated by commas): set at build time
// (-X ...version.ReleaseKey=...) by an image built from a fork. Its agents
// then take updates signed by that key only. Empty: upstream's release keys
// (update.ReleaseKeys).
var ReleaseKey = ""
