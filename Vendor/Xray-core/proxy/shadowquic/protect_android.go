package shadowquic

// Elarni: on Android the VPN would carry the client's own packets to the server into the tunnel; every
// client the outbound starts has its sockets protected by the process's protect server.
func init() { protectSocketPath = processProtectPath }
