package outbound

import "github.com/xtls/xray-core/app/proxyman"

// SetSenderSettings gives a handler settings that NewHandler refuses.
func (h *Handler) SetSenderSettings(settings *proxyman.SenderConfig) { h.senderSettings = settings }
