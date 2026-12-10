package ui

import (
	"net/http"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// Installing, upgrading and removing the background service is the desktop
// application's work, not this interface's.
//
// The service owns the network and this interface is what it serves, so a
// page that asked it to install over its own executable, or to stop itself,
// would be asking the process that answers to take itself away mid-answer.
// The application is the process that outlives both, and it does that work
// natively. What remains here is the answer a browser page needs: there is
// nothing to manage from it, so it hides the controls.

type serviceStatus struct {
	Supported bool `json:"supported"`
}

func (s *Server) getService(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, serviceStatus{})
}

// ServiceLinkPath is where the background service publishes its link.
func ServiceLinkPath(configPath string) string { return client.ServiceLinkPath(configPath) }
