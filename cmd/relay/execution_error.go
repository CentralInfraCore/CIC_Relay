package main

import (
	"net/http"

	"github.com/sirupsen/logrus"

	"centralrelay/core/cabinet"
)

// writeExecutionError answers a failed workflow execution. Every route that runs a workflow uses it, so that one execution
// state has one answer: refused before execution (400, 401), evidence lost after execution (503 evidence_required, which
// says completed or indeterminate), timeout (504), anything else (500). It returns the trace status of the request.
func writeExecutionError(w http.ResponseWriter, logEntry *logrus.Entry, what string, err error) string {
	log := func(outcome string) *logrus.Entry { return logEntry.WithField("outcome", outcome).WithError(err) }
	switch {
	case cabinet.IsEvidenceRequired(err): // first: it is about what already happened
		log("evidence_required").Error(what + ": the evidence of an execution was not persisted")
		writeEvidenceRequired(w, err)
		return "error"
	case cabinet.IsTimeout(err):
		log("timeout").Warn(what + " timed out")
		writeError(w, http.StatusGatewayTimeout, "timeout", what+" timed out: "+err.Error())
		return "timeout"
	case cabinet.IsUnauthorized(err):
		log("unauthorized").Warn("Protected operation without an authenticated principal")
		unauthorized(w, "Authentication is required for the protected operation of this workflow")
		return "rejected"
	case cabinet.IsInvalid(err):
		log("invalid_request").Warn("Invalid request")
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request: "+err.Error())
		return "rejected"
	default:
		log("internal_error").Error(what + " failed")
		writeError(w, http.StatusInternalServerError, "internal_error", what+" failed: "+err.Error())
		return "error"
	}
}
