// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"encoding/json"
	"net/http"
	"strings"
)

// relatedKey is the key of the identifier a related operation may name for an object in a step.
func relatedKey(operation, resourceID string) string { return operation + "\x00" + resourceID }

// setRelated keeps (or, with an empty id, removes) the identifier a related operation may name for an object.
func (l *Log) setRelated(operation, resourceID, id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if id == "" {
		delete(l.related, relatedKey(operation, resourceID))
		return
	}
	if l.related == nil {
		l.related = map[string]string{}
	}
	l.related[relatedKey(operation, resourceID)] = id
}

// relatedHeld reports whether the host derived id, for this object, in this step, for the related operation.
func (l *Log) relatedHeld(operation, resourceID, id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	held, ok := l.related[relatedKey(operation, resourceID)]
	return ok && held == id
}

// bindRelated replaces the placeholders of a condition list by the object the step is about and the context's scope; any other value is a
// literal string.
func bindRelated(in map[string]string, resourceID, scope string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		switch v {
		case "$resource_id":
			v = resourceID
		case "$scope":
			v = scope
		}
		b, _ := json.Marshal(v)
		out[k] = b
	}
	return out
}

// rememberRelated derives, from the answer of a list read the host has just made, the identifier each related operation of the policy
// may name for the object, and keeps it in the step's log. An identifier is kept only from a successful answer that is a list of objects with
// unique keys, whose paging header is absent (the list is the whole), in which exactly one element satisfies the conditions and also the
// requirements, and whose member has the declared form. Any other answer removes what an earlier read of the step had given: no proof, no
// permission.
func (e *Engine) rememberRelated(l *Log, operation, resourceID string, status int, header http.Header, body []byte) {
	src := e.cfg.Policy.Operations[operation]
	for name, op := range e.cfg.Policy.Operations {
		if op.RelatedFrom != operation {
			continue
		}
		id := ""
		_, paged := header[http.CanonicalHeaderKey(src.PagingHeader)]
		var list []map[string]json.RawMessage
		if status >= 200 && status <= 299 && !paged && UniqueKeys(body) && json.Unmarshal(body, &list) == nil && list != nil {
			v, ok := SelectUnique(list, bindRelated(op.RelatedWhere, resourceID, e.scope()), bindRelated(op.RelatedRequire, resourceID, e.scope()), op.RelatedPick, op.RelatedPattern)
			var s string
			if ok && json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" {
				id = s
			}
		}
		l.setRelated(name, resourceID, id)
	}
}
