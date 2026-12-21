// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package ledgerpos is the record the host writes into a step's host-interaction list, immediately before a read it makes of the
// provider: the position of its own consumption ledger (the entry count and the chain digest of the last entry) at that point. It says
// nothing about time. Its place in the list, which the list digest and the proof chain fix, is what orders it: the ledger had this
// position before the read record that follows it, and a reference resolution made at this position is the binding state of the
// observation that read is the origin of.
package ledgerpos

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Header is the first line of the record and the name of its form in an interaction list.
const Header = "CICLEDGERPOSv1"

// ErrBad is returned for bytes that are not exactly a record.
var ErrBad = errors.New("LEDGER_POSITION_RECORD_INVALID")

// Record is one position.
type Record struct {
	// Seq is the position of the record in the step's interaction list.
	Seq int
	// LedgerSeq is the number of entries the ledger held, and LedgerHead the chain digest of the last of them.
	LedgerSeq  uint64
	LedgerHead string
}

// digestRE is sha256: and 64 lowercase hex.
var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Bytes is the exact form: the header and one name=value line per member.
func Bytes(r Record) ([]byte, error) {
	if r.Seq < 0 || r.LedgerSeq == 0 || !digestRE.MatchString(r.LedgerHead) {
		return nil, fmt.Errorf("%w: a position needs a non-negative place, a ledger entry count and a chain digest", ErrBad)
	}
	return []byte(Header + "\nseq=" + strconv.Itoa(r.Seq) + "\nledger_seq=" + strconv.FormatUint(r.LedgerSeq, 10) + "\nledger_head=" + r.LedgerHead + "\n"), nil
}

// Parse reads exactly the bytes Bytes writes.
func Parse(raw []byte) (Record, error) {
	lines := strings.Split(string(raw), "\n")
	if len(lines) != 5 || lines[0] != Header || lines[4] != "" {
		return Record{}, fmt.Errorf("%w: not a %s record", ErrBad, Header)
	}
	var r Record
	var err error
	for i, name := range []string{"seq", "ledger_seq", "ledger_head"} {
		v, ok := strings.CutPrefix(lines[i+1], name+"=")
		if !ok {
			return Record{}, fmt.Errorf("%w: line %d is not %s", ErrBad, i+2, name)
		}
		switch name {
		case "seq":
			r.Seq, err = strconv.Atoi(v)
		case "ledger_seq":
			r.LedgerSeq, err = strconv.ParseUint(v, 10, 64)
		default:
			r.LedgerHead = v
		}
		if err != nil {
			return Record{}, fmt.Errorf("%w: %s: %v", ErrBad, name, err)
		}
	}
	again, err := Bytes(r)
	if err != nil || string(again) != string(raw) {
		return Record{}, fmt.Errorf("%w: the bytes are not the canonical form", ErrBad)
	}
	return r, nil
}
