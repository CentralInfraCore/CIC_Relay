package main

import (
	"fmt"
	"os"
	"strings"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/hostsign/ociprofile"
)

const (
	// controlledWriteKeyRefEnv is the key handle the controlled write's engine resolves to the provider signing key (for example
	// oci/controlled-write). Only this handle is authorised: no module manifest is involved.
	controlledWriteKeyRefEnv = "CIC_CONTROLLED_WRITE_KEY_REF"
	// controlledWriteSendPort is the only port the controlled write's egress allows.
	controlledWriteSendPort = 443
)

// controlledWriteDoer is the transport of the controlled write's sender; nil means the relay's egress client. Tests replace it by a
// transport that never leaves the process.
var controlledWriteDoer httpDoer

// knownHostRead says whether the host itself made the read with this record digest: membership of its authenticated record log, for
// an authorised observation. Without a log nothing is known, so no resolution evidence is accepted.
func knownHostRead(digest string) bool { return controlledWriteFiles.heldHostRead(digest) }

// controlledWriteKeyResolver resolves the key handle to a signer; nil means the operator's Vault OCI signer (buildOCIKeyResolver).
var controlledWriteKeyResolver keyResolver

// controlledWriteEgress is the egress decision of the controlled write: the realization host, port 443, a path under the base path
// at a segment boundary.
func controlledWriteEgress(realHost, basePath, host string, port int, path string) bool {
	base := strings.TrimSuffix(basePath, "/")
	return host == realHost && port == controlledWriteSendPort && (path == base || strings.HasPrefix(path, base+"/"))
}

// buildControlledWriteSender builds the controlled write's provider sender over the relay's existing sign+send engine, with the
// operator's own configuration and nothing a module supplies: the send policy (CIC_HOSTSIGN_POLICY), the provider key id
// (CIC_OCI_SIGN_KEY_ID), the key handle (CIC_CONTROLLED_WRITE_KEY_REF) and the admitted realization context, which fixes the host and
// the API base path. It returns nil, nil when the operator configured no send policy: the controller then answers SENDER_UNAVAILABLE
// before it reserves anything. A policy without the key handle, a handle that cannot be resolved, or a send configured without a
// realization context stops the start-up: a half-configured write path must not look like none.
func buildControlledWriteSender() (controlledwrite.Sender, error) {
	cfg, err := sendConfigFromEnv()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, nil
	}
	ref := strings.TrimSpace(os.Getenv(controlledWriteKeyRefEnv))
	if ref == "" {
		return nil, fmt.Errorf("%s is required when CIC_HOSTSIGN_POLICY configures the send of the controlled write", controlledWriteKeyRefEnv)
	}
	if admittedRealization == nil || admittedRealization.Context.Host == "" {
		return nil, fmt.Errorf("the controlled write's sender needs an admitted realization context: it fixes the host and the API base path")
	}
	resolve := controlledWriteKeyResolver
	if strings.TrimSpace(os.Getenv(controlledWritePackageDirEnv)) == "" || strings.TrimSpace(os.Getenv(controlledWritePackagePolicyEnv)) == "" {
		return nil, errNoRetention
	}
	if resolve == nil {
		resolve = buildOCIKeyResolver()
	}
	if resolve == nil {
		return nil, fmt.Errorf("the controlled write's sender needs the operator's signing key (CIC_OCI_SIGN_MOUNT, CIC_OCI_SIGN_KEY)")
	}
	sg, err := resolve(ref)
	if err != nil {
		return nil, fmt.Errorf("controlled write signing key %q: %w", ref, err)
	}
	var doer httpDoer = controlledWriteDoer
	if doer == nil {
		doer = newEgressClient(false)
	}
	rc := admittedRealization.Context
	eng, err := hostsign.NewEngine(hostsign.Config{
		Held:     heldByLedger,
		Policy:   cfg.policy,
		Profiles: []hostsign.Profile{ociprofile.New()},
		Keys: func(got string) (hostsign.Key, bool) {
			if got != ref {
				return hostsign.Key{}, false
			}
			return hostsign.Key{Signer: sg, KeyID: cfg.keyID}, true
		},
		// the host the realization context names, on the one port, under its base path: the operator's choice, not a module's
		Egress: func(_, host string, port int, path string) bool {
			return controlledWriteEgress(rc.Host, rc.BasePath, host, port, path)
		},
		Doer:        doer,
		Realization: engineRealization(),
		// the numbering continues above every record the host kept before: a position says which came first across a restart
		Log: hostsign.NewLogFrom(durableNextSeq(strings.TrimSpace(os.Getenv(controlledWritePackageDirEnv)))),
		// the raw response of a retained read goes into the step's own evidence collection, as for every other read
		Evidence: stepEvidence,
		// the digest of the realization context stands for the profile of this fixed path until an ABI profile exists for it
		ProfileDigest: admittedRealization.Digest,
	})
	if err != nil {
		return nil, fmt.Errorf("controlled write engine: %w", err)
	}
	snd := &hostsender.Sender{Engine: eng, Host: rc.Host, SigningProfile: ociprofile.ProfileID, KeyRef: ref, Keep: keepWrite}
	controlledWriteObserver = snd
	return snd, nil
}
