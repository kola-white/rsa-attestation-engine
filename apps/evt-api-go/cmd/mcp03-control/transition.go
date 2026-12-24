package main

import (
	"bytes"
	"context"
	"encoding/json"
	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	ctl "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorcontrol"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"os"
	"strings"
)

func anchorTransition(ctx context.Context, command string, c app.FileConfig, key []byte, nextPath, archivePath, intentPath, output, oldTrustPath, oldStatusPath, trustPath, statusPath, operation string) (string, error) {
	if (command == "execute-anchor-transition" || command == "apply-anchor-transition") && ownerAdmission() != nil {
		return "", ctl.ErrIntent
	}
	next, _, e := app.ControlConfig(nextPath)
	if e != nil || !app.EpochAllowed(c) || !app.EpochAllowed(next) {
		return "", ctl.ErrIntent
	}
	db, e := owner(ctx)
	if e != nil {
		return "", e
	}
	defer db.Close()
	source, e := cs.NewSQL(db, key, c.Epoch)
	if e != nil {
		return "", e
	}
	_, intentErr := os.Lstat(intentPath)
	if command == "prepare-anchor-transition" || (command == "execute-anchor-transition" && os.IsNotExist(intentErr)) {
		archive, e := source.CaptureHeld(ctx)
		if e != nil {
			return "", e
		}
		// Preserve a partial preparation instead of replacing it or capturing a
		// different namespace under the same operation after an uncertain write.
		if _, e = os.Lstat(archivePath); e == nil {
			var existing cs.RecoveryArchive
			if readJSON(archivePath, 512<<20, &existing) != nil {
				return "", ctl.ErrIntent
			}
			a, _ := json.Marshal(archive)
			b, _ := json.Marshal(existing)
			if !bytes.Equal(a, b) {
				return "", ctl.ErrIntent
			}
		} else if !os.IsNotExist(e) {
			return "", ctl.ErrIntent
		} else if e = write(archivePath, archive); e != nil {
			return "", e
		}
		files := []string{oldTrustPath, oldStatusPath, trustPath, statusPath}
		material := []string{}
		for _, p := range files {
			raw, e := read(p, 1<<20, false)
			if e != nil {
				return "", e
			}
			material = append(material, strings.TrimSpace(string(raw)))
		}
		in, e := ctl.PrepareAnchorTransition(c, next, source, archive, material[0], material[1], material[2], material[3], operation)
		if e != nil {
			return "", e
		}
		target := output
		if command == "execute-anchor-transition" {
			target = intentPath
		}
		if e = write(target, in); e != nil {
			return "", e
		}
		if command == "prepare-anchor-transition" {
			return "ANCHOR_TRANSITION_PREPARED_NOT_APPLIED", nil
		}
	}
	var archive cs.RecoveryArchive
	var in ctl.AnchorTransition
	if readJSON(archivePath, 512<<20, &archive) != nil || readJSON(intentPath, 8<<20, &in) != nil || in.Operation != operation {
		return "", ctl.ErrIntent
	}
	reconcile := command == "reconcile-anchor-transition"
	if e = ctl.ValidateAnchorTransition(c, next, source, archive, in, reconcile); e != nil {
		return "", e
	}
	return source.TransitionHeldAnchor(ctx, archive, pa.ProfileStateKey(c.Trust), pa.ProfileStateKey(next.Trust), operation, in.Snapshot, in.RecordExpires, reconcile)
}
