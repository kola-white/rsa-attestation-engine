package connectorstate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"time"
)

// TransitionHeldAnchor preserves the complete installed namespace, epoch and
// predecessor ciphertext. Only an explicit owner operation can add a validated
// successor checkpoint while disabled. It is not initialization or activation.
func (s *SQLStore) TransitionHeldAnchor(ctx context.Context, archive RecoveryArchive, oldKey, newKey, operation string, snapshot []byte, expires time.Time, reconcileOnly bool) (string, error) {
	if oldKey == newKey || len(oldKey) != 43 || len(newKey) != 43 || !identifier.MatchString(oldKey) || !identifier.MatchString(newKey) || !identifier.MatchString(operation) || len(snapshot) == 0 || len(snapshot) > 2<<20 || !json.Valid(snapshot) || expires.IsZero() {
		return "", ErrUnavailable
	}
	if _, e := s.RecoveryTrust(archive, oldKey); e != nil {
		return "", e
	}
	expires = expires.UTC().Truncate(time.Microsecond)
	tx, e := s.ownerRecoveryTX(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	actual, e := s.captureTX(ctx, tx)
	if e != nil {
		return "", e
	}
	original := map[string]SealedRecord{}
	for _, v := range archive.Records {
		id := v.Record.Kind + "\x00" + v.Record.Key
		if _, ok := original[id]; ok {
			return "", ErrConflict
		}
		original[id] = v
	}
	var next *SealedRecord
	for i, v := range actual.Records {
		if v.Record.Kind == "trust" && v.Record.Key == newKey {
			next = &actual.Records[i]
		}
	}
	if next != nil {
		if len(actual.Records) != len(archive.Records)+1 {
			return "", ErrConflict
		}
		r, e := s.open(next.Record, next.Ciphertext)
		if e != nil || !r.Active || r.RequestID != operation || r.Subject != "" || r.Revision != 1 || !r.Expires.Equal(expires) || !bytes.Equal(r.Value, snapshot) {
			return "", ErrConflict
		}
		for _, v := range actual.Records {
			if v.Record.Kind == "trust" && v.Record.Key == newKey {
				continue
			}
			old, ok := original[v.Record.Kind+"\x00"+v.Record.Key]
			if !ok {
				return "", ErrConflict
			}
			if old.Record.Kind == "trust" && old.Record.Key == oldKey {
				old.Record.Active = false
			}
			x, _ := json.Marshal(old)
			y, _ := json.Marshal(v)
			if !bytes.Equal(x, y) {
				return "", ErrConflict
			}
		}
		return "ANCHOR_TRANSITION_RECONCILED_DISABLED", nil
	}
	if reconcileOnly {
		return "", ErrConflict
	}
	x, _ := json.Marshal(archive)
	y, _ := json.Marshal(actual)
	if !bytes.Equal(x, y) || !expires.After(time.Now()) || expires.After(time.Now().Add(31*24*time.Hour)) {
		return "", ErrConflict
	}
	r := Record{Kind: "trust", Key: newKey, RequestID: operation, Expires: expires, Active: true, Revision: 1, Value: snapshot}
	nonce := make([]byte, s.aead.NonceSize())
	if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
		return "", ErrUnavailable
	}
	sealed := s.aead.Seal(nonce, nonce, r.Value, s.aad(r))
	var rows, limit int
	var used, byteLimit int64
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM public.connector_records),(SELECT coalesce(sum(octet_length(payload)),0) FROM public.connector_records),row_limit,byte_limit FROM public.connector_control WHERE singleton`).Scan(&rows, &used, &limit, &byteLimit) != nil || rows+1 > limit || used+int64(len(sealed)) > byteLimit {
		return "", ErrUnavailable
	}
	res, e := tx.ExecContext(ctx, `UPDATE public.connector_records SET active=false WHERE kind='trust' AND record_key=$1 AND active`, oldKey)
	if e != nil {
		return "", ErrUnavailable
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return "", ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO public.connector_records(kind,record_key,subject,request_id,expires_at,active,payload_revision,payload) VALUES('trust',$1,'',$2,$3,true,1,$4)`, newKey, operation, expires, sealed); e != nil {
		return "", ErrUnavailable
	}
	if e = tx.Commit(); e != nil {
		return "", ErrUnavailable
	}
	return "ANCHOR_TRANSITION_APPLIED_DISABLED", nil
}
