package connectorstate

import (
	"context"
	"database/sql"
)

// OwnerUsage exports only authenticated daily counter records to the local
// owner tool. No application route, credential/receipt or identity is returned.
func (s *SQLStore) OwnerUsage(ctx context.Context) ([]Record, error) {
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return nil, ErrUnavailable
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SET LOCAL ROLE cvera_data_owner;SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='3s'`); e != nil {
		return nil, ErrUnavailable
	}
	var valid bool
	if tx.QueryRowContext(ctx, `SELECT current_user='cvera_data_owner' AND (SELECT count(*)=2 FROM pg_class WHERE oid IN ('public.connector_control'::regclass,'public.connector_records'::regclass) AND relowner=current_user::regrole AND NOT relrowsecurity AND NOT relforcerowsecurity) AND EXISTS(SELECT 1 FROM public.connector_control WHERE singleton AND installed AND recovery_epoch=$1)`, s.epoch).Scan(&valid) != nil || !valid {
		return nil, ErrUnavailable
	}
	rows, e := tx.QueryContext(ctx, `SELECT record_key,subject,request_id,expires_at,active,payload_revision,payload FROM public.connector_records WHERE kind='usage' AND expires_at>clock_timestamp() ORDER BY record_key`)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []Record{}
	total := 0
	for rows.Next() {
		r := Record{Kind: "usage"}
		var sealed []byte
		if rows.Scan(&r.Key, &r.Subject, &r.RequestID, &r.Expires, &r.Active, &r.Revision, &sealed) != nil {
			return nil, ErrUnavailable
		}
		total += len(sealed)
		if total > 67108864 || len(out) >= 100000 {
			return nil, ErrUnavailable
		}
		r, e = s.open(r, sealed)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}
