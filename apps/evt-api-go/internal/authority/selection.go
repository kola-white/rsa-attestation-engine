package authority

// SelectAuthorization narrows an already complete source to the authorization
// selected by trusted configuration. Validate the entire source first: an
// invalid unselected record must not be hidden by filtering. Recording position
// and recorded-through time remain those of the locked, complete source.
// Selection grants no authority; the existing resolver/evaluator still applies.
func SelectAuthorization(source AuthoritySnapshot, id string) (AuthoritySnapshot, error) {
	if id == "" {
		return AuthoritySnapshot{}, errInvalidAuthoritySnapshot
	}
	if _, err := NewSnapshotAuthorityResolver(source); err != nil {
		return AuthoritySnapshot{}, err
	}
	for _, entry := range source.Entries {
		if entry.Record.AuthorizationID == id {
			source.Entries = []AuthoritySnapshotEntry{entry}
			return source, nil
		}
	}
	return AuthoritySnapshot{}, errInvalidAuthoritySnapshot
}
