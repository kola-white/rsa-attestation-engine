package holderpresentation

import "errors"

// Consumed returns verifier-local replay state. It contains only transaction
// replay keys, not credentials, holder keys or consent assertions.
func (s *Store) Consumed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.seen))
	for k := range s.seen {
		out = append(out, k)
	}
	return out
}

// RestoreStore accepts only trusted verifier-local state, never tool arguments.
func RestoreStore(keys []string) (*Store, error) {
	if keys == nil || len(keys) > 10000 {
		return nil, errors.New("invalid replay state")
	}
	s := NewStore()
	for _, k := range keys {
		if len(k) == 0 || len(k) > 2048 || s.seen[k] {
			return nil, errors.New("invalid replay key")
		}
		s.seen[k] = true
	}
	return s, nil
}
