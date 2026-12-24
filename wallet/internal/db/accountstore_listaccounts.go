package db

// Validate checks that at most one optional account-list filter was set.
func (query ListAccountsQuery) Validate() error {
	if query.Scope != nil && query.Name != nil {
		return ErrInvalidAccountQuery
	}

	return nil
}

// ProcessAccountRows converts a batch of dialect-specific account rows into
// AccountInfo values (ordered as input). The convert closure produces both
// the AccountInfo and the SQL row ID for each row; ProcessAccountRows stores
// the row ID on each returned AccountInfo via the unexported rowID field so
// the Store cache can pair each AccountInfo with its balance and counters.
func ProcessAccountRows[T any](rows []T,
	convert func(T) (*AccountInfo, int64, error)) ([]AccountInfo, error) {

	infos := make([]AccountInfo, len(rows))
	for i := range rows {
		info, id, err := convert(rows[i])
		if err != nil {
			return nil, err
		}

		infos[i] = *info
		infos[i].rowID = id
	}

	return infos, nil
}
