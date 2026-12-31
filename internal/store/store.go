// Package store persists what the service keeps, for both SQLite and Postgres
// through one code path.
//
// Every statement is written once with "?" placeholders and the {now} token;
// rewrite turns it into the dialect (Postgres numbers the placeholders $n).
// Every method takes the tenant and every statement filters by it, except
// TenantKeys, which the start reads for all tenants at once.
//
// SQLite uses one write connection (BEGIN IMMEDIATE, so the process never sees
// SQLITE_BUSY from itself) plus a read-only pool; both pools open
// the same file, so in-memory databases are refused.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/damnedmaker/any-secrets/internal/config"
	"github.com/damnedmaker/any-secrets/internal/migrations"
)

const busyTimeout = 60 * time.Second

// writeLock is the Postgres advisory lock every write transaction holds, so
// that two pods in a rollout write one after the other.
const writeLock = 7305221

// Store is an open database.
type Store struct {
	rw, ro  *sql.DB
	pg      bool
	version int64
}

// Tx is one transaction; its methods are the store operations.
type Tx struct {
	tx *sql.Tx
	pg bool
}

// Open opens (creating if needed) the database and applies pending migrations.
// A database newer than this binary is refused unless d allows it.
func Open(ctx context.Context, d config.Database) (*Store, error) {
	s, driver, err := open(d)
	if err != nil {
		return nil, err
	}
	return migrate(ctx, s, driver, d.UnsafeAllowNewerSchema)
}

// Exists is nil when there is a database to open: always with Postgres, else when
// the SQLite file is there (fs.ErrNotExist when it is not). Open would create one.
func Exists(d config.Database) error {
	if d.Driver == string(migrations.Postgres) {
		return nil
	}
	path, _, err := sqliteURL(d.URL)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	if _, err := os.Stat(path); err != nil {
		// The path is left out: it is a whole URL, password included, when
		// database.driver was not set for a Postgres database.
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return fmt.Errorf("open sqlite: database file: %w", err)
	}
	return nil
}

// Down reverts the migrations after version without applying pending ones first
// and returns the schema version now in effect.
func Down(ctx context.Context, d config.Database, version int64) (int64, error) {
	// open would create a missing database.
	if err := Exists(d); err != nil {
		return 0, err
	}
	s, driver, err := open(d)
	if err != nil {
		return 0, err
	}
	defer func() { _ = s.Close() }()
	return migrations.Down(ctx, s.rw, driver, version)
}

// open opens the pools and leaves the schema as it is.
func open(d config.Database) (*Store, migrations.Driver, error) {
	if d.Driver == string(migrations.Postgres) {
		db, err := sql.Open("pgx", d.URL)
		if err != nil {
			return nil, "", fmt.Errorf("open postgres: %w", err)
		}
		return &Store{rw: db, ro: db, pg: true}, migrations.Postgres, nil
	}
	path, params, err := sqliteURL(d.URL)
	if err != nil {
		return nil, "", fmt.Errorf("open sqlite: %w", err)
	}
	if path == "" || strings.Contains(path, ":memory:") || params.Get("mode") == "memory" {
		return nil, "", errors.New("open sqlite: in-memory databases are not supported (the read and write pools would differ)")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", fmt.Errorf("open sqlite: %w", err)
	}
	pragmas := []string{"foreign_keys(1)", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds())}
	rw, err := sql.Open("sqlite", migrations.SQLiteDSN(path,
		withParams(params, "immediate", append(pragmas, "journal_mode(WAL)", "synchronous(NORMAL)")...)))
	if err != nil {
		return nil, "", fmt.Errorf("open sqlite %q: %w", path, err)
	}
	rw.SetMaxOpenConns(1)
	ro, err := sql.Open("sqlite", migrations.SQLiteDSN(path, withParams(params, "", append(pragmas, "query_only(1)")...)))
	if err != nil {
		_ = rw.Close()
		return nil, "", fmt.Errorf("open sqlite %q read-only: %w", path, err)
	}
	return &Store{rw: rw, ro: ro}, migrations.SQLite, nil
}

// sqliteURL splits a SQLite database URL (file:path?params, file: optional)
// into its OS path, percent-decoded once, and its query parameters.
func sqliteURL(raw string) (string, url.Values, error) {
	escaped, query, _ := strings.Cut(strings.TrimPrefix(raw, "file:"), "?")
	path, pathErr := url.PathUnescape(escaped)
	params, queryErr := url.ParseQuery(query)
	if pathErr != nil || queryErr != nil {
		// Without the cause: it quotes the URL, which holds a password when
		// database.driver was not set for a Postgres database.
		return "", nil, errors.New("cannot parse the database URL, check its % escapes")
	}
	return migrations.FilePath(path), params, nil
}

// withParams is the encoded query of the user's params with the store's
// pragmas appended (so they win) and, when txlock is set, the store's _txlock.
func withParams(user url.Values, txlock string, pragmas ...string) string {
	q := url.Values{}
	for k, v := range user {
		q[k] = slices.Clone(v)
	}
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	if txlock != "" {
		q.Set("_txlock", txlock)
	}
	return q.Encode()
}

func migrate(ctx context.Context, s *Store, driver migrations.Driver, allowNewer bool) (*Store, error) {
	v, err := migrations.Run(ctx, s.rw, driver, allowNewer)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.version = v
	return s, nil
}

// Close closes both pools.
func (s *Store) Close() error {
	if s.ro == s.rw {
		return s.rw.Close()
	}
	return errors.Join(s.ro.Close(), s.rw.Close())
}

// Ping checks the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.rw.PingContext(ctx) }

// Version is the schema version in effect.
func (s *Store) Version() int64 { return s.version }

// Tx runs fn in a write transaction, committed when fn returns nil.
func (s *Store) Tx(ctx context.Context, fn func(tx *Tx) error) error {
	return s.run(ctx, s.rw, false, func(tx *Tx) error {
		if tx.pg {
			if _, err := tx.exec(ctx, "SELECT pg_advisory_xact_lock(?)", writeLock); err != nil {
				return fmt.Errorf("write lock: %w", err)
			}
		}
		return fn(tx)
	})
}

// Read runs fn in a read-only transaction whose statements all see one moment.
func (s *Store) Read(ctx context.Context, fn func(tx *Tx) error) error {
	return s.run(ctx, s.ro, true, fn)
}

func (s *Store) run(ctx context.Context, db *sql.DB, readOnly bool, fn func(tx *Tx) error) error {
	opts := &sql.TxOptions{ReadOnly: readOnly}
	// Postgres takes a new snapshot per statement at its default level. Writes
	// keep that level: they must see what was committed while they waited for
	// the advisory lock.
	if readOnly && s.pg {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	// A panic in fn must roll back too: the single SQLite write connection
	// would otherwise stay inside the transaction for good.
	done := false
	defer func() {
		if !done {
			_ = tx.Rollback()
		}
	}()
	if err := fn(&Tx{tx: tx, pg: s.pg}); err != nil {
		return err
	}
	done = true
	return tx.Commit()
}

// rewrite turns a statement into the dialect.
func (tx *Tx) rewrite(q string) string {
	if !tx.pg {
		return strings.ReplaceAll(q, "{now}", `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`)
	}
	q = strings.ReplaceAll(q, "{now}", "now()")
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (tx *Tx) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := tx.tx.ExecContext(ctx, tx.rewrite(q), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (tx *Tx) row(ctx context.Context, q string, args ...any) *sql.Row {
	return tx.tx.QueryRowContext(ctx, tx.rewrite(q), args...)
}

// scanner is a *sql.Row or *sql.Rows.
type scanner interface{ Scan(dest ...any) error }

// collect runs a query and scans every row with scan.
func collect[T any](ctx context.Context, tx *Tx, scan func(scanner) (T, error), q string, args ...any) ([]T, error) {
	rows, err := tx.tx.QueryContext(ctx, tx.rewrite(q), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// isUnique reports a unique or primary key violation in either dialect.
func isUnique(err error) bool {
	var se *sqlite.Error
	var pe *pgconn.PgError
	return errors.As(err, &se) && (se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY) ||
		errors.As(err, &pe) && pe.Code == "23505"
}

// ts scans a timestamp stored as SQLite text or a Postgres timestamptz.
type ts struct{ t *time.Time }

func (d ts) Scan(v any) error {
	switch x := v.(type) {
	case time.Time:
		*d.t = x.UTC()
	case string:
		t, err := time.Parse(time.RFC3339Nano, x)
		if err != nil {
			return err
		}
		*d.t = t
	default:
		return fmt.Errorf("timestamp: unexpected %T", v)
	}
	return nil
}
