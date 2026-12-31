package server

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// The arguments of a running program can be read by every user of the host.
func TestDatabasePasswordStaysOffTheCommandLine(t *testing.T) {
	const secret = "p4ss-w0rd"
	for dsn, want := range map[string]string{
		"postgres://u:p4ss-w0rd@db:5432/m?sslmode=disable":                  "postgres://u@db:5432/m?sslmode=disable",
		"postgresql://u:p4ss-w0rd@[::1]/m":                                  "postgresql://u@[::1]/m",
		"postgres://db/m?user=u&password=p4ss-w0rd&sslmode=disable":         "postgres://db/m?user=u&sslmode=disable",
		"postgres://db/m?password=p4ss-w0rd":                                "postgres://db/m",
		"postgres://u@db/m":                                                 "postgres://u@db/m",
		"host=db user=u password=p4ss-w0rd dbname=m":                        "host=db user=u  dbname=m",
		"host=db password = 'p4ss-w0rd' user=u":                             "host=db  user=u",
		"host=db user=u application_name='a password=x' password=p4ss-w0rd": "host=db user=u application_name='a password=x'",
	} {
		got := pgToolDSN(dsn)
		if got != want {
			t.Errorf("%s: %q, want %q", dsn, got, want)
		}
		before, err := pgconn.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		after, err := pgconn.ParseConfig(got)
		if err != nil || after.Host != before.Host || after.Port != before.Port || after.User != before.User || after.Database != before.Database {
			t.Errorf("%s: connects elsewhere: %+v %v", dsn, after, err)
		}
		if args := strings.Join(restorePsqlArgs(dsn, "a", "b", "c"), " "); strings.Contains(args, secret) {
			t.Errorf("on the command line: %s", args)
		}
		if env := pgToolEnv(dsn); before.Password != "" && env[len(env)-1] != "PGPASSWORD="+secret {
			t.Errorf("%s: the tools are not given the password", dsn)
		}
	}
}
