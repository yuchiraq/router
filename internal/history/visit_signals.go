package history

import (
	"context"
	"database/sql"
	"time"
)

// VisitSignal describes requests to known routes. Paths cannot establish
// which software is installed or whether a request succeeded. HTTP status
// counters overlap Router decisions and exclude missing status codes.
type VisitSignal struct {
	Kind         string    `json:"kind"`
	Count        int       `json:"count"`
	ClientErrors int       `json:"clientErrors"`
	ServerErrors int       `json:"serverErrors"`
	Blocked      int       `json:"blocked"`
	Suspicious   int       `json:"suspicious"`
	Triggers     int       `json:"triggers"`
	Last         time.Time `json:"last"`
	FirstIndex   int       `json:"firstIndex"`
}

// Share the same decision and path categories across visitor and site views.
// CleanPath lowercases segments before storage. A trailing slash enforces
// segment boundaries. Only fixed categories leave SQLite.
const signalCandidate = `(outcome='probe' OR instr(path,'/wp-') OR instr(path,'/xmlrpc.php'))`
const signalKind = `CASE
 WHEN instr(path||'/', '/wp-content/plugins/') THEN 'wp-plugins'
 WHEN instr(path||'/', '/wp-login.php/') THEN 'wp-login'
 WHEN instr(path||'/', '/wp-admin/') THEN 'wp-admin'
 WHEN instr(path||'/', '/xmlrpc.php/') THEN 'wp-xmlrpc'
 WHEN outcome!='probe' THEN ''
 WHEN instr(path||'/', '/.env/') OR instr(path, '/.env.') THEN 'env'
 WHEN instr(path||'/', '/.git/') THEN 'git'
 WHEN instr(path||'/', '/phpmyadmin/') OR instr(path||'/', '/adminer.php/') THEN 'db-admin'
 WHEN path='/etc/passwd' THEN 'system'
 ELSE 'other-probe' END`
const signalStats = `COUNT(*), SUM(status BETWEEN 400 AND 499), SUM(status BETWEEN 500 AND 599),
 SUM(outcome='blocked'), SUM(outcome='probe'), SUM(ban_at_ns!=0), MAX(at_ns)`

// Reuse the page's parameterized filters and transaction, without its offset.
// Number every filtered row in page order (including unrelated and unknown
// hosts) before narrowing to signals. The IP/time index bounds the read.
func visitSignals(ctx context.Context, tx *sql.Tx, where string, args []any) ([]VisitSignal, error) {
	rows, err := tx.QueryContext(ctx, `WITH ranked AS (
 SELECT known,path,outcome,status,ban_at_ns,at_ns,
 ROW_NUMBER() OVER (ORDER BY at_ns DESC,id DESC)-1 AS position
 FROM visits`+where+`
 )
 SELECT `+signalKind+` AS kind, `+signalStats+`, MIN(position)
 FROM ranked
 WHERE known=1 AND `+signalCandidate+`
 GROUP BY kind HAVING kind!='' ORDER BY COUNT(*) DESC, MAX(at_ns) DESC, kind`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	signals := []VisitSignal{}
	for rows.Next() {
		var sig VisitSignal
		var last int64
		if err = rows.Scan(&sig.Kind, &sig.Count, &sig.ClientErrors, &sig.ServerErrors,
			&sig.Blocked, &sig.Suspicious, &sig.Triggers, &last, &sig.FirstIndex); err != nil {
			return nil, err
		}
		sig.Last = instant(last)
		signals = append(signals, sig)
	}
	return signals, rows.Err()
}
