// Command router-journal imports the pre-upgrade Router access log from
// journalctl -u router.service -o json. Run in the service's state directory,
// restricting journalctl --until to the time before native recording began.
package main

import (
	"fmt"
	"os"

	"router/internal/history"
)

func main() {
	stats, err := history.ImportJournal(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Router journal import failed:", err)
		os.Exit(1)
	}
	fmt.Printf("Journal entries %d, recognized requests %d, added %d\n", stats.Read, stats.Matched, stats.Inserted)
}
