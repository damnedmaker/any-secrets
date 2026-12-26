package vault

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"time"
)

// Follow reads the dict file every interval, until ctx ends, and syncs when its
// content changed. A failure keeps the stored state and is logged once per
// content; the sync is tried again, so that a passing cause does not stick.
func (v *Vault) Follow(ctx context.Context, path string, every time.Duration, log *slog.Logger) {
	if path == "" {
		return // the dict is empty and stays so
	}
	var synced, failed []byte // nil: none
	unreadable := ""
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		// The whole file each time: Kubernetes swaps the link behind path.
		content, err := os.ReadFile(path)
		switch {
		case err != nil:
			if err.Error() != unreadable {
				unreadable = err.Error()
				log.Error("dict not synced", "error", err)
			}
		case synced != nil && bytes.Equal(content, synced):
			unreadable, failed = "", nil
		default:
			unreadable = ""
			changes, err := v.syncContent(ctx, content)
			switch {
			case err == nil:
				synced, failed = content, nil
				log.Info("dict synced", "created", changes.Created, "updated", changes.Updated, "deleted", changes.Deleted)
			case ctx.Err() == nil && (failed == nil || !bytes.Equal(content, failed)):
				failed = content
				log.Error("dict not synced", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (v *Vault) syncContent(ctx context.Context, content []byte) (Changes, error) {
	d, err := parseDict(content)
	if err != nil {
		return Changes{}, err
	}
	return v.Sync(ctx, d)
}
