package clientcfg

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// maxWriteRetries is how often an edit starts over because the client wrote
// the file in the meantime.
const maxWriteRetries = 3

// fileEdit changes one config file on disk with a pure edit function.
type fileEdit struct {
	client      string
	stateDir    string
	dryRun      bool
	now         func() time.Time
	beforeWrite func(path string)
	edit        func(data []byte) (RewriteResult, error)
	// record, if set, saves what is about to change. It runs before the config
	// is written: a recorded entry that is not wrapped is skipped at uninstall,
	// a wrapped entry that is not recorded would stay.
	record func(res RewriteResult) error
}

// run edits fr.ResolvedPath and fills in fr. The file is compared once more as
// the last step before writing, because clients rewrite it while they run and
// their change must not be lost.
func (e fileEdit) run(fr *FileResult) error {
	data, perm, err := readVerifiedFile(fr.ResolvedPath, true)
	if err != nil {
		return err
	}
	for try := 0; ; try++ {
		res, err := e.edit(data)
		if err != nil {
			return err
		}
		if !res.Changed || e.dryRun {
			fr.Changed, fr.Entries = res.Changed, res.Entries
			return nil
		}
		backup, err := writeBackup(e.stateDir, e.client, data, e.now())
		if err != nil {
			return err
		}
		if e.record != nil {
			if err := e.record(res); err != nil {
				return err
			}
		}
		if e.beforeWrite != nil {
			e.beforeWrite(fr.ResolvedPath)
		}
		cur, curPerm, err := readVerifiedFile(fr.ResolvedPath, true)
		if err != nil {
			return err
		}
		if !bytes.Equal(cur, data) {
			os.Remove(backup) // of a version that was never replaced
			if try == maxWriteRetries {
				return errors.New("config changed while editing; try again after closing the client")
			}
			data, perm = cur, curPerm
			continue
		}
		if err := paths.WriteFileAtomic(fr.ResolvedPath, res.Data, perm); err != nil {
			return fmt.Errorf("write config: %w", err)
		}
		fr.Changed, fr.Entries, fr.BackupPath = true, res.Entries, backup
		return nil
	}
}
