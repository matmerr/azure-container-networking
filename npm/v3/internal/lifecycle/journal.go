// Package lifecycle coordinates ownership-verified dataplane transitions without weakening enforcement.
package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

var ErrJournal = errors.New("invalid dataplane lifecycle journal")

// Store records intent and progress; kernel inspection remains the authority after every restart.
type Store interface {
	Read() (dataplane.LifecycleStatus, bool, error)
	Write(dataplane.LifecycleStatus) error
}

type FileStore struct{ path string }

type journal struct {
	Version  int                       `json:"version"`
	State    dataplane.LifecycleStatus `json:"state"`
	Checksum string                    `json:"checksum"`
}

func NewFileStore(path string) (*FileStore, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
		return nil, fmt.Errorf("%w: journal path must be absolute", ErrJournal)
	}
	return &FileStore{path: filepath.Clean(path)}, nil
}

func checksum(state dataplane.LifecycleStatus) (string, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("encode lifecycle intent: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (s *FileStore) Read() (dataplane.LifecycleStatus, bool, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return dataplane.LifecycleStatus{}, false, nil
	}
	if err != nil {
		return dataplane.LifecycleStatus{}, false, fmt.Errorf("read lifecycle journal: %w", err)
	}
	var record journal
	if decodeErr := json.Unmarshal(data, &record); decodeErr != nil {
		return dataplane.LifecycleStatus{}, true, fmt.Errorf("%w: %w", ErrJournal, decodeErr)
	}
	want, err := checksum(record.State)
	if err != nil {
		return dataplane.LifecycleStatus{}, true, err
	}
	if record.Version != 1 || record.Checksum != want {
		return dataplane.LifecycleStatus{}, true, fmt.Errorf("%w: version/checksum mismatch", ErrJournal)
	}
	return record.State, true, nil
}

func (s *FileStore) Write(state dataplane.LifecycleStatus) error {
	digest, err := checksum(state)
	if err != nil {
		return err
	}
	data, err := json.Marshal(journal{Version: 1, State: state, Checksum: digest})
	if err != nil {
		return fmt.Errorf("encode lifecycle journal: %w", err)
	}
	return atomicWrite(s.path, append(data, '\n'))
}

func atomicWrite(path string, data []byte) (result error) {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create journal directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".lifecycle-")
	if err != nil {
		return fmt.Errorf("create lifecycle journal staging file: %w", err)
	}
	defer func() {
		result = errors.Join(result, file.Close())
		if removeErr := os.Remove(file.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			result = errors.Join(result, removeErr)
		}
	}()
	if _, writeErr := file.Write(data); writeErr != nil {
		return fmt.Errorf("write lifecycle journal: %w", writeErr)
	}
	if syncErr := file.Sync(); syncErr != nil {
		return fmt.Errorf("sync lifecycle journal: %w", syncErr)
	}
	if renameErr := os.Rename(file.Name(), path); renameErr != nil {
		return fmt.Errorf("publish lifecycle journal: %w", renameErr)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open lifecycle journal directory: %w", err)
	}
	return errors.Join(dir.Sync(), dir.Close())
}
