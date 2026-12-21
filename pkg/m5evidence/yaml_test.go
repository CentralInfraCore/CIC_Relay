package m5evidence

import (
	"encoding/json"
	"io/fs"

	"gopkg.in/yaml.v3"
)

// yamlUnmarshal decodes YAML for the spec-file comparison test.
func yamlUnmarshal(raw []byte, into any) error { return yaml.Unmarshal(raw, into) }

// jsonUnmarshal decodes JSON into a typed value for the tests.
func jsonUnmarshal(raw []byte, into any) error { return json.Unmarshal(raw, into) }

// emptyFS is a file system with no files.
type emptyFS struct{}

// Open reports that nothing exists.
func (emptyFS) Open(name string) (fs.File, error) { return nil, fs.ErrNotExist }
