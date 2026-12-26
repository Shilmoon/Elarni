package confloader

import (
	"context"
	"io"
	"os"

	"github.com/xtls/xray-core/common/errors"
)

type (
	configFileLoader func(string) (io.Reader, error)
)

// Elarni: unset, as upstream's external.go is not in the fork.
var EffectiveConfigFileLoader configFileLoader

// LoadConfig reads from a path, URL, or stdin.
func LoadConfig(file string) (io.Reader, error) {
	if EffectiveConfigFileLoader == nil {
		errors.LogInfo(context.Background(), "config file loader is unset, reading from stdin")
		return os.Stdin, nil
	}
	return EffectiveConfigFileLoader(file)
}
