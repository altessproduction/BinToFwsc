package core

import (
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

//go:embed ota.bin
var embeddedOTA []byte

// EmbeddedLoader : chargeur de mise à jour embarqué (génération Felucca /
// fm1-base, provenance release 1.2.0 de sbegueria/fm1-dub). M-Flasher ne
// s'en sert pas à l'installation USB ; il sert aux installateurs qui suivent
// le protocole de mise à jour du FM-1.
func EmbeddedLoader() []byte {
	out := make([]byte, len(embeddedOTA))
	copy(out, embeddedOTA)
	return out
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func readFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func writeFile(p string, data []byte) error {
	return os.WriteFile(p, data, 0o644)
}

func baseName(p string) string { return filepath.Base(p) }
