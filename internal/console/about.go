package console

import (
	"encoding/json"
	"net/http"
	"runtime/debug"

	"github.com/anthonyturco/secretcompare/internal/report"
)

// Release builds omit Go's VCS metadata and set this at link time.
var revision string

func about(w http.ResponseWriter) {
	commit := revision
	modified := false
	if commit == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs.revision":
					commit = setting.Value
				case "vcs.modified":
					modified = setting.Value == "true"
				}
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Version  string `json:"version"`
		Commit   string `json:"commit"`
		Modified bool   `json:"modified"`
	}{report.Version, commit, modified})
}
