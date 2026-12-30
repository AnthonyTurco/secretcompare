// Package secretcompare embeds the project's original licence files for offline use.
package secretcompare

import "embed"

// Licenses contains the project notice and both licence options.
//
//go:embed LICENSE LICENSES/PolyForm-*.txt
var Licenses embed.FS
