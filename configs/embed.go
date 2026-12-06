// Package configs embeds the built-in profiles and the example Pasadizo
// configurations of the scenarios, so the lab binary carries them.
package configs

import "embed"

// FS holds profiles/*.toml and scenarios/*/*.json.
//
//go:embed profiles/*.toml scenarios/*/*.json
var FS embed.FS
