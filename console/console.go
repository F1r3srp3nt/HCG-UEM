// Package console embeds the HCG UEM development administrative console.
//
// The PRODUCTION administrative surface is an extension of the HCG
// Executive Control Center (/erp in the hakmicapitalgroup platform); see
// docs/ADMIN-CONTROL-CENTER.md. This console exists so the API can be
// exercised end to end before that integration is approved.
package console

import (
	"embed"
	"io/fs"
)

//go:embed static
var files embed.FS

// FS returns the console's static files.
func FS() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
