//go:build darwin

package platform

import (
	"path/filepath"
	"strings"
)

// ExtractAppBundleName extracts the macOS ".app" bundle name from an executable path
// (e.g. "/Applications/Cursor.app/Contents/MacOS/Cursor" -> "Cursor.app").
func ExtractAppBundleName(execPath string) string {
	cleaned := filepath.Clean(execPath)
	parts := strings.Split(cleaned, string(filepath.Separator))
	for _, part := range parts {
		if strings.HasSuffix(part, ".app") && len(part) > 4 {
			return part
		}
	}
	return ""
}
