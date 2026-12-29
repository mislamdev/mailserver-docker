package webui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/*
var embeddedFiles embed.FS

// Handler returns an http.Handler that serves the embedded Web Admin Panel.
func Handler() http.Handler {
	sub, err := fs.Sub(embeddedFiles, "static")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(sub))
}
