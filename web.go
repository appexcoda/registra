package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webAssets embed.FS

type webFile struct {
	name        string
	data        []byte
	etag        string
	contentType string
}

type WebHandler struct {
	apiKey string
	files  map[string]*webFile
}

func webEnabled() bool {
	value := strings.TrimSpace(getEnv("ENABLE_WEB", ""))
	if value == "" {
		return false
	}

	enabled, err := strconv.ParseBool(value)
	if err != nil {
		AppLogger.Warn("Invalid ENABLE_WEB value %q, the web interface stays off", value)
		return false
	}

	return enabled
}

func webETag(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf(`"%x"`, sum[:16])
}

func webContentType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

func NewWebHandler(apiKey string) *WebHandler {
	files := make(map[string]*webFile)

	fs.WalkDir(webAssets, "web", func(filePath string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		data, err := webAssets.ReadFile(filePath)
		if err != nil {
			return err
		}

		files["/"+strings.TrimPrefix(filePath, "web/")] = &webFile{
			name:        d.Name(),
			data:        data,
			etag:        webETag(data),
			contentType: webContentType(d.Name()),
		}
		return nil
	})

	return &WebHandler{apiKey: apiKey, files: files}
}

func (h *WebHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	urlPath := r.URL.Path
	if urlPath == "/" {
		urlPath = "/index.html"
	}

	file, ok := h.files[urlPath]
	if !ok {
		http.NotFound(w, r)
		return
	}

	if file.name == "index.html" {
		http.SetCookie(w, &http.Cookie{Name: webCookieName, Value: h.apiKey, Path: "/", HttpOnly: true})
	}

	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", file.contentType)
	w.Header().Set("ETag", file.etag)

	http.ServeContent(w, r, file.name, time.Time{}, bytes.NewReader(file.data))
}
