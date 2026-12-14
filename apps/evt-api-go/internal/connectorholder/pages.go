package connectorholder

import (
	"embed"
	"html/template"
	"net/http"
)

//go:embed pages/*
var pages embed.FS
var holderPage = template.Must(template.ParseFS(pages, "pages/holder.html"))
var receiptPage = template.Must(template.ParseFS(pages, "pages/receipt.html"))
var connectionsPage = template.Must(template.ParseFS(pages, "pages/connections.html"))

func (h *Handler) registerPages(mux *http.ServeMux) {
	for path, t := range map[string]*template.Template{"/mcp03/holder": holderPage, "/mcp03/receipt": receiptPage, "/mcp03/connections": connectionsPage} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			headers(w)
			if r.Host != h.host || r.URL.RawQuery != "" {
				http.Error(w, "REQUEST_NOT_ALLOWED", 400)
				return
			}
			if r.Method != "GET" {
				http.Error(w, "METHOD_NOT_ALLOWED", 405)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = t.Execute(w, map[string]string{"LoginURL": h.cfg.LoginURL})
		})
	}
	for _, name := range []string{"app.js", "app.css"} {
		mux.HandleFunc("/mcp03/assets/"+name, func(w http.ResponseWriter, r *http.Request) {
			headers(w)
			if r.Host != h.host || r.URL.RawQuery != "" {
				http.Error(w, "REQUEST_NOT_ALLOWED", 400)
				return
			}
			if r.Method != "GET" {
				http.Error(w, "METHOD_NOT_ALLOWED", 405)
				return
			}
			if name == "app.js" {
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			} else {
				w.Header().Set("Content-Type", "text/css; charset=utf-8")
			}
			b, _ := pages.ReadFile("pages/" + name)
			_, _ = w.Write(b)
		})
	}
}
