package history

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// CanonicalHost standardizes an HTTP Host field for display and grouping.
// This does not determine whether Router actually matched a route.
func CanonicalHost(raw string) string {
	if raw == "" || len(raw) > 1024 || strings.ContainsAny(raw, " \\/?#@%\t\r\n") {
		return ""
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap().String()
	}
	host := raw
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	} else if strings.Contains(raw, ":") {
		h, port, err := net.SplitHostPort(raw)
		if err != nil || len(port) > 5 {
			return ""
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		host = h
	}
	if strings.HasPrefix(raw, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return ""
		}
		return ip.Unmap().String()
	}
	name, err := idna.Lookup.ToASCII(host)
	name = strings.TrimSuffix(name, ".")
	if err != nil || name == "" || len(name) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return name
}

// Methods may contain arbitrary client-supplied text. Limit them to protocol
// verbs used by the web and WebDAV services.
func CleanMethod(raw string) string {
	switch raw {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH":
		return raw
	default:
		return "OTHER"
	}
}

// Only static vocabulary is allowed through. A pattern such as [a-z]+ can
// also match an account name, password or share code.
var pathWords = func() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields(`
  _router maintenance maintenance-preview login logout passkeys passkey begin finish register
  revoke account config data password-access stats speedtest diagnostics map history addresses
  local recheck run cancel visits backups notifications settings delete telegram webhook ban
  unban remove ws logs add rule routes status panel.js stats.js diagnostics.js diagnostics-map.js
  diagnostics-history.js diagnostics-visits.js styles.css design.css diagnostics.css

  api contact site qr save code.png language healthz websites design software outdoor-advertising
  business-design en ru be services drainage plumbing sewerage-without-pumping sewerage storm_sewer
  topas water_lowering wellpoint-dewatering guides autonomous-sewerage-cost sewerage-high-groundwater
  regions brest-region rent excavator-loader manipulator mini-excavator contacts submit rss.xml

  activate cloud archive connections devices file items dashboard document-fonts gallery image
  improvements manifest.webmanifest object documents pdf cities sources weather inventory photos
  objects edit new profile menu s schedule availability sw.js tabel timesheet timesheets export
  users vehicles records waybill worker workers action share upload complete assignments start keys
  backup sync invite assign-self assign unassign dav webdav

  .env .env.local .env.production .env.development .env.example .env.bak .git head refs
  wp-admin wp-login.php wp-content wp-includes wp-json wp-config.php xmlrpc.php plugins themes
  phpmyadmin adminer.php etc passwd cgi-bin .well-known acme-challenge security.txt
  index index.php index.html admin admin.php admin.html robots.txt sitemap.xml favicon favicon.ico
  favicon.svg 404 static assets public css js icons img images uploads media fonts videos logos
  app.js app.css main.js main.css script.js style.css v1 v2 v3 health ping search auth signin
  signup oauth oauth2 callback reset password reset-password token verify session user
 `) {
		words[word] = true
	}
	return words
}()

func maskedFile(seg string) string {
	dot := strings.LastIndexByte(seg, '.')
	if dot > 0 {
		switch ext := seg[dot+1:]; ext {
		case "php", "aspx", "asp", "jsp", "html", "htm", "css", "js", "map", "json", "xml", "txt", "csv", "svg", "ico",
			"jpg", "jpeg", "png", "webp", "gif", "avif", "mp4", "webm", "woff", "woff2", "ttf", "pdf", "doc", "docx",
			"xlsx", "xls", "zip", "tar", "gz", "sql", "bak", "log":
			return "~." + ext
		}
	}
	return "~"
}

// CleanPath receives the decoded URL.Path or a historical log path. Never
// decode again. Discard parameters, cap path depth and suppress dynamic data,
// even if an identifier coincides with a static word.
func CleanPath(path string) string {
	if path == "*" {
		return "*"
	}
	if path == "" || path[0] != '/' {
		return "/~"
	}
	if i := strings.IndexAny(path, "?#;\r\n"); i >= 0 {
		path = path[:i]
	}
	var out strings.Builder
	rest := path[1:]
	var maskNext bool
	var private bool
	for depth := 0; ; depth++ {
		out.WriteByte('/')
		if rest == "" {
			break
		}
		if depth == 8 {
			out.WriteByte('~')
			break
		}
		part, tail, more := strings.Cut(rest, "/")
		if len(part) > 128 {
			part = "~"
		}
		part = strings.ToLower(part)
		switch {
		case private:
			part = maskedFile(part)
		case maskNext:
			part = "~"
		case strings.HasPrefix(part, ".env.") && !pathWords[part]:
			part = ".env.~"
		case !pathWords[part]:
			part = maskedFile(part)
		}
		out.WriteString(part)
		maskNext = false
		switch part {
		case "s", "archive", "share", "invite", "object", "worker", "edit", "delete", "user", "file", "complete":
			maskNext = true
		case "users", "workers", "objects", "vehicles":
			next, _, _ := strings.Cut(tail, "/")
			switch next {
			case "new", "edit", "delete", "invite":
			default:
				maskNext = true
			}
		case "token", "verify", "reset", "password", "reset-password", "callback", "webhook", "acme-challenge", "activate", "session":
			if tail != "" {
				out.WriteString("/~")
			}
			return out.String()
		case "dav", "webdav", "uploads", "document-fonts":
			private = true
		}
		if !more {
			break
		}
		rest = tail
	}
	return out.String()
}
