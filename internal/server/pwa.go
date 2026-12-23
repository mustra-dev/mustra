package server

import (
	"bytes"
	"net/http"
	"strings"
)

// The console installs as an app (a Progressive Web App): a manifest names
// it and its icons, and a service worker lets the installed window open
// with an "offline" page instead of the browser's error when the server
// cannot be reached.
//
// The service worker caches only what is the same for everybody: the
// versioned static assets and the offline page. Console pages and /api
// answers are never stored on the device. Pages carry a per-response CSP
// nonce and Cache-Control: no-store, and API answers are fleet data that
// must not outlive a sign-out on a shared machine.

// pwaHeadTags goes before </head> of every console page.
const pwaHeadTags = `<link rel="manifest" href="/manifest.webmanifest">` +
	`<meta name="theme-color" content="#0f6cbd" media="(prefers-color-scheme: light)">` +
	`<meta name="theme-color" content="#0b1220" media="(prefers-color-scheme: dark)">` +
	`<meta name="mobile-web-app-capable" content="yes">` +
	`<meta name="apple-mobile-web-app-capable" content="yes">` +
	`<meta name="apple-mobile-web-app-title" content="mustra">`

// addPWATags links the manifest from a page that does not already.
func addPWATags(page []byte) []byte {
	if bytes.Contains(page, []byte(`rel="manifest"`)) {
		return page
	}
	i := bytes.Index(page, []byte("</head>"))
	if i < 0 {
		return page
	}
	out := make([]byte, 0, len(page)+len(pwaHeadTags))
	out = append(out, page[:i]...)
	out = append(out, pwaHeadTags...)
	return append(out, page[i:]...)
}

const webManifest = `{
  "name": "mustra",
  "short_name": "mustra",
  "description": "Fleet management and endpoint operations.",
  "id": "/",
  "start_url": "/",
  "scope": "/",
  "display": "standalone",
  "display_override": ["window-controls-overlay", "standalone"],
  "background_color": "#0b1220",
  "theme_color": "#0f6cbd",
  "categories": ["business", "productivity", "utilities"],
  "icons": [
    {"src": "/static/brand/app-icon.svg", "sizes": "any", "type": "image/svg+xml"},
    {"src": "/static/brand/app-icon-256.png", "sizes": "256x256", "type": "image/png"},
    {"src": "/static/brand/app-icon-512.png", "sizes": "512x512", "type": "image/png"}
  ],
  "shortcuts": [
    {"name": "Interact", "url": "/interact", "description": "Ask the fleet a question"},
    {"name": "Guide", "url": "/guide", "description": "What needs attention"},
    {"name": "Dashboards", "url": "/dashboards", "description": "Fleet dashboards"},
    {"name": "Patch", "url": "/patches", "description": "Missing patches and deployments"}
  ]
}
`

func handleWebManifest(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/manifest+json")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(webManifest))
}

// serviceWorkerJS is served at /sw.js so its scope is the whole console.
// __VERSION__ becomes assetVersion: a deploy that changes a versioned
// asset changes the worker's bytes, which makes the browser install the
// new worker, and its activate step drops the previous cache.
const serviceWorkerJS = `'use strict';
const CACHE = 'mustra-static-__VERSION__';
const OFFLINE = '/offline';

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(c => c.addAll([new Request(OFFLINE, { cache: 'reload' }), '/static/theme.js?v=__VERSION__'])).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k.startsWith('mustra-') && k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // A page: always from the network (it is signed-in, per-user and
  // no-store). Only when the network fails, the offline page.
  if (req.mode === 'navigate') {
    event.respondWith(fetch(req).catch(() => caches.match(OFFLINE)));
    return;
  }

  // Versioned static assets never change under their URL: cache first.
  // Everything else, /api above all, is left to the browser untouched.
  if (url.pathname.startsWith('/static/') && url.searchParams.get('v') === '__VERSION__') {
    event.respondWith(caches.open(CACHE).then(async c => {
      const hit = await c.match(req);
      if (hit) return hit;
      const res = await fetch(req);
      if (res.ok) c.put(req, res.clone());
      return res;
    }));
  }
});
`

func handleServiceWorker(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(strings.ReplaceAll(serviceWorkerJS, "__VERSION__", assetVersion)))
}

// offlinePageHandler is what the installed app shows when the server
// does not answer. It is public and holds nothing about the deployment.
func offlinePageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		data, err := staticFS.ReadFile("static/offline.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		nonce := newCSPNonce()
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		// Cached by the service worker, not by HTTP caches.
		h.Set("Cache-Control", "no-cache")
		setPageSecurityHeaders(h, nonce)
		_, _ = w.Write(addScriptNonce(versionAssetLinks(data), nonce))
	})
}
