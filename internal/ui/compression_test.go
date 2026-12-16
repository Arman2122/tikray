package ui

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestCompressedAssets(t *testing.T) {
	h := Handler()
	paths, err := fs.Glob(distFS, "dist/assets/*")
	if err != nil || len(paths) == 0 {
		t.Fatal("missing UI assets")
	}
	for _, path := range paths {
		want, err := distFS.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			offer      string
			compressed bool
		}{
			{"", false}, {"br, gzip, deflate", true}, {"br, GZip;q=0.25", true},
			{"gzip;q=0", false}, {"gzip;q=0.00, *", false}, {"br, *;q=1", true},
			{"xgzip", false}, {"gzip;q=bad", false},
		} {
			t.Run(path+"/"+tc.offer, func(t *testing.T) {
				for _, method := range []string{"GET", "HEAD"} {
					w := httptest.NewRecorder()
					r := httptest.NewRequest(method, path[len("dist"):], nil)
					r.Header.Set("Accept-Encoding", tc.offer)
					h.ServeHTTP(w, r)
					if w.Code != http.StatusOK || w.Header().Get("Vary") != "Accept-Encoding" || (w.Header().Get("Content-Encoding") == "gzip") != tc.compressed {
						t.Fatal("wrong asset negotiation")
					}
					if method == "HEAD" {
						if w.Body.Len() != 0 || w.Header().Get("Content-Length") == "" {
							t.Fatal("HEAD must describe asset without body")
						}
						continue
					}
					if strconv.Itoa(w.Body.Len()) != w.Header().Get("Content-Length") {
						t.Fatal("incorrect asset length")
					}
					got := w.Body.Bytes()
					if tc.compressed {
						if len(got) >= len(want) {
							t.Fatal("compression did not reduce asset size")
						}
						reader, err := gzip.NewReader(bytes.NewReader(got))
						if err != nil {
							t.Fatal(err)
						}
						defer reader.Close()
						got, err = io.ReadAll(reader)
						if err != nil {
							t.Fatal(err)
						}
					}
					if !bytes.Equal(got, want) {
						t.Fatal("asset differs after decoding")
					}
				}
			})
		}
	}
}
