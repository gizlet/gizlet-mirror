package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestDownloadCache(t *testing.T) {
	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originCalls.Add(1)
		if request.Header.Get("X-Gizlet-Skip-Cache") != "" {
			t.Error("internal cache header forwarded to origin")
		}
		if auth := request.Header.Get("Authorization"); auth != "" {
			writer.Header().Set("X-Seen-Authorization", auth)
		}
		if clientIP := request.Header.Get("X-Gizlet-Client-IP"); clientIP != "" {
			writer.Header().Set("X-Seen-Client-IP", clientIP)
		}
		if host := request.Header.Get("X-Forwarded-Host"); host != "" {
			writer.Header().Set("X-Seen-Forwarded-Host", host)
		}
		writer.Header().Set("Cache-Control", "public, max-age=3600, immutable")
		writer.Header().Set("Vary", "Accept-Encoding")
		writer.Header().Set("X-Checksum-Sha256", "fixture-checksum")
		writer.Header().Set("Etag", `"fixture-etag"`)
		if request.URL.Path == "/private" {
			writer.Header().Set("Cache-Control", "no-store")
		}
		if request.Header.Get("Range") != "" {
			writer.Header().Set("Content-Range", "bytes 0-2/7")
			writer.WriteHeader(http.StatusPartialContent)
			fmt.Fprint(writer, "pay")
			return
		}
		fmt.Fprint(writer, "payload")
	}))
	defer origin.Close()

	var lock sync.Mutex
	objects := map[string][2]string{}
	uploaded := make(chan string, 4)
	store := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		switch request.Method {
		case http.MethodPut:
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Error(err)
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			objects[request.URL.Path] = [2]string{request.Header.Get("X-Amz-Meta-Headers"), string(body)}
			uploaded <- request.URL.Path
		case http.MethodGet:
			object, ok := objects[request.URL.Path]
			if !ok {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			writer.Header().Set("X-Amz-Meta-Headers", object[0])
			writer.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			fmt.Fprint(writer, object[1])
		default:
			t.Error("unexpected S3 method", request.Method)
		}
	}))
	defer store.Close()
	client := s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(store.URL), UsePathStyle: true,
		Credentials:                credentials.NewStaticCredentialsProvider("test", "test", ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
	})
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	cache := newDownloadCache(client, "test-bucket", "test-prefix", originURL, t.TempDir())
	request := func(path, skip, byteRange string) *httptest.ResponseRecorder {
		t.Helper()
		input := httptest.NewRequest(http.MethodGet, path, nil)
		input.Header.Set("X-Gizlet-Skip-Cache", skip)
		input.Header.Set("Range", byteRange)
		result := httptest.NewRecorder()
		cache.ServeHTTP(result, input)
		return result
	}

	const path = "/package?sha256=fixture"
	if got := request(path, "0", ""); got.Code != http.StatusOK || got.Body.String() != "payload" {
		t.Fatal("origin download did not pass through")
	}
	select {
	case key := <-uploaded:
		if !strings.HasPrefix(key, "/test-bucket/test-prefix/v1/") {
			t.Fatal("unexpected S3 path", key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("origin response did not populate S3")
	}
	got := request(path, "0", "")
	if got.Code != http.StatusOK || got.Body.String() != "payload" || originCalls.Load() != 1 ||
		got.Header().Get("X-Checksum-Sha256") != "fixture-checksum" || got.Header().Get("Etag") != `"fixture-etag"` {
		t.Fatal("S3 cache hit did not preserve data and headers")
	}
	if got := request(path, "1", ""); got.Code != http.StatusOK || originCalls.Load() != 2 {
		t.Fatal("bypassed request did not reach origin")
	}
	authInput := httptest.NewRequest(http.MethodGet, path, nil)
	authInput.Header.Set("X-Gizlet-Skip-Cache", "0")
	authInput.Header.Set("Authorization", "Bearer device-session")
	authInput.Header.Set("X-Gizlet-Client-IP", "198.51.100.42")
	authInput.Header.Set("X-Forwarded-Host", "gizlet.cc")
	authResult := httptest.NewRecorder()
	cache.ServeHTTP(authResult, authInput)
	if authResult.Code != http.StatusOK || originCalls.Load() != 3 ||
		authResult.Header().Get("X-Seen-Authorization") != "Bearer device-session" ||
		authResult.Header().Get("X-Seen-Client-IP") != "198.51.100.42" ||
		authResult.Header().Get("X-Seen-Forwarded-Host") != "gizlet.cc" {
		t.Fatal("authenticated request did not bypass cache with Authorization and client IP headers intact")
	}
	if got := request(path, "0", "bytes=0-2"); got.Code != http.StatusPartialContent || got.Body.String() != "pay" {
		t.Fatal("Range request did not reach origin")
	}
	if got := request("/private", "0", ""); got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no-store response did not pass through")
	}
	select {
	case key := <-uploaded:
		t.Fatal("unexpected S3 upload", key)
	default:
	}
	store.Close()
	if got := request(path, "0", ""); got.Code != http.StatusOK || got.Body.String() != "payload" {
		t.Fatal("origin fallback after S3 outage failed")
	}
}

func TestDownloadCacheGzla(t *testing.T) {
	const payload = "gzla-shared-asset-fixture-0123456789abcdef\n"
	sum := sha256.Sum256([]byte(payload))
	assetSHA := hex.EncodeToString(sum[:])

	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originCalls.Add(1)
		if request.Header.Get("X-Gizlet-Skip-Cache") != "" {
			t.Error("internal cache header forwarded to origin")
		}
		if got, want := request.URL.RawQuery, "sha256="+assetSHA; got != want {
			t.Errorf("origin query = %q, want %q", got, want)
		}
		if auth := request.Header.Get("Authorization"); auth != "" {
			writer.Header().Set("X-Seen-Authorization", auth)
		}
		if device := request.Header.Get("X-Gizlet-Device"); device != "" {
			writer.Header().Set("X-Seen-Device", device)
		}
		if clientIP := request.Header.Get("X-Gizlet-Client-IP"); clientIP != "" {
			writer.Header().Set("X-Seen-Client-IP", clientIP)
		}
		if host := request.Header.Get("X-Forwarded-Host"); host != "" {
			writer.Header().Set("X-Seen-Forwarded-Host", host)
		}
		writer.Header().Set("Content-Type", "application/vnd.gizlet.assets+zip")
		writer.Header().Set("Accept-Ranges", "bytes")
		writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		writer.Header().Set("Vary", "Accept-Encoding")
		writer.Header().Set("X-Checksum-Sha256", assetSHA)
		writer.Header().Set("Etag", fmt.Sprintf("%q", assetSHA))

		if byteRange := request.Header.Get("Range"); strings.HasPrefix(byteRange, "bytes=") {
			parts := strings.SplitN(strings.TrimPrefix(byteRange, "bytes="), "-", 2)
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || start < 0 || end >= len(payload) || start > end {
				writer.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			slice := payload[start : end+1]
			writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
			writer.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			writer.WriteHeader(http.StatusPartialContent)
			if request.Method != http.MethodHead {
				_, _ = io.WriteString(writer, slice)
			}
			return
		}
		writer.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		writer.WriteHeader(http.StatusOK)
		if request.Method != http.MethodHead {
			_, _ = io.WriteString(writer, payload)
		}
	}))
	defer origin.Close()

	var s3Gets, s3Puts atomic.Int32
	store := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			s3Gets.Add(1)
			writer.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			s3Puts.Add(1)
			writer.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected S3 method %s", request.Method)
			writer.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer store.Close()

	client := s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(store.URL), UsePathStyle: true,
		Credentials:                credentials.NewStaticCredentialsProvider("test", "test", ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
	})
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	cache := newDownloadCache(client, "test-bucket", "test-prefix", originURL, t.TempDir())

	hostedPath := "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + assetSHA
	githubPath := "/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=" + assetSHA

	// 1) Non-OS-release .gzla full download (nginx sets X-Gizlet-Skip-Cache: 1) bypasses S3 even with immutable Cache-Control.
	fullReq := httptest.NewRequest(http.MethodGet, hostedPath, nil)
	fullReq.Header.Set("X-Gizlet-Skip-Cache", "1")
	fullReq.Header.Set("Authorization", "Bearer device-session")
	fullReq.Header.Set("X-Gizlet-Device", "0123456789abcdef")
	fullReq.Header.Set("X-Gizlet-Client-IP", "198.51.100.42")
	fullReq.Header.Set("X-Forwarded-Host", "gizlet.cc")
	fullResp := httptest.NewRecorder()
	cache.ServeHTTP(fullResp, fullReq)
	if fullResp.Code != http.StatusOK || fullResp.Body.String() != payload ||
		fullResp.Header().Get("Content-Type") != "application/vnd.gizlet.assets+zip" ||
		fullResp.Header().Get("Accept-Ranges") != "bytes" ||
		fullResp.Header().Get("X-Checksum-Sha256") != assetSHA ||
		fullResp.Header().Get("X-Seen-Authorization") != "Bearer device-session" ||
		fullResp.Header().Get("X-Seen-Device") != "0123456789abcdef" ||
		fullResp.Header().Get("X-Seen-Client-IP") != "198.51.100.42" ||
		fullResp.Header().Get("X-Seen-Forwarded-Host") != "gizlet.cc" {
		t.Fatalf("full .gzla download failed: status=%d headers=%v body=%q", fullResp.Code, fullResp.Header(), fullResp.Body.String())
	}

	// 2) .gzla Range download with X-Gizlet-Skip-Cache: 1 returns 206, Content-Range, X-Checksum-Sha256, and bypasses S3.
	rangeSkipReq := httptest.NewRequest(http.MethodGet, hostedPath, nil)
	rangeSkipReq.Header.Set("X-Gizlet-Skip-Cache", "1")
	rangeSkipReq.Header.Set("Range", "bytes=5-10")
	rangeSkipResp := httptest.NewRecorder()
	cache.ServeHTTP(rangeSkipResp, rangeSkipReq)
	if rangeSkipResp.Code != http.StatusPartialContent ||
		rangeSkipResp.Body.String() != "shared" ||
		rangeSkipResp.Header().Get("Content-Range") != fmt.Sprintf("bytes 5-10/%d", len(payload)) ||
		rangeSkipResp.Header().Get("X-Checksum-Sha256") != assetSHA ||
		rangeSkipResp.Header().Get("Content-Type") != "application/vnd.gizlet.assets+zip" {
		t.Fatalf(".gzla Range download (skip=1) failed: status=%d headers=%v body=%q", rangeSkipResp.Code, rangeSkipResp.Header(), rangeSkipResp.Body.String())
	}

	// 3) .gzla Range download even with X-Gizlet-Skip-Cache: 0 must still bypass S3 cache.
	rangeZeroReq := httptest.NewRequest(http.MethodGet, hostedPath, nil)
	rangeZeroReq.Header.Set("X-Gizlet-Skip-Cache", "0")
	rangeZeroReq.Header.Set("Range", "bytes=0-3")
	rangeZeroResp := httptest.NewRecorder()
	cache.ServeHTTP(rangeZeroResp, rangeZeroReq)
	if rangeZeroResp.Code != http.StatusPartialContent ||
		rangeZeroResp.Body.String() != "gzla" ||
		rangeZeroResp.Header().Get("Content-Range") != fmt.Sprintf("bytes 0-3/%d", len(payload)) ||
		rangeZeroResp.Header().Get("X-Checksum-Sha256") != assetSHA {
		t.Fatalf(".gzla Range download (skip=0) failed: status=%d headers=%v body=%q", rangeZeroResp.Code, rangeZeroResp.Header(), rangeZeroResp.Body.String())
	}

	// 4) github.com .gzla Range download.
	ghRangeReq := httptest.NewRequest(http.MethodGet, githubPath, nil)
	ghRangeReq.Header.Set("X-Gizlet-Skip-Cache", "1")
	ghRangeReq.Header.Set("Range", "bytes=12-16")
	ghRangeResp := httptest.NewRecorder()
	cache.ServeHTTP(ghRangeResp, ghRangeReq)
	if ghRangeResp.Code != http.StatusPartialContent ||
		ghRangeResp.Body.String() != "asset" ||
		ghRangeResp.Header().Get("Content-Range") != fmt.Sprintf("bytes 12-16/%d", len(payload)) ||
		ghRangeResp.Header().Get("X-Checksum-Sha256") != assetSHA {
		t.Fatalf("github.com .gzla Range download failed: status=%d headers=%v body=%q", ghRangeResp.Code, ghRangeResp.Header(), ghRangeResp.Body.String())
	}

	// 5) HEAD request for .gzla bypasses S3 cache and preserves headers.
	headReq := httptest.NewRequest(http.MethodHead, hostedPath, nil)
	headReq.Header.Set("X-Gizlet-Skip-Cache", "0")
	headResp := httptest.NewRecorder()
	cache.ServeHTTP(headResp, headReq)
	if headResp.Code != http.StatusOK || headResp.Body.Len() != 0 ||
		headResp.Header().Get("X-Checksum-Sha256") != assetSHA ||
		headResp.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf(".gzla HEAD failed: status=%d headers=%v body=%q", headResp.Code, headResp.Header(), headResp.Body.String())
	}

	if got := originCalls.Load(); got != 5 {
		t.Fatalf("origin calls = %d, want 5", got)
	}
	if s3Gets.Load() != 0 || s3Puts.Load() != 0 {
		t.Fatalf("expected S3 bypass for all .gzla requests, got gets=%d puts=%d", s3Gets.Load(), s3Puts.Load())
	}
}

func renderNginxConfig(t *testing.T, mirror string, extraEnv ...string) string {
	t.Helper()
	cmd := exec.Command("bash", "render.sh", mirror)
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"ORIGIN_DOMAIN=gizlet.io",
		"SSL_CERT=/tmp/cert.pem",
		"SSL_KEY=/tmp/key.pem",
		"CA_BUNDLE=/tmp/ca.pem",
		"CACHE_PATH=/tmp/cache",
	}, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("render.sh failed: %v\n%s", err, out)
	}
	return string(out)
}

func extractNginxBlocks(cfg, headerPrefix string) []string {
	lines := strings.Split(cfg, "\n")
	var blocks []string
	start := -1
	depth := 0
	var out []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if start == -1 {
			if strings.HasPrefix(trimmed, headerPrefix) && strings.HasSuffix(trimmed, "{") {
				start = i
				out = nil
			} else {
				continue
			}
		}
		out = append(out, line)
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth == 0 {
			blocks = append(blocks, strings.Join(out, "\n"))
			start = -1
		}
	}
	return blocks
}

func extractNginxBlock(t *testing.T, cfg, headerPrefix string) string {
	t.Helper()
	blocks := extractNginxBlocks(cfg, headerPrefix)
	if len(blocks) == 0 {
		t.Fatalf("nginx block %q not found", headerPrefix)
	}
	return blocks[0]
}

func extractMirrorHTTPSServer(t *testing.T, cfg, mirror string) string {
	t.Helper()
	wantName := "server_name " + mirror + ";"
	for _, block := range extractNginxBlocks(cfg, "server {") {
		if strings.Contains(block, wantName) && strings.Contains(block, "ssl;") {
			return block
		}
	}
	t.Fatalf("HTTPS server block for %q not found", mirror)
	return ""
}

func TestNginxConfigSplitAssets(t *testing.T) {
	const (
		pkgSHA   = "5c8190c42e8b1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e4312d412"
		assetSHA = "a3f190c42e8b1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e43129e02"
	)

	t.Run("gzla_bypasses_mirror_cache", func(t *testing.T) {
		cfg := renderNginxConfig(t, "mirror.example", "CACHE_ENABLED=true")
		block := extractNginxBlock(t, cfg, "map $request_uri $gizlet_versioned_download")
		ruleRe := regexp.MustCompile(`^\s*"~([^"]+)"\s+(\S+);\s*$`)
		var patterns []*regexp.Regexp
		for _, line := range strings.Split(block, "\n") {
			if m := ruleRe.FindStringSubmatch(line); m != nil && m[2] == "1" {
				patterns = append(patterns, regexp.MustCompile(m[1]))
			}
		}
		if len(patterns) == 0 {
			t.Fatalf("no cache admission regex found in:\n%s", block)
		}
		matches := func(uri string) bool {
			for _, re := range patterns {
				if re.MatchString(uri) {
					return true
				}
			}
			return false
		}
		if !matches("/assets/releases/v1.2.3/manifest.json") {
			t.Fatal("expected OS release asset to be cacheable")
		}
		for _, uri := range []string{
			"/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + assetSHA,
			"/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla",
			"/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=" + assetSHA,
			"/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl?sha256=" + pkgSHA,
		} {
			if matches(uri) {
				t.Errorf("store package %q must bypass mirror cache", uri)
			}
		}
	})

	t.Run("download_cdn_redirect_gzla", func(t *testing.T) {
		cfg := renderNginxConfig(t, "mirror.example", "CACHE_ENABLED=false", "DOWNLOAD_CDN_DOMAIN=downloads.example")

		eligibleBlock := extractNginxBlock(t, cfg, "map $request_uri $gizlet_cdn_eligible")
		regexRuleRe := regexp.MustCompile(`^\s*"~([^"]+)"\s+(\S+);\s*$`)
		type eligibleRule struct {
			re  *regexp.Regexp
			val string
		}
		var eligibleRules []eligibleRule
		for _, line := range strings.Split(eligibleBlock, "\n") {
			if m := regexRuleRe.FindStringSubmatch(line); m != nil {
				eligibleRules = append(eligibleRules, eligibleRule{re: regexp.MustCompile(m[1]), val: m[2]})
			}
		}
		if len(eligibleRules) == 0 {
			t.Fatalf("no CDN eligibility regexes found in:\n%s", eligibleBlock)
		}

		redirectBlock := extractNginxBlock(t, cfg, `map "$request_method:$gizlet_cdn_eligible:$http_x_gizlet_download_redirect:$http_authorization:$http_x_gizlet_device:$http_cookie" $gizlet_redirect_download`)
		exactRuleRe := regexp.MustCompile(`^\s*"([^"]+)"\s+(\S+);\s*$`)
		redirectKeys := map[string]string{}
		for _, line := range strings.Split(redirectBlock, "\n") {
			if m := exactRuleRe.FindStringSubmatch(line); m != nil {
				redirectKeys[m[1]] = m[2]
			}
		}

		willRedirect := func(method, uri, redirectHdr, authHdr, deviceHdr, cookieHdr string) bool {
			eligible := "0"
			for _, rule := range eligibleRules {
				if rule.re.MatchString(uri) {
					if rule.val == "$http_x_gizlet_download_redirect" {
						eligible = redirectHdr
					} else {
						eligible = rule.val
					}
					break
				}
			}
			key := strings.Join([]string{method, eligible, redirectHdr, authHdr, deviceHdr, cookieHdr}, ":")
			return redirectKeys[key] == "1"
		}

		hostedGzla := "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + assetSHA
		githubGzla := "/assets/github.com/fixture/app/v1.0.0+build.2/io.gizlet.fixture-assets-hd_v2.gzla?sha256=" + assetSHA
		hostedGzl := "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl?sha256=" + pkgSHA

		cases := []struct {
			name        string
			method      string
			uri         string
			redirectHdr string
			authHdr     string
			deviceHdr   string
			cookieHdr   string
			want        bool
		}{
			{"anonymous GET gizlet.io .gzla", http.MethodGet, hostedGzla, "", "", "", "", true},
			{"anonymous HEAD gizlet.io .gzla", http.MethodHead, hostedGzla, "", "", "", "", true},
			{"anonymous GET github.com .gzla", http.MethodGet, githubGzla, "", "", "", "", true},
			{"explicit redirect header .gzla", http.MethodGet, hostedGzla, "1", "", "", "", true},
			{"anonymous GET gizlet.io .gzl", http.MethodGet, hostedGzl, "", "", "", "", true},
			{"cookie blocks .gzla redirect", http.MethodGet, hostedGzla, "", "", "", "session_token=drop", false},
			{"authorization blocks .gzla redirect", http.MethodGet, hostedGzla, "", "Bearer device-session", "", "", false},
			{"device header blocks .gzla redirect", http.MethodGet, hostedGzla, "", "", "0123456789abcdef", "", false},
			{"origin-pull opt-out blocks .gzla redirect", http.MethodGet, hostedGzla, "0", "", "", "", false},
			{"POST blocks .gzla redirect", http.MethodPost, hostedGzla, "", "", "", "", false},
			{"unpinned .gzla without sha256", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla", "", "", "", "", false},
			{"short sha256 (63 hex)", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + assetSHA[:63], "", "", "", "", false},
			{"long sha256 (65 hex)", http.MethodGet, hostedGzla + "0", "", "", "", "", false},
			{"uppercase sha256", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + strings.ToUpper(assetSHA), "", "", "", "", false},
			{"non-hex sha256", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=g" + assetSHA[1:], "", "", "", "", false},
			{"extra query parameter", http.MethodGet, hostedGzla + "&other=1", "", "", "", "", false},
			{"wrong extension .gzlb", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzlb?sha256=" + assetSHA, "", "", "", "", false},
			{"wrong extension .gzlaa", http.MethodGet, "/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzlaa?sha256=" + assetSHA, "", "", "", "", false},
			{"dotdot path traversal", http.MethodGet, "/assets/gizlet.io/alice/../sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=" + assetSHA, "", "", "", "", false},
		}
		for _, tc := range cases {
			if got := willRedirect(tc.method, tc.uri, tc.redirectHdr, tc.authHdr, tc.deviceHdr, tc.cookieHdr); got != tc.want {
				t.Errorf("%s: redirect=%v, want %v (uri=%q)", tc.name, got, tc.want, tc.uri)
			}
		}
	})

	t.Run("sub_filter_rewrites_package_assets_urls", func(t *testing.T) {
		subFilterRe := regexp.MustCompile(`^\s*sub_filter\s+"([^"]+)"\s+"([^"]+)";\s*$`)
		for _, mode := range []struct {
			mirror    string
			serveSite string
		}{
			{"mirror.example", "true"},
			{"mirror.example", "false"},
			{"hk.gizlet.io", "true"},
		} {
			cfg := renderNginxConfig(t, mode.mirror, "SERVE_SITE="+mode.serveSite)
			server := extractMirrorHTTPSServer(t, cfg, mode.mirror)
			loc := extractNginxBlock(t, server, "location / {")
			if !strings.Contains(loc, "sub_filter_types application/json") || !strings.Contains(loc, "sub_filter_once off;") {
				t.Fatalf("location / missing json sub_filter settings (%+v):\n%s", mode, loc)
			}
			var pairs []string
			for _, line := range strings.Split(loc, "\n") {
				if m := subFilterRe.FindStringSubmatch(line); m != nil {
					pairs = append(pairs, m[1], m[2])
				}
			}
			replacer := strings.NewReplacer(pairs...)

			installJSON := fmt.Sprintf(
				`{"repo":"gizlet.io/alice/sky-merchant","id":"io.gizlet.sky-merchant","tag":"v0.1.0-dev.5","package":{"file":"io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl","sha256":"%s","url":"https://gizlet.io/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"common","file":"io.gizlet.sky-merchant-assets-common.gzla","mount":"assets","size":131596288,"sha256":"%s","url":"https://gizlet.io/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=%s"}]}}`,
				pkgSHA, pkgSHA, assetSHA, assetSHA,
			)
			var installOut struct {
				Repo    string `json:"repo"`
				Package struct {
					URL    string `json:"url"`
					Assets []struct {
						URL string `json:"url"`
					} `json:"assets"`
				} `json:"package"`
			}
			if err := json.Unmarshal([]byte(replacer.Replace(installJSON)), &installOut); err != nil {
				t.Fatalf("unmarshal rewritten install JSON (%+v): %v", mode, err)
			}
			if installOut.Repo != "gizlet.io/alice/sky-merchant" {
				t.Errorf("install bare repo key mutated (%+v): got %q", mode, installOut.Repo)
			}
			wantPkgURL := fmt.Sprintf("https://%s/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s", mode.mirror, pkgSHA)
			wantAssetURL := fmt.Sprintf("https://%s/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=%s", mode.mirror, assetSHA)
			if installOut.Package.URL != wantPkgURL {
				t.Errorf("install package.url (%+v) = %q, want %q", mode, installOut.Package.URL, wantPkgURL)
			}
			if len(installOut.Package.Assets) != 1 || installOut.Package.Assets[0].URL != wantAssetURL {
				t.Errorf("install package.assets[0].url (%+v) = %+v, want %q", mode, installOut.Package.Assets, wantAssetURL)
			}

			updatesJSON := fmt.Sprintf(
				`{"gizlets":[{"repo":"gizlet.io/alice/sky-merchant","status":"update","package":{"url":"https://gizlet.io/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-0.1.0-dev.5-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"common","url":"https://gizlet.io/assets/gizlet.io/alice/sky-merchant/v0.1.0-dev.5/io.gizlet.sky-merchant-assets-common.gzla?sha256=%s"}]}},{"repo":"github.com/fixture/app","status":"update","package":{"url":"https://gizlet.io/assets/github.com/fixture/app/v1.0.0/app.gzl?sha256=%s","assets":[{"name":"common","url":"https://gizlet.io/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=%s"}]}}]}`,
				pkgSHA, assetSHA, pkgSHA, assetSHA,
			)
			var updatesOut struct {
				Gizlets []struct {
					Repo    string `json:"repo"`
					Package struct {
						URL    string `json:"url"`
						Assets []struct {
							URL string `json:"url"`
						} `json:"assets"`
					} `json:"package"`
				} `json:"gizlets"`
			}
			if err := json.Unmarshal([]byte(replacer.Replace(updatesJSON)), &updatesOut); err != nil {
				t.Fatalf("unmarshal rewritten updates JSON (%+v): %v", mode, err)
			}
			if len(updatesOut.Gizlets) != 2 {
				t.Fatalf("updates gizlets count = %d, want 2", len(updatesOut.Gizlets))
			}
			if updatesOut.Gizlets[0].Repo != "gizlet.io/alice/sky-merchant" ||
				updatesOut.Gizlets[0].Package.URL != wantPkgURL ||
				updatesOut.Gizlets[0].Package.Assets[0].URL != wantAssetURL {
				t.Errorf("updates hosted entry mismatch (%+v): %+v", mode, updatesOut.Gizlets[0])
			}
			wantGHAssetURL := fmt.Sprintf("https://%s/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=%s", mode.mirror, assetSHA)
			if updatesOut.Gizlets[1].Repo != "github.com/fixture/app" ||
				updatesOut.Gizlets[1].Package.Assets[0].URL != wantGHAssetURL {
				t.Errorf("updates github entry mismatch (%+v): %+v", mode, updatesOut.Gizlets[1])
			}
		}
	})

	t.Run("multipart_blob_part_upload_16mib", func(t *testing.T) {
		cfg := renderNginxConfig(t, "mirror.example")
		server := extractMirrorHTTPSServer(t, cfg, "mirror.example")
		loc := extractNginxBlock(t, server, "location ~ ^/api/v1/gizlets/")
		firstLine := strings.TrimSpace(strings.SplitN(loc, "\n", 2)[0])
		headerRe := regexp.MustCompile(`^location\s+~\s+(\S+)\s*\{$`)
		m := headerRe.FindStringSubmatch(firstLine)
		if m == nil {
			t.Fatalf("unexpected blob location header: %q", firstLine)
		}
		blobRe := regexp.MustCompile(m[1])

		sizeRe := regexp.MustCompile(`client_max_body_size\s+([0-9]+)m;`)
		sizeMatch := sizeRe.FindStringSubmatch(loc)
		if sizeMatch == nil {
			t.Fatalf("missing client_max_body_size in blob location:\n%s", loc)
		}
		limitMiB, err := strconv.Atoi(sizeMatch[1])
		if err != nil || limitMiB < 16 {
			t.Fatalf("blob upload limit = %q MiB, want >= 16 MiB", sizeMatch[1])
		}
		if !strings.Contains(loc, "proxy_request_buffering off;") || !strings.Contains(loc, "proxy_buffering off;") {
			t.Fatalf("blob upload location must disable request/response buffering:\n%s", loc)
		}

		for _, path := range []string{
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/builds/5/blobs/" + assetSHA + "/1",
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/builds/5/blobs/" + assetSHA + "/8",
			"/api/v1/gizlets/github.com/fixture/app/builds/53/blobs/" + assetSHA + "/1",
			"/api/v1/gizlets/github.com/fixture/app/builds/53/blobs/" + assetSHA + "/8",
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/blobs/" + assetSHA + "/1",
			"/api/v1/gizlets/github.com/fixture/app/blobs/" + assetSHA + "/1",
		} {
			if !blobRe.MatchString(path) {
				t.Errorf("blob upload location regex did not match %q", path)
			}
		}
		for _, path := range []string{
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/builds",
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/builds/5/packages",
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/builds/5/submit",
			"/api/v1/gizlets/gizlet.io/alice/sky-merchant/install",
		} {
			if blobRe.MatchString(path) {
				t.Errorf("blob upload location regex unexpectedly matched non-blob path %q", path)
			}
		}
	})
}

func extractSubFilterReplacer(t *testing.T, loc string) *strings.Replacer {
	t.Helper()
	if !strings.Contains(loc, "sub_filter_types application/json") || !strings.Contains(loc, "sub_filter_once off;") {
		t.Fatalf("location / missing json sub_filter settings:\n%s", loc)
	}
	subFilterRe := regexp.MustCompile(`^\s*sub_filter\s+"([^"]+)"\s+"([^"]+)";\s*$`)
	var pairs []string
	for _, line := range strings.Split(loc, "\n") {
		if m := subFilterRe.FindStringSubmatch(line); m != nil {
			pairs = append(pairs, m[1], m[2])
		}
	}
	if len(pairs) == 0 {
		t.Fatalf("no sub_filter directives found in:\n%s", loc)
	}
	return strings.NewReplacer(pairs...)
}

func TestNginxConfigSchema5(t *testing.T) {
	const (
		pkgSHA = "4f8a190c42e8b1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e431901c"
		dlcSHA = "9c4e18b0a12d1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e43127f02"
		texSHA = "7b2d18b0a12d1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e4312aa11"
	)

	t.Run("asset_rules_passthrough_config", func(t *testing.T) {
		modes := []struct {
			mirror   string
			extraEnv []string
		}{
			{"mirror.example", []string{"SERVE_SITE=true", "CACHE_ENABLED=true"}},
			{"mirror.example", []string{"SERVE_SITE=false", "CACHE_ENABLED=false"}},
			{"hk.gizlet.io", []string{"SERVE_SITE=true", "CACHE_ENABLED=true"}},
			{"mirror.example", []string{"SERVE_SITE=true", "CACHE_ENABLED=false", "DOWNLOAD_CDN_DOMAIN=downloads.example"}},
		}
		for _, mode := range modes {
			cfg := renderNginxConfig(t, mode.mirror, mode.extraEnv...)
			server := extractMirrorHTTPSServer(t, cfg, mode.mirror)
			loc := extractNginxBlock(t, server, "location = /api/v1/asset-rules.json {")
			if !strings.Contains(loc, "proxy_pass https://gizlet_mirror_site;") {
				t.Fatalf("asset-rules location missing proxy_pass (%+v):\n%s", mode, loc)
			}
			if strings.Contains(loc, "sub_filter") {
				t.Fatalf("asset-rules location must not enable sub_filter (would strip ETag) (%+v):\n%s", mode, loc)
			}
			if strings.Contains(loc, "proxy_set_header") {
				t.Fatalf("asset-rules location must inherit server proxy_set_header directives (%+v):\n%s", mode, loc)
			}
			if strings.Contains(loc, "proxy_cache") {
				t.Fatalf("asset-rules location must not use download proxy_cache (%+v):\n%s", mode, loc)
			}
			for _, want := range []string{"gzip on;", "gzip_vary on;", "gzip_proxied any;", "application/json"} {
				if !strings.Contains(server, want) {
					t.Fatalf("mirror server block missing %q (%+v)", want, mode)
				}
			}
		}

		// Verify SERVE_SITE=false map still admits /api/v1/asset-rules.json, install, and updates.
		cfg := renderNginxConfig(t, "mirror.example", "SERVE_SITE=false")
		serveMap := extractNginxBlock(t, cfg, `map "false:$uri" $gizlet_serve_site`)
		allowRe := regexp.MustCompile(`^\s*~(\S+)\s+1;\s*$`)
		var apiAllow *regexp.Regexp
		for _, line := range strings.Split(serveMap, "\n") {
			if m := allowRe.FindStringSubmatch(line); m != nil {
				apiAllow = regexp.MustCompile(m[1])
				break
			}
		}
		if apiAllow == nil {
			t.Fatalf("SERVE_SITE=false allow regex not found in:\n%s", serveMap)
		}
		for _, uri := range []string{
			"/api/v1/asset-rules.json",
			"/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install",
			"/api/v1/gizlets/gizlet.io/gizlet/castlevania-aria-of-sorrow/install",
			"/api/v1/updates",
		} {
			if !apiAllow.MatchString("false:" + uri) {
				t.Errorf("SERVE_SITE=false map rejected %q", uri)
			}
		}
	})

	t.Run("schema5_install_split2_rewriting", func(t *testing.T) {
		for _, mode := range []struct {
			mirror    string
			serveSite string
		}{
			{"mirror.example", "true"},
			{"mirror.example", "false"},
			{"hk.gizlet.io", "true"},
		} {
			cfg := renderNginxConfig(t, mode.mirror, "SERVE_SITE="+mode.serveSite)
			server := extractMirrorHTTPSServer(t, cfg, mode.mirror)
			replacer := extractSubFilterReplacer(t, extractNginxBlock(t, server, "location / {"))

			// 1) GitHub PortMaster shell with unhosted required dir (download: false) + optional DLC .gzla + hybrid hosted/detect .gzla.
			pmInstallJSON := fmt.Sprintf(
				`{"repo":"github.com/gizlet/pm-gta-sa","id":"io.gizlet.pm-gta-sa","version":"0.1.0","tag":"v0.1.0","package":{"file":"io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl","target":"aarch64-unknown-linux-gnu","tier":"lite","entry":"port.sh","size":14820352,"sha256":"%s","url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"gamedata","title":"GTA: San Andreas Data","titles":{"zh-CN":"圣安地列斯游戏数据"},"kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa","gtasa_zh","GTA San Andreas"],"files":["libGTASA.so","CINFO.BIN","assets/Fonts/GTALICENSE-REGULAR.TTF"]}]},{"name":"zh-patch","title":"Simplified Chinese UI Pack","titles":{"zh-CN":"简体中文界面扩展包"},"kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":12582912,"sha256":"%s","url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s"},{"name":"hd-tex","title":"HD Texture Pack","kind":"dir","mount":"patches/hd","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-hd-tex.gzla","size":4194304,"sha256":"%s","url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-hd-tex.gzla?sha256=%s","detect":[{"dirs":["gtasa_hd"],"files":["textures.txd"]}]}]},"runtimes":["github.com/gizlet/runtime-pm"]}`,
				pkgSHA, pkgSHA, dlcSHA, dlcSHA, texSHA, texSHA,
			)
			rewritten := replacer.Replace(pmInstallJSON)
			if strings.Contains(rewritten, "https://gizlet.io/") && mode.mirror != "gizlet.io" {
				t.Fatalf("origin URL leaked in rewritten Schema 5 pm install (%+v): %s", mode, rewritten)
			}
			var pmOut struct {
				Repo     string   `json:"repo"`
				Runtimes []string `json:"runtimes"`
				Package  struct {
					URL    string           `json:"url"`
					Assets []map[string]any `json:"assets"`
				} `json:"package"`
			}
			if err := json.Unmarshal([]byte(rewritten), &pmOut); err != nil {
				t.Fatalf("unmarshal rewritten pm install JSON (%+v): %v", mode, err)
			}
			if pmOut.Repo != "github.com/gizlet/pm-gta-sa" {
				t.Errorf("pm repo mutated (%+v): %q", mode, pmOut.Repo)
			}
			wantPkgURL := fmt.Sprintf("https://%s/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s", mode.mirror, pkgSHA)
			if pmOut.Package.URL != wantPkgURL {
				t.Errorf("pm package.url (%+v) = %q, want %q", mode, pmOut.Package.URL, wantPkgURL)
			}
			if len(pmOut.Package.Assets) != 3 {
				t.Fatalf("pm assets len = %d, want 3", len(pmOut.Package.Assets))
			}
			gamedata := pmOut.Package.Assets[0]
			if gamedata["name"] != "gamedata" || gamedata["download"] != false || gamedata["required"] != true || gamedata["kind"] != "dir" || gamedata["mount"] != "" {
				t.Errorf("gamedata slot mutated (%+v): %#v", mode, gamedata)
			}
			for _, omitted := range []string{"url", "file", "size", "sha256"} {
				if _, exists := gamedata[omitted]; exists {
					t.Errorf("download:false slot unexpectedly has key %q (%+v)", omitted, mode)
				}
			}
			if _, ok := gamedata["detect"]; !ok {
				t.Errorf("gamedata slot missing detect rules (%+v)", mode)
			}
			wantDLCURL := fmt.Sprintf("https://%s/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s", mode.mirror, dlcSHA)
			if pmOut.Package.Assets[1]["url"] != wantDLCURL || pmOut.Package.Assets[1]["download"] != true || pmOut.Package.Assets[1]["required"] != false {
				t.Errorf("optional DLC slot mismatch (%+v): %#v", mode, pmOut.Package.Assets[1])
			}
			wantTexURL := fmt.Sprintf("https://%s/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-hd-tex.gzla?sha256=%s", mode.mirror, texSHA)
			if pmOut.Package.Assets[2]["url"] != wantTexURL || pmOut.Package.Assets[2]["detect"] == nil {
				t.Errorf("hybrid hosted+detect DLC slot mismatch (%+v): %#v", mode, pmOut.Package.Assets[2])
			}

			// 2) Hosted gizlet.io ROM shell (kind: "file", download: false) + optional DLC .gzla.
			romInstallJSON := fmt.Sprintf(
				`{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","id":"io.gizlet.s.castlevania-aria-of-sorrow","version":"0.1.0","tag":"v0.1.0","package":{"file":"io.gizlet.s.castlevania-aria-of-sorrow-0.1.0-aarch64-unknown-linux-gnu-lite.gzl","target":"aarch64-unknown-linux-gnu","tier":"lite","entry":"rom/castlevania-aria-of-sorrow.gba","size":49152,"sha256":"%s","url":"https://gizlet.io/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"rom","title":"GBA ROM","titles":{"zh-CN":"GBA 游戏 ROM"},"kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true,"detect":[{"extensions":[".gba"],"checks":[{"offset":160,"equals":"CASTLEVANIA2"},{"offset":172,"equals":["A2CE","A2CJ","A2CP"]}]}]},{"name":"manual","title":"Digital Manual","kind":"dir","mount":"manual","download":true,"required":false,"file":"io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla","size":1048576,"sha256":"%s","url":"https://gizlet.io/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla?sha256=%s"}]},"runtimes":["github.com/gizlet/runtime-rag"]}`,
				pkgSHA, pkgSHA, dlcSHA, dlcSHA,
			)
			rewrittenROM := replacer.Replace(romInstallJSON)
			if strings.Contains(rewrittenROM, "https://gizlet.io/") {
				t.Fatalf("origin URL leaked in rewritten Schema 5 rom install (%+v): %s", mode, rewrittenROM)
			}
			var romOut struct {
				Repo    string `json:"repo"`
				Package struct {
					URL    string           `json:"url"`
					Assets []map[string]any `json:"assets"`
				} `json:"package"`
			}
			if err := json.Unmarshal([]byte(rewrittenROM), &romOut); err != nil {
				t.Fatalf("unmarshal rewritten rom install JSON (%+v): %v", mode, err)
			}
			if romOut.Repo != "gizlet.io/gizlet/castlevania-aria-of-sorrow" {
				t.Errorf("hosted rom bare repo key mutated (%+v): %q", mode, romOut.Repo)
			}
			wantROMPkgURL := fmt.Sprintf("https://%s/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s", mode.mirror, pkgSHA)
			wantManualURL := fmt.Sprintf("https://%s/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla?sha256=%s", mode.mirror, dlcSHA)
			if romOut.Package.URL != wantROMPkgURL {
				t.Errorf("rom package.url (%+v) = %q, want %q", mode, romOut.Package.URL, wantROMPkgURL)
			}
			if len(romOut.Package.Assets) != 2 || romOut.Package.Assets[0]["kind"] != "file" || romOut.Package.Assets[0]["download"] != false {
				t.Errorf("rom file slot mismatch (%+v): %#v", mode, romOut.Package.Assets)
			}
			if _, hasURL := romOut.Package.Assets[0]["url"]; hasURL {
				t.Errorf("download:false file slot unexpectedly has url (%+v)", mode)
			}
			if romOut.Package.Assets[1]["url"] != wantManualURL {
				t.Errorf("hosted rom optional DLC url (%+v) = %#v, want %q", mode, romOut.Package.Assets[1]["url"], wantManualURL)
			}
		}
	})

	t.Run("schema5_updates_split2_rewriting", func(t *testing.T) {
		for _, mode := range []struct {
			mirror    string
			serveSite string
		}{
			{"mirror.example", "true"},
			{"mirror.example", "false"},
			{"hk.gizlet.io", "true"},
		} {
			cfg := renderNginxConfig(t, mode.mirror, "SERVE_SITE="+mode.serveSite)
			server := extractMirrorHTTPSServer(t, cfg, mode.mirror)
			replacer := extractSubFilterReplacer(t, extractNginxBlock(t, server, "location / {"))

			updatesJSON := fmt.Sprintf(
				`{"gizlets":[{"repo":"github.com/gizlet/pm-gta-sa","status":"update","device_icon_url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png","package":{"url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"gamedata","kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa_zh"],"files":["libGTASA.so"]}]},{"name":"zh-patch","kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":12582912,"sha256":"%s","url":"https://gizlet.io/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s"}]}},{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","status":"update","device_icon_url":"https://gizlet.io/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/icon.png","package":{"url":"https://gizlet.io/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/rom-shell.gzl?sha256=%s","assets":[{"name":"rom","kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true,"detect":[{"extensions":[".gba"]}]}]}},{"repo":"github.com/gizlet/future","status":"launcher_upgrade_required","version":"0.2.0"}]}`,
				pkgSHA, dlcSHA, dlcSHA, pkgSHA,
			)
			rewritten := replacer.Replace(updatesJSON)
			if strings.Contains(rewritten, "https://gizlet.io/") {
				t.Fatalf("origin URL leaked in rewritten Schema 5 updates (%+v): %s", mode, rewritten)
			}
			var out struct {
				Gizlets []struct {
					Repo          string `json:"repo"`
					Status        string `json:"status"`
					DeviceIconURL string `json:"device_icon_url"`
					Package       *struct {
						URL    string           `json:"url"`
						Assets []map[string]any `json:"assets"`
					} `json:"package"`
				} `json:"gizlets"`
			}
			if err := json.Unmarshal([]byte(rewritten), &out); err != nil {
				t.Fatalf("unmarshal rewritten Schema 5 updates (%+v): %v", mode, err)
			}
			if len(out.Gizlets) != 3 {
				t.Fatalf("updates count = %d, want 3", len(out.Gizlets))
			}
			g0 := out.Gizlets[0]
			wantPMDLC := fmt.Sprintf("https://%s/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s", mode.mirror, dlcSHA)
			if g0.Repo != "github.com/gizlet/pm-gta-sa" ||
				g0.DeviceIconURL != fmt.Sprintf("https://%s/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png", mode.mirror) ||
				g0.Package == nil || len(g0.Package.Assets) != 2 ||
				g0.Package.Assets[0]["download"] != false || g0.Package.Assets[0]["url"] != nil ||
				g0.Package.Assets[1]["url"] != wantPMDLC {
				t.Errorf("updates[0] mismatch (%+v): %+v", mode, g0)
			}
			g1 := out.Gizlets[1]
			if g1.Repo != "gizlet.io/gizlet/castlevania-aria-of-sorrow" ||
				g1.DeviceIconURL != fmt.Sprintf("https://%s/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/icon.png", mode.mirror) ||
				g1.Package == nil || len(g1.Package.Assets) != 1 ||
				g1.Package.Assets[0]["kind"] != "file" || g1.Package.Assets[0]["url"] != nil {
				t.Errorf("updates[1] mismatch (%+v): %+v", mode, g1)
			}
			if out.Gizlets[2].Status != "launcher_upgrade_required" {
				t.Errorf("updates[2] status = %q, want launcher_upgrade_required", out.Gizlets[2].Status)
			}
		}
	})

	t.Run("schema5_optional_dlc_cdn_redirect", func(t *testing.T) {
		cfg := renderNginxConfig(t, "mirror.example", "CACHE_ENABLED=false", "DOWNLOAD_CDN_DOMAIN=downloads.example")
		eligibleBlock := extractNginxBlock(t, cfg, "map $request_uri $gizlet_cdn_eligible")
		regexRuleRe := regexp.MustCompile(`^\s*"~([^"]+)"\s+(\S+);\s*$`)
		var patterns []*regexp.Regexp
		for _, line := range strings.Split(eligibleBlock, "\n") {
			if m := regexRuleRe.FindStringSubmatch(line); m != nil && m[2] == "1" {
				patterns = append(patterns, regexp.MustCompile(m[1]))
			}
		}
		matches := func(uri string) bool {
			for _, re := range patterns {
				if re.MatchString(uri) {
					return true
				}
			}
			return false
		}
		for _, uri := range []string{
			"/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=" + dlcSHA,
			"/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-assets-hd_pack.v2.gzla?sha256=" + texSHA,
		} {
			if !matches(uri) {
				t.Errorf("expected Schema 5 optional DLC %q to be CDN redirect eligible", uri)
			}
		}
		for _, uri := range []string{
			"/api/v1/asset-rules.json",
			"/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install?target=aarch64-unknown-linux-gnu&tier=lite&split=2",
			"/api/v1/updates",
		} {
			if matches(uri) {
				t.Errorf("API path %q must never be CDN redirect eligible", uri)
			}
		}
	})
}

func checkNginxVersionAtLeast(t *testing.T, bin string, wantMajor, wantMinor, wantPatch int) (bool, string) {
	t.Helper()
	out, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		return false, string(out)
	}
	re := regexp.MustCompile(`nginx/([0-9]+)\.([0-9]+)\.([0-9]+)`)
	m := re.FindSubmatch(out)
	if m == nil {
		return false, string(out)
	}
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	patch, _ := strconv.Atoi(string(m[3]))
	if major != wantMajor {
		return major > wantMajor, string(out)
	}
	if minor != wantMinor {
		return minor > wantMinor, string(out)
	}
	return patch >= wantPatch, string(out)
}

func generateTestCert(t *testing.T, dir string, hosts []string) (certPath, keyPath string, tlsCert tls.Certificate, rootPool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: hosts[0]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              hosts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load TLS key pair: %v", err)
	}
	rootPool = x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to parse generated cert PEM")
	}
	return certPath, keyPath, tlsCert, rootPool
}

// startLocalDNS starts a minimal UDP DNS server answering A queries for targetHost with 127.0.0.1.
func startLocalDNS(t *testing.T, targetHost string) (addr string) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP DNS: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	wantName := strings.TrimSuffix(strings.ToLower(targetHost), ".")

	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			// Parse single QNAME starting at byte 12.
			pos := 12
			var labels []string
			for pos < n {
				length := int(req[pos])
				pos++
				if length == 0 {
					break
				}
				if pos+length > n {
					pos = n + 1
					break
				}
				labels = append(labels, strings.ToLower(string(req[pos:pos+length])))
				pos += length
			}
			if pos+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(req[pos : pos+2])
			qclass := binary.BigEndian.Uint16(req[pos+2 : pos+4])
			qEnd := pos + 4
			qname := strings.Join(labels, ".")

			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, req[:qEnd]...)
			// Set QR=1, AA=1, copy RD, RA=1, RCODE=0.
			resp[2] = 0x84 | (req[2] & 0x01)
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
			binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT
			binary.BigEndian.PutUint16(resp[8:10], 0)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			if qname == wantName && qtype == 1 && qclass == 1 {
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				resp = append(resp,
					0xc0, 0x0c, // pointer to QNAME at offset 12
					0x00, 0x01, // TYPE A
					0x00, 0x01, // CLASS IN
					0x00, 0x00, 0x00, 0x3c, // TTL 60s
					0x00, 0x04, // RDLENGTH 4
					127, 0, 0, 1,
				)
			}
			_, _ = conn.WriteTo(resp, peer)
		}
	}()
	return conn.LocalAddr().String()
}

func reserveDualStackPorts(t *testing.T, count int) []int {
	t.Helper()
	var held []net.Listener
	defer func() {
		for _, l := range held {
			_ = l.Close()
		}
	}()
	ports := make([]int, 0, count)
	for len(ports) < count {
		found := false
		for range 32 {
			l4, err := net.Listen("tcp4", "0.0.0.0:0")
			if err != nil {
				t.Fatalf("reserve tcp4 port: %v", err)
			}
			port := l4.Addr().(*net.TCPAddr).Port
			l6, err6 := net.Listen("tcp6", fmt.Sprintf("[::]:%d", port))
			if err6 == nil {
				held = append(held, l4, l6)
				ports = append(ports, port)
				found = true
				break
			}
			_ = l4.Close()
		}
		if !found {
			t.Fatal("failed to reserve free dual-stack TCP port")
		}
	}
	return ports
}

func etagWeakMatch(headerVal, strongETag string) bool {
	want := strings.TrimPrefix(strings.TrimSpace(strongETag), "W/")
	for _, part := range strings.Split(headerVal, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		if strings.TrimPrefix(cand, "W/") == want {
			return true
		}
	}
	return false
}

func TestNginxLiveSchema5(t *testing.T) {
	nginxBin, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx not found in PATH; live nginx tests run in tests/native-nginx.sh")
	}
	ok, verOut := checkNginxVersionAtLeast(t, nginxBin, 1, 27, 3)
	if !ok {
		t.Skipf("nginx >= 1.27.3 required for upstream resolve; got: %s", strings.TrimSpace(verOut))
	}

	const (
		rulesETag = `"asset-rules-schema5-v1"`
		pkgSHA    = "4f8a190c42e8b1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e431901c"
		dlcSHA    = "9c4e18b0a12d1f0d7a95c0137e4a6d8b41c2e7f9045a11c08d6b2f7e43127f02"
	)
	const rulesPayload = `{"schema":1,"generated_at":"2026-12-17T00:00:00Z","entries":[{"repo":"github.com/gizlet/pm-gta-sa","id":"io.gizlet.pm-gta-sa","name":"Grand Theft Auto: San Andreas","names":{"zh-CN":"侠盗猎车手：圣安地列斯"},"asset":"gamedata","kind":"dir","mount":"","required":true,"download":false,"detect":[{"dirs":["gtasa","gtasa_zh","GTA San Andreas"],"files":["libGTASA.so","CINFO.BIN","assets/Fonts/GTALICENSE-REGULAR.TTF"]}]},{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","id":"io.gizlet.s.castlevania-aria-of-sorrow","name":"Castlevania: Aria of Sorrow","names":{"zh-CN":"恶魔城：晓月圆舞曲"},"asset":"rom","kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","required":true,"download":false,"detect":[{"extensions":[".gba"],"checks":[{"offset":160,"equals":"CASTLEVANIA2"},{"offset":172,"equals":["A2CE","A2CJ","A2CP"]}]}]}]}`

	work := t.TempDir()
	certPath, keyPath, tlsCert, rootPool := generateTestCert(t, work, []string{"mirror.test", "www.mirror.test", "origin.test", "hk.origin.test"})
	dnsAddr := startLocalDNS(t, "origin.test")

	var lastUpdatesSplit atomic.Int64
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Client-IP", r.Header.Get("X-Gizlet-Client-IP"))
		w.Header().Set("X-Seen-Forwarded-Host", r.Header.Get("X-Forwarded-Host"))

		switch r.URL.Path {
		case "/api/v1/asset-rules.json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", rulesETag)
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			if inm := r.Header.Get("If-None-Match"); inm != "" && etagWeakMatch(inm, rulesETag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(rulesPayload)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, rulesPayload)
			}

		case "/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Seen-Query", r.URL.RawQuery)
			if r.URL.Query().Get("split") != "2" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":{"code":"launcher_upgrade_required","message":"upgrade Gizlet Launcher for Schema 5"}}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w,
				`{"repo":"github.com/gizlet/pm-gta-sa","id":"io.gizlet.pm-gta-sa","version":"0.1.0","tag":"v0.1.0","package":{"file":"io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl","target":"aarch64-unknown-linux-gnu","tier":"lite","entry":"port.sh","size":14820352,"sha256":"%s","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"gamedata","title":"GTA: San Andreas Data","titles":{"zh-CN":"圣安地列斯游戏数据"},"kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa","gtasa_zh","GTA San Andreas"],"files":["libGTASA.so","CINFO.BIN","assets/Fonts/GTALICENSE-REGULAR.TTF"]}]},{"name":"zh-patch","title":"Simplified Chinese UI Pack","titles":{"zh-CN":"简体中文界面扩展包"},"kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":12582912,"sha256":"%s","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s"}]},"runtimes":["github.com/gizlet/runtime-pm"]}`,
				pkgSHA, pkgSHA, dlcSHA, dlcSHA,
			)

		case "/api/v1/gizlets/gizlet.io/gizlet/castlevania-aria-of-sorrow/install":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Query().Get("split") != "2" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":{"code":"launcher_upgrade_required","message":"upgrade Gizlet Launcher for Schema 5"}}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w,
				`{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","id":"io.gizlet.s.castlevania-aria-of-sorrow","version":"0.1.0","tag":"v0.1.0","package":{"file":"io.gizlet.s.castlevania-aria-of-sorrow-0.1.0-aarch64-unknown-linux-gnu-lite.gzl","target":"aarch64-unknown-linux-gnu","tier":"lite","entry":"rom/castlevania-aria-of-sorrow.gba","size":49152,"sha256":"%s","url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"rom","title":"GBA ROM","titles":{"zh-CN":"GBA 游戏 ROM"},"kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true,"detect":[{"extensions":[".gba"],"checks":[{"offset":160,"equals":"CASTLEVANIA2"},{"offset":172,"equals":["A2CE","A2CJ","A2CP"]}]}]},{"name":"manual","title":"Digital Manual","kind":"dir","mount":"manual","download":true,"required":false,"file":"io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla","size":1048576,"sha256":"%s","url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla?sha256=%s"}]},"runtimes":["github.com/gizlet/runtime-rag"]}`,
				pkgSHA, pkgSHA, dlcSHA, dlcSHA,
			)

		case "/api/v1/updates":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			var reqBody struct {
				Target string `json:"target"`
				Tier   string `json:"tier"`
				Split  int    `json:"split"`
			}
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			lastUpdatesSplit.Store(int64(reqBody.Split))
			if reqBody.Split != 2 {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"gizlets":[{"repo":"github.com/gizlet/pm-gta-sa","status":"launcher_upgrade_required","version":"0.1.0"}]}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w,
				`{"gizlets":[{"repo":"github.com/gizlet/pm-gta-sa","status":"update","device_icon_url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png","package":{"url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=%s","assets":[{"name":"gamedata","kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa_zh"],"files":["libGTASA.so"]}]},{"name":"zh-patch","kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":12582912,"sha256":"%s","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=%s"}]}},{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","status":"update","device_icon_url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/icon.png","package":{"url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/rom-shell.gzl?sha256=%s","assets":[{"name":"rom","kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true,"detect":[{"extensions":[".gba"]}]}]}}]}`,
				pkgSHA, dlcSHA, dlcSHA, pkgSHA,
			)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	origin.StartTLS()
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port

	for _, tc := range []struct {
		name      string
		mirror    string
		serveSite string
	}{
		{"serve_site_true", "mirror.test", "true"},
		{"serve_site_false", "mirror.test", "false"},
		{"subdomain_mirror", "hk.origin.test", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runDir := filepath.Join(work, "run-"+tc.name)
			if err := os.MkdirAll(runDir, 0o755); err != nil {
				t.Fatal(err)
			}
			ports := reserveDualStackPorts(t, 2)
			httpPort, httpsPort := ports[0], ports[1]

			mirrorConf := renderNginxConfig(t, tc.mirror,
				"ORIGIN_DOMAIN=origin.test",
				"SERVE_SITE="+tc.serveSite,
				"CACHE_ENABLED=false",
				"SSL_CERT="+certPath,
				"SSL_KEY="+keyPath,
				"CA_BUNDLE="+certPath,
				"RESOLVER="+dnsAddr,
				"HTTP_PORT="+strconv.Itoa(httpPort),
				"HTTPS_PORT="+strconv.Itoa(httpsPort),
				"ORIGIN_HTTPS_PORT="+strconv.Itoa(originPort),
			)
			mirrorConfPath := filepath.Join(runDir, "mirror.conf")
			if err := os.WriteFile(mirrorConfPath, []byte(mirrorConf), 0o600); err != nil {
				t.Fatal(err)
			}
			mainConf := fmt.Sprintf(`daemon off;
pid %s/nginx.pid;
error_log stderr info;
events {}
http {
    access_log off;
    client_body_temp_path %s/client_temp;
    proxy_temp_path %s/proxy_temp;
    fastcgi_temp_path %s/fastcgi_temp;
    uwsgi_temp_path %s/uwsgi_temp;
    scgi_temp_path %s/scgi_temp;
    include %s;
}
`, runDir, runDir, runDir, runDir, runDir, runDir, mirrorConfPath)
			mainConfPath := filepath.Join(runDir, "nginx.conf")
			if err := os.WriteFile(mainConfPath, []byte(mainConf), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(nginxBin, "-t", "-e", "stderr", "-p", runDir+"/", "-c", mainConfPath).CombinedOutput(); err != nil {
				t.Fatalf("nginx -t failed: %v\n%s", err, out)
			}
			logPath := filepath.Join(runDir, "nginx.log")
			logFile, err := os.Create(logPath)
			if err != nil {
				t.Fatalf("create nginx log: %v", err)
			}
			cmd := exec.Command(nginxBin, "-e", "stderr", "-p", runDir+"/", "-c", mainConfPath)
			cmd.Stdout = logFile
			cmd.Stderr = logFile
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				_ = logFile.Close()
				t.Fatalf("start nginx: %v", err)
			}
			_ = logFile.Close()
			t.Cleanup(func() {
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					<-done
				}
				if t.Failed() {
					if data, err := os.ReadFile(logPath); err == nil {
						t.Logf("nginx logs:\n%s", data)
					}
				}
			})

			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DisableCompression: true,
					TLSClientConfig:    &tls.Config{RootCAs: rootPool, ServerName: tc.mirror},
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", httpsPort))
					},
				},
			}
			defer client.CloseIdleConnections()

			doReq := func(method, path string, headers map[string]string, body io.Reader) (*http.Response, []byte) {
				t.Helper()
				req, err := http.NewRequest(method, "https://"+tc.mirror+path, body)
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s %s failed: %v", method, path, err)
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body %s %s: %v", method, path, err)
				}
				return resp, data
			}

			// Wait for nginx to accept connections.
			ready := false
			for range 50 {
				conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", httpsPort), 100*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					ready = true
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !ready {
				data, _ := os.ReadFile(logPath)
				t.Fatalf("nginx did not listen on %d\n%s", httpsPort, data)
			}

			// 1) GET /api/v1/asset-rules.json (uncompressed): strong ETag, Cache-Control, CORS, forwarding headers, exact payload.
			resp, body := doReq(http.MethodGet, "/api/v1/asset-rules.json", map[string]string{
				"X-Gizlet-Client-IP": "203.0.113.99",
			}, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET asset-rules.json status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get("ETag"); got != rulesETag {
				t.Errorf("ETag = %q, want %q", got, rulesETag)
			}
			if got := resp.Header.Get("Cache-Control"); got != "public, max-age=300" {
				t.Errorf("Cache-Control = %q, want %q", got, "public, max-age=300")
			}
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
				t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
			}
			if got := resp.Header.Get("X-Seen-Client-IP"); got != "127.0.0.1" {
				t.Errorf("X-Seen-Client-IP = %q, want 127.0.0.1", got)
			}
			if got := resp.Header.Get("X-Seen-Forwarded-Host"); got != tc.mirror {
				t.Errorf("X-Seen-Forwarded-Host = %q, want %s", got, tc.mirror)
			}
			if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(rulesPayload)) {
				t.Errorf("Content-Length = %q, want %d", got, len(rulesPayload))
			}
			if string(body) != rulesPayload {
				t.Errorf("asset-rules.json body mismatch:\ngot:  %s\nwant: %s", body, rulesPayload)
			}

			// 2) Conditional GET with matching strong ETag -> 304 Not Modified.
			resp, body = doReq(http.MethodGet, "/api/v1/asset-rules.json", map[string]string{
				"If-None-Match": rulesETag,
			}, nil)
			if resp.StatusCode != http.StatusNotModified || len(body) != 0 ||
				resp.Header.Get("ETag") != rulesETag ||
				resp.Header.Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("conditional GET 304 mismatch: status=%d len=%d headers=%v", resp.StatusCode, len(body), resp.Header)
			}

			// 3) Conditional GET with stale ETag -> 200 OK with full payload.
			resp, body = doReq(http.MethodGet, "/api/v1/asset-rules.json", map[string]string{
				"If-None-Match": `"stale-etag"`,
			}, nil)
			if resp.StatusCode != http.StatusOK || string(body) != rulesPayload || resp.Header.Get("ETag") != rulesETag {
				t.Fatalf("stale If-None-Match failed: status=%d etag=%q", resp.StatusCode, resp.Header.Get("ETag"))
			}

			// 4) GET with Accept-Encoding: gzip -> compressed response, weak ETag, valid payload, and follow-up 304.
			resp, body = doReq(http.MethodGet, "/api/v1/asset-rules.json", map[string]string{
				"Accept-Encoding": "gzip",
			}, nil)
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "gzip" ||
				resp.Header.Get("Cache-Control") != "public, max-age=300" ||
				!strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
				t.Fatalf("gzip asset-rules.json failed: status=%d headers=%v", resp.StatusCode, resp.Header)
			}
			weakETag := resp.Header.Get("ETag")
			if weakETag != "W/"+rulesETag {
				t.Errorf("gzip ETag = %q, want %q", weakETag, "W/"+rulesETag)
			}
			gzr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatalf("gzip reader: %v", err)
			}
			plain, err := io.ReadAll(gzr)
			_ = gzr.Close()
			if err != nil || string(plain) != rulesPayload {
				t.Fatalf("gzip decompressed payload mismatch: err=%v body=%q", err, plain)
			}
			resp, body = doReq(http.MethodGet, "/api/v1/asset-rules.json", map[string]string{
				"Accept-Encoding": "gzip",
				"If-None-Match":   weakETag,
			}, nil)
			if resp.StatusCode != http.StatusNotModified || len(body) != 0 ||
				resp.Header.Get("ETag") != rulesETag ||
				resp.Header.Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("gzip conditional GET 304 failed: status=%d len=%d headers=%v", resp.StatusCode, len(body), resp.Header)
			}

			// 5) HEAD /api/v1/asset-rules.json preserves ETag and Cache-Control.
			resp, body = doReq(http.MethodHead, "/api/v1/asset-rules.json", nil, nil)
			if resp.StatusCode != http.StatusOK || len(body) != 0 ||
				resp.Header.Get("ETag") != rulesETag ||
				resp.Header.Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("HEAD asset-rules.json failed: status=%d len=%d headers=%v", resp.StatusCode, len(body), resp.Header)
			}

			// 6) GET /install?target=...&tier=...&split=2 rewrites hosted .gzl/.gzla URLs and keeps download:false intact.
			resp, body = doReq(http.MethodGet, "/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install?target=aarch64-unknown-linux-gnu&tier=lite&split=2", nil, nil)
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" ||
				resp.Header.Get("X-Seen-Query") != "target=aarch64-unknown-linux-gnu&tier=lite&split=2" {
				t.Fatalf("Schema 5 install?split=2 failed: status=%d headers=%v body=%s", resp.StatusCode, resp.Header, body)
			}
			if bytes.Contains(body, []byte("https://origin.test/")) {
				t.Fatalf("origin host leaked in install?split=2 body: %s", body)
			}
			var inst struct {
				Repo    string `json:"repo"`
				Package struct {
					URL    string           `json:"url"`
					Assets []map[string]any `json:"assets"`
				} `json:"package"`
			}
			if err := json.Unmarshal(body, &inst); err != nil {
				t.Fatalf("unmarshal install?split=2: %v", err)
			}
			wantMirrorBase := "https://" + tc.mirror
			if inst.Repo != "github.com/gizlet/pm-gta-sa" ||
				inst.Package.URL != wantMirrorBase+"/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256="+pkgSHA ||
				len(inst.Package.Assets) != 2 ||
				inst.Package.Assets[0]["download"] != false || inst.Package.Assets[0]["url"] != nil ||
				inst.Package.Assets[1]["download"] != true || inst.Package.Assets[1]["required"] != false ||
				inst.Package.Assets[1]["url"] != wantMirrorBase+"/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256="+dlcSHA {
				t.Fatalf("unexpected Schema 5 install?split=2 JSON: %+v", inst)
			}

			// 7) Older client (split=1) gets 409 launcher_upgrade_required cleanly.
			resp, body = doReq(http.MethodGet, "/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install?target=aarch64-unknown-linux-gnu&tier=lite&split=1", nil, nil)
			if resp.StatusCode != http.StatusConflict || !bytes.Contains(body, []byte(`"launcher_upgrade_required"`)) {
				t.Fatalf("install?split=1 expected 409 launcher_upgrade_required, got %d %s", resp.StatusCode, body)
			}

			// 8) Hosted gizlet.io ROM shell install?split=2 keeps bare repo key untouched and rewrites URLs.
			resp, body = doReq(http.MethodGet, "/api/v1/gizlets/gizlet.io/gizlet/castlevania-aria-of-sorrow/install?target=aarch64-unknown-linux-gnu&tier=lite&split=2", nil, nil)
			if resp.StatusCode != http.StatusOK || bytes.Contains(body, []byte("https://origin.test/")) {
				t.Fatalf("hosted ROM install?split=2 failed: status=%d body=%s", resp.StatusCode, body)
			}
			var romInst struct {
				Repo    string `json:"repo"`
				Package struct {
					URL    string           `json:"url"`
					Assets []map[string]any `json:"assets"`
				} `json:"package"`
			}
			if err := json.Unmarshal(body, &romInst); err != nil {
				t.Fatalf("unmarshal hosted ROM install: %v", err)
			}
			if romInst.Repo != "gizlet.io/gizlet/castlevania-aria-of-sorrow" ||
				!strings.HasPrefix(romInst.Package.URL, wantMirrorBase+"/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/") ||
				len(romInst.Package.Assets) != 2 ||
				romInst.Package.Assets[0]["kind"] != "file" || romInst.Package.Assets[0]["url"] != nil ||
				romInst.Package.Assets[1]["url"] != wantMirrorBase+"/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/io.gizlet.s.castlevania-aria-of-sorrow-assets-manual.gzla?sha256="+dlcSHA {
				t.Fatalf("unexpected hosted ROM install JSON: %+v", romInst)
			}

			// 9) POST /api/v1/updates with "split": 2 reaches origin intact and rewrites Schema 5 URLs.
			lastUpdatesSplit.Store(0)
			updatesReq := `{"target":"aarch64-unknown-linux-gnu","tier":"lite","split":2,"installed":[{"repo":"github.com/gizlet/pm-gta-sa","repository_id":101,"id":"io.gizlet.pm-gta-sa","version":"0.0.1"}]}`
			resp, body = doReq(http.MethodPost, "/api/v1/updates", map[string]string{
				"Content-Type": "application/json",
			}, strings.NewReader(updatesReq))
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || lastUpdatesSplit.Load() != 2 {
				t.Fatalf("POST /api/v1/updates split=2 failed: status=%d seenSplit=%d body=%s", resp.StatusCode, lastUpdatesSplit.Load(), body)
			}
			if bytes.Contains(body, []byte("https://origin.test/")) {
				t.Fatalf("origin host leaked in POST /api/v1/updates body: %s", body)
			}
			var upd struct {
				Gizlets []struct {
					Repo          string `json:"repo"`
					Status        string `json:"status"`
					DeviceIconURL string `json:"device_icon_url"`
					Package       struct {
						URL    string           `json:"url"`
						Assets []map[string]any `json:"assets"`
					} `json:"package"`
				} `json:"gizlets"`
			}
			if err := json.Unmarshal(body, &upd); err != nil {
				t.Fatalf("unmarshal updates response: %v", err)
			}
			if len(upd.Gizlets) != 2 ||
				upd.Gizlets[0].Repo != "github.com/gizlet/pm-gta-sa" ||
				upd.Gizlets[0].DeviceIconURL != wantMirrorBase+"/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png" ||
				upd.Gizlets[0].Package.Assets[0]["download"] != false || upd.Gizlets[0].Package.Assets[0]["url"] != nil ||
				upd.Gizlets[0].Package.Assets[1]["url"] != wantMirrorBase+"/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256="+dlcSHA ||
				upd.Gizlets[1].Repo != "gizlet.io/gizlet/castlevania-aria-of-sorrow" ||
				upd.Gizlets[1].Package.Assets[0]["kind"] != "file" || upd.Gizlets[1].Package.Assets[0]["url"] != nil {
				t.Fatalf("unexpected POST /api/v1/updates JSON: %+v", upd)
			}
		})
	}
}
