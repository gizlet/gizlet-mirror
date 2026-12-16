package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
