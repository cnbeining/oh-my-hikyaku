// Package testutil provides fixtures shared by the client and CLI tests.
package testutil

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

func BuildBinary(t testing.TB, name string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/SukkaW/hikyaku/cmd/"+name).CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, out)
	}
	return bin
}

func StartProcess(t testing.TB, cmd *exec.Cmd, ready func(string) bool) {
	t.Helper()
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started, drained := make(chan error, 1), make(chan struct{})
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-drained
		cmd.Wait()
	})
	go func() {
		defer close(drained)
		scanner := bufio.NewScanner(stderr)
		var last string
		for scanner.Scan() {
			last = scanner.Text()
			if ready(last) {
				started <- nil
				io.Copy(io.Discard, stderr)
				return
			}
		}
		started <- fmt.Errorf("stderr closed before readiness (last line %q, scan error %v)", last, scanner.Err())
	}()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(cmd.Path), err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not become ready", filepath.Base(cmd.Path))
	}
}

func StartConfiguredServer(t testing.TB, args ...string) (addr, pin string) {
	t.Helper()
	bin := BuildBinary(t, "hikyaku-server")
	StartProcess(t, exec.Command(bin, args...), func(line string) bool {
		if _, value, ok := strings.Cut(line, "TLS pin: "); ok {
			pin, _, _ = strings.Cut(value, " ")
		}
		var listening bool
		_, addr, listening = strings.Cut(line, "listening on ")
		return listening
	})
	return addr, pin
}

func StartServer(t testing.TB, psk string) string {
	t.Helper()
	addr, _ := StartConfiguredServer(t, "-listen", "127.0.0.1:0", "-psk", psk)
	return addr
}

func NamedCert(t *testing.T, name string) proxy.ServerTransportConfig {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(kind string, data []byte) string {
		path := filepath.Join(dir, kind+".pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return proxy.ServerTransportConfig{Mode: proxy.TransportTLS, CertFile: write("CERTIFICATE", der), KeyFile: write("PRIVATE KEY", private)}
}
