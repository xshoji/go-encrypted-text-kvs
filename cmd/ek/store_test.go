package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"gopkg.in/yaml.v3"
)

func TestValidateKey(t *testing.T) {
	for _, key := range []string{"API_TOKEN", "_LOCAL", "A1"} {
		if err := validateKey(key); err != nil {
			t.Fatalf("valid key %q: %v", key, err)
		}
	}
	for _, key := range []string{"", "1TOKEN", "api-token", "foo.bar"} {
		if err := validateKey(key); err == nil {
			t.Fatalf("invalid key %q passed", key)
		}
	}
}

func TestValidateValue(t *testing.T) {
	if err := validateValue("foo bar"); err != nil {
		t.Fatal(err)
	}
	if err := validateValue("foo\nbar"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"foo\rbar", "foo\x00bar"} {
		if err := validateValue(value); err == nil {
			t.Fatalf("invalid value %q passed", value)
		}
	}
}

func TestParseSetArgs(t *testing.T) {
	entries, err := parseSetArgs([]string{"A=1", "B=two", "C=a=b", "D="})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B": "two", "C": "a=b", "D": ""}
	if len(entries) != len(want) {
		t.Fatalf("entries = %v", entries)
	}
	for k, v := range want {
		if entries[k] != v {
			t.Fatalf("entries[%q] = %q, want %q", k, entries[k], v)
		}
	}
}

func TestParseSetArgsLegacyForm(t *testing.T) {
	entries, err := parseSetArgs([]string{"KEY", "value=with=equals"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries["KEY"] != "value=with=equals" {
		t.Fatalf("entries = %v", entries)
	}
}

func TestParseSetArgsRejectsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"A=1", "B"},
		{"A=1", "=2"},
		{"A=1", "1B=2"},
		{"A=1", "B=x\r"},
		{"KEY", "VALUE", "EXTRA"},
	} {
		if _, err := parseSetArgs(args); err == nil {
			t.Fatalf("args %q passed", args)
		}
	}
}

func TestFormatEntries(t *testing.T) {
	entries := map[string]string{"B": "2", "A": "1", "C": ""}

	keys := formatEntries(entries, listKeysOnly)
	if got, want := strings.Join(keys, ","), "A,B,C"; got != want {
		t.Fatalf("keys = %q, want %q", got, want)
	}

	withValues := formatEntries(entries, listWithValues)
	if got, want := strings.Join(withValues, ","), "A = 1,B = 2,C = "; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestShellQuote(t *testing.T) {
	got := shellQuote("foo'bar")
	want := `'foo'"'"'bar'`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseGlobalFlagsStopsAtCommand(t *testing.T) {
	filePath, rest, err := parseGlobalFlags([]string{"--file", "store.yaml", "set", "FOO", "--file"})
	if err != nil {
		t.Fatal(err)
	}
	if filePath != "store.yaml" {
		t.Fatalf("filePath = %q", filePath)
	}
	if strings.Join(rest, " ") != "set FOO --file" {
		t.Fatalf("rest = %#v", rest)
	}
}

func TestRandomIDIsUUIDv4(t *testing.T) {
	id, err := randomID()
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !pattern.MatchString(id) {
		t.Fatalf("not uuid v4: %s", id)
	}
}

func TestEncryptDecryptStore(t *testing.T) {
	key, err := randomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	env := &storeEnvelope{Version: 1, Type: "encrypted-text-kvs", KeyID: "test", CreatedAt: now.Format(time.RFC3339)}
	encoded, err := encryptStore(storePlaintext{Entries: map[string]string{"API_TOKEN": "secret"}}, env, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret") {
		t.Fatal("ciphertext contains plaintext value")
	}
	readEnv, err := readEnvelopeBytes(encoded)
	if err != nil {
		t.Fatal(err)
	}
	store, err := decryptStore(readEnv, key)
	if err != nil {
		t.Fatal(err)
	}
	if store.Entries["API_TOKEN"] != "secret" {
		t.Fatalf("unexpected value %q", store.Entries["API_TOKEN"])
	}
	wrong, _ := randomBytes(32)
	if _, err := decryptStore(readEnv, wrong); err == nil {
		t.Fatal("decrypt with wrong key succeeded")
	}
}

func TestEncryptDecryptStoreYAMLPreservesPlaintextBytes(t *testing.T) {
	key, err := randomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	env := &storeEnvelope{Version: 1, Type: "encrypted-text-kvs", KeyID: "test", CreatedAt: now.Format(time.RFC3339)}
	plain := []byte("version: 1\ntype: kvs\nentries:\n  API_TOKEN: secret\n")
	encoded, err := encryptStoreYAML(plain, env, key, now)
	if err != nil {
		t.Fatal(err)
	}
	readEnv, err := readEnvelopeBytes(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decryptStoreYAML(readEnv, key)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}
}

func TestParseStorePlaintextYAMLValidatesEntries(t *testing.T) {
	valid := []byte("version: 1\ntype: kvs\nentries:\n  API_TOKEN: secret\n  EMPTY: \"\"\n")
	store, err := parseStorePlaintextYAML(valid)
	if err != nil {
		t.Fatal(err)
	}
	if store.Entries["EMPTY"] != "" {
		t.Fatal("empty value was not preserved")
	}

	for name, plain := range map[string][]byte{
		"version": []byte("version: 2\ntype: kvs\nentries: {}\n"),
		"type":    []byte("version: 1\ntype: other\nentries: {}\n"),
		"key":     []byte("version: 1\ntype: kvs\nentries:\n  bad-key: value\n"),
		"value":   []byte("version: 1\ntype: kvs\nentries:\n  API_TOKEN: \"bad\\0value\"\n"),
	} {
		if _, err := parseStorePlaintextYAML(plain); err == nil {
			t.Fatalf("invalid %s plaintext passed", name)
		}
	}
}

func TestDecryptStoreRejectsInvalidNonceLength(t *testing.T) {
	key, err := randomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	env := &storeEnvelope{
		Version: 1,
		Type:    "encrypted-text-kvs",
		KeyID:   "test",
		Cipher:  envelopeCipher{Algorithm: "xchacha20poly1305", Nonce: base64.StdEncoding.EncodeToString([]byte("short"))},
		Payload: envelopePayload{Encoding: "base64", Ciphertext: base64.StdEncoding.EncodeToString(make([]byte, chacha20poly1305.Overhead))},
	}
	if _, err := decryptStore(env, key); err == nil {
		t.Fatal("invalid nonce length passed")
	}
}

func TestUnwrapRecoveryKeyRejectsUnsupportedKDFBeforeDerive(t *testing.T) {
	recovery := &recoveryFile{
		Version: 1,
		Type:    "ek-recovery-key",
		KeyID:   "test",
		KDF:     recoveryKDF{Algorithm: "argon2id", Time: 999, MemoryKiB: 1 << 30, Threads: 4, Salt: base64.StdEncoding.EncodeToString(make([]byte, 16))},
		Wrap:    recoveryWrap{Algorithm: "xchacha20poly1305", Nonce: base64.StdEncoding.EncodeToString(make([]byte, chacha20poly1305.NonceSizeX)), Ciphertext: base64.StdEncoding.EncodeToString(make([]byte, chacha20poly1305.Overhead))},
	}
	if _, err := unwrapRecoveryKey(recovery, []byte("passphrase")); err == nil {
		t.Fatal("unsupported KDF params passed")
	}
}

func TestSoftwareKeyWrapUnwrap(t *testing.T) {
	key, err := randomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	file, err := newSoftwareKeyFile("test", key, []byte("correct passphrase"), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	got, err := unwrapSoftwareKey(file, []byte("correct passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(key) {
		t.Fatal("unwrapped key mismatch")
	}
	if _, err := unwrapSoftwareKey(file, []byte("wrong passphrase")); err == nil {
		t.Fatal("wrong passphrase succeeded")
	}
}

func TestSoftwareKeyYAMLDoesNotContainRawDEK(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	file, err := newSoftwareKeyFile("test", key, []byte("correct passphrase"), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := yaml.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), string(key)) || strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(key)) {
		t.Fatal("software key YAML contains raw DEK")
	}
}

func TestReadStoreEnvelopeRejectsInsecurePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.yaml")
	content := []byte("version: 1\ntype: encrypted-text-kvs\nkey_id: test\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readStoreEnvelope(path); err == nil || !strings.Contains(err.Error(), "insecure file permissions") {
		t.Fatalf("expected insecure permissions error, got %v", err)
	}
}

func readEnvelopeBytes(data []byte) (*storeEnvelope, error) {
	var env storeEnvelope
	if err := yaml.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func TestPrintVersion(t *testing.T) {
	var buf bytes.Buffer
	printVersion(&buf)
	got := buf.String()
	want := "ek version " + Version + "\n"
	if got != want {
		t.Fatalf("printVersion = %q, want %q", got, want)
	}
}

func TestPrintUsageIncludesVersion(t *testing.T) {
	var buf bytes.Buffer
	printUsage(&buf)
	got := buf.String()
	if !strings.HasPrefix(got, "ek\n") {
		t.Fatalf("printUsage should start with ek header: %q", got)
	}
	if !strings.Contains(got, "version "+Version+"\n") {
		t.Fatalf("printUsage should contain version line: %q", got)
	}
	if !strings.Contains(got, "ek --version | -v | version") {
		t.Fatalf("printUsage should document version flags: %q", got)
	}
}

func TestRunRoutesVersionFlags(t *testing.T) {
	for _, arg := range []string{"--version", "-v", "version"} {
		t.Run(arg, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			old := os.Stdout
			os.Stdout = w
			defer func() { os.Stdout = old }()

			errCh := make(chan error, 1)
			go func() {
				defer w.Close()
				errCh <- run([]string{arg})
			}()
			out, readErr := io.ReadAll(r)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("run(%q) returned error: %v", arg, err)
			}
			want := "ek version " + Version + "\n"
			if string(out) != want {
				t.Fatalf("run(%q) stdout = %q, want %q", arg, out, want)
			}
		})
	}
}
