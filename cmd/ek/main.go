package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const defaultStoreFile = ".ek.yaml"

// Version is set via -ldflags at build time.
var Version = "0.0.0-dev"

func main() {
	code := 1
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, errUsage) || errors.Is(err, errValidation) {
			code = 2
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(code)
	}
}

var errUsage = errors.New("usage error")
var errValidation = errors.New("validation error")

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }
func (e usageError) Unwrap() error { return errUsage }

type validationError struct{ msg string }

func (e validationError) Error() string { return e.msg }
func (e validationError) Unwrap() error { return errValidation }

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return nil
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printUsage(os.Stdout)
		return nil
	}
	if args[0] == "version" || args[0] == "-v" || args[0] == "--version" {
		printVersion(os.Stdout)
		return nil
	}

	filePath, rest, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return usageError{"command is required"}
	}

	switch rest[0] {
	case "init":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runInit(filePath, rest[1:])
	case "list":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runList(filePath, rest[1:])
	case "get":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runGet(filePath, rest[1:])
	case "set":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runSet(filePath, rest[1:])
	case "mv":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runMove(filePath, rest[1:])
	case "copy":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runCopy(filePath, rest[1:])
	case "unset":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runUnset(filePath, rest[1:])
	case "export-env":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runExportEnv(filePath, rest[1:])
	case "unset-env":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runUnsetEnv(filePath, rest[1:])
	case "destroy":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runDestroy(filePath, rest[1:])
	case "recovery":
		if err := ensureSupportedOS(); err != nil {
			return err
		}
		return runRecovery(filePath, rest[1:])
	default:
		return usageError{fmt.Sprintf("unknown command %q", rest[0])}
	}
}

func parseGlobalFlags(args []string) (string, []string, error) {
	filePath := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--file" {
			if i+1 >= len(args) {
				return "", nil, usageError{"--file requires a path"}
			}
			filePath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--file=") {
			filePath = strings.TrimPrefix(a, "--file=")
			continue
		}
		return filePath, args[i:], nil
	}
	return filePath, nil, nil
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "ek version %s\n", Version)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "ek")
	fmt.Fprintf(w, "version %s\n", Version)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  ek [--file PATH] init")
	fmt.Fprintln(w, "  ek [--file PATH] list [-v|--values]")
	fmt.Fprintln(w, "  ek [--file PATH] get KEY")
	fmt.Fprintln(w, "  ek [--file PATH] set KEY [VALUE]")
	fmt.Fprintln(w, "  ek [--file PATH] set KEY=VALUE [KEY=VALUE ...]")
	fmt.Fprintln(w, "  ek [--file PATH] mv OLD_KEY NEW_KEY")
	fmt.Fprintln(w, "  ek [--file PATH] copy [--ttl DURATION] KEY")
	fmt.Fprintln(w, "  ek [--file PATH] unset KEY...")
	fmt.Fprintln(w, "  ek [--file PATH] export-env [KEY...]")
	fmt.Fprintln(w, "  ek [--file PATH] unset-env")
	fmt.Fprintln(w, "  ek [--file PATH] destroy")
	fmt.Fprintln(w, "  ek [--file PATH] recovery export-key")
	fmt.Fprintln(w, "  ek [--file PATH] recovery import-key")
	fmt.Fprintln(w, "  ek [--file PATH] recovery export-yaml")
	fmt.Fprintln(w, "  ek [--file PATH] recovery export-json")
	fmt.Fprintln(w, "  ek [--file PATH] recovery import-yaml")
	fmt.Fprintln(w, "  ek --version | -v | version")
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func runInit(filePath string, args []string) error {
	fs := newFlagSet("init")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"init does not accept positional arguments"}
	}
	path, err := resolveStorePath(filePath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("already initialized: %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	key, err := randomBytes(32)
	if err != nil {
		return err
	}
	keyID, err := randomID()
	if err != nil {
		return err
	}
	if err := keystoreStore(keyID, key); err != nil {
		return fmt.Errorf("store key in %s: %w", keystoreName(), err)
	}
	now := time.Now().UTC()
	env := &storeEnvelope{Version: 1, Type: "encrypted-text-kvs", KeyID: keyID, CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)}
	encoded, err := encryptStore(storePlaintext{Version: 1, Type: "kvs", Entries: map[string]string{}}, env, key, now)
	if err != nil {
		_ = keystoreDelete(keyID)
		return err
	}
	if err := writeFileAtomic(path, encoded, 0o600); err != nil {
		_ = keystoreDelete(keyID)
		return err
	}
	fmt.Fprintf(os.Stderr, "initialized encrypted store: %s\n", path)
	return nil
}

func runList(filePath string, args []string) error {
	fs := newFlagSet("list")
	var showValues bool
	fs.BoolVar(&showValues, "v", false, "print values as well as keys")
	fs.BoolVar(&showValues, "values", false, "print values as well as keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"list does not accept positional arguments"}
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to list encrypted keys")
	if err != nil {
		return err
	}
	mode := listKeysOnly
	if showValues {
		mode = listWithValues
	}
	for _, line := range formatEntries(store.Entries, mode) {
		fmt.Fprintln(os.Stdout, line)
	}
	return nil
}

func runGet(filePath string, args []string) error {
	if len(args) != 1 {
		return usageError{"get requires KEY"}
	}
	keyName := args[0]
	if err := validateKey(keyName); err != nil {
		return err
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to get encrypted value")
	if err != nil {
		return err
	}
	value, ok := store.Entries[keyName]
	if !ok {
		return fmt.Errorf("key not found: %s", keyName)
	}
	fmt.Fprint(os.Stdout, value)
	return nil
}

func runSet(filePath string, args []string) error {
	entries, err := parseSetArgs(args)
	if err != nil {
		return err
	}
	store, env, key, path, err := loadAuthenticatedStoreForWrite(filePath, "Authenticate to set encrypted value")
	if err != nil {
		return err
	}
	for k, v := range entries {
		store.Entries[k] = v
	}
	encoded, err := encryptStore(store, env, key, time.Now().UTC())
	if err != nil {
		return err
	}
	return writeFileAtomic(path, encoded, 0o600)
}

// parseSetArgs accepts either "KEY [VALUE]" (VALUE falls back to stdin) or
// "KEY=VALUE [KEY=VALUE ...]", which sets many pairs in one authenticated write.
func parseSetArgs(args []string) (map[string]string, error) {
	if len(args) == 0 {
		return nil, usageError{"set requires KEY=VALUE, or KEY and optional VALUE"}
	}

	if strings.Contains(args[0], "=") {
		return parseSetPairs(args)
	}

	if len(args) > 2 {
		return nil, usageError{"set requires KEY=VALUE, or KEY and optional VALUE"}
	}
	keyName := args[0]
	if err := validateKey(keyName); err != nil {
		return nil, err
	}
	var value string
	if len(args) == 2 {
		value = args[1]
	} else {
		content, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, err
		}
		value = string(content)
	}
	if err := validateValue(value); err != nil {
		return nil, err
	}
	return map[string]string{keyName: value}, nil
}

func parseSetPairs(args []string) (map[string]string, error) {
	entries := make(map[string]string, len(args))
	for _, a := range args {
		keyName, value, ok := strings.Cut(a, "=")
		if !ok {
			return nil, usageError{fmt.Sprintf("invalid argument %q: expected KEY=VALUE", a)}
		}
		if err := validateKey(keyName); err != nil {
			return nil, err
		}
		if err := validateValue(value); err != nil {
			return nil, err
		}
		entries[keyName] = value
	}
	return entries, nil
}

func runMove(filePath string, args []string) error {
	if len(args) != 2 {
		return usageError{"mv requires OLD_KEY and NEW_KEY"}
	}
	oldKey := args[0]
	newKey := args[1]
	if err := validateKey(oldKey); err != nil {
		return err
	}
	if err := validateKey(newKey); err != nil {
		return err
	}
	if oldKey == newKey {
		return nil
	}
	store, env, key, path, err := loadAuthenticatedStoreForWrite(filePath, "Authenticate to move encrypted key")
	if err != nil {
		return err
	}
	value, ok := store.Entries[oldKey]
	if !ok {
		return fmt.Errorf("key not found: %s", oldKey)
	}
	if _, ok := store.Entries[newKey]; ok {
		return fmt.Errorf("key already exists: %s", newKey)
	}
	delete(store.Entries, oldKey)
	store.Entries[newKey] = value
	encoded, err := encryptStore(store, env, key, time.Now().UTC())
	if err != nil {
		return err
	}
	return writeFileAtomic(path, encoded, 0o600)
}

func runCopy(filePath string, args []string) error {
	fs := newFlagSet("copy")
	var ttl time.Duration
	fs.DurationVar(&ttl, "ttl", 30*time.Second, "lifetime of the clipboard contents before clearing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"copy requires KEY"}
	}
	keyName := fs.Arg(0)
	if err := validateKey(keyName); err != nil {
		return err
	}
	if ttl <= 0 {
		return validationError{fmt.Sprintf("--ttl must be a positive duration, got %s", ttl)}
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to copy encrypted value")
	if err != nil {
		return err
	}
	value, ok := store.Entries[keyName]
	if !ok {
		return fmt.Errorf("key not found: %s", keyName)
	}
	if err := writeClipboard(value); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "copied to clipboard; will clear in %s\n", ttl)
	clearClipboardAfter(ttl, value)
	return nil
}

func runUnset(filePath string, args []string) error {
	if len(args) == 0 {
		return usageError{"unset requires KEY"}
	}
	for _, k := range args {
		if err := validateKey(k); err != nil {
			return err
		}
	}
	store, env, key, path, err := loadAuthenticatedStoreForWrite(filePath, "Authenticate to unset encrypted value")
	if err != nil {
		return err
	}

	// Check every key before deleting so a missing one leaves the store untouched.
	for _, k := range args {
		if _, ok := store.Entries[k]; !ok {
			return fmt.Errorf("key not found: %s", k)
		}
	}
	for _, k := range args {
		delete(store.Entries, k)
	}
	encoded, err := encryptStore(store, env, key, time.Now().UTC())
	if err != nil {
		return err
	}
	return writeFileAtomic(path, encoded, 0o600)
}

func runExportEnv(filePath string, args []string) error {
	for _, k := range args {
		if err := validateKey(k); err != nil {
			return err
		}
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to export encrypted values")
	if err != nil {
		return err
	}
	var b strings.Builder
	keys := args
	if len(keys) == 0 {
		keys = sortedKeys(store.Entries)
	} else {
		keys = append([]string(nil), keys...)
		sort.Strings(keys)
	}
	for _, k := range keys {
		v, ok := store.Entries[k]
		if !ok {
			return fmt.Errorf("key not found: %s", k)
		}
		fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(v))
	}
	_, err = io.WriteString(os.Stdout, b.String())
	return err
}

func runUnsetEnv(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"unset-env does not accept positional arguments"}
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to unset encrypted environment variables")
	if err != nil {
		return err
	}
	for _, k := range sortedKeys(store.Entries) {
		fmt.Fprintf(os.Stdout, "unset %s\n", k)
	}
	return nil
}

func runDestroy(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"destroy does not accept positional arguments"}
	}
	confirm, err := promptLine("Type DELETE to continue: ")
	if err != nil {
		return err
	}
	if confirm != "DELETE" {
		return fmt.Errorf("destroy cancelled")
	}
	_, env, key, path, err := loadAuthenticatedStoreForWrite(filePath, "Authenticate to destroy encrypted store")
	if err != nil {
		return err
	}
	if _, err := decryptStore(env, key); err != nil {
		return err
	}
	backupPath := path + ".destroying"
	if err := os.Rename(path, backupPath); err != nil {
		return fmt.Errorf("move store file before destroy: %w", err)
	}
	if err := keystoreDelete(env.KeyID); err != nil {
		if restoreErr := os.Rename(backupPath, path); restoreErr != nil {
			return fmt.Errorf("delete key from %s: %w; store file remains at %s and could not be restored to %s: %v", keystoreName(), err, backupPath, path, restoreErr)
		}
		return fmt.Errorf("delete key from %s: %w", keystoreName(), err)
	}
	if err := os.Remove(backupPath); err != nil {
		return fmt.Errorf("delete store file %s: %w; keystore key was deleted", backupPath, err)
	}
	fmt.Fprintf(os.Stderr, "destroyed encrypted store: %s\n", path)
	return nil
}

func runRecovery(filePath string, args []string) error {
	if len(args) == 0 {
		return usageError{"recovery requires a subcommand"}
	}
	switch args[0] {
	case "export-key":
		return runRecoveryExportKey(filePath, args[1:])
	case "import-key":
		return runRecoveryImportKey(filePath, args[1:])
	case "export-yaml":
		return runRecoveryExportYAML(filePath, args[1:])
	case "export-json":
		return runRecoveryExportJSON(filePath, args[1:])
	case "import-yaml":
		return runRecoveryImportYAML(filePath, args[1:])
	default:
		return usageError{fmt.Sprintf("unknown recovery subcommand %q", args[0])}
	}
}

func runRecoveryExportYAML(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"recovery export-yaml does not accept positional arguments"}
	}
	path, err := resolveStorePath(filePath)
	if err != nil {
		return err
	}
	env, err := readStoreEnvelope(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("not initialized: run \"ek init\"")
		}
		return err
	}
	key, err := keystoreLoad(env.KeyID, "Authenticate to export decrypted YAML")
	if err != nil {
		return fmt.Errorf("read key from %s: %w", keystoreName(), err)
	}
	plain, err := decryptStoreYAML(env, key)
	if err != nil {
		return fmt.Errorf("failed to decrypt store: file may be corrupted or key is wrong")
	}
	if _, err := parseStorePlaintextYAML(plain); err != nil {
		return fmt.Errorf("failed to parse decrypted store: %w", err)
	}
	_, err = os.Stdout.Write(plain)
	return err
}

func runRecoveryExportJSON(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"recovery export-json does not accept positional arguments"}
	}
	store, _, err := loadAuthenticatedStore(filePath, "Authenticate to export decrypted JSON")
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_, err = os.Stdout.Write(encoded)
	return err
}

func runRecoveryImportYAML(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"recovery import-yaml does not accept positional arguments"}
	}
	plain, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(plain)) == 0 {
		return validationError{"plaintext YAML is required on stdin"}
	}
	if _, err := parseStorePlaintextYAML(plain); err != nil {
		return err
	}
	path, err := resolveStorePath(filePath)
	if err != nil {
		return err
	}
	env, err := readStoreEnvelope(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("not initialized: run \"ek init\"")
		}
		return err
	}
	key, err := keystoreLoad(env.KeyID, "Authenticate to import decrypted YAML")
	if err != nil {
		return fmt.Errorf("read key from %s: %w", keystoreName(), err)
	}
	encoded, err := encryptStoreYAML(plain, env, key, time.Now().UTC())
	if err != nil {
		return err
	}
	return writeFileAtomic(path, encoded, 0o600)
}

func runRecoveryExportKey(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"recovery export-key does not accept positional arguments"}
	}
	path, err := resolveStorePath(filePath)
	if err != nil {
		return err
	}
	env, err := readStoreEnvelope(path)
	if err != nil {
		return err
	}
	key, err := keystoreLoad(env.KeyID, "Authenticate to export the recovery key")
	if err != nil {
		return fmt.Errorf("read key from %s: %w", keystoreName(), err)
	}
	passphrase, err := promptPassphrase("Recovery passphrase: ")
	if err != nil {
		return err
	}
	defer zeroBytes(passphrase)
	confirm, err := promptPassphrase("Confirm recovery passphrase: ")
	if err != nil {
		return err
	}
	defer zeroBytes(confirm)
	if !bytes.Equal(passphrase, confirm) {
		return fmt.Errorf("recovery passphrases did not match")
	}
	recovery, err := newRecoveryFile(env.KeyID, key, passphrase, time.Now().UTC())
	if err != nil {
		return err
	}
	encoded, err := yaml.Marshal(recovery)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(encoded)
	return err
}

func runRecoveryImportKey(filePath string, args []string) error {
	if len(args) != 0 {
		return usageError{"recovery import-key does not accept positional arguments"}
	}
	var recovery recoveryFile
	content, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(content, &recovery); err != nil {
		return fmt.Errorf("parse recovery file: %w", err)
	}
	passphrase, err := promptPassphrase("Recovery passphrase: ")
	if err != nil {
		return err
	}
	defer zeroBytes(passphrase)
	key, err := unwrapRecoveryKey(&recovery, passphrase)
	if err != nil {
		return fmt.Errorf("failed to unwrap recovery key: wrong passphrase or corrupted recovery file")
	}
	path, err := resolveStorePath(filePath)
	if err != nil {
		return err
	}
	env, err := readStoreEnvelope(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("not initialized: restore the encrypted store file before running \"ek recovery import-key\"")
		}
		return err
	}
	if env.KeyID != recovery.KeyID {
		return fmt.Errorf("recovery key_id %q does not match store key_id %q", recovery.KeyID, env.KeyID)
	}
	if _, err := decryptStore(env, key); err != nil {
		return fmt.Errorf("failed to decrypt store: file may be corrupted or key is wrong")
	}
	if keystoreExists(recovery.KeyID) {
		return fmt.Errorf("decrypt key already exists in OS keystore")
	}
	return keystoreStore(recovery.KeyID, key)
}

func resolveStorePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		path = os.Getenv("EK_FILE")
	}
	if strings.TrimSpace(path) == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		path = filepath.Join(homeDir, defaultStoreFile)
	}
	return filepath.Abs(path)
}

func loadAuthenticatedStore(filePath, prompt string) (storePlaintext, *storeEnvelope, error) {
	store, env, _, _, err := loadAuthenticatedStoreForWrite(filePath, prompt)
	return store, env, err
}

func loadAuthenticatedStoreForWrite(filePath, prompt string) (storePlaintext, *storeEnvelope, []byte, string, error) {
	path, err := resolveStorePath(filePath)
	if err != nil {
		return storePlaintext{}, nil, nil, "", err
	}
	env, err := readStoreEnvelope(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storePlaintext{}, nil, nil, "", fmt.Errorf("not initialized: run \"ek init\"")
		}
		return storePlaintext{}, nil, nil, "", err
	}
	key, err := keystoreLoad(env.KeyID, prompt)
	if err != nil {
		return storePlaintext{}, nil, nil, "", fmt.Errorf("read key from %s: %w", keystoreName(), err)
	}
	store, err := decryptStore(env, key)
	if err != nil {
		return storePlaintext{}, nil, nil, "", fmt.Errorf("failed to decrypt store: file may be corrupted or key is wrong")
	}
	return store, env, key, path, nil
}

func promptPassphrase(prompt string) ([]byte, error) {
	tty, err := openTTY()
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return nil, fmt.Errorf("a terminal is required for passphrase input")
	}
	fmt.Fprint(os.Stderr, prompt)
	value, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, fmt.Errorf("passphrase must not be empty")
	}
	return value, nil
}

func promptLine(prompt string) (string, error) {
	tty, err := openTTY()
	if err != nil {
		return "", err
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return "", fmt.Errorf("a terminal is required for confirmation input")
	}
	fmt.Fprint(os.Stderr, prompt)
	var value string
	if _, err := fmt.Fscanln(tty, &value); err != nil {
		return "", err
	}
	return value, nil
}

type listMode int

const (
	listKeysOnly listMode = iota
	listWithValues
)

// formatEntries renders sorted keys; values are appended only in listWithValues.
func formatEntries(entries map[string]string, mode listMode) []string {
	keys := sortedKeys(entries)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		if mode == listWithValues {
			lines = append(lines, fmt.Sprintf("%s = %s", k, entries[k]))
			continue
		}
		lines = append(lines, k)
	}
	return lines
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeClipboard(value string) error {
	cmd := exec.Command("pbcopy")
	cmd.Stdin = strings.NewReader(value)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("copy to clipboard: %w", err)
	}
	return nil
}

func readClipboard() (string, error) {
	content, err := exec.Command("pbpaste").Output()
	if err != nil {
		return "", fmt.Errorf("read clipboard: %w", err)
	}
	return string(content), nil
}

func clearClipboardAfter(delay time.Duration, expected string) {
	time.Sleep(delay)
	current, err := readClipboard()
	if err != nil || current != expected {
		return
	}
	_ = writeClipboard("")
}
