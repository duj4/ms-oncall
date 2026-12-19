// Package migratecli validates migration intents before starting tools or
// services. No database URL or other application setting is needed here.
package migratecli

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
	"github.com/target/goalert/migrate"
)

var ErrInvalidInput = errors.New("invalid or conflicting migration arguments")

// Input preserves presence and multiplicity, including empty values.
type Input struct {
	Up []string
	// A non-nil slice selects the sources relevant to this command, even
	// when no value was set on its command line or in its config file.
	APIOnly   []string
	ExportDir []string
	// ResolvedExportDir is the destination the exporter will actually use.
	ResolvedExportDir string
}

// CheckUniqueEnvKey checks a key present in a parsed environment file.
// Both dotenv readers collapse repeated keys. Tag each occurrence in a
// second copy and let the same reader decide which are actual assignments.
// Tags in comments, references and multiline literals do not produce keys.
// Only the original parse supplies values.
func CheckUniqueEnvKey[T any](data []byte, key string, parse func([]byte) (map[string]T, error)) error {
	if key == "" {
		return ErrInvalidInput
	}
	if bytes.Count(data, []byte(key)) == 1 {
		return nil
	}
	var parts int
	tag := func(i int) string { return key + "_" + strconv.Itoa(i) + "_" }
	var marked bytes.Buffer
	for part := range bytes.SplitSeq(data, []byte(key)) {
		if parts > 0 {
			marked.WriteString(tag(parts))
		}
		marked.Write(part)
		parts++
	}
	values, err := parse(marked.Bytes())
	if err != nil {
		return ErrInvalidInput
	}
	count := 0
	for i := 1; i < parts; i++ {
		if _, ok := values[tag(i)]; ok {
			count++
		}
	}
	if count != 1 {
		return ErrInvalidInput
	}
	return nil
}

// Check every assignment with the same expansion rules as autoload.
// For a repeated key, tag just one occurrence per parse so all earlier
// assignments (including references to the key itself) are still visible.
func checkAPIOnly(data []byte, values map[string]string, choices []string) error {
	const key = "GOALERT_API_ONLY"
	if env, ok := os.LookupEnv(key); ok {
		choices = append(choices, env)
	}
	if value, ok := values[key]; ok {
		choices = append(choices, value)
		if CheckUniqueEnvKey(data, key, godotenv.UnmarshalBytes) != nil {
			tag := key + "_"
			for bytes.Contains(data, []byte(tag)) {
				tag += "_"
			}
			for offset := 0; ; {
				at := bytes.Index(data[offset:], []byte(key))
				if at < 0 {
					break
				}
				at += offset
				offset = at + len(key)
				marked := append(bytes.Clone(data[:at]), tag...)
				parsed, err := godotenv.UnmarshalBytes(append(marked, data[offset:]...))
				if err != nil {
					return ErrInvalidInput
				}
				if choice, ok := parsed[tag]; ok {
					choices = append(choices, choice)
				}
			}
		}
	}
	var mode ExecutionMode
	for _, choice := range choices {
		if err := mode.Set(choice); err != nil {
			return err
		}
	}
	return nil
}

// Treat an identical autoloaded value as one source. An explicit
// destination may neither be omitted by Viper nor silently overridden.
func (in Input) checkExportDir(data []byte, values map[string]string) error {
	const key = "GOALERT_EXPORT_DIR"
	dirs := in.ExportDir
	dir, present := os.LookupEnv(key)
	if value, ok := values[key]; ok {
		if err := CheckUniqueEnvKey(data, key, godotenv.UnmarshalBytes); err != nil {
			return err
		}
		if present && dir != value {
			return ErrInvalidInput
		}
		dir, present = value, true
	}
	if present {
		dirs = append(dirs, dir)
	}
	// Autoload can silently lose a value that Setenv cannot represent.
	// Never let that turn an explicit destination into the default.
	if len(dirs) > 1 || len(dirs) == 1 && dirs[0] != in.ResolvedExportDir {
		return ErrInvalidInput
	}
	return CheckValue("export-dir", in.ResolvedExportDir, func(string) bool { return false })
}

// CheckDatabaseOptions checks each word before a parser can consume a
// removed flag as another option's value. Never echo configuration data.
func CheckDatabaseOptions(args []string) error {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name == "--db-url-next" || name == "-db-url-next" {
			return ErrSecondaryDatabase
		}
	}
	_, _, err := readEnvironment()
	return err
}

var ErrSecondaryDatabase = errors.New("secondary database configuration is no longer supported")

func readEnvironment() ([]byte, map[string]string, error) {
	keys := []string{"GOALERT_DB_URL_NEXT", "DB_URL_NEXT", "SWO_DB_URL_NEXT", "SWO_DB_URL_MAIN", "SWO_DB_NEXT", "SWO_DB_MAIN"}
	for _, key := range keys {
		if _, ok := os.LookupEnv(key); ok {
			return nil, nil, ErrSecondaryDatabase
		}
	}
	data, err := os.ReadFile(".env")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrInvalidInput
	}
	values, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, nil, ErrInvalidInput
	}
	for key := range values {
		if key == "" {
			return nil, nil, ErrInvalidInput
		}
		for _, part := range strings.Fields(key) {
			if slices.Contains(keys, part) || strings.EqualFold(part, "db-url-next") {
				return nil, nil, ErrSecondaryDatabase
			}
		}
	}
	return data, values, nil
}

// Target reads the same working-directory file as the application, even
// when an inherited variable would mask that file's value during autoload.
func (in Input) Target() (string, error) {
	if _, ok := os.LookupEnv("GOALERT_DOWN"); ok {
		return "", ErrInvalidInput
	}
	env, fromEnv := os.LookupEnv("GOALERT_UP")
	data, values, err := readEnvironment()
	if err != nil {
		return "", err
	}
	// At EOF godotenv can return a bare declaration as a value with
	// an empty key. Load silently loses it when setting the environment.
	// Check the actual parsed keys so quoted text is never scanned as input.
	for key := range values {
		for _, part := range strings.Fields(key) {
			if part == "GOALERT_DOWN" || key != part && (part == "GOALERT_UP" ||
				in.APIOnly != nil && part == "GOALERT_API_ONLY" || in.ExportDir != nil && part == "GOALERT_EXPORT_DIR") {
				return "", ErrInvalidInput
			}
		}
	}
	if in.APIOnly != nil {
		if err := checkAPIOnly(data, values, in.APIOnly); err != nil {
			return "", err
		}
	}
	if in.ExportDir != nil {
		if err := in.checkExportDir(data, values); err != nil {
			return "", err
		}
	}
	if value, present := values["GOALERT_UP"]; present {
		if err := CheckUniqueEnvKey(data, "GOALERT_UP", godotenv.UnmarshalBytes); err != nil {
			return "", err
		}
		if fromEnv && env != value {
			return "", ErrInvalidInput
		}
		env, fromEnv = value, true
	}
	if fromEnv {
		in.Up = append(in.Up, env)
	}
	if len(in.Up) > 1 || len(in.Up) == 1 && (in.Up[0] == "" || strings.HasPrefix(in.Up[0], "-")) {
		return "", ErrInvalidInput
	}
	var target string
	if len(in.Up) == 1 {
		target = in.Up[0]
	}
	if err := migrate.ValidateTarget(target); err != nil {
		return "", err
	}
	return target, nil
}

// CheckAutomatic is for commands that always migrate to the tail. A target
// from another source must not be silently ignored.
func CheckAutomatic() error {
	// The same preflight runs before automatic tasks can start the app.
	target, err := (Input{APIOnly: []string{}}).Target()
	if err != nil {
		return err
	}
	if target != "" {
		return ErrInvalidInput
	}
	return nil
}
