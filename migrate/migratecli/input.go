// Package migratecli validates migration intents before starting tools or
// services. No database URL or other application setting is needed here.
package migratecli

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
	"github.com/target/goalert/migrate"
)

var ErrInvalidInput = errors.New("invalid or conflicting migration arguments")

// Input preserves presence and multiplicity, including empty values.
type Input struct {
	Up []string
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

// Target reads the same working-directory file as the application, even
// when an inherited variable would mask that file's value during autoload.
func (in Input) Target() (string, error) {
	if _, ok := os.LookupEnv("GOALERT_DOWN"); ok {
		return "", ErrInvalidInput
	}
	env, fromEnv := os.LookupEnv("GOALERT_UP")
	data, err := os.ReadFile(".env")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", ErrInvalidInput
	}
	values, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return "", ErrInvalidInput
	}
	if _, ok := values["GOALERT_DOWN"]; ok {
		return "", ErrInvalidInput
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
	target, err := (Input{}).Target()
	if err != nil {
		return err
	}
	if target != "" {
		return ErrInvalidInput
	}
	return nil
}
