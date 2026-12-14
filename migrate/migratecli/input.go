// Package migratecli validates migration intents before starting tools or
// services. No database URL or other application setting is needed here.
package migratecli

import (
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/joho/godotenv"
	"github.com/target/goalert/migrate"
)

var ErrInvalidInput = errors.New("invalid or conflicting migration arguments")

// Input preserves presence and multiplicity, including empty values.
type Input struct {
	Down bool
	Up   []string
}

var upAssignment = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?GOALERT_UP[ \t]*[:=]`)

// Target reads the same working-directory file as the application, even
// when an inherited variable would mask that file's value during autoload.
func (in Input) Target() (string, error) {
	if _, ok := os.LookupEnv("GOALERT_DOWN"); ok || in.Down {
		return "", migrate.ErrDownRetired
	}
	for _, target := range in.Up {
		if name, _, _ := strings.Cut(target, "="); name == "--down" || name == "-down" {
			return "", migrate.ErrDownRetired
		}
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
		return "", migrate.ErrDownRetired
	}
	if len(upAssignment.FindAll(data, 2)) > 1 {
		return "", ErrInvalidInput
	}
	if value, present := values["GOALERT_UP"]; present {
		if fromEnv && env != value {
			return "", ErrInvalidInput
		}
		env, fromEnv = value, true
	}
	if fromEnv {
		in.Up = append(in.Up, env)
	}
	if len(in.Up) > 1 || len(in.Up) == 1 && in.Up[0] == "" {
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
